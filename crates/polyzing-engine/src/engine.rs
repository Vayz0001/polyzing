//! The engine task and its handle (A §2, §6.7).
//!
//! [`Engine::new`] makes the three lanes and the first [`EngineHandle`]; [`Engine::run`]
//! activates every tenant, rebuilds flood holds, restores the flood guards' last minute of
//! immediate deliveries, clears open detector alerts and raises the system notices delivery left
//! due, then loops:
//! between batches it installs compiled rule sets, answers activations and raises the notices that
//! came due, looking every [`SYSTEM_NOTICE_POLL`](crate::system::SYSTEM_NOTICE_POLL) while
//! delivery may add some; then it takes what is queued, control first, then edges, then facts,
//! until the batch holds [`BATCH_EVENTS`] events (an ingest request counts each of its events),
//! and runs that batch to its commit before taking more. It never waits to fill a batch: whatever
//! arrives while one commits forms the next, so the single outstanding batch groups commits
//! without a timer and an item waits at most one commit.
//!
//! Frozen by U00b3: the names, `Engine::new` and `Engine::run`, `EngineDeps`, `EngineStore`,
//! `EngineHandle::source_interest`, and `EngineHandle` implementing every engine seam of
//! `polyzing_core::seams`.

use std::future::pending;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, Sleep};
use polyzing_core::entitlements::Entitlements;
use polyzing_core::event::kinds::SignalEdge;
use polyzing_core::ids::{AlertId, ConfigRevision, RuleId, TenantId};
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::seams::{
    Activation, EdgeRefused, EdgeSink, EngineControl, EngineStopped, EngineUnavailable, FactSink,
    FactsItem, IngestBatch, IngestSink, Lane, RuleTest, StopSignal, SubmitOutcome,
};
use polyzing_store::alerts::AlertStore;
use polyzing_store::batch::BatchCommitter;
use polyzing_store::error::StoreError;
use polyzing_store::events::EventStore;
use polyzing_store::outbox::DeliveryQueue;
use polyzing_store::rules::{RuleStateStore, RuleStore};
use polyzing_store::seen::SeenFacts;
use polyzing_store::tenancy::TenantStore;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio::sync::{mpsc, oneshot, watch};

use crate::batch::{Core, Item};

/// The control lane's capacity (A §2).
const CONTROL_CAPACITY: usize = 1_024;
/// The edges lane's capacity (A §2).
const EDGES_CAPACITY: usize = 256;
/// The facts lane's capacity (A §2).
const FACTS_CAPACITY: usize = 4_096;
/// The events one batch takes before it stops draining the lanes (A §6.7). An ingest request
/// counts each of its events, so a batch holds at most this many plus one request's.
pub(crate) const BATCH_EVENTS: usize = 256;

/// The store traits the engine uses, `DeliveryQueue` for the system notices it raises.
/// Blanket-implemented: any store that implements them all is an `EngineStore`.
pub trait EngineStore:
    BatchCommitter
    + AlertStore
    + EventStore
    + SeenFacts
    + RuleStore
    + RuleStateStore
    + TenantStore
    + DeliveryQueue
    + 'static
{
}

impl<T> EngineStore for T where
    T: BatchCommitter
        + AlertStore
        + EventStore
        + SeenFacts
        + RuleStore
        + RuleStateStore
        + TenantStore
        + DeliveryQueue
        + 'static
{
}

/// The answer to one control request.
pub(crate) type Reply<T> = oneshot::Sender<Result<T, EngineUnavailable>>;

/// A request on the control lane.
#[derive(Debug)]
pub(crate) enum Request {
    /// Connector ingest, answered after COMMIT.
    Ingest {
        batch: IngestBatch,
        reply: Reply<SubmitOutcome>,
    },
    /// Install the tenant's rules once `saved` is stored.
    Activate {
        tenant: TenantId,
        saved: ConfigRevision,
        reply: Reply<Activation>,
    },
    /// A synthetic test alert of one rule.
    TestRule {
        tenant: TenantId,
        rule: RuleId,
        reply: Reply<RuleTest>,
    },
    /// Rebuild the flood holds after a `system.flood` acknowledgement.
    AcknowledgeFlood {
        tenant: TenantId,
        alert: AlertId,
        reply: Reply<()>,
    },
}

/// The engine's progress on the facts lane, for test harnesses and operators
/// ([`EngineHandle::stats`]). Both count facts-lane items: facts, finality steps and cursor
/// advances. An item is counted submitted before it goes on the lane, so `facts_done` never
/// passes `facts_submitted`, and a snapshot showing the two equal has no item queued or in a
/// batch. That holds only at that moment: a producer can send more after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Items put on the lane from every handle, each counted once the lane has room for it and
    /// before it goes on.
    pub facts_submitted: u64,
    /// Items the engine took, each counted once the batch that took it committed, whatever the
    /// batch made of it: alerts, or nothing, as for a duplicate, a stale revision, a suppressed
    /// fact or one left out after a conflict. A batch whose commit failed counts its items once
    /// a retry commits them.
    pub facts_done: u64,
}

/// The engine before it runs: the receiving ends of its lanes. Made together with its
/// [`EngineHandle`], so every component can hold a handle before the engine task starts; items
/// sent meanwhile wait in the lanes.
#[derive(Debug)]
pub struct Engine {
    control: mpsc::Receiver<Request>,
    edges: mpsc::Receiver<SignalEdge>,
    facts: mpsc::Receiver<FactsItem>,
    interest: watch::Sender<Arc<SourceInterest>>,
    stats: Arc<watch::Sender<EngineStats>>,
}

/// What the engine runs with.
pub struct EngineDeps<S> {
    /// The store it reads through its own connection and commits batches to.
    pub store: S,
    /// Its clock: batch timers, the 2 s activation wait, flood windows and `max_age`.
    pub clock: Arc<dyn Clock>,
    /// The limits rules compile under (A §6.5).
    pub entitlements: Arc<dyn Entitlements>,
    /// Its turn in the shutdown order: it stops taking items, drains the lanes and commits what
    /// it holds.
    pub stop: StopSignal,
}

/// Why the engine stopped other than by its stop signal.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// A commit failed with an I/O, full-disk or corruption error, and only then. The process
    /// exits with code 75 so its supervisor restarts it, and the engine rebuilds from the
    /// database (A §6.7).
    #[error("fatal storage failure: {0}")]
    Fatal(#[source] StoreError),
    /// Storage failed in a way that is not a fatal commit error, such as a read the engine
    /// cannot do without, and the engine could not carry on. Non-fatal: the app maps it to
    /// `TaskError::Failed`, stops and exits 1, not 75. A failure the engine can retry, such as a
    /// full writer queue, never ends it; requests in flight get `EngineUnavailable::Failed` or
    /// `Saturated`.
    #[error("storage failure: {0}")]
    Failed(#[source] StoreError),
}

/// Sends to the engine: implements [`IngestSink`], [`EngineControl`], [`FactSink`] and
/// [`EdgeSink`]. Cheap to clone.
#[derive(Clone, Debug)]
pub struct EngineHandle {
    control: mpsc::Sender<Request>,
    edges: mpsc::Sender<SignalEdge>,
    facts: mpsc::Sender<FactsItem>,
    interest: watch::Receiver<Arc<SourceInterest>>,
    /// Shared with the engine and every clone: each handle counts what it submits.
    stats: Arc<watch::Sender<EngineStats>>,
}

impl Engine {
    /// A new engine and the first handle to it, with the lanes of A §2: control 1,024, edges 256,
    /// facts 4,096.
    #[must_use]
    pub fn new() -> (Self, EngineHandle) {
        let (control_tx, control) = mpsc::channel(CONTROL_CAPACITY);
        let (edges_tx, edges) = mpsc::channel(EDGES_CAPACITY);
        let (facts_tx, facts) = mpsc::channel(FACTS_CAPACITY);
        let (interest, interest_rx) = watch::channel(Arc::new(SourceInterest::default()));
        let stats = Arc::new(watch::Sender::new(EngineStats::default()));
        let engine = Self {
            control,
            edges,
            facts,
            interest,
            stats: Arc::clone(&stats),
        };
        let handle = EngineHandle {
            control: control_tx,
            edges: edges_tx,
            facts: facts_tx,
            interest: interest_rx,
            stats,
        };
        (engine, handle)
    }

    /// Runs the engine until `deps.stop` fires, then drains its lanes and returns.
    ///
    /// At start it activates every tenant's rule set, rebuilds flood holds from
    /// `AlertStore::flood_trips_since`, restores each Human destination's rolling window of
    /// immediate deliveries from `AlertStore::recent_flood_assignments` (A §6.5), clears open
    /// detector alerts with reason `restart` (A §6.4) and raises the system notices due
    /// (`DeliveryQueue::due_system_notices`, A §7.3).
    ///
    /// # Errors
    ///
    /// [`EngineError::Fatal`] after a fatal commit error, which the app turns into exit code 75.
    pub async fn run<S: EngineStore>(self, deps: EngineDeps<S>) -> Result<(), EngineError> {
        let Self {
            mut control,
            mut edges,
            mut facts,
            interest,
            stats,
        } = self;
        let mut core = Core::start(deps.store, deps.clock, deps.entitlements, interest).await?;
        let stopped = deps.stop.stopped();
        tokio::pin!(stopped);
        loop {
            let wake = core.next_deadline().map(|at| core.clock().sleep_until(at));
            let notices = core.notices_due().map(|at| core.clock().sleep_until(at));
            let woke = tokio::select! {
                biased;
                () = &mut stopped => break,
                Some(done) = core.next_compiled() => Woke::Compiled(done),
                () = until(wake) => Woke::Deadline,
                () = until(notices) => Woke::Notices,
                Some(request) = control.recv() => Woke::Lane(Taken::Request(request)),
                Some(edge) = edges.recv() => Woke::Lane(Taken::Edge(edge)),
                Some(item) = facts.recv() => Woke::Lane(Taken::Fact(Box::new(item))),
            };
            match woke {
                Woke::Compiled(done) => core.install(done).await?,
                Woke::Deadline => core.wake_activations(),
                Woke::Notices => core.raise_notices().await?,
                Woke::Lane(first) => {
                    let mut items = Vec::new();
                    core.take(first, &mut items).await;
                    drain(&mut core, &mut control, &mut edges, &mut facts, &mut items).await;
                    core.run_batch(items).await?;
                    publish_done(&stats, &core);
                }
            }
        }
        control.close();
        edges.close();
        facts.close();
        loop {
            let mut items = Vec::new();
            drain(&mut core, &mut control, &mut edges, &mut facts, &mut items).await;
            // A cursor or finality step taken alone still commits, so a graceful stop keeps
            // the last progress a source reported.
            if items.is_empty() && core.lane_writes() == 0 {
                let Some(last) = last_sent(&mut control, &mut edges, &mut facts).await else {
                    break;
                };
                core.take(last, &mut items).await;
            }
            core.run_batch(items).await?;
            publish_done(&stats, &core);
        }
        core.stop_activations();
        Ok(())
    }
}

/// What woke the engine loop.
enum Woke {
    Compiled(crate::activate::CompileDone),
    Deadline,
    Notices,
    Lane(Taken),
}

/// One item taken from a lane.
pub(crate) enum Taken {
    Request(Request),
    Edge(SignalEdge),
    Fact(Box<FactsItem>),
}

/// The next item of the closed lanes, once none is queued; `None` once none can come. A lane
/// found empty has not ended: a send that got room before the close can still put its item on,
/// and its sender is told it went, so `recv` waits for it, and ends only when no send holds
/// room.
async fn last_sent(
    control: &mut mpsc::Receiver<Request>,
    edges: &mut mpsc::Receiver<SignalEdge>,
    facts: &mut mpsc::Receiver<FactsItem>,
) -> Option<Taken> {
    if let Some(request) = control.recv().await {
        return Some(Taken::Request(request));
    }
    if let Some(edge) = edges.recv().await {
        return Some(Taken::Edge(edge));
    }
    facts.recv().await.map(|item| Taken::Fact(Box::new(item)))
}

/// Publishes the facts-lane items `core` has committed.
fn publish_done<S: EngineStore>(stats: &watch::Sender<EngineStats>, core: &Core<S>) {
    let done = core.facts_done();
    stats.send_if_modified(|stats| {
        let changed = stats.facts_done != done;
        stats.facts_done = done;
        changed
    });
}

/// Completes when `wake` does, or never without one.
async fn until(wake: Option<Sleep>) {
    match wake {
        Some(sleep) => sleep.await,
        None => pending().await,
    }
}

/// Takes queued items without waiting, control first, then edges, then facts, until the batch
/// holds [`BATCH_EVENTS`] events or every lane is empty. A finality step or a cursor advance held
/// for the batch counts as one event.
async fn drain<S: EngineStore>(
    core: &mut Core<S>,
    control: &mut mpsc::Receiver<Request>,
    edges: &mut mpsc::Receiver<SignalEdge>,
    facts: &mut mpsc::Receiver<FactsItem>,
    items: &mut Vec<Item>,
) {
    let mut events = items.iter().map(Item::events).sum::<usize>() + core.lane_writes();
    while events < BATCH_EVENTS {
        let next = match control.try_recv() {
            Ok(request) => Taken::Request(request),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => match edges.try_recv() {
                Ok(edge) => Taken::Edge(edge),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => match facts.try_recv() {
                    Ok(item) => Taken::Fact(Box::new(item)),
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                },
            },
        };
        let (taken, held) = (items.len(), core.lane_writes());
        core.take(next, items).await;
        events += items.iter().skip(taken).map(Item::events).sum::<usize>()
            + core.lane_writes().saturating_sub(held);
    }
}

impl EngineHandle {
    /// The instance-wide source interest: the union of every tenant's active and shadow rule
    /// sets, updated after each activation (A §3.12). The demand-driven controller (U45) starts
    /// and stops source parts from it.
    #[must_use]
    pub fn source_interest(&self) -> watch::Receiver<Arc<SourceInterest>> {
        self.interest.clone()
    }

    /// The engine's progress on the facts lane, for test harnesses and operators: see
    /// [`EngineStats`].
    #[must_use]
    pub fn stats(&self) -> watch::Receiver<EngineStats> {
        self.stats.subscribe()
    }

    /// Puts a request on the control lane without waiting and awaits its answer.
    async fn request<T>(
        &self,
        make: impl FnOnce(Reply<T>) -> Request,
    ) -> Result<T, EngineUnavailable> {
        let (reply, answer) = oneshot::channel();
        self.control
            .try_send(make(reply))
            .map_err(|error| match error {
                TrySendError::Full(_) => EngineUnavailable::Saturated(Lane::Control),
                TrySendError::Closed(_) => EngineUnavailable::Stopped,
            })?;
        answer.await.map_err(|_| EngineUnavailable::Stopped)?
    }
}

impl IngestSink for EngineHandle {
    fn submit(
        &self,
        batch: IngestBatch,
    ) -> BoxFuture<'_, Result<SubmitOutcome, EngineUnavailable>> {
        Box::pin(self.request(|reply| Request::Ingest { batch, reply }))
    }
}

impl EngineControl for EngineHandle {
    fn activate(
        &self,
        tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        Box::pin(self.request(move |reply| Request::Activate {
            tenant,
            saved,
            reply,
        }))
    }

    fn test_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(self.request(move |reply| Request::TestRule {
            tenant,
            rule,
            reply,
        }))
    }

    fn acknowledge_flood(
        &self,
        tenant: TenantId,
        alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        Box::pin(self.request(move |reply| Request::AcknowledgeFlood {
            tenant,
            alert,
            reply,
        }))
    }
}

impl FactSink for EngineHandle {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            // Counted after the lane has room, so a send cancelled or refused while it waits is
            // never counted, and before the item goes on, with no await between, so no snapshot
            // shows an item queued or done that is not counted submitted.
            let permit = self.facts.reserve().await.map_err(|_| EngineStopped)?;
            self.stats.send_modify(|stats| {
                stats.facts_submitted = stats.facts_submitted.saturating_add(1);
            });
            permit.send(item);
            Ok(())
        })
    }
}

impl EdgeSink for EngineHandle {
    fn try_send(&self, edge: SignalEdge) -> Result<(), EdgeRefused> {
        self.edges.try_send(edge).map_err(|error| match error {
            TrySendError::Full(edge) => EdgeRefused::Full(edge),
            TrySendError::Closed(edge) => EdgeRefused::Stopped(edge),
        })
    }

    fn ready(&self) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            // The permit is only a hint: it is released at once, and the shard offers again.
            self.edges
                .reserve()
                .await
                .map(drop)
                .map_err(|_| EngineStopped)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::task::{Context, Wake, Waker};

    use polyzing_core::clock::UtcMillis;
    use polyzing_core::entitlements::ConfigEntitlements;
    use polyzing_core::seams::{CursorKey, SourceCursor, TradeFeed, stop_signal};
    use polyzing_store::markets::SourceCursors;
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    fn cursor() -> SourceCursor {
        SourceCursor::ReconciledThrough {
            feed: TradeFeed::Taker,
            through: UtcMillis::from_millis(1_764_503_000_000),
        }
    }

    /// Records `facts_submitted` as it stands when the facts lane wakes its receiver.
    struct AtWake {
        stats: watch::Receiver<EngineStats>,
        submitted: Mutex<Option<u64>>,
    }

    impl Wake for AtWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let submitted = self.stats.borrow().facts_submitted;
            *self.submitted.lock().unwrap() = Some(submitted);
        }
    }

    #[tokio::test]
    async fn an_item_is_counted_submitted_by_the_time_it_wakes_the_engine() {
        let (mut engine, handle) = Engine::new();
        let at_wake = Arc::new(AtWake {
            stats: handle.stats(),
            submitted: Mutex::new(None),
        });
        let waker = Waker::from(Arc::clone(&at_wake));
        let mut cx = Context::from_waker(&waker);
        assert!(engine.facts.poll_recv(&mut cx).is_pending());

        handle.send(FactsItem::Cursor(cursor())).await.unwrap();
        assert_eq!(
            *at_wake.submitted.lock().unwrap(),
            Some(1),
            "the engine can take the item as soon as it is woken"
        );
    }

    #[tokio::test]
    async fn a_send_that_got_room_before_the_stop_commits_its_item() {
        let dir = TempDir::new().unwrap();
        let clock = ManualClock::new(UtcMillis::from_millis(1_764_504_000_000));
        let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone()))
            .await
            .unwrap();
        let (engine, handle) = Engine::new();
        let mut stats = handle.stats();
        let permit = handle.facts.reserve().await.unwrap();
        let (stop, signal) = stop_signal();
        stop.stop();
        let run = tokio::spawn(engine.run(EngineDeps {
            store: store.clone(),
            clock: Arc::new(clock),
            entitlements: Arc::new(ConfigEntitlements::default()),
            stop: signal,
        }));

        // The engine has stopped taking items and closed its lanes; the send goes on after.
        handle.facts.closed().await;
        permit.send(FactsItem::Cursor(cursor()));
        run.await.unwrap().unwrap();
        assert_eq!(stats.borrow_and_update().facts_done, 1);
        let committed = store
            .source_cursors(&[CursorKey::ReconciledThrough(TradeFeed::Taker)])
            .await
            .unwrap();
        assert_eq!(committed, [cursor()], "the item was committed, not lost");
    }
}
