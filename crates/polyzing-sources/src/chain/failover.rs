//! Takeover by the standby after 10 s of hot staleness, probes of the hot provider every 30 s and
//! fail-back after 60 s of fresh hot heads: subscribe first, let the sequencer dedupe the overlap,
//! then unsubscribe the standby (A §3.3).
//!
//! A [`Feed`] runs one session per provider and a driver that decides, once a second, which
//! provider carries the wanted log subscriptions. Normally every hot provider carries them and
//! the standby only has its head probed over HTTPS. When every hot provider has brought no head
//! for [`STALE_AFTER`] and the standby is fresh, the standby takes them over and the hot ones keep
//! only their heads, reconnected every [`PROBE_EVERY`] while silent. Once a hot provider has
//! brought fresh heads for [`FAIL_BACK_AFTER`] it subscribes everything again, and the standby
//! lets go only after its head has passed the hot provider's by a block, so every log comes from
//! at least one of them. The CU governor keeps S1 off a keyless standby whose quota would not
//! last [`crate::chain::governor::MIN_DAYS_LEFT`] days.
//!
//! Everything reaches the consumer through one bounded queue that no producer ever waits on.
//! Freshness is read from receipt times the sessions record, so a consumer that stops reading
//! (the chain task waiting on a full facts lane) can cause neither a takeover nor a failover. A
//! log that does not fit opens a [`FeedEvent::Gap`] for its subscription instead; so do a
//! reconnect, a takeover and a move of S1. Every gap is followed by a [`FeedEvent::Live`] of its
//! subscription once it runs again, and that is where the consumer backfills from the gap's
//! block to the head.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::BlockNumber;
use polyzing_core::seams::ChainBlock;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::chain::governor::{CuGovernor, allows_trades};
use crate::chain::provider::{
    Access, FRESH_GAP, Link, Mode, Provider, ProviderRole, Session, SessionStatus, SubscriptionId,
    Want, Wanted,
};
use crate::chain::rpc::LogFilter;
use crate::chain::{ProviderHealth, ProviderName, ProviderState, RawLog};

pub use crate::chain::provider::PROBE_EVERY;

/// A provider that brought no head for this long is stale: the standby takes over from it
/// (A §3.3, §3.9).
pub const STALE_AFTER: Duration = Duration::from_secs(10);

/// A hot provider gets the subscriptions back after this long of fresh heads (A §3.3).
pub const FAIL_BACK_AFTER: Duration = Duration::from_secs(60);

/// How often the driver decides.
pub const TICK: Duration = Duration::from_secs(1);

/// A gap gets its live mark only once the queue holds fewer events than its capacity divided by
/// this. A consumer that only just keeps up frees one slot at a time: a gap closed at the first
/// free slot opens again at the next log, and every gap costs the consumer a backfill.
const LOW_WATER_DIVISOR: usize = 2;

/// A gap also gets its live mark once its subscription has lost no log for this many ticks in a
/// row that each found room in the queue, however full it still is. Above half full, a
/// consumer that keeps up again could otherwise wait for its mark until the queue drains, at a
/// large capacity longer than the hour it can backfill. More than two Polygon blocks: a
/// consumer that cannot keep up loses logs at every block, so its gap stays open. A tick that
/// finds the queue full starts the count over: a sparse subscription is quiet between its
/// losses while the consumer is stalled, and a mark then would make each of its losses a gap,
/// and a backfill, of its own. [`FeedEvent::Gap`] promises this as five seconds of [`TICK`]s.
const QUIET_TICKS: u32 = 5;

/// What the feed hands its consumer, in the order it happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedEvent {
    /// A provider's new head, stamped on receipt.
    Head {
        /// The provider.
        provider: ProviderName,
        /// The head.
        head: ChainBlock,
        /// When it arrived.
        received_at: UtcMillis,
    },
    /// A log of a live subscription, stamped on receipt; `removed: true` passes through.
    Log {
        /// The provider that sent it.
        provider: ProviderName,
        /// Its subscription.
        subscription: SubscriptionId,
        /// The log.
        log: RawLog,
        /// When it arrived.
        received_at: UtcMillis,
    },
    /// The subscription runs on the provider: confirmed after a subscribe, a reconnect, a
    /// takeover, a fail-back or a renewal, or whole again after a gap. A gap's stream is whole
    /// again on a provider that carries the subscription in its wanted generation and confirmed
    /// it, once the queue has drained below half its capacity or the subscription has lost no
    /// log for five seconds with room in the queue, whichever comes first. Logs from blocks
    /// after the provider's head arrive live. After a [`FeedEvent::Gap`] of the subscription,
    /// this is where to backfill, from the gap's block up to the feed's current status head.
    Live {
        /// The provider.
        provider: ProviderName,
        /// The subscription.
        subscription: SubscriptionId,
    },
    /// Logs of the subscription may be missing from block `from` on: a full buffer, a closed
    /// socket, a takeover from a stale provider, a phase change that left it without a carrier,
    /// or S1 moved off the standby. `None` means from the subscription's coverage start. Every gap
    /// is followed by a [`FeedEvent::Live`] of the subscription once its stream is whole again
    /// (see there): at the latest five seconds after both its last loss and the last time the
    /// queue was found full, or when a provider that carries it confirms it, whichever is
    /// later. Reading that, the consumer (U31) backfills from `from` up to the feed's current
    /// status head. A gap still waiting for its live mark, taken or not, absorbs later ones of
    /// its subscription; a loss after a queued live mark gets a gap and a live mark of its own.
    Gap {
        /// The subscription.
        subscription: SubscriptionId,
        /// The first block that may be missing.
        from: Option<BlockNumber>,
    },
}

/// One provider as the feed sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderStatus {
    /// What the health page shows.
    pub health: ProviderHealth,
    /// The log subscriptions the provider has confirmed on its open socket.
    pub live: BTreeSet<SubscriptionId>,
    /// The log subscriptions the provider refused on its open socket, such as a filter wider than
    /// it serves: each has a gap open until a new filter or a resubscribe runs.
    pub refused: BTreeSet<SubscriptionId>,
}

/// What the feed reports, republished on every decision and every change a session reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedStatus {
    /// The time of the driver's last decision.
    pub checked_at: UtcMillis,
    /// The newest head any provider delivered, by number.
    pub head: Option<ChainBlock>,
    /// When that head arrived.
    pub head_received_at: Option<UtcMillis>,
    /// Every provider, in configuration order.
    pub providers: Vec<ProviderStatus>,
}

/// Why a [`Feed`] cannot start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum FeedError {
    /// No provider is hot.
    #[error("the chain feed needs a hot provider")]
    NoHotProvider,
    /// More than one provider is the standby.
    #[error("the chain feed takes at most one standby")]
    SecondStandby,
    /// Two providers share a name.
    #[error("two providers share the name {0}")]
    DuplicateName(&'static str),
}

/// The live chain feed over a set of providers.
#[derive(Debug)]
pub struct Feed {
    queue: Arc<FeedQueue>,
    wanted: watch::Sender<Wanted>,
    /// The next subscription generation. Unique for the feed's life, so a subscription dropped
    /// and wanted again, even in one change the driver sees at once, never looks like the one it
    /// replaced.
    generations: AtomicU64,
    status: watch::Receiver<FeedStatus>,
    tasks: Vec<JoinHandle<()>>,
}

impl Feed {
    /// Starts the sessions of `providers` (configuration order, at least one hot and at most one
    /// standby) and the driver, timed by `clock`, queueing at most `capacity` heads and logs.
    /// Must be called inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// [`FeedError`] when no provider is hot, two are the standby, or two share a name.
    pub fn spawn(
        clock: Arc<dyn Clock>,
        providers: Vec<Arc<Provider>>,
        capacity: NonZeroUsize,
    ) -> Result<Self, FeedError> {
        let role = |provider: &Arc<Provider>| provider.config().role();
        if !providers
            .iter()
            .any(|provider| role(provider) == ProviderRole::Hot)
        {
            return Err(FeedError::NoHotProvider);
        }
        if providers
            .iter()
            .filter(|provider| role(provider) == ProviderRole::Standby)
            .count()
            > 1
        {
            return Err(FeedError::SecondStandby);
        }
        let names: BTreeSet<&ProviderName> = providers
            .iter()
            .map(|provider| provider.config().name())
            .collect();
        if names.len() != providers.len() {
            return Err(FeedError::DuplicateName("in the configuration"));
        }
        let queue = Arc::new(FeedQueue::new(capacity));
        let nudge = Arc::new(Notify::new());
        let (wanted, wanted_rx) = watch::channel(Wanted::new());
        let mut tasks = Vec::with_capacity(providers.len() + 1);
        let members: Vec<Member> = providers
            .into_iter()
            .map(|provider| {
                let start = match provider.config().role() {
                    ProviderRole::Hot => Mode::Carry(Wanted::new()),
                    ProviderRole::Standby => Mode::Poll,
                };
                let (mode, mode_rx) = watch::channel(start);
                let (status, session) = watch::channel(SessionStatus::new());
                let governor = provider.config().compute_units().map(CuGovernor::new);
                tasks.push(tokio::spawn(
                    Session {
                        provider: Arc::clone(&provider),
                        mode: mode_rx,
                        status,
                        queue: Arc::clone(&queue),
                        nudge: Arc::clone(&nudge),
                    }
                    .run(),
                ));
                Member {
                    provider,
                    mode,
                    session,
                    governor,
                    days_left: None,
                }
            })
            .collect();
        let now = clock.now();
        let driver = Driver {
            clock,
            started_at: now,
            checked_at: now,
            queue: Arc::clone(&queue),
            wanted: wanted_rx,
            members,
            phase: Phase::Normal,
            nudge,
        };
        let (status_tx, status) = watch::channel(driver.status());
        tasks.push(tokio::spawn(driver.run(status_tx)));
        Ok(Self {
            queue,
            wanted,
            generations: AtomicU64::new(0),
            status,
            tasks,
        })
    }

    /// Wants the log subscription `id` with `filter`, replacing its filter if it had another.
    pub fn subscribe(&self, id: SubscriptionId, filter: LogFilter) {
        self.wanted.send_if_modified(|wanted| {
            if wanted.get(&id).is_some_and(|want| want.filter == filter) {
                return false;
            }
            let generation = self.next_generation();
            wanted.insert(id, Want { filter, generation });
            true
        });
    }

    /// Stops wanting the log subscription `id`.
    pub fn unsubscribe(&self, id: SubscriptionId) {
        self.wanted
            .send_if_modified(|wanted| wanted.remove(&id).is_some());
    }

    /// Subscribes `id` again wherever it runs, such as after S1 went silent while heads advanced
    /// (A §3.9): the new subscription is confirmed before the old one is cancelled.
    pub fn resubscribe(&self, id: SubscriptionId) {
        self.wanted.send_if_modified(|wanted| {
            wanted.get_mut(&id).is_some_and(|want| {
                want.generation = self.next_generation();
                true
            })
        });
    }

    fn next_generation(&self) -> u64 {
        self.generations.fetch_add(1, Ordering::Relaxed)
    }

    /// The next event, waiting for one.
    pub async fn next(&self) -> FeedEvent {
        self.queue.pop().await
    }

    /// The next event, if one is queued.
    #[must_use]
    pub fn try_next(&self) -> Option<FeedEvent> {
        self.queue.lock().events.pop_front()
    }

    /// The feed's status, republished on every change.
    #[must_use]
    pub fn status(&self) -> watch::Receiver<FeedStatus> {
        self.status.clone()
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The queue between the sessions and the consumer. Producers never wait: a head that does not
/// fit is dropped (the status keeps the newest), a log that does not fit opens a gap, and gaps
/// and live marks always fit. They stay few: while the queue is full, a subscription's losses
/// merge into its open gap and only a provider confirming the subscription queues its live
/// mark, so the queue outgrows its capacity by a gap and a live mark per subscription and
/// confirmation at most.
#[derive(Debug)]
pub(crate) struct FeedQueue {
    capacity: usize,
    /// Below this many queued events a gap's stream can be whole again; see
    /// [`LOW_WATER_DIVISOR`].
    low_water: usize,
    queued: Mutex<Queued>,
    ready: Notify,
    /// Runs after every [`FeedQueue::push_gap`], still inside the step of the session that
    /// called it: where the driver, on another thread, can look at that session's status.
    #[cfg(test)]
    on_gap: Option<Probe>,
    /// Runs as the driver goes to close a gap, before it takes the lock to look for a carrier:
    /// where a session, on another thread, can end its socket.
    #[cfg(test)]
    before_close: std::sync::OnceLock<Probe>,
}

/// A test's hook, run with a subscription where another thread can step in.
#[cfg(test)]
pub(crate) struct Probe(Box<dyn Fn(SubscriptionId) + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Probe")
    }
}

/// What a [`FeedQueue`] holds.
#[derive(Debug, Default)]
struct Queued {
    events: VecDeque<FeedEvent>,
    /// The subscriptions whose last word, queued or already taken, is a gap: each is owed a
    /// live mark once its stream is whole again.
    open: BTreeMap<SubscriptionId, OpenGap>,
}

/// A gap still waiting for its live mark.
#[derive(Clone, Copy, Debug)]
struct OpenGap {
    /// The block it starts at: until its live mark, a loss from there on is in it already.
    from: Option<BlockNumber>,
    /// Driver ticks since its subscription last lost a log.
    quiet_ticks: u32,
}

impl FeedQueue {
    fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity: capacity.get(),
            low_water: (capacity.get() / LOW_WATER_DIVISOR).max(1),
            queued: Mutex::new(Queued::default()),
            ready: Notify::new(),
            #[cfg(test)]
            on_gap: None,
            #[cfg(test)]
            before_close: std::sync::OnceLock::new(),
        }
    }

    /// Hands `probe` the subscription of every gap the driver goes to close; says whether no
    /// probe was set before.
    #[cfg(test)]
    pub(crate) fn probe_close(
        &self,
        probe: impl Fn(SubscriptionId) + Send + Sync + 'static,
    ) -> bool {
        self.before_close.set(Probe(Box::new(probe))).is_ok()
    }

    /// A queue that hands `probe` the subscription of every [`Self::push_gap`].
    #[cfg(test)]
    pub(crate) fn with_gap_probe(
        capacity: NonZeroUsize,
        probe: impl Fn(SubscriptionId) + Send + Sync + 'static,
    ) -> Self {
        Self {
            on_gap: Some(Probe(Box::new(probe))),
            ..Self::new(capacity)
        }
    }

    pub(crate) fn push_head(
        &self,
        provider: &ProviderName,
        head: ChainBlock,
        received_at: UtcMillis,
    ) {
        let mut queued = self.lock();
        if queued.events.len() < self.capacity {
            queued.events.push_back(FeedEvent::Head {
                provider: provider.clone(),
                head,
                received_at,
            });
            drop(queued);
            self.ready.notify_one();
        }
    }

    /// Queues a log, or opens a gap at its block when it does not fit; says whether a new gap
    /// opened. Nothing was lost on the socket, so the subscription is not renewed. `current`
    /// says `provider` runs the subscription in its wanted generation: then a log that comes
    /// while the subscription is owed a live mark and the queue is below its low water makes
    /// its stream whole again, and a live mark of `provider` goes first.
    pub(crate) fn push_log(
        &self,
        provider: &ProviderName,
        subscription: SubscriptionId,
        log: RawLog,
        received_at: UtcMillis,
        current: bool,
    ) -> bool {
        let mut queued = self.lock();
        let opened = if queued.events.len() < self.capacity {
            if current
                && queued.events.len() < self.low_water
                && queued.open.contains_key(&subscription)
            {
                queued.live(provider, subscription);
            }
            queued.events.push_back(FeedEvent::Log {
                provider: provider.clone(),
                subscription,
                log,
                received_at,
            });
            false
        } else {
            queued.open_gap(subscription, Some(log.block))
        };
        drop(queued);
        self.ready.notify_one();
        opened
    }

    /// Opens a gap of `subscription` from `from`, merged into one still queued; says whether a
    /// new one opened.
    pub(crate) fn push_gap(&self, subscription: SubscriptionId, from: Option<BlockNumber>) -> bool {
        let opened = self.lock().open_gap(subscription, from);
        #[cfg(test)]
        if let Some(probe) = &self.on_gap {
            (probe.0)(subscription);
        }
        self.ready.notify_one();
        opened
    }

    /// Queues that `subscription` runs on `provider`, unless that is already the last word
    /// queued about it.
    pub(crate) fn push_live(&self, provider: &ProviderName, subscription: SubscriptionId) {
        self.lock().live(provider, subscription);
        self.ready.notify_one();
    }

    /// Forgets the gaps of subscriptions no longer wanted, then says which subscriptions are
    /// owed a live mark: every one once the queue is below its low water, and above it those
    /// that lost no log for [`QUIET_TICKS`]. Until then the next log may be lost again, so no
    /// stream is whole yet. A forgotten gap gets no live mark, and would otherwise absorb the
    /// losses of the subscription when it is wanted again.
    fn owed_live(&self, wanted: &Wanted) -> Vec<SubscriptionId> {
        let mut queued = self.lock();
        queued.open.retain(|id, _| wanted.contains_key(id));
        let drained = queued.events.len() < self.low_water;
        queued
            .open
            .iter()
            .filter(|(_, gap)| drained || gap.quiet_ticks >= QUIET_TICKS)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Counts a driver tick for every gap still waiting for its live mark: as a quiet one while
    /// the queue has room for the next log, and as starting over while it has none (see
    /// [`QUIET_TICKS`]).
    fn count_tick(&self) {
        let mut queued = self.lock();
        let full = queued.events.len() >= self.capacity;
        for gap in queued.open.values_mut() {
            gap.quiet_ticks = if full {
                0
            } else {
                gap.quiet_ticks.saturating_add(1)
            };
        }
    }

    /// Queues the live mark of the gap of `subscription` while it is open, from the provider
    /// `carrier` names, if it names one. `carrier` looks under the queue's lock, and a session
    /// lets go of a subscription in its status before it queues the gap that follows: so the
    /// mark goes in either before that gap, which then opens anew, or not at all. Lock order:
    /// the queue, then a member's mode and status; a session holds neither while it queues.
    fn close_gap<'a>(
        &self,
        subscription: SubscriptionId,
        carrier: impl FnOnce() -> Option<&'a ProviderName>,
    ) {
        #[cfg(test)]
        if let Some(probe) = self.before_close.get() {
            (probe.0)(subscription);
        }
        let mut queued = self.lock();
        if !queued.open.contains_key(&subscription) {
            return;
        }
        if let Some(provider) = carrier() {
            queued.live(provider, subscription);
            drop(queued);
            self.ready.notify_one();
        }
    }

    async fn pop(&self) -> FeedEvent {
        loop {
            let ready = self.ready.notified();
            if let Some(event) = self.lock().events.pop_front() {
                return event;
            }
            ready.await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, Queued> {
        // Every change is one push, pop or field update, so a poisoned queue is still whole.
        self.queued.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Queued {
    /// Opens a gap of `subscription` from `from`; says whether a new one was queued. A loss
    /// from the start of the gap still waiting for its live mark on, queued or already taken,
    /// is in that gap already. One from an earlier block moves the queued gap's start back, or
    /// queues a gap from there once the first was taken. A gap queued before a live mark is
    /// never widened: that mark's backfill may already be done by the time this loss happened,
    /// so the loss needs a gap and a mark of its own.
    fn open_gap(&mut self, subscription: SubscriptionId, from: Option<BlockNumber>) -> bool {
        match self.open.get_mut(&subscription) {
            Some(gap) => {
                gap.quiet_ticks = 0;
                // `None`, the coverage start, sorts before every block.
                if gap.from <= from {
                    return false;
                }
                gap.from = from;
            }
            None => {
                self.open.insert(
                    subscription,
                    OpenGap {
                        from,
                        quiet_ticks: 0,
                    },
                );
            }
        }
        let last_word = self.events.iter_mut().rev().find(|event| {
            matches!(event, FeedEvent::Gap { subscription: id, .. } | FeedEvent::Live { subscription: id, .. } if *id == subscription)
        });
        if let Some(FeedEvent::Gap { from: start, .. }) = last_word {
            *start = (*start).min(from);
            return false;
        }
        self.events.push_back(FeedEvent::Gap { subscription, from });
        true
    }

    /// Queues a live mark, unless the last word queued about `subscription` is that one.
    fn live(&mut self, provider: &ProviderName, subscription: SubscriptionId) {
        self.open.remove(&subscription);
        let said = self.events.iter().rev().find_map(|event| match event {
            FeedEvent::Gap {
                subscription: id, ..
            } if *id == subscription => Some(false),
            FeedEvent::Live {
                subscription: id,
                provider: on,
            } if *id == subscription => Some(on == provider),
            _ => None,
        });
        if said != Some(true) {
            self.events.push_back(FeedEvent::Live {
                provider: provider.clone(),
                subscription,
            });
        }
    }
}

/// Where S1 is while the standby carries the subscriptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trades {
    /// On the standby with the rest.
    Carried,
    /// Moved off by the CU governor until the hot provider has it back.
    MovedOff,
}

/// Who carries the subscriptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The hot providers.
    Normal,
    /// The standby; the hot providers keep their heads.
    TakenOver(Trades),
    /// Both: a recovered hot provider subscribed again, and once it confirmed everything its
    /// head is the block the standby must pass before it lets go.
    FailingBack(Trades, Option<BlockNumber>),
}

/// One provider in the driver.
#[derive(Debug)]
struct Member {
    provider: Arc<Provider>,
    mode: watch::Sender<Mode>,
    session: watch::Receiver<SessionStatus>,
    governor: Option<CuGovernor>,
    days_left: Option<u32>,
}

impl Member {
    fn role(&self) -> ProviderRole {
        self.provider.config().role()
    }

    /// How long since the provider last showed life (see [`SessionStatus::alive_at`]), counting
    /// from `since` before it first did.
    fn silent_for(&self, now: UtcMillis, since: UtcMillis) -> Duration {
        now.saturating_duration_since(self.session.borrow().alive_at.unwrap_or(since))
    }

    fn is_fresh(&self, now: UtcMillis) -> bool {
        self.session
            .borrow()
            .alive_at
            .is_some_and(|at| now.saturating_duration_since(at) < STALE_AFTER)
    }

    /// Whether signs of life (see [`SessionStatus::alive_at`]) have come at most [`FRESH_GAP`]
    /// apart for [`FAIL_BACK_AFTER`], the last of them just now.
    fn has_recovered(&self, now: UtcMillis) -> bool {
        let status = self.session.borrow();
        let recent = status
            .alive_at
            .is_some_and(|at| now.saturating_duration_since(at) <= FRESH_GAP);
        let long = status
            .fresh_since
            .is_some_and(|since| now.saturating_duration_since(since) >= FAIL_BACK_AFTER);
        recent && long
    }

    fn head_number(&self) -> Option<BlockNumber> {
        self.session.borrow().head.map(|head| head.number)
    }

    /// Whether it carries `id` as `want` and its provider confirmed that generation.
    fn confirms(&self, id: SubscriptionId, want: &Want) -> bool {
        let carries = match &*self.mode.borrow() {
            Mode::Carry(carried) => carried.get(&id) == Some(want),
            Mode::Poll | Mode::Watch => false,
        };
        carries && self.session.borrow().live.get(&id) == Some(&want.generation)
    }

    fn set_mode(&self, mode: Mode) {
        self.mode.send_if_modified(|current| {
            let changed = *current != mode;
            *current = mode;
            changed
        });
    }

    /// Whether it is fresh, connected and has confirmed every `wanted` subscription in its
    /// generation; if so, its head.
    fn confirmed_head(&self, now: UtcMillis, wanted: &Wanted) -> Option<BlockNumber> {
        let status = self.session.borrow();
        let fresh = status
            .alive_at
            .is_some_and(|at| now.saturating_duration_since(at) < STALE_AFTER);
        let confirmed = wanted
            .iter()
            .all(|(id, want)| status.live.get(id) == Some(&want.generation));
        (fresh && confirmed && status.link == Link::Connected)
            .then_some(status.head)
            .flatten()
            .map(|head| head.number)
    }

    /// Whether S1 may run on this provider while it is the standby: always on a keyed provider
    /// or one that bills no compute units, and on a keyless one that bills them only while the
    /// CU governor projects its quota to last over [`crate::chain::governor::MIN_DAYS_LEFT`]
    /// days.
    fn allows_trades(&self) -> bool {
        self.provider.config().access() == Access::Keyed
            || self.governor.is_none()
            || allows_trades(self.days_left)
    }
}

/// How a provider whose session reports `status` is doing at `now`.
fn state(status: &SessionStatus, now: UtcMillis) -> ProviderState {
    match (status.link, status.alive_at) {
        (Link::Down, _) => ProviderState::Down,
        (Link::Connecting, _) | (_, None) => ProviderState::Connecting,
        (Link::Polling | Link::Connected, Some(at)) => {
            if now.saturating_duration_since(at) < STALE_AFTER {
                ProviderState::Fresh
            } else {
                ProviderState::Stale
            }
        }
    }
}

/// Decides who carries the subscriptions, once a second.
struct Driver {
    clock: Arc<dyn Clock>,
    started_at: UtcMillis,
    checked_at: UtcMillis,
    queue: Arc<FeedQueue>,
    wanted: watch::Receiver<Wanted>,
    members: Vec<Member>,
    phase: Phase,
    nudge: Arc<Notify>,
}

impl Driver {
    async fn run(mut self, status: watch::Sender<FeedStatus>) {
        let mut ticks = self.clock.interval(TICK);
        loop {
            tokio::select! {
                biased;
                changed = self.wanted.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    self.apply();
                }
                now = ticks.tick() => self.tick(now),
                () = self.nudge.notified() => {}
            }
            let now = self.status();
            status.send_if_modified(|published| {
                let changed = *published != now;
                *published = now;
                changed
            });
        }
    }

    /// Decides at `now`, then gives every gap whose stream is whole again its live mark.
    fn tick(&mut self, now: UtcMillis) {
        self.decide(now);
        self.queue.count_tick();
        self.close_gaps();
    }

    fn decide(&mut self, now: UtcMillis) {
        self.checked_at = now;
        for member in &mut self.members {
            if let (Some(governor), Some(spent)) = (
                member.governor.as_mut(),
                member.provider.compute_units_spent(),
            ) {
                member.days_left = governor.observe(now, spent);
            }
        }
        let Some(standby) = self
            .members
            .iter()
            .position(|member| member.role() == ProviderRole::Standby)
        else {
            return;
        };
        if self.phase != Phase::Normal
            && self.trades() == Trades::Carried
            && !self.member(standby).is_some_and(Member::allows_trades)
        {
            self.move_trades_off();
        }
        match self.phase {
            Phase::Normal => {
                if self.hots_stale(now) && self.member(standby).is_some_and(|m| m.is_fresh(now)) {
                    self.take_over(standby);
                }
            }
            Phase::TakenOver(_) => {
                if self.hots().any(|hot| hot.has_recovered(now)) {
                    tracing::info!("a hot provider recovered: failing back");
                    self.phase = Phase::FailingBack(self.trades(), None);
                    self.apply();
                }
            }
            Phase::FailingBack(trades, handover) => self.fail_back(standby, trades, handover, now),
        }
    }

    /// Hands the subscriptions to the standby; [`Driver::apply`] opens their gaps from the stale
    /// hot providers' last heads.
    fn take_over(&mut self, standby: usize) {
        tracing::warn!("every hot provider is stale: the standby takes over");
        let trades = if self.member(standby).is_some_and(Member::allows_trades) {
            Trades::Carried
        } else {
            Trades::MovedOff
        };
        self.phase = Phase::TakenOver(trades);
        self.apply();
    }

    /// Takes S1 off the standby; [`Driver::apply`] opens its gap if nobody carries it then.
    fn move_trades_off(&mut self) {
        tracing::warn!("the standby's compute units would not last: S1 moves off it");
        self.phase = match self.phase {
            Phase::FailingBack(_, handover) => Phase::FailingBack(Trades::MovedOff, handover),
            Phase::Normal | Phase::TakenOver(_) => Phase::TakenOver(Trades::MovedOff),
        };
        self.apply();
    }

    fn fail_back(
        &mut self,
        standby: usize,
        trades: Trades,
        handover: Option<BlockNumber>,
        now: UtcMillis,
    ) {
        if self.hots_stale(now) {
            // The hot providers failed again before the standby let go: it carries what it
            // carried, and apply opens a gap for whatever that leaves without a carrier.
            self.phase = Phase::TakenOver(trades);
            self.apply();
            return;
        }
        let wanted = self.wanted.borrow().clone();
        let carrier = self.hots().find_map(|hot| {
            hot.confirmed_head(now, &wanted)
                .map(|head| (hot.provider.config().name().clone(), head))
        });
        let Some((carrier, head)) = carrier else {
            // Nobody confirms everything (yet, or any more): the handover block is taken again
            // once a hot provider does.
            self.phase = Phase::FailingBack(trades, None);
            return;
        };
        let Some(handover) = handover else {
            self.phase = Phase::FailingBack(trades, Some(head));
            return;
        };
        let Some(member) = self.member(standby) else {
            return;
        };
        let passed = member
            .head_number()
            .is_some_and(|head| head.get() > handover.get());
        if passed {
            tracing::info!("the hot provider carries the subscriptions again");
        } else if !member.is_fresh(now) {
            // The standby died during the overlap: what it had not delivered may be missing.
            let from = member.session.borrow().gap_start();
            for id in wanted.keys() {
                self.queue.push_gap(*id, from);
                self.queue.push_live(&carrier, *id);
            }
        } else {
            return;
        }
        self.phase = Phase::Normal;
        self.apply();
    }

    /// Gives every session the mode the phase and the wanted subscriptions call for, and opens a
    /// gap for every wanted subscription that was carried and is not now, from where its
    /// carriers' coverage may end: a takeover, S1 moved off, or a hot provider failing again
    /// during the fail-back.
    fn apply(&self) {
        let wanted = self.wanted.borrow().clone();
        let mut carried_until: BTreeMap<SubscriptionId, Option<BlockNumber>> = BTreeMap::new();
        for member in &self.members {
            if let Mode::Carry(carried) = &*member.mode.borrow() {
                let from = member.session.borrow().gap_start();
                for id in carried.keys().filter(|id| wanted.contains_key(id)) {
                    carried_until
                        .entry(*id)
                        .and_modify(|start| *start = (*start).min(from))
                        .or_insert(from);
                }
            }
        }
        let mut without_trades = wanted.clone();
        without_trades.remove(&SubscriptionId::Trades);
        for member in &self.members {
            let mode = match (member.role(), self.phase) {
                (ProviderRole::Hot, Phase::Normal | Phase::FailingBack(..)) => {
                    Mode::Carry(wanted.clone())
                }
                (ProviderRole::Hot, Phase::TakenOver(_)) => Mode::Watch,
                (ProviderRole::Standby, Phase::Normal) => Mode::Poll,
                (
                    ProviderRole::Standby,
                    Phase::TakenOver(Trades::Carried) | Phase::FailingBack(Trades::Carried, _),
                ) => Mode::Carry(wanted.clone()),
                (
                    ProviderRole::Standby,
                    Phase::TakenOver(Trades::MovedOff) | Phase::FailingBack(Trades::MovedOff, _),
                ) => Mode::Carry(without_trades.clone()),
            };
            member.set_mode(mode);
        }
        // Still carried means asked for and confirmed: one only asked for may never confirm, and
        // its live mark, with no gap before it, would hide the loss.
        for member in &self.members {
            if let Mode::Carry(carried) = &*member.mode.borrow() {
                let session = member.session.borrow();
                carried_until
                    .retain(|id, _| !(carried.contains_key(id) && session.live.contains_key(id)));
            }
        }
        for (id, from) in carried_until {
            tracing::warn!(subscription = ?id, "a subscription lost its carrier");
            self.queue.push_gap(id, from);
        }
        self.close_gaps();
    }

    /// Queues the live mark a gap is owed (see [`FeedQueue::owed_live`]) once a member carries
    /// its subscription in the wanted generation and the provider has confirmed that
    /// generation: from then on the stream is whole. Whoever opened the gap may have stopped
    /// carrying it, such as a hot provider that failed again during the fail-back while the
    /// standby carried on.
    fn close_gaps(&self) {
        let owed: Vec<(SubscriptionId, Want)> = {
            let wanted = self.wanted.borrow();
            self.queue
                .owed_live(&wanted)
                .into_iter()
                .filter_map(|id| wanted.get(&id).map(|want| (id, want.clone())))
                .collect()
        };
        for (id, want) in owed {
            self.queue.close_gap(id, || {
                self.members
                    .iter()
                    .find(|member| member.confirms(id, &want))
                    .map(|member| member.provider.config().name())
            });
        }
    }

    fn status(&self) -> FeedStatus {
        let now = self.clock.now();
        let providers: Vec<ProviderStatus> = self
            .members
            .iter()
            .map(|member| {
                // One read guard per session: a second one could wait behind a writer that
                // waits for the first.
                let session = member.session.borrow();
                let config = member.provider.config();
                ProviderStatus {
                    health: ProviderHealth {
                        name: config.name().clone(),
                        role: config.role(),
                        carrying: matches!(*member.mode.borrow(), Mode::Carry(_)),
                        state: state(&session, now),
                        last_head_at: session.head_at,
                        cu_days_left: member.days_left,
                        trades_moved_off: member.role() == ProviderRole::Standby
                            && self.trades() == Trades::MovedOff,
                    },
                    live: session.live.keys().copied().collect(),
                    refused: session.refused.keys().copied().collect(),
                }
            })
            .collect();
        let newest = self
            .members
            .iter()
            .filter_map(|member| {
                let session = member.session.borrow();
                session.head.zip(session.head_at)
            })
            .max_by_key(|(head, _)| head.number);
        FeedStatus {
            checked_at: self.checked_at,
            head: newest.map(|(head, _)| head),
            head_received_at: newest.map(|(_, at)| at),
            providers,
        }
    }

    fn hots(&self) -> impl Iterator<Item = &Member> {
        self.members
            .iter()
            .filter(|member| member.role() == ProviderRole::Hot)
    }

    fn hots_stale(&self, now: UtcMillis) -> bool {
        self.hots()
            .all(|hot| hot.silent_for(now, self.started_at) >= STALE_AFTER)
    }

    fn member(&self, index: usize) -> Option<&Member> {
        self.members.get(index)
    }

    fn trades(&self) -> Trades {
        match self.phase {
            Phase::Normal => Trades::Carried,
            Phase::TakenOver(trades) | Phase::FailingBack(trades, _) => trades,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> ProviderName {
        ProviderName::new(text).unwrap()
    }

    fn log(block: u64) -> RawLog {
        RawLog {
            address: polyzing_core::ids::Wallet::from_bytes([1; 20]),
            topics: vec![[2; 32]],
            data: Vec::new(),
            block: BlockNumber::new(block),
            block_hash: polyzing_core::ids::BlockHash::from_bytes([3; 32]),
            tx: polyzing_core::ids::TxHash::from_bytes([4; 32]),
            log_index: 0,
            removed: false,
        }
    }

    fn drain(queue: &FeedQueue) -> Vec<FeedEvent> {
        std::iter::from_fn(|| queue.lock().events.pop_front()).collect()
    }

    const AT: UtcMillis = UtcMillis::from_millis(0);
    const S1: SubscriptionId = SubscriptionId::Trades;
    const S4: SubscriptionId = SubscriptionId::Logs(4);

    const S1_FILTER_ADDRESS: [u8; 20] = [0xe3; 20];

    fn filter(address: [u8; 20]) -> crate::chain::rpc::LogFilter {
        crate::chain::rpc::LogFilter::new(
            vec![polyzing_core::ids::Wallet::from_bytes(address)],
            Vec::new(),
        )
        .unwrap()
    }

    fn block(number: u64, time: UtcMillis) -> ChainBlock {
        ChainBlock {
            number: BlockNumber::new(number),
            hash: polyzing_core::ids::BlockHash::from_bytes([0; 32]),
            time,
        }
    }

    const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
    const HOT: usize = 0;
    const STANDBY: usize = 1;

    /// A driver over a hot provider and a standby whose sessions are plain status channels, so
    /// a test sets what each session reports and calls the driver's decisions itself.
    struct Harness {
        clock: polyzing_testkit::clock::ManualClock,
        driver: Driver,
        sessions: Vec<Arc<watch::Sender<SessionStatus>>>,
        wanted: watch::Sender<Wanted>,
        queue: Arc<FeedQueue>,
    }

    fn harness(standby_plan: Option<crate::chain::governor::CuPlan>) -> Harness {
        harness_with(standby_plan, 64)
    }

    fn harness_with(
        standby_plan: Option<crate::chain::governor::CuPlan>,
        capacity: usize,
    ) -> Harness {
        let clock = polyzing_testkit::clock::ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let sockets = Arc::new(polyzing_net::ws::WsConnector::new(Arc::clone(&shared)).unwrap());
        let queue = Arc::new(FeedQueue::new(NonZeroUsize::new(capacity).unwrap()));
        let (wanted, wanted_rx) = watch::channel(Wanted::new());
        let mut sessions = Vec::new();
        let members = [
            ("hot", ProviderRole::Hot, None),
            ("standby", ProviderRole::Standby, standby_plan),
        ]
        .into_iter()
        .map(|(text, role, plan)| {
            let mut config = crate::chain::provider::ProviderConfig::new(
                name(text),
                role,
                url::Url::parse("ws://127.0.0.1:9").unwrap(),
                url::Url::parse("http://127.0.0.1:9").unwrap(),
            )
            .unwrap();
            if let Some(plan) = plan {
                config = config.with_compute_units(plan);
            }
            let provider =
                Arc::new(Provider::new(config, Arc::clone(&shared), Arc::clone(&sockets)).unwrap());
            let (session_tx, session) = watch::channel(SessionStatus::new());
            sessions.push(Arc::new(session_tx));
            let (mode, _) = watch::channel(Mode::Poll);
            Member {
                governor: provider.config().compute_units().map(CuGovernor::new),
                provider,
                mode,
                session,
                days_left: None,
            }
        })
        .collect();
        let driver = Driver {
            clock: shared,
            started_at: START,
            checked_at: START,
            queue: Arc::clone(&queue),
            wanted: wanted_rx,
            members,
            phase: Phase::Normal,
            nudge: Arc::new(Notify::new()),
        };
        Harness {
            clock,
            driver,
            sessions,
            wanted,
            queue,
        }
    }

    impl Harness {
        /// Wants S1 and S4.
        fn want_both(&mut self) {
            let wanted = [S1, S4]
                .into_iter()
                .zip(1..)
                .map(|(id, generation)| {
                    (
                        id,
                        Want {
                            filter: filter(S1_FILTER_ADDRESS),
                            generation,
                        },
                    )
                })
                .collect();
            self.wanted.send_replace(wanted);
        }

        fn enter(&mut self, phase: Phase) {
            self.driver.phase = phase;
            self.driver.apply();
        }

        /// Moves the clock on a second and lets the driver decide.
        fn tick(&mut self) {
            self.clock.advance(TICK);
            let now = self.clock.now();
            self.driver.tick(now);
        }

        /// Provider `index` received head `number` now on an open socket.
        fn head(&self, index: usize, number: u64) {
            let now = self.clock.now();
            self.sessions[index].send_modify(|status| {
                status.link = Link::Connected;
                status.mark_alive(now);
                status.head = Some(block(number, now));
                status.head_at = Some(now);
            });
        }

        /// Provider `index` confirmed every wanted subscription in its generation, and said so.
        fn confirm_all(&self, index: usize) {
            let ids: Vec<SubscriptionId> = self.wanted.borrow().keys().copied().collect();
            self.confirm(index, &ids);
        }

        /// Provider `index` confirmed `ids` in their wanted generation, and said so.
        fn confirm(&self, index: usize, ids: &[SubscriptionId]) {
            let mut wanted = self.wanted.borrow().clone();
            wanted.retain(|id, _| ids.contains(id));
            let provider = self.driver.members[index].provider.config().name().clone();
            self.sessions[index].send_modify(|status| {
                status.link = Link::Connected;
                status.live = wanted
                    .iter()
                    .map(|(id, want)| (*id, want.generation))
                    .collect();
            });
            for id in wanted.keys() {
                self.queue.push_live(&provider, *id);
            }
        }

        /// Provider `index`'s socket broke.
        fn break_socket(&self, index: usize) {
            self.sessions[index].send_modify(|status| {
                status.link = Link::Connecting;
                status.live.clear();
            });
        }

        fn carries(&self, index: usize) -> Option<BTreeSet<SubscriptionId>> {
            match &*self.driver.members[index].mode.borrow() {
                Mode::Carry(wanted) => Some(wanted.keys().copied().collect()),
                Mode::Poll | Mode::Watch => None,
            }
        }
    }

    #[test]
    fn a_gap_queued_before_a_live_mark_is_never_widened_by_a_later_loss() {
        let queue = FeedQueue::new(NonZeroUsize::MIN);
        let hot = name("hot");
        assert!(queue.push_gap(S1, Some(BlockNumber::new(10))));
        queue.push_live(&hot, S1);
        // The loss after the live mark needs a backfill of its own, ended by a live mark of its
        // own: merged into the first gap, the consumer would backfill only up to the first mark.
        assert!(queue.push_gap(S1, Some(BlockNumber::new(20))));
        assert!(!queue.push_gap(S1, Some(BlockNumber::new(15))));
        queue.push_live(&hot, S1);
        assert_eq!(
            drain(&queue),
            [
                FeedEvent::Gap {
                    subscription: S1,
                    from: Some(BlockNumber::new(10))
                },
                FeedEvent::Live {
                    provider: hot.clone(),
                    subscription: S1
                },
                FeedEvent::Gap {
                    subscription: S1,
                    from: Some(BlockNumber::new(15))
                },
                FeedEvent::Live {
                    provider: hot,
                    subscription: S1
                },
            ]
        );
        // A full queue after a live mark opens a new gap too.
        let full = FeedQueue::new(NonZeroUsize::new(3).unwrap());
        assert!(full.push_gap(S4, Some(BlockNumber::new(3))));
        full.push_live(&name("hot"), S4);
        assert!(!full.push_log(&name("hot"), S1, log(4), AT, true));
        assert!(full.push_log(&name("hot"), S4, log(5), AT, true));
    }

    #[test]
    fn a_gap_its_carrier_leaves_open_is_closed_by_the_one_still_carrying() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::TakenOver(Trades::Carried));
        h.confirm_all(STANDBY);
        h.head(HOT, 200);
        h.head(STANDBY, 199);
        h.enter(Phase::FailingBack(Trades::Carried, None));
        h.confirm_all(HOT);
        h.tick();
        assert_eq!(
            h.driver.phase,
            Phase::FailingBack(Trades::Carried, Some(BlockNumber::new(200)))
        );
        drain(&h.queue);
        // The consumer stalls: the standby's S4 logs fill the queue, and 38 of the hot
        // provider's S1 logs find no room.
        let hot = name("hot");
        let standby = name("standby");
        for _ in 0..64 {
            h.queue.push_log(&standby, S4, log(199), AT, true);
        }
        for block in 200..238 {
            h.queue.push_log(&hot, S1, log(block), AT, true);
        }
        // The hot provider goes silent before the standby passes block 200, while the consumer
        // still reads nothing and the standby's S1 logs find no room either.
        for second in 1..=10 {
            if second % 2 == 0 {
                h.head(STANDBY, 200);
                h.queue.push_log(&standby, S1, log(200), AT, true);
            }
            h.tick();
        }
        assert_eq!(h.driver.phase, Phase::TakenOver(Trades::Carried));
        // The consumer catches up; the standby has carried S1 all along.
        let mut events = drain(&h.queue);
        h.tick();
        events.extend(drain(&h.queue));
        let gaps: Vec<&FeedEvent> = events
            .iter()
            .filter(|event| matches!(event, FeedEvent::Gap { .. }))
            .collect();
        assert_eq!(
            gaps,
            [&FeedEvent::Gap {
                subscription: S1,
                from: Some(BlockNumber::new(200))
            }]
        );
        let gap = events
            .iter()
            .position(|event| matches!(event, FeedEvent::Gap { .. }));
        let live = events.iter().position(|event| {
            *event
                == FeedEvent::Live {
                    provider: standby.clone(),
                    subscription: S1,
                }
        });
        let marks: Vec<&FeedEvent> = events
            .iter()
            .filter(|event| !matches!(event, FeedEvent::Log { .. }))
            .collect();
        assert!(gap < live, "{marks:?}");
    }

    #[test]
    fn a_consumer_that_barely_keeps_up_gets_one_gap_and_one_live_mark() {
        let mut h = harness_with(None, 16);
        h.want_both();
        h.enter(Phase::Normal);
        h.confirm_all(HOT);
        drain(&h.queue);
        let hot = name("hot");
        let mut taken = Vec::new();
        // Sixteen blocks of twelve S1 logs, and the consumer takes an event for every two: the
        // queue stays near full and keeps losing logs, yet always has a slot free soon.
        for number in 100..116 {
            h.head(HOT, number);
            h.queue.push_head(&hot, block(number, h.clock.now()), AT);
            for index in 0..12 {
                h.queue.push_log(&hot, S1, log(number), AT, true);
                if index % 2 == 1 {
                    taken.extend(h.queue.lock().events.pop_front());
                }
            }
            h.tick();
            h.tick();
        }
        // The logs stop, and it catches up.
        taken.extend(drain(&h.queue));
        h.tick();
        taken.extend(drain(&h.queue));
        let marks: Vec<&FeedEvent> = taken
            .iter()
            .filter(|event| matches!(event, FeedEvent::Gap { .. } | FeedEvent::Live { .. }))
            .collect();
        assert_eq!(
            marks,
            [
                &FeedEvent::Gap {
                    subscription: S1,
                    from: Some(BlockNumber::new(102))
                },
                &FeedEvent::Live {
                    provider: hot,
                    subscription: S1
                }
            ]
        );
    }

    /// A driver with the hot provider carrying both subscriptions, after a stall: the queue is
    /// full of S1 logs and six more found no room.
    fn stalled() -> Harness {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::Normal);
        h.confirm_all(HOT);
        drain(&h.queue);
        for _ in 0..70 {
            h.queue.push_log(&name("hot"), S1, log(100), AT, true);
        }
        h
    }

    /// One second of a consumer taking `takes` events while the hot provider sends a head and
    /// one log; says whether a live mark is queued after the driver's decision.
    fn second_of(h: &mut Harness, second: u64, takes: usize, taken: &mut Vec<FeedEvent>) -> bool {
        h.head(HOT, 100 + second);
        for _ in 0..takes {
            taken.extend(h.queue.lock().events.pop_front());
        }
        h.queue
            .push_log(&name("hot"), S1, log(100 + second), AT, true);
        h.tick();
        h.queue
            .lock()
            .events
            .iter()
            .any(|event| matches!(event, FeedEvent::Live { .. }))
    }

    #[test]
    fn a_gap_closes_a_few_ticks_after_its_last_loss_while_the_queue_drains_slowly() {
        let mut h = stalled();
        let mut taken = Vec::new();
        // The consumer is back, taking two events a second while one log comes: nothing more
        // is lost, and the queue stays above half full for half a minute.
        let mut marked = None;
        for second in 1..=10 {
            if second_of(&mut h, second, 2, &mut taken) {
                marked = Some(second);
                break;
            }
        }
        // The first second still ends with the queue full; five quiet ones with room follow.
        assert_eq!(marked, Some(6));
        assert!(h.queue.lock().events.len() > 32);
        taken.extend(drain(&h.queue));
        let marks: Vec<&FeedEvent> = taken
            .iter()
            .filter(|event| matches!(event, FeedEvent::Gap { .. } | FeedEvent::Live { .. }))
            .collect();
        assert_eq!(
            marks,
            [
                &FeedEvent::Gap {
                    subscription: S1,
                    from: Some(BlockNumber::new(100))
                },
                &FeedEvent::Live {
                    provider: name("hot"),
                    subscription: S1
                }
            ]
        );
    }

    #[test]
    fn a_consumer_back_at_parity_gets_its_live_mark_and_no_further_gap() {
        let mut h = stalled();
        let mut taken: Vec<FeedEvent> = (0..16)
            .filter_map(|_| h.queue.lock().events.pop_front())
            .collect();
        // Back at parity three quarters full, for five minutes: an event taken for every one
        // that comes.
        let mut marked = None;
        for second in 1..=300 {
            if second_of(&mut h, second, 1, &mut taken) && marked.is_none() {
                marked = Some(second);
            }
        }
        // Five seconds after the last loss, as the feed's events promise.
        assert_eq!(marked, Some(5));
        taken.extend(drain(&h.queue));
        let marks: Vec<&FeedEvent> = taken
            .iter()
            .filter(|event| matches!(event, FeedEvent::Gap { .. } | FeedEvent::Live { .. }))
            .collect();
        assert_eq!(
            marks,
            [
                &FeedEvent::Gap {
                    subscription: S1,
                    from: Some(BlockNumber::new(100))
                },
                &FeedEvent::Live {
                    provider: name("hot"),
                    subscription: S1
                }
            ]
        );
    }

    #[test]
    fn a_full_queue_starts_a_gaps_quiet_count_over() {
        let queue = FeedQueue::new(NonZeroUsize::new(4).unwrap());
        let wanted: Wanted = [S1, S4]
            .into_iter()
            .map(|id| {
                (
                    id,
                    Want {
                        filter: filter(S1_FILTER_ADDRESS),
                        generation: 1,
                    },
                )
            })
            .collect();
        let hot = name("hot");
        for block in 10..15 {
            queue.push_log(&hot, S1, log(block), AT, true);
        }
        // Room again, above half full, for three quiet ticks.
        for _ in 0..2 {
            queue.lock().events.pop_front();
        }
        for _ in 0..3 {
            queue.count_tick();
        }
        // Another subscription's log fills the queue at the next tick: S1 lost nothing, yet its
        // next log would have been lost.
        assert!(!queue.push_log(&hot, S4, log(15), AT, true));
        queue.count_tick();
        queue.lock().events.pop_front();
        for _ in 0..4 {
            queue.count_tick();
        }
        assert_eq!(queue.owed_live(&wanted), Vec::<SubscriptionId>::new());
        queue.count_tick();
        assert_eq!(queue.owed_live(&wanted), [S1]);
    }

    #[test]
    fn an_hour_long_stall_gives_a_sparse_subscription_one_gap_and_the_queue_no_growth() {
        let mut h = harness_with(None, 16);
        h.want_both();
        h.enter(Phase::Normal);
        h.confirm_all(HOT);
        drain(&h.queue);
        let hot = name("hot");
        // The consumer reads nothing for an hour, while four S1 logs come every block and an S4
        // log every ten seconds: S4 is quiet between its losses.
        let mut longest = 0;
        for second in 0..3_600_u64 {
            let block = 100 + second / 2;
            if second % 2 == 0 {
                h.head(HOT, block);
                for _ in 0..4 {
                    h.queue.push_log(&hot, S1, log(block), AT, true);
                }
            }
            if second % 10 == 0 {
                h.queue.push_log(&hot, S4, log(block), AT, true);
            }
            h.tick();
            longest = longest.max(h.queue.lock().events.len());
        }
        // One gap each, past the capacity.
        assert_eq!(longest, 18);
        // The consumer catches up.
        let mut taken = drain(&h.queue);
        h.tick();
        taken.extend(drain(&h.queue));
        let marks: Vec<&FeedEvent> = taken
            .iter()
            .filter(|event| matches!(event, FeedEvent::Gap { .. } | FeedEvent::Live { .. }))
            .collect();
        assert_eq!(
            marks,
            [
                &FeedEvent::Gap {
                    subscription: S1,
                    from: Some(BlockNumber::new(103))
                },
                &FeedEvent::Gap {
                    subscription: S4,
                    from: Some(BlockNumber::new(105))
                },
                &FeedEvent::Live {
                    provider: hot.clone(),
                    subscription: S1
                },
                &FeedEvent::Live {
                    provider: hot,
                    subscription: S4
                },
            ]
        );
    }

    #[test]
    fn a_carrier_whose_socket_ends_as_its_gap_closes_gives_no_live_mark() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::Normal);
        h.confirm_all(HOT);
        h.head(HOT, 100);
        drain(&h.queue);
        assert!(h.queue.push_gap(S1, Some(BlockNumber::new(98))));
        // Just as the driver goes to close the gap, the hot provider's socket ends: its status
        // lets go of S1, and the gap the end opens is in the one still open.
        let session = Arc::clone(&h.sessions[HOT]);
        let queue = Arc::downgrade(&h.queue);
        assert!(h.queue.probe_close(move |id| {
            session.send_modify(|status| {
                status.link = Link::Connecting;
                status.live.clear();
            });
            assert!(
                !queue
                    .upgrade()
                    .unwrap()
                    .push_gap(id, Some(BlockNumber::new(98)))
            );
        }));
        h.tick();
        let events = drain(&h.queue);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, FeedEvent::Live { .. })),
            "{events:?}"
        );
    }

    #[test]
    fn a_gap_closed_while_the_driver_looks_gets_no_second_live_mark() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::TakenOver(Trades::Carried));
        h.confirm_all(STANDBY);
        h.head(HOT, 100);
        h.head(STANDBY, 99);
        h.enter(Phase::FailingBack(Trades::Carried, None));
        h.confirm_all(HOT);
        drain(&h.queue);
        assert!(h.queue.push_gap(S1, Some(BlockNumber::new(98))));
        // Both carry S1. Just as the driver goes to close its gap, a log of the standby fits and
        // closes it first.
        let queue = Arc::downgrade(&h.queue);
        assert!(h.queue.probe_close(move |id| {
            queue
                .upgrade()
                .unwrap()
                .push_log(&name("standby"), id, log(100), AT, true);
        }));
        h.tick();
        let lives: Vec<FeedEvent> = drain(&h.queue)
            .into_iter()
            .filter(|event| matches!(event, FeedEvent::Live { .. }))
            .collect();
        assert_eq!(
            lives,
            [FeedEvent::Live {
                provider: name("standby"),
                subscription: S1
            }]
        );
    }

    #[test]
    fn an_open_gap_absorbs_losses_from_its_start_on_and_moves_back_for_earlier_ones() {
        let queue = FeedQueue::new(NonZeroUsize::MIN);
        let gap = |subscription, from| FeedEvent::Gap {
            subscription,
            from: Some(BlockNumber::new(from)),
        };
        assert!(queue.push_gap(S1, Some(BlockNumber::new(10))));
        // Queued, it moves back to the earliest loss.
        assert!(!queue.push_gap(S1, Some(BlockNumber::new(8))));
        assert_eq!(drain(&queue), [gap(S1, 8)]);
        // Taken, it still holds every loss from its start on.
        assert!(!queue.push_gap(S1, Some(BlockNumber::new(8))));
        assert!(!queue.push_gap(S1, Some(BlockNumber::new(12))));
        assert_eq!(drain(&queue), []);
        // An earlier one needs a gap of its own, from there.
        assert!(queue.push_gap(S1, Some(BlockNumber::new(5))));
        assert_eq!(drain(&queue), [gap(S1, 5)]);
        // A gap forgotten with its subscription and still queued keeps its start when the
        // subscription, wanted again, loses later logs.
        assert!(queue.push_gap(S4, Some(BlockNumber::new(50))));
        assert!(queue.owed_live(&Wanted::new()).is_empty());
        assert!(!queue.push_gap(S4, Some(BlockNumber::new(60))));
        assert_eq!(drain(&queue), [gap(S4, 50)]);
    }

    #[test]
    fn a_gap_is_closed_only_by_a_carrier_running_the_wanted_generation() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::Normal);
        h.confirm_all(HOT);
        drain(&h.queue);
        // S4's filter changes, and a loss opens its gap before the provider runs the new one.
        h.wanted.send_modify(|wanted| {
            if let Some(want) = wanted.get_mut(&S4) {
                want.filter = filter([0x44; 20]);
                want.generation = 9;
            }
        });
        h.driver.apply();
        h.queue.push_gap(S4, Some(BlockNumber::new(50)));
        h.tick();
        assert_eq!(
            drain(&h.queue),
            [FeedEvent::Gap {
                subscription: S4,
                from: Some(BlockNumber::new(50))
            }]
        );
        // The provider confirms the new filter: the next decision closes the gap.
        h.sessions[HOT].send_modify(|status| {
            status.live.insert(S4, 9);
        });
        h.tick();
        assert_eq!(
            drain(&h.queue),
            [FeedEvent::Live {
                provider: name("hot"),
                subscription: S4
            }]
        );
    }

    #[test]
    fn a_hot_provider_running_an_old_filter_is_no_carrier_to_hand_back_to() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::TakenOver(Trades::Carried));
        h.confirm_all(STANDBY);
        h.head(HOT, 110);
        h.head(STANDBY, 109);
        h.enter(Phase::FailingBack(Trades::Carried, None));
        h.confirm_all(HOT);
        // S4's filter changes before the next decision; the standby runs the new one first.
        h.wanted.send_modify(|wanted| {
            if let Some(want) = wanted.get_mut(&S4) {
                want.filter = filter([0x44; 20]);
                want.generation = 9;
            }
        });
        h.driver.apply();
        h.confirm_all(STANDBY);
        h.tick();
        assert_eq!(h.driver.phase, Phase::FailingBack(Trades::Carried, None));
        h.head(HOT, 111);
        h.head(STANDBY, 112);
        h.tick();
        assert_eq!(h.driver.phase, Phase::FailingBack(Trades::Carried, None));
        assert_eq!(h.carries(STANDBY), Some([S1, S4].into()));
        // Once the hot provider runs the new filter, its head is the handover block.
        h.confirm_all(HOT);
        h.tick();
        assert_eq!(
            h.driver.phase,
            Phase::FailingBack(Trades::Carried, Some(BlockNumber::new(111)))
        );
    }

    #[test]
    fn a_hot_provider_failing_again_with_s1_moved_off_leaves_s1_a_gap() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::TakenOver(Trades::MovedOff));
        assert_eq!(h.carries(STANDBY), Some([S4].into()));
        h.confirm(STANDBY, &[S4]);
        drain(&h.queue);
        // The hot provider recovered ten blocks ahead of a lagging standby, and confirmed both.
        h.head(HOT, 110);
        h.head(STANDBY, 100);
        h.enter(Phase::FailingBack(Trades::MovedOff, None));
        assert_eq!(h.carries(HOT), Some([S1, S4].into()));
        h.confirm_all(HOT);
        h.tick();
        assert_eq!(
            h.driver.phase,
            Phase::FailingBack(Trades::MovedOff, Some(BlockNumber::new(110)))
        );
        // It goes silent before the standby passes block 110: nobody carries S1 any more.
        for second in 1..=10 {
            if second % 2 == 0 {
                h.head(STANDBY, 100 + second / 2);
            }
            h.tick();
        }
        assert_eq!(h.driver.phase, Phase::TakenOver(Trades::MovedOff));
        assert_eq!(h.carries(HOT), None);
        assert_eq!(h.carries(STANDBY), Some([S4].into()));
        // S1's gap starts before the hot provider's last head, and its next confirmation is news.
        h.queue.push_live(&name("hot"), S1);
        let events = drain(&h.queue);
        let gap = events.iter().position(|event| {
            *event
                == FeedEvent::Gap {
                    subscription: S1,
                    from: Some(BlockNumber::new(108)),
                }
        });
        let first_live = events.iter().position(
            |event| matches!(event, FeedEvent::Live { subscription, .. } if *subscription == S1),
        );
        let last_live = events.iter().rposition(
            |event| matches!(event, FeedEvent::Live { subscription, .. } if *subscription == S1),
        );
        assert!(gap.is_some(), "{events:?}");
        assert!(first_live < gap && gap < last_live, "{events:?}");
        // S4 never lost its carrier.
        assert!(
            !events.iter().any(
                |event| matches!(event, FeedEvent::Gap { subscription, .. } if *subscription == S4)
            ),
            "{events:?}"
        );
    }

    #[test]
    fn the_standby_lets_go_only_of_a_carrier_that_still_confirms_everything() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::TakenOver(Trades::Carried));
        h.head(HOT, 110);
        h.head(STANDBY, 109);
        h.enter(Phase::FailingBack(Trades::Carried, None));
        h.confirm_all(HOT);
        h.tick();
        assert_eq!(
            h.driver.phase,
            Phase::FailingBack(Trades::Carried, Some(BlockNumber::new(110)))
        );
        // The hot provider's socket breaks just as the standby passes the handover block.
        h.break_socket(HOT);
        h.head(STANDBY, 111);
        h.tick();
        assert_eq!(
            h.carries(STANDBY),
            Some([S1, S4].into()),
            "{:?}",
            h.driver.phase
        );
        assert_eq!(h.driver.phase, Phase::FailingBack(Trades::Carried, None));
        // Reconnected and confirmed again, at a new head: that head is the new handover block.
        h.head(HOT, 113);
        h.confirm_all(HOT);
        h.tick();
        assert_eq!(
            h.driver.phase,
            Phase::FailingBack(Trades::Carried, Some(BlockNumber::new(113)))
        );
        h.head(STANDBY, 113);
        h.tick();
        assert_eq!(h.carries(STANDBY), Some([S1, S4].into()));
        h.head(STANDBY, 114);
        h.head(HOT, 114);
        h.tick();
        assert_eq!(h.driver.phase, Phase::Normal);
        assert_eq!(h.carries(STANDBY), None);
        assert_eq!(h.carries(HOT), Some([S1, S4].into()));
    }

    #[test]
    fn the_cu_gate_holds_during_the_fail_back_overlap() {
        let mut h = harness(Some(crate::chain::governor::DRPC_FREE));
        h.want_both();
        let standby = Arc::clone(&h.driver.members[STANDBY].provider);
        // A minute of probing measures a long projection.
        for second in 0..61 {
            if second % 2 == 0 {
                h.head(HOT, 100 + second);
                h.head(STANDBY, 100 + second);
            }
            standby.charge_notifications(1);
            h.tick();
        }
        assert!(
            h.driver.members[STANDBY]
                .days_left
                .is_some_and(|days| days > 10)
        );
        h.enter(Phase::TakenOver(Trades::Carried));
        h.enter(Phase::FailingBack(Trades::Carried, None));
        assert_eq!(h.carries(STANDBY), Some([S1, S4].into()));
        // The hot provider never confirms, so the overlap lasts while S1 burns the quota.
        for second in 61..200 {
            if second % 2 == 0 {
                h.head(HOT, 100 + second);
                h.head(STANDBY, 100 + second);
            }
            for _ in 0..11 {
                standby.charge_notifications(1);
            }
            h.tick();
            if h.carries(STANDBY) == Some([S4].into()) {
                break;
            }
        }
        assert_eq!(
            h.carries(STANDBY),
            Some([S4].into()),
            "{:?}",
            h.driver.members[STANDBY].days_left
        );
        assert!(matches!(
            h.driver.phase,
            Phase::FailingBack(Trades::MovedOff, _)
        ));
        assert!(drain(&h.queue).iter().any(
            |event| matches!(event, FeedEvent::Gap { subscription, .. } if *subscription == S1)
        ));
    }

    #[test]
    fn publishing_the_status_never_reads_a_session_twice_while_it_is_written() {
        let h = harness(None);
        let Harness {
            driver, sessions, ..
        } = h;
        let driver = Arc::new(driver);
        let session = sessions.into_iter().next().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        let reader = Arc::clone(&driver);
        std::thread::spawn(move || {
            for _ in 0..200_000 {
                std::hint::black_box(reader.status());
            }
            let _ = done.send(());
        });
        let writing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let writer = {
            let writing = Arc::clone(&writing);
            std::thread::spawn(move || {
                while writing.load(std::sync::atomic::Ordering::Relaxed) {
                    session.send_modify(|status| status.fresh_since = Some(START));
                }
            })
        };
        let result = finished.recv_timeout(Duration::from_secs(20));
        writing.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(
            result.is_ok(),
            "the status deadlocked against a session's writer"
        );
        writer.join().unwrap();
    }

    #[test]
    fn a_full_queue_turns_logs_into_one_gap_per_subscription() {
        let queue = FeedQueue::new(NonZeroUsize::new(2).unwrap());
        let hot = name("hot");
        assert!(!queue.push_log(&hot, S1, log(10), AT, true));
        assert!(!queue.push_log(&hot, S1, log(11), AT, true));
        assert!(queue.push_log(&hot, S1, log(13), AT, true));
        assert!(!queue.push_log(&hot, S1, log(12), AT, true));
        assert!(queue.push_log(&hot, S4, log(14), AT, true));
        queue.push_head(
            &hot,
            ChainBlock {
                number: BlockNumber::new(15),
                hash: polyzing_core::ids::BlockHash::from_bytes([0; 32]),
                time: AT,
            },
            AT,
        );
        queue.push_live(&hot, S1);
        queue.push_live(&hot, S1);
        // The head found the queue full and was dropped; the second live mark said nothing new.
        let events = drain(&queue);
        assert_eq!(events.len(), 5, "{events:?}");
        assert_eq!(
            events[2],
            FeedEvent::Gap {
                subscription: S1,
                from: Some(BlockNumber::new(12))
            }
        );
        assert_eq!(
            events[3],
            FeedEvent::Gap {
                subscription: S4,
                from: Some(BlockNumber::new(14))
            }
        );
        assert_eq!(
            events[4],
            FeedEvent::Live {
                provider: hot,
                subscription: S1
            }
        );
    }

    #[test]
    fn a_gap_from_a_full_queue_closes_when_a_current_carrier_logs_below_half_full() {
        let queue = FeedQueue::new(NonZeroUsize::new(4).unwrap());
        let wanted: Wanted = [(
            S1,
            Want {
                filter: filter(S1_FILTER_ADDRESS),
                generation: 1,
            },
        )]
        .into();
        let (hot, standby) = (name("hot"), name("standby"));
        for block in 10..14 {
            assert!(!queue.push_log(&hot, S1, log(block), AT, true));
        }
        assert!(queue.push_log(&hot, S1, log(14), AT, true));
        assert_eq!(queue.owed_live(&wanted), Vec::<SubscriptionId>::new());
        // Taken down to half full, the queue may still lose the next log: nothing is owed, and
        // a log of a current carrier makes nothing whole.
        for _ in 0..3 {
            queue.lock().events.pop_front();
        }
        assert_eq!(queue.owed_live(&wanted), Vec::<SubscriptionId>::new());
        assert!(!queue.push_log(&hot, S1, log(15), AT, true));
        let behind = drain(&queue);
        assert_eq!(behind.len(), 3, "{behind:?}");
        assert!(
            !behind
                .iter()
                .any(|event| matches!(event, FeedEvent::Live { .. }))
        );
        assert_eq!(queue.owed_live(&wanted), [S1]);
        // A provider that does not run S1 in its wanted generation does not make it whole.
        assert!(!queue.push_log(&standby, S1, log(16), AT, false));
        assert!(!queue.push_log(&hot, S1, log(17), AT, true));
        let events = drain(&queue);
        assert_eq!(events.len(), 3, "{events:?}");
        assert!(matches!(&events[0], FeedEvent::Log { provider, .. } if *provider == standby));
        assert_eq!(
            events[1],
            FeedEvent::Live {
                provider: hot.clone(),
                subscription: S1
            }
        );
        assert!(matches!(&events[2], FeedEvent::Log { log, .. } if log.block.get() == 17));
        // Whole again: no mark is owed, and the next log needs none.
        assert_eq!(queue.owed_live(&wanted), Vec::<SubscriptionId>::new());
        assert!(!queue.push_log(&hot, S1, log(18), AT, true));
        assert_eq!(drain(&queue).len(), 1);
    }

    #[test]
    fn a_gap_of_a_subscription_no_longer_wanted_is_forgotten() {
        let mut h = harness(None);
        h.want_both();
        h.enter(Phase::Normal);
        h.confirm_all(HOT);
        assert!(h.queue.push_gap(S4, Some(BlockNumber::new(50))));
        drain(&h.queue);
        // S4 is dropped before its stream is whole again, then wanted with a new filter.
        h.wanted.send_modify(|wanted| {
            wanted.remove(&S4);
        });
        h.driver.apply();
        h.wanted.send_modify(|wanted| {
            wanted.insert(
                S4,
                Want {
                    filter: filter([0x44; 20]),
                    generation: 9,
                },
            );
        });
        h.driver.apply();
        // Its first loss is news to the consumer: the old gap must not absorb it.
        assert!(h.queue.push_gap(S4, Some(BlockNumber::new(60))));
    }

    #[test]
    fn a_gap_from_the_coverage_start_absorbs_later_ones() {
        let queue = FeedQueue::new(NonZeroUsize::MIN);
        assert!(queue.push_gap(S1, Some(BlockNumber::new(9))));
        assert!(!queue.push_gap(S1, None));
        assert!(!queue.push_gap(S1, Some(BlockNumber::new(3))));
        assert_eq!(
            drain(&queue),
            [FeedEvent::Gap {
                subscription: S1,
                from: None
            }]
        );
    }

    #[test]
    fn a_live_mark_is_repeated_only_after_a_gap_or_from_another_provider() {
        let queue = FeedQueue::new(NonZeroUsize::MIN);
        let (hot, standby) = (name("hot"), name("standby"));
        queue.push_live(&hot, S1);
        queue.push_live(&hot, S1);
        queue.push_live(&standby, S1);
        queue.push_gap(S1, None);
        queue.push_live(&standby, S1);
        let lives = drain(&queue)
            .iter()
            .filter(|event| matches!(event, FeedEvent::Live { .. }))
            .count();
        assert_eq!(lives, 3);
    }
}
