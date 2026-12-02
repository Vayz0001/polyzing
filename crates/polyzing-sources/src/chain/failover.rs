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
    /// takeover, a fail-back or a renewal, or whole again after a gap, once its logs fit the
    /// queue again on a provider that carries it. Logs from blocks after the provider's head
    /// arrive live. After a [`FeedEvent::Gap`] of the subscription, this is where to backfill,
    /// from the gap's block up to the feed's current status head.
    Live {
        /// The provider.
        provider: ProviderName,
        /// The subscription.
        subscription: SubscriptionId,
    },
    /// Logs of the subscription may be missing from block `from` on: a full buffer, a closed
    /// socket, a takeover from a stale provider, a phase change that left it without a carrier,
    /// or S1 moved off the standby. `None` means from the subscription's coverage start. Every gap
    /// is followed by a [`FeedEvent::Live`] of the subscription as soon as its stream is whole
    /// again on a provider that carries it; reading that, the consumer (U31) backfills from
    /// `from` up to the feed's current status head. A gap still waiting for its live mark
    /// absorbs later ones of its subscription; a loss after a queued live mark gets a gap and a
    /// live mark of its own.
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
/// and live marks always fit, merged so they stay a few per subscription.
#[derive(Debug)]
pub(crate) struct FeedQueue {
    capacity: usize,
    queued: Mutex<Queued>,
    ready: Notify,
}

/// What a [`FeedQueue`] holds.
#[derive(Debug, Default)]
struct Queued {
    events: VecDeque<FeedEvent>,
    /// The subscriptions whose last word, queued or already taken, is a gap: each is owed a
    /// live mark once its stream is whole again.
    open: BTreeSet<SubscriptionId>,
}

impl FeedQueue {
    fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity: capacity.get(),
            queued: Mutex::new(Queued::default()),
            ready: Notify::new(),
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
    /// says `provider` runs the subscription in its wanted generation: then a log that fits
    /// while the subscription is owed a live mark makes its stream whole again, and a live mark
    /// of `provider` goes first.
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
            if current && queued.open.contains(&subscription) {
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
        self.ready.notify_one();
        opened
    }

    /// Queues that `subscription` runs on `provider`, unless that is already the last word
    /// queued about it.
    pub(crate) fn push_live(&self, provider: &ProviderName, subscription: SubscriptionId) {
        self.lock().live(provider, subscription);
        self.ready.notify_one();
    }

    /// The subscriptions owed a live mark, while the queue has room: while it has none, the
    /// next log may still be dropped, so no stream is whole again yet.
    fn owed_live(&self) -> Vec<SubscriptionId> {
        let queued = self.lock();
        if queued.events.len() < self.capacity {
            queued.open.iter().copied().collect()
        } else {
            Vec::new()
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
    /// Merges a gap of `subscription` into the last word queued about it when that is a gap
    /// still waiting for its live mark, keeping the earlier start, or queues a new one; says
    /// whether a new one was queued. A gap queued before a live mark is never widened: that
    /// mark's backfill may already be done by the time this loss happened, so the loss needs a
    /// gap and a mark of its own.
    fn open_gap(&mut self, subscription: SubscriptionId, from: Option<BlockNumber>) -> bool {
        self.open.insert(subscription);
        let last_word = self.events.iter_mut().rev().find(|event| {
            matches!(event, FeedEvent::Gap { subscription: id, .. } | FeedEvent::Live { subscription: id, .. } if *id == subscription)
        });
        if let Some(FeedEvent::Gap { from: start, .. }) = last_word {
            *start = start.zip(from).map(|(queued, new)| queued.min(new));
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

    /// Queues the live mark a gap is owed once a member carries its subscription in the wanted
    /// generation and the provider has confirmed that generation: from then on the stream is
    /// whole. Whoever opened the gap may have stopped carrying it, such as a hot provider that
    /// failed again during the fail-back while the standby carried on.
    fn close_gaps(&self) {
        let owed = self.queue.owed_live();
        if owed.is_empty() {
            return;
        }
        let wanted = self.wanted.borrow().clone();
        for id in owed {
            let Some(want) = wanted.get(&id) else {
                continue;
            };
            let carrier = self.members.iter().find(|member| {
                let carries = match &*member.mode.borrow() {
                    Mode::Carry(carried) => carried.get(&id) == Some(want),
                    Mode::Poll | Mode::Watch => false,
                };
                carries && member.session.borrow().live.get(&id) == Some(&want.generation)
            });
            if let Some(carrier) = carrier {
                self.queue.push_live(carrier.provider.config().name(), id);
            }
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
        sessions: Vec<watch::Sender<SessionStatus>>,
        wanted: watch::Sender<Wanted>,
        queue: Arc<FeedQueue>,
    }

    fn harness(standby_plan: Option<crate::chain::governor::CuPlan>) -> Harness {
        let clock = polyzing_testkit::clock::ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let sockets = Arc::new(polyzing_net::ws::WsConnector::new(Arc::clone(&shared)).unwrap());
        let queue = Arc::new(FeedQueue::new(NonZeroUsize::new(64).unwrap()));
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
            sessions.push(session_tx);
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
        // The hot provider goes silent before the standby passes block 200.
        for second in 1..=10 {
            if second % 2 == 0 {
                h.head(STANDBY, 200);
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
    fn a_gap_from_a_full_queue_closes_when_a_log_of_a_current_carrier_fits() {
        let queue = FeedQueue::new(NonZeroUsize::new(2).unwrap());
        let (hot, standby) = (name("hot"), name("standby"));
        assert!(!queue.push_log(&hot, S1, log(10), AT, true));
        assert!(!queue.push_log(&hot, S1, log(11), AT, true));
        assert!(queue.push_log(&hot, S1, log(12), AT, true));
        assert_eq!(queue.owed_live(), Vec::<SubscriptionId>::new());
        drain(&queue);
        assert_eq!(queue.owed_live(), [S1]);
        // A provider that does not run S1 in its wanted generation does not make it whole.
        assert!(!queue.push_log(&standby, S1, log(13), AT, false));
        assert!(!queue.push_log(&hot, S1, log(14), AT, true));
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
        assert!(matches!(&events[2], FeedEvent::Log { log, .. } if log.block.get() == 14));
        // Whole again: no mark is owed, and the next log needs none.
        assert_eq!(queue.owed_live(), Vec::<SubscriptionId>::new());
        assert!(!queue.push_log(&hot, S1, log(15), AT, true));
        assert_eq!(drain(&queue).len(), 1);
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
