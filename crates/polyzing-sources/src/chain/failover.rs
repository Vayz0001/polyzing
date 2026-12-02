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

use std::collections::{BTreeSet, VecDeque};
use std::num::NonZeroUsize;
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
    /// takeover, a fail-back or a renewal after a gap. Logs from blocks after the provider's
    /// head arrive live. After a [`FeedEvent::Gap`] of the subscription, this is where to
    /// backfill.
    Live {
        /// The provider.
        provider: ProviderName,
        /// The subscription.
        subscription: SubscriptionId,
    },
    /// Logs of the subscription may be missing from block `from` on: a full buffer, a closed
    /// socket, a takeover from a stale provider, or S1 moved off the standby. `None` means from
    /// the subscription's coverage start. The next [`FeedEvent::Live`] of the subscription says
    /// it runs again; then backfill from `from` to the head. Gaps of one subscription that are
    /// both still queued are merged.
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
            status,
            tasks,
        })
    }

    /// Wants the log subscription `id` with `filter`, replacing its filter if it had another.
    pub fn subscribe(&self, id: SubscriptionId, filter: LogFilter) {
        self.wanted
            .send_if_modified(|wanted| match wanted.get(&id) {
                Some(want) if want.filter == filter => false,
                known => {
                    let generation = known.map_or(0, |want| want.generation.wrapping_add(1));
                    wanted.insert(id, Want { filter, generation });
                    true
                }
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
                want.generation = want.generation.wrapping_add(1);
                true
            })
        });
    }

    /// The next event, waiting for one.
    pub async fn next(&self) -> FeedEvent {
        self.queue.pop().await
    }

    /// The next event, if one is queued.
    #[must_use]
    pub fn try_next(&self) -> Option<FeedEvent> {
        self.queue.lock().pop_front()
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
    events: Mutex<VecDeque<FeedEvent>>,
    ready: Notify,
}

impl FeedQueue {
    fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity: capacity.get(),
            events: Mutex::new(VecDeque::new()),
            ready: Notify::new(),
        }
    }

    pub(crate) fn push_head(
        &self,
        provider: &ProviderName,
        head: ChainBlock,
        received_at: UtcMillis,
    ) {
        let mut events = self.lock();
        if events.len() < self.capacity {
            events.push_back(FeedEvent::Head {
                provider: provider.clone(),
                head,
                received_at,
            });
            drop(events);
            self.ready.notify_one();
        }
    }

    /// Queues a log, or opens a gap at its block; says whether a gap opened.
    pub(crate) fn push_log(
        &self,
        provider: &ProviderName,
        subscription: SubscriptionId,
        log: RawLog,
        received_at: UtcMillis,
    ) -> bool {
        let mut events = self.lock();
        let opened = if events.len() < self.capacity {
            events.push_back(FeedEvent::Log {
                provider: provider.clone(),
                subscription,
                log,
                received_at,
            });
            false
        } else {
            open_gap(&mut events, subscription, Some(log.block))
        };
        drop(events);
        self.ready.notify_one();
        opened
    }

    /// Opens a gap of `subscription` from `from`, merged into one still queued; says whether a
    /// new one opened.
    pub(crate) fn push_gap(&self, subscription: SubscriptionId, from: Option<BlockNumber>) -> bool {
        let opened = open_gap(&mut self.lock(), subscription, from);
        self.ready.notify_one();
        opened
    }

    /// Queues that `subscription` runs on `provider`, unless that is already the last word
    /// queued about it.
    pub(crate) fn push_live(&self, provider: &ProviderName, subscription: SubscriptionId) {
        let mut events = self.lock();
        let said = events.iter().rev().find_map(|event| match event {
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
            events.push_back(FeedEvent::Live {
                provider: provider.clone(),
                subscription,
            });
        }
        drop(events);
        self.ready.notify_one();
    }

    async fn pop(&self) -> FeedEvent {
        loop {
            let ready = self.ready.notified();
            if let Some(event) = self.lock().pop_front() {
                return event;
            }
            ready.await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<FeedEvent>> {
        // Every change is one push, pop or field update, so a poisoned queue is still whole.
        self.events.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Merges a gap of `subscription` into one still queued, keeping the earlier start, or queues a
/// new one; says whether a new one was queued. A queued gap stays ahead of the live mark that
/// ends it, and that mark is read after this change, so its backfill still covers `from`.
fn open_gap(
    events: &mut VecDeque<FeedEvent>,
    subscription: SubscriptionId,
    from: Option<BlockNumber>,
) -> bool {
    for event in events.iter_mut() {
        if let FeedEvent::Gap {
            subscription: id,
            from: start,
        } = event
            && *id == subscription
        {
            *start = start.zip(from).map(|(queued, new)| queued.min(new));
            return false;
        }
    }
    events.push_back(FeedEvent::Gap { subscription, from });
    true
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

    /// How long since the last head, counting from `since` before the first.
    fn silent_for(&self, now: UtcMillis, since: UtcMillis) -> Duration {
        now.saturating_duration_since(self.session.borrow().head_at.unwrap_or(since))
    }

    fn is_fresh(&self, now: UtcMillis) -> bool {
        self.session
            .borrow()
            .head_at
            .is_some_and(|at| now.saturating_duration_since(at) < STALE_AFTER)
    }

    /// Whether heads have come at most [`FRESH_GAP`] apart for [`FAIL_BACK_AFTER`].
    fn has_recovered(&self, now: UtcMillis) -> bool {
        let status = self.session.borrow();
        let recent = status
            .head_at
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

    fn state(&self, now: UtcMillis) -> ProviderState {
        let status = self.session.borrow();
        match (status.link, status.head_at) {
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

    /// Whether S1 may run on this provider while it is the standby.
    fn allows_trades(&self) -> bool {
        self.provider.config().access() == Access::Keyed || allows_trades(self.days_left)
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

    fn tick(&mut self, now: UtcMillis) {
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
        match self.phase {
            Phase::Normal => {
                if self.hots_stale(now) && self.member(standby).is_some_and(|m| m.is_fresh(now)) {
                    self.take_over(standby);
                }
            }
            Phase::TakenOver(trades) => {
                if trades == Trades::Carried
                    && !self.member(standby).is_some_and(Member::allows_trades)
                {
                    self.move_trades_off(standby);
                }
                if self.hots().any(|hot| hot.has_recovered(now)) {
                    tracing::info!("a hot provider recovered: failing back");
                    self.phase = Phase::FailingBack(self.trades(), None);
                    self.apply();
                }
            }
            Phase::FailingBack(trades, handover) => self.fail_back(standby, trades, handover, now),
        }
    }

    fn take_over(&mut self, standby: usize) {
        let from = self
            .hots()
            .map(|hot| hot.session.borrow().gap_start())
            .min()
            .flatten();
        tracing::warn!("every hot provider is stale: the standby takes over");
        for id in self.wanted.borrow().keys() {
            self.queue.push_gap(*id, from);
        }
        let trades = if self.member(standby).is_some_and(Member::allows_trades) {
            Trades::Carried
        } else {
            Trades::MovedOff
        };
        self.phase = Phase::TakenOver(trades);
        self.apply();
    }

    fn move_trades_off(&mut self, standby: usize) {
        tracing::warn!("the standby's compute units would not last: S1 moves off it");
        if self.wanted.borrow().contains_key(&SubscriptionId::Trades) {
            let from = self
                .member(standby)
                .and_then(|m| m.session.borrow().gap_start());
            self.queue.push_gap(SubscriptionId::Trades, from);
        }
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
            // The hot providers failed again before the standby let go: it still carries all.
            self.phase = Phase::TakenOver(trades);
            self.apply();
            return;
        }
        let Some(handover) = handover else {
            let wanted: BTreeSet<SubscriptionId> = self.wanted.borrow().keys().copied().collect();
            let carrying = self.hots().find_map(|hot| {
                let status = hot.session.borrow();
                (status.link == Link::Connected && status.live.is_superset(&wanted))
                    .then_some(status.head.map(|head| head.number))
                    .flatten()
            });
            if carrying.is_some() {
                self.phase = Phase::FailingBack(trades, carrying);
            }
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
            let hot = self
                .hots()
                .find(|hot| hot.is_fresh(now))
                .map(|hot| hot.provider.config().name().clone());
            for id in self.wanted.borrow().keys() {
                self.queue.push_gap(*id, from);
                if let Some(hot) = &hot {
                    self.queue.push_live(hot, *id);
                }
            }
        } else {
            return;
        }
        self.phase = Phase::Normal;
        self.apply();
    }

    /// Gives every session the mode the phase and the wanted subscriptions call for.
    fn apply(&self) {
        let wanted = self.wanted.borrow().clone();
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
    }

    fn status(&self) -> FeedStatus {
        let now = self.clock.now();
        let providers: Vec<ProviderStatus> = self
            .members
            .iter()
            .map(|member| {
                let session = member.session.borrow();
                let config = member.provider.config();
                ProviderStatus {
                    health: ProviderHealth {
                        name: config.name().clone(),
                        role: config.role(),
                        carrying: matches!(*member.mode.borrow(), Mode::Carry(_)),
                        state: member.state(now),
                        last_head_at: session.head_at,
                        cu_days_left: member.days_left,
                        trades_moved_off: member.role() == ProviderRole::Standby
                            && self.trades() == Trades::MovedOff,
                    },
                    live: session.live.clone(),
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
        std::iter::from_fn(|| queue.lock().pop_front()).collect()
    }

    const AT: UtcMillis = UtcMillis::from_millis(0);
    const S1: SubscriptionId = SubscriptionId::Trades;
    const S4: SubscriptionId = SubscriptionId::Logs(4);

    #[test]
    fn a_full_queue_turns_logs_into_one_gap_per_subscription() {
        let queue = FeedQueue::new(NonZeroUsize::new(2).unwrap());
        let hot = name("hot");
        assert!(!queue.push_log(&hot, S1, log(10), AT));
        assert!(!queue.push_log(&hot, S1, log(11), AT));
        assert!(queue.push_log(&hot, S1, log(13), AT));
        assert!(!queue.push_log(&hot, S1, log(12), AT));
        assert!(queue.push_log(&hot, S4, log(14), AT));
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
