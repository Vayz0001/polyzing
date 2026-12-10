//! The failover poller (A §3.8): while every chain provider has been stale for [`STALE_FOR`], both
//! trade feeds are read every 3 s and their rows go out as provisional Data API legs, so new
//! trades still alert. Fresh heads end the episode; the chain then backfills the same leg keys,
//! and U34b's reconciler retracts a followed wallet's leg whose role the feeds got wrong. S1 is not
//! reconciled (U56): an S1 leg of a wallet nobody follows is settled by the chain backfill alone,
//! and one the chain never confirms is not retracted, nor counted below.
//!
//! The poller reads the global feeds even while the reconciler reads each followed wallet on its
//! own (U56). Per wallet every 3 s would cost two pages a wallet a turn: about 267 pages per 10 s
//! at 40 wallets, and 20 at 3, against the 75-page `/v2/trades` budget per 10 s that the
//! reconciler shares. The global reads cost about 7 pages per 10 s whatever the wallet count, and
//! an outage is the rare case, so their bandwidth is accepted there.
//!
//! An episode starts at the chain cursor's block time ([`ChainHealth::cursor`], else the stored
//! cursor): rows at or before it are the reconciler's. With no cursor known it reads from a minute
//! before the episode started, and its legs wait; once a cursor is known the watermark is set to
//! its block time, so the rows that waited are read again and go out. The watermark lives in
//! memory: the newest row a complete read returned, among the rows timed at or before that read,
//! minus [`WATERMARK_LAG`]. A read cut short leaves it where it was, and a walk never reads more
//! than 2 h back. A row the watermark passes before its role can be told, or before every fill of
//! it was read, is left to the reconciler after recovery.
//!
//! A leg goes out once per episode: a key whose leg was sent, or found in `seen_facts` in either
//! role (retracted or not), is not sent again, so a restart during an outage re-emits nothing.
//! Health is checked again before each send: once a provider is fresh the turn sends nothing more.
//! That narrows, but does not close, the window in which a provisional leg follows the chain's leg
//! of the same key while the chain catches up: the engine guard planned in U13f, which keeps a
//! hashless leg from revising a hashed seen fact, gives the guarantee.
//!
//! A leg goes out `delayed` (A §3.9) when its row is more than [`DELAYED_AFTER`] old as it is
//! sent, or after [`DELAYED_FAILURES`] failed reads in a row. A read counts as failed when a walk
//! fails or the `seen_facts` lookup does; only a whole read, lookup included, ends the run.
//!
//! A documented limit (owner decision D7): a reconciler walk reads only rows timed after its read
//! minus [`MAX_WALK_BACK`] (2 h), so it corrects a provisional leg's role only while the leg's row
//! is that recent. A leg whose row is timed at or before the episode's end minus 2 h is out of
//! reach when the chain comes back, however late it was sent, so if the feeds got its role wrong,
//! its provisional alert may stay beside the chain leg's. When an episode ends, those legs are
//! counted in `failover_unreconciled_legs_total` (and [`FailoverStats::unreconciled_legs`]), with
//! one warning per affected episode. The count is exposure: legs that could not be checked, not
//! legs proven wrong.
//!
//! **S1 alone.** Heads can arrive while no fresh provider carries S1: the CU governor moved it off
//! a keyless standby that carries everything else after a takeover (A §3.3). While a taker-trade
//! rule runs, the poller then reads at the same cadence, from the same cursor and watermark, but
//! for S1 only: every taker-feed row, and no followed wallet's maker row, since S2 and S3 still
//! run on the standby. It starts on the first turn that finds S1 moved off with no fresh provider
//! carrying it and ends once a fresh provider carries it again or no taker-trade rule is left.
//! Every provider going stale hands it to a chain-down episode, and fresh heads without S1 hand a
//! chain-down episode to S1-only reads: a hand-over keeps the rows settled, so a leg the engine
//! has taken but not committed yet is not sent again. Narrowing to S1 keeps the watermark; widening
//! to a chain-down episode reads both feeds from the cursor again, since the full feed was not read
//! for S1 alone. Only the taker feed is
//! read, since no followed wallet's row is wanted. [`FailoverState`] keeps meaning the chain is down, so these reads
//! publish no episode there and positions keep their own state; they count in
//! [`FailoverStats`] like any other. S1's gap backfill brings the chain's legs of the same keys,
//! which the engine dedups on the leg key. A provider that refuses S1 is not in [`ChainHealth`],
//! so it is not read for here.
//!
//! A stopped poller ends its episode as recovery does, even when the stop cut a turn short: the
//! legs past the reconciler's reach are counted, with the warning, and nothing more is read. A leg
//! whose send the stop cut short may be missing from that count.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, Interval, UtcMillis};
use polyzing_core::event::fact::{ChainId, FactKey};
use polyzing_core::event::kinds::Role;
use polyzing_core::ids::Wallet;
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{ChainBlock, EngineStopped, FactSink, FactsItem, StopSignal, TradeFeed};
use polyzing_store::chain::ChainStore;
use polyzing_store::seen::SeenFacts;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::chain::finality::leg_identity;
use crate::chain::{ChainHealth, ProviderState};
use crate::data_api::client::PageLimit;
use crate::data_api::feeds::{
    Cadence, Covered, LegBuilder, LegError, MAX_WALK_BACK, Reached, Read, RowGroup, RowKey,
    TradePages, Walk, WalkOutcome, Watermarks, group, read, walk,
};

/// How long every provider must go without a head before an episode starts (A §3.8, §3.9).
pub const STALE_FOR: Duration = Duration::from_secs(10);

/// How far behind the newest row read the watermark stays, so a row the API publishes late is
/// still read (A §3.8).
pub const WATERMARK_LAG: Duration = Duration::from_secs(60);

/// A leg whose row is older than this when it is sent goes out delayed (A §3.9).
pub const DELAYED_AFTER: Duration = Duration::from_secs(60);

/// After this many failed reads in a row, legs go out delayed until a read is whole (A §3.9).
pub const DELAYED_FAILURES: u32 = 5;

/// What the poller runs on. U45 passes the chain task's `ChainTask::health` watch, the Data API
/// client as `feeds` (it takes every page from the page budget), the client's page size, the
/// store, the facts lane, the interest watch the chain task gets, and
/// `LegBuilder::new(&registry, resolver)` over the contract registry and market resolver the chain
/// task uses. It runs beside the chain task and the reconciler for the life of the app.
pub struct FailoverDeps<S> {
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The chain task's health: an episode runs while every provider is stale.
    pub health: watch::Receiver<ChainHealth>,
    /// The trade feeds: the Data API client.
    pub feeds: Arc<dyn TradePages>,
    /// Rows per page.
    pub limit: PageLimit,
    /// The store: `seen_facts`, and the chain cursor when health has none.
    pub store: Arc<S>,
    /// The facts lane.
    pub facts: Arc<dyn FactSink>,
    /// What the rules need: S1, and the followed wallets.
    pub interest: watch::Receiver<Arc<SourceInterest>>,
    /// Builds the provisional legs.
    pub builder: LegBuilder,
}

/// A failover episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Episode {
    /// When it started.
    pub started_at: UtcMillis,
    /// The chain cursor it started from: rows at or before its block time are the reconciler's
    /// after recovery, and its number is every leg's reference block. `None` while no cursor is
    /// known: legs wait.
    pub cursor: Option<ChainBlock>,
}

/// Whether the poller runs, for positions (U33), health (U37) and the app (U45).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailoverState {
    /// The running chain-down episode, if any. Reads for S1 alone, while heads arrive, publish
    /// none (see the module doc).
    pub episode: Option<Episode>,
}

/// What the poller counted since it started; each count is also a metric.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailoverStats {
    /// When its last 3 s turn ended, read or not.
    pub checked_at: Option<UtcMillis>,
    /// Episodes started, S1-only ones included (`failover_episodes_total`).
    pub episodes: u64,
    /// Reads of the trade feeds: both in a chain-down episode, the taker feed alone in an S1-only
    /// one (`failover_reads_total`).
    pub reads: u64,
    /// Reads that failed, or found the store failing, and are made again
    /// (`failover_failed_reads_total`).
    pub failed_reads: u64,
    /// Provisional legs sent (`failover_legs_total`).
    pub legs: u64,
    /// Rows whose leg waits for a chain cursor, each counted once (`failover_legs_waiting_total`).
    pub waiting: u64,
    /// Legs whose rows are timestamped at or before the episode's end minus [`MAX_WALK_BACK`],
    /// counted when it ends (`failover_unreconciled_legs_total`): exposure, not proven wrong
    /// roles. See the module doc.
    pub unreconciled_legs: u64,
}

/// The running poller.
#[derive(Debug)]
pub struct Failover {
    /// Whether an episode runs.
    pub state: watch::Receiver<FailoverState>,
    /// Its counters.
    pub stats: watch::Receiver<FailoverStats>,
    /// The task, which ends on stop or when the engine stops.
    pub task: JoinHandle<()>,
}

/// Starts the poller.
pub fn spawn<S>(deps: FailoverDeps<S>, stop: StopSignal) -> Failover
where
    S: SeenFacts + ChainStore + 'static,
{
    let (state_tx, state) = watch::channel(FailoverState::default());
    let (stats_tx, stats) = watch::channel(FailoverStats::default());
    let started = deps.clock.now();
    let (scope, published) = watch::channel(None);
    let registration = Registration::new(deps.health.clone(), published);
    // Made here, not in the task: its turns fall on a grid from the moment it was started.
    let interval = Cadence::Failover.interval(Arc::clone(&deps.clock));
    let poller = Poller {
        deps,
        state: state_tx,
        stats: stats_tx,
        counts: FailoverStats::default(),
        started,
        scope,
        _published: registration,
        failures: 0,
    };
    Failover {
        state,
        stats,
        task: tokio::spawn(poller.run(interval, stop)),
    }
}

/// Whether the chain is down: no provider is fresh, and no head arrived for [`STALE_FOR`],
/// counting from `since` (the poller's start) while none has. With no provider configured there is
/// no chain to fail over from.
fn chain_down(health: &ChainHealth, since: UtcMillis, now: UtcMillis) -> bool {
    if health.providers.is_empty() || fresh(health) {
        return false;
    }
    let quiet_since = health.head_received_at.unwrap_or(since);
    quiet_since <= now.saturating_sub(STALE_FOR)
}

/// Whether a provider delivers heads again.
fn fresh(health: &ChainHealth) -> bool {
    health
        .providers
        .iter()
        .any(|provider| provider.state == ProviderState::Fresh)
}

/// Whether a fresh provider carries S1: it carries the subscriptions and the CU governor has not
/// moved S1 off it.
fn trades_carried(health: &ChainHealth) -> bool {
    health.providers.iter().any(|provider| {
        provider.state == ProviderState::Fresh && provider.carrying && !provider.trades_moved_off
    })
}

/// Whether heads arrive while the CU governor keeps S1 off the standby and no fresh provider
/// carries it: while a taker-trade rule runs, the poller starts reading S1 from the Data API
/// (A §3.3).
fn trades_moved_off(health: &ChainHealth) -> bool {
    fresh(health)
        && health
            .providers
            .iter()
            .any(|provider| provider.trades_moved_off)
        && !trades_carried(health)
}

/// What an episode reads for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Every provider is stale: S1 and the followed wallets (A §3.8).
    ChainDown,
    /// Heads arrive, but no fresh provider carries S1: S1 only (A §3.3).
    Trades,
}

impl Scope {
    /// Whether `health` ends an episode of this scope: a fresh provider for a chain-down one, a
    /// fresh provider carrying S1 for an S1 one.
    fn over(self, health: &ChainHealth) -> bool {
        match self {
            Self::ChainDown => fresh(health),
            Self::Trades => trades_carried(health),
        }
    }
}

/// What the poller reads for after a turn that finds `health`, from what it read for before
/// (`current`): a chain-down episode while `down`, and until a provider is fresh; S1 alone while
/// `takers` (a taker-trade rule runs) and no fresh provider carries S1, from a turn that found it
/// moved off. Health (U37) follows a running poller's own scope through [`scope_of`], and takes
/// these steps itself only while none runs.
pub(crate) fn next_scope(
    current: Option<Scope>,
    health: &ChainHealth,
    down: bool,
    takers: bool,
) -> Option<Scope> {
    match current {
        _ if down => Some(Scope::ChainDown),
        // It ends on fresh heads only, not once the 10 s without one no longer hold.
        Some(Scope::ChainDown) if !fresh(health) => Some(Scope::ChainDown),
        Some(Scope::Trades) if takers && !Scope::Trades.over(health) => Some(Scope::Trades),
        _ if takers && trades_moved_off(health) => Some(Scope::Trades),
        _ => None,
    }
}

/// What a poller reads for, as health (U37) sees it through [`scope_of`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PollerScope {
    /// No poller runs on that chain health.
    Absent,
    /// One runs, and reads nothing.
    Idle,
    /// One reads for this.
    Reading(Scope),
}

/// Each running poller's scope, by the chain health watch it follows: neither [`FailoverDeps`]
/// nor health's dependencies carry a channel between the two, and both follow the chain task's
/// one health watch, so health finds its poller by that watch.
static PUBLISHED: Mutex<Vec<Published>> = Mutex::new(Vec::new());

/// The ids of [`PUBLISHED`]'s entries.
static NEXT_ENTRY: AtomicU64 = AtomicU64::new(0);

/// One entry of [`PUBLISHED`].
struct Published {
    id: u64,
    health: watch::Receiver<ChainHealth>,
    scope: watch::Receiver<Option<Scope>>,
}

/// A poller's entry in [`PUBLISHED`], removed when its task ends or is dropped.
struct Registration(u64);

impl Registration {
    fn new(health: watch::Receiver<ChainHealth>, scope: watch::Receiver<Option<Scope>>) -> Self {
        let id = NEXT_ENTRY.fetch_add(1, Ordering::Relaxed);
        published().push(Published { id, health, scope });
        Self(id)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        published().retain(|entry| entry.id != self.0);
    }
}

/// The entries; a panic while one was held leaves them whole, since each change is one call.
fn published() -> MutexGuard<'static, Vec<Published>> {
    PUBLISHED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the poller following `health` reads for, the newest when several do.
pub(crate) fn scope_of(health: &watch::Receiver<ChainHealth>) -> PollerScope {
    published()
        .iter()
        .rev()
        .find(|entry| entry.health.same_channel(health))
        .map_or(PollerScope::Absent, |entry| {
            entry
                .scope
                .borrow()
                .map_or(PollerScope::Idle, PollerScope::Reading)
        })
}

/// Why an episode ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    /// The chain carries what the episode read for again.
    Recovered,
    /// No taker-trade rule is left for an S1-only episode.
    NoTakerRule,
    /// The poller stops.
    Stopped,
}

/// The running episode, as the poller tracks it.
struct Running {
    scope: Scope,
    episode: Episode,
    /// Rows at or before it are not read: the cursor's block time once known, then the newest
    /// row read minus [`WATERMARK_LAG`] when that is later.
    watermark: Option<UtcMillis>,
    /// Rows settled this episode, with their time: sent, found in `seen_facts`, or refused for
    /// good. Dropped once the watermark passes them, since no read returns them again.
    settled: HashMap<RowKey, UtcMillis>,
    /// Rows counted as waiting for a cursor, with their time, so each counts once.
    waiting: HashMap<RowKey, UtcMillis>,
    /// The row time of each leg sent whose row is still within [`MAX_WALK_BACK`] of now.
    sent: Vec<UtcMillis>,
    /// Legs sent whose row has fallen [`MAX_WALK_BACK`] behind: no reconciler walk reads it again.
    unreachable: u64,
}

impl Running {
    /// Folds the legs whose row a reconciler walk at `now` no longer reads into the count: a walk
    /// reads rows after `now` minus [`MAX_WALK_BACK`].
    fn fold_unreachable(&mut self, now: UtcMillis) {
        let reach = now.saturating_sub(MAX_WALK_BACK);
        let before = self.sent.len();
        self.sent.retain(|at| *at > reach);
        let folded = u64::try_from(before.saturating_sub(self.sent.len())).unwrap_or(u64::MAX);
        self.unreachable = self.unreachable.saturating_add(folded);
    }
}

/// Which counter to bump.
#[derive(Clone, Copy)]
enum Count {
    Episode,
    Read,
    FailedRead,
    Leg,
    Waiting,
}

struct Poller<S> {
    deps: FailoverDeps<S>,
    state: watch::Sender<FailoverState>,
    stats: watch::Sender<FailoverStats>,
    counts: FailoverStats,
    /// When the poller started: the chain counts as quiet from then while no head has arrived.
    started: UtcMillis,
    /// What it reads for, as health sees it (see [`scope_of`]).
    scope: watch::Sender<Option<Scope>>,
    /// Its entry in [`PUBLISHED`], removed when the task ends.
    _published: Registration,
    /// Failed reads in a row, the read in progress included.
    failures: u32,
}

impl<S> Poller<S>
where
    S: SeenFacts + ChainStore + 'static,
{
    async fn run(mut self, mut interval: Interval, stop: StopSignal) {
        // Kept here, out of the turn: a stop that drops a turn mid-read leaves it whole to end.
        let mut running: Option<Running> = None;
        loop {
            let stopped = stop.stopped();
            // A stop ready with a tick or a turn wins: nothing more is read once it is asked.
            let tick = tokio::select! {
                biased;
                () = stopped => break,
                tick = interval.tick() => tick,
            };
            let stopped = stop.stopped();
            let turn = tokio::select! {
                biased;
                () = stopped => break,
                turn = self.turn(&mut running) => turn,
            };
            self.counts.checked_at = Some(tick);
            self.stats.send_replace(self.counts);
            if turn.is_err() {
                break;
            }
        }
        // Stopped with an episode running: its exposure is reported all the same.
        let now = self.deps.clock.now();
        self.end(&mut running, Ending::Stopped, now);
        self.scope.send_replace(None);
        self.stats.send_replace(self.counts);
    }

    fn count(&mut self, what: Count) {
        let counts = &mut self.counts;
        let (field, name) = match what {
            Count::Episode => (&mut counts.episodes, "failover_episodes_total"),
            Count::Read => (&mut counts.reads, "failover_reads_total"),
            Count::FailedRead => (&mut counts.failed_reads, "failover_failed_reads_total"),
            Count::Leg => (&mut counts.legs, "failover_legs_total"),
            Count::Waiting => (&mut counts.waiting, "failover_legs_waiting_total"),
        };
        *field = field.saturating_add(1);
        metrics::counter!(name).increment(1);
    }

    /// One 3 s turn: start, hand over or end the episode in `slot` as the chain's health says,
    /// and read while one runs. An error only when the engine stopped.
    async fn turn(&mut self, slot: &mut Option<Running>) -> Result<(), EngineStopped> {
        let now = self.deps.clock.now();
        let takers = self
            .deps
            .interest
            .borrow()
            .parts
            .contains(&SourcePart::TakerTrades);
        let current = slot.as_ref().map(|running| running.scope);
        let (wanted, published) = {
            let health = self.deps.health.borrow();
            let down = chain_down(&health, self.started, now);
            (next_scope(current, &health, down, takers), health.cursor)
        };
        match (current, wanted) {
            (_, None) => {
                let ending = if current == Some(Scope::Trades) && !takers {
                    Ending::NoTakerRule
                } else {
                    Ending::Recovered
                };
                self.end(slot, ending, now);
                self.scope.send_if_modified(|scope| scope.take().is_some());
                return Ok(());
            }
            (None, Some(scope)) => *slot = Some(self.begin(scope, published, now).await),
            (Some(current), Some(scope)) if current != scope => {
                if let Some(running) = slot.as_mut() {
                    self.hand_over(running, scope, published, now).await;
                }
            }
            (Some(_), Some(_)) => {}
        }
        self.scope.send_if_modified(|scope| {
            let changed = *scope != wanted;
            *scope = wanted;
            changed
        });
        let Some(running) = slot.as_mut() else {
            return Ok(());
        };
        self.poll(running, published, now).await
    }

    async fn begin(
        &mut self,
        scope: Scope,
        published: Option<ChainBlock>,
        now: UtcMillis,
    ) -> Running {
        let cursor = self.cursor(published).await;
        let episode = Episode {
            started_at: now,
            cursor,
        };
        match scope {
            Scope::ChainDown => {
                info!(?cursor, "every chain provider is stale: failover starts");
                self.state.send_replace(FailoverState {
                    episode: Some(episode),
                });
            }
            Scope::Trades => info!(
                ?cursor,
                "no fresh chain provider carries S1: failover reads trades for S1"
            ),
        }
        self.count(Count::Episode);
        Running {
            scope,
            episode,
            // With no cursor, rows from just before the outage: nothing is sent until one is
            // known, and the reconciler has every row at or before it.
            watermark: Some(cursor.map_or(now.saturating_sub(WATERMARK_LAG), |cursor| cursor.time)),
            settled: HashMap::new(),
            waiting: HashMap::new(),
            sent: Vec::new(),
            unreachable: 0,
        }
    }

    /// Hands `running` to `scope`. The rows it settled and the legs it sent go on, so no row is
    /// sent twice across the change, and the legs count toward
    /// [`FailoverStats::unreconciled_legs`] when it finally ends. A newer cursor is adopted, as a
    /// new episode would start from it. Narrowing to S1 keeps the watermark, raised to that cursor:
    /// the taker feed was read up to it. Widening to a chain-down episode reads both feeds from the
    /// cursor again, since the full feed was not read for S1 alone: a followed wallet's row the
    /// taker reads passed is read, its role told against the taker feed over the same window, and
    /// the taker rows sent since the cursor stay settled (see `poll`).
    async fn hand_over(
        &mut self,
        running: &mut Running,
        scope: Scope,
        published: Option<ChainBlock>,
        now: UtcMillis,
    ) {
        let cursor = self.cursor(published).await;
        match scope {
            Scope::ChainDown => info!(
                "every chain provider is stale: failover goes on for S1 and the followed wallets"
            ),
            Scope::Trades => info!(
                "chain heads are fresh again, but no fresh provider carries S1: failover goes on \
                 for S1 only"
            ),
        }
        running.scope = scope;
        running.episode.started_at = now;
        // With no cursor yet, the read that finds one sets the watermark (see `poll`).
        if let (Some(old), Some(cursor)) = (running.episode.cursor, cursor)
            && cursor.number > old.number
        {
            running.episode.cursor = Some(cursor);
        }
        if let Some(cursor) = running.episode.cursor {
            running.watermark = match scope {
                Scope::ChainDown => Some(cursor.time),
                Scope::Trades => running.watermark.max(Some(cursor.time)),
            };
        }
        let episode = (scope == Scope::ChainDown).then_some(running.episode);
        self.state.send_replace(FailoverState { episode });
        self.count(Count::Episode);
    }

    /// Counts a failed read, and one more in a row.
    fn fail(&mut self) {
        self.count(Count::FailedRead);
        self.failures = self.failures.saturating_add(1);
    }

    fn end(&mut self, slot: &mut Option<Running>, ending: Ending, now: UtcMillis) {
        let Some(running) = slot.take() else {
            return;
        };
        match (ending, running.scope) {
            (Ending::Recovered, Scope::ChainDown) => {
                info!("chain heads are fresh again: failover ends");
            }
            (Ending::Recovered, Scope::Trades) => {
                info!("S1 runs on a fresh chain provider again: failover ends");
            }
            (Ending::NoTakerRule, _) => info!("no rule needs S1 any more: failover ends"),
            (Ending::Stopped, _) => info!("the failover poller stops: its episode ends"),
        }
        if running.scope == Scope::ChainDown {
            self.state.send_replace(FailoverState::default());
        }
        let mut running = running;
        running.fold_unreachable(now);
        let legs = running.unreachable;
        if legs > 0 {
            self.counts.unreconciled_legs = self.counts.unreconciled_legs.saturating_add(legs);
            metrics::counter!("failover_unreconciled_legs_total").increment(legs);
            warn!(
                legs,
                "failover legs have rows at or before the episode's end minus 2 h: the reconciler \
                 cannot check their role, so a wrong-role provisional alert may stay"
            );
        }
    }

    /// The chain cursor: as last published, else as stored.
    async fn cursor(&self, published: Option<ChainBlock>) -> Option<ChainBlock> {
        if published.is_some() {
            return published;
        }
        match self.deps.store.chain_cursor().await {
            Ok(cursor) => cursor,
            Err(error) => {
                warn!(%error, "the chain cursor could not be read; failover legs wait");
                None
            }
        }
    }

    /// One read of both feeds, and the legs of the rows not settled yet.
    async fn poll(
        &mut self,
        running: &mut Running,
        published: Option<ChainBlock>,
        now: UtcMillis,
    ) -> Result<(), EngineStopped> {
        if running.episode.cursor.is_none()
            && let Some(cursor) = self.cursor(published).await
        {
            running.episode.cursor = Some(cursor);
            // Rows the watermark passed while legs waited are read again from the cursor.
            running.watermark = Some(cursor.time);
            if running.scope == Scope::ChainDown {
                self.state.send_replace(FailoverState {
                    episode: Some(running.episode),
                });
            }
        }
        let interest = Arc::clone(&*self.deps.interest.borrow());
        let takers = interest.parts.contains(&SourcePart::TakerTrades);
        // S2 and S3 run on the fresh provider: only a chain-down episode reads for the wallets.
        let followed: BTreeSet<Wallet> = if running.scope == Scope::ChainDown
            && interest.parts.contains(&SourcePart::WalletActivity)
        {
            interest.wallets.keys().copied().collect()
        } else {
            BTreeSet::new()
        };
        if !takers && followed.is_empty() {
            return Ok(());
        }
        let both = match running.scope {
            Scope::ChainDown => {
                let watermarks = Watermarks {
                    full: running.watermark,
                    taker: running.watermark,
                };
                read(
                    &*self.deps.feeds,
                    &*self.deps.clock,
                    self.deps.limit,
                    watermarks,
                )
                .await
            }
            Scope::Trades => {
                let taker = walk(
                    &*self.deps.feeds,
                    &*self.deps.clock,
                    TradeFeed::Taker,
                    self.deps.limit,
                    running.watermark,
                )
                .await;
                Read {
                    full: unread_full(&taker),
                    taker,
                }
            }
        };
        self.count(Count::Read);
        let whole = both.full.covered().is_some() && both.taker.covered().is_some();
        if !whole {
            self.fail();
        }
        let groups: Vec<RowGroup> = group(&both, &followed)
            .into_iter()
            .filter(|group| {
                (takers || followed.contains(&group.key.wallet))
                    && !running.settled.contains_key(&group.key)
            })
            .collect();
        let unseen = if groups.is_empty() {
            Some(Vec::new())
        } else {
            self.unseen(running, groups, now).await
        };
        let Some(unseen) = unseen else {
            if whole {
                self.fail();
            }
            return Ok(());
        };
        // Only a read that is whole, its lookup included, ends a run of failures.
        if whole {
            self.failures = 0;
        }
        let sent = if unseen.is_empty() {
            Sent::All
        } else {
            self.emit(running, &unseen, now).await?
        };
        // After a read cut short the watermark stays: the pages it missed may hold rows newer
        // than the watermark would become. So it does when the chain took the rows back before
        // all went out: a hand-over to S1 alone reads the unsent ones again.
        if whole
            && sent == Sent::All
            && let Some(newest) = newest(&both)
        {
            running.watermark = running
                .watermark
                .max(Some(newest.saturating_sub(WATERMARK_LAG)));
        }
        if let Some(watermark) = running.watermark {
            running.waiting.retain(|_, at| *at > watermark);
        }
        // Settled rows stay while a read may return them: after the watermark, and after the
        // cursor too, from which a widening to a chain-down episode reads again, whatever the
        // scope now, since a narrowing may come first. No walk reads back past MAX_WALK_BACK.
        let cursor = published
            .or(running.episode.cursor)
            .map(|cursor| cursor.time);
        let floor = match (running.watermark, cursor) {
            (Some(watermark), Some(cursor)) => Some(watermark.min(cursor)),
            (watermark, _) => watermark,
        };
        if let Some(floor) = floor.map(|floor| floor.max(now.saturating_sub(MAX_WALK_BACK))) {
            running.settled.retain(|_, at| *at > floor);
        }
        running.fold_unreachable(now);
        Ok(())
    }

    /// The groups whose key is in `seen_facts` in neither role, settling the others; `None` while
    /// the store fails.
    async fn unseen(
        &self,
        running: &mut Running,
        groups: Vec<RowGroup>,
        now: UtcMillis,
    ) -> Option<Vec<RowGroup>> {
        let keys: Vec<FactKey> = groups
            .iter()
            .flat_map(|group| [Role::Taker, Role::Maker].map(|role| leg_key(group.key, role)))
            .collect();
        let seen: HashSet<RowKey> = match self.deps.store.lookup(&keys, now).await {
            Ok(seen) => seen
                .iter()
                .filter_map(|fact| leg_row(&fact.fact_key))
                .collect(),
            Err(error) => {
                warn!(%error, "seen facts could not be read; the failover read is made again");
                return None;
            }
        };
        let (known, unseen): (Vec<RowGroup>, Vec<RowGroup>) = groups
            .into_iter()
            .partition(|group| seen.contains(&group.key));
        for group in &known {
            running.settled.insert(group.key, group_at(group));
        }
        Some(unseen)
    }

    /// Builds and sends the legs of `groups` at the episode's cursor.
    async fn emit(
        &mut self,
        running: &mut Running,
        groups: &[RowGroup],
        now: UtcMillis,
    ) -> Result<Sent, EngineStopped> {
        let times: HashMap<RowKey, UtcMillis> = groups
            .iter()
            .map(|group| (group.key, group_at(group)))
            .collect();
        let Ok(built) = self
            .deps
            .builder
            .build(groups, running.episode.cursor, now)
            .await
        else {
            for (key, at) in times {
                if running.waiting.insert(key, at).is_none() {
                    self.count(Count::Waiting);
                }
            }
            return Ok(Sent::All);
        };
        for refused in &built.refused {
            match refused.reason {
                // The next read may tell its role, or read every fill of it.
                LegError::RoleUnknown | LegError::Incomplete => {}
                LegError::Fill(_) | LegError::Overflow => {
                    warn!(key = ?refused.key, reason = %refused.reason, "a failover row makes no leg");
                    if let Some(at) = times.get(&refused.key) {
                        running.settled.insert(refused.key, *at);
                    }
                }
            }
        }
        let failing = self.failures >= DELAYED_FAILURES;
        for mut leg in built.legs {
            // The chain took the rows back while this turn read: its legs win, and the rows are
            // left to the reconciler.
            if running.scope.over(&self.deps.health.borrow()) {
                return Ok(Sent::Interrupted);
            }
            let settles = leg_row(&leg.envelope.fact_key)
                .and_then(|key| times.get_key_value(&key))
                .map(|(key, at)| (*key, *at));
            // Its age as it goes out: the market lookup before it may have taken a while.
            let sent_at = self.deps.clock.now();
            let old = settles.is_some_and(|(_, at)| at < sent_at.saturating_sub(DELAYED_AFTER));
            leg.envelope.delayed = failing || old;
            self.deps
                .facts
                .send(FactsItem::Fact(Box::new(leg.envelope)))
                .await?;
            leg.rounded.count();
            self.count(Count::Leg);
            if let Some((key, at)) = settles {
                running.sent.push(at);
                running.settled.insert(key, at);
            }
        }
        Ok(Sent::All)
    }
}

/// Whether every leg a turn built went out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    /// Each went out, or none was built.
    All,
    /// The chain took the rows back before the rest went out.
    Interrupted,
}

/// The full feed of an S1-only read, which is not asked for: no page and no row, over an empty
/// window at the taker walk's time, so it neither cuts the read short nor moves the watermark.
/// [`group`] keeps full-feed rows of followed wallets only, and an S1-only read follows none.
fn unread_full(taker: &Walk) -> Walk {
    let at = match &taker.outcome {
        WalkOutcome::Covered(covered) => covered.through,
        WalkOutcome::Failed(_) => taker
            .rows
            .iter()
            .map(|row| row.at)
            .max()
            .unwrap_or(UtcMillis::from_millis(0)),
    };
    Walk {
        feed: TradeFeed::Full,
        rows: Vec::new(),
        pages: 0,
        rejected: 0,
        truncated_at: None,
        blind: Vec::new(),
        merged: 0,
        outcome: WalkOutcome::Covered(Covered {
            after: at,
            through: at,
            reached: Reached::Watermark,
        }),
    }
}

/// The time of a group's rows: one transaction's rows share it. Every group holds a row.
fn group_at(group: &RowGroup) -> UtcMillis {
    group
        .taker
        .iter()
        .chain(&group.full)
        .map(|row| row.at)
        .max()
        .unwrap_or(UtcMillis::from_millis(0))
}

/// The newest row of either complete walk, among the rows timed at or before the walk: a row
/// dated in the future never moves the watermark.
fn newest(both: &Read) -> Option<UtcMillis> {
    [&both.full, &both.taker]
        .into_iter()
        .filter_map(|walk| {
            let through = walk.covered()?.through;
            walk.rows
                .iter()
                .map(|row| row.at)
                .filter(|at| *at <= through)
                .max()
        })
        .max()
}

fn leg_key(row: RowKey, role: Role) -> FactKey {
    FactKey::trade_leg(
        ChainId::POLYGON,
        row.tx,
        row.wallet,
        row.token,
        row.side,
        role,
    )
}

fn leg_row(key: &FactKey) -> Option<RowKey> {
    leg_identity(key).map(|(tx, wallet, token, side, _)| RowKey {
        tx,
        wallet,
        token,
        side,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ProviderHealth;
    use crate::chain::ProviderName;
    use crate::chain::provider::ProviderRole;

    const NOW: UtcMillis = UtcMillis::from_millis(1_796_181_500_000);

    fn provider(state: ProviderState) -> ProviderHealth {
        ProviderHealth {
            name: ProviderName::new("hot").unwrap(),
            role: ProviderRole::Hot,
            carrying: true,
            state,
            last_head_at: None,
            cu_days_left: None,
            trades_moved_off: false,
        }
    }

    fn health(states: &[ProviderState], head_age: Option<u64>) -> ChainHealth {
        ChainHealth {
            head_received_at: head_age.map(|age| NOW.saturating_sub(Duration::from_secs(age))),
            providers: states.iter().copied().map(provider).collect(),
            ..ChainHealth::default()
        }
    }

    #[test]
    fn the_chain_is_down_once_no_provider_is_fresh_and_no_head_came_for_ten_seconds() {
        use ProviderState::{Connecting, Down, Fresh, Stale};
        let long_ago = NOW.saturating_sub(Duration::from_secs(3_600));
        let cases = [
            (health(&[Stale, Down], Some(10)), true),
            (health(&[Stale, Down], Some(9)), false),
            (health(&[Stale, Connecting], Some(600)), true),
            (health(&[Stale, Fresh], Some(600)), false),
            (health(&[], None), false),
            (health(&[Connecting, Connecting], None), true),
        ];
        for (health, down) in cases {
            assert_eq!(chain_down(&health, long_ago, NOW), down, "{health:?}");
        }
        let just_started = NOW.saturating_sub(Duration::from_secs(9));
        assert!(!chain_down(
            &health(&[Connecting, Connecting], None),
            just_started,
            NOW
        ));
    }

    #[test]
    fn s1_is_moved_off_while_heads_arrive_and_no_fresh_provider_carries_it() {
        use ProviderState::{Down, Fresh, Stale};
        let member = |state, carrying, moved_off| ProviderHealth {
            carrying,
            trades_moved_off: moved_off,
            ..provider(state)
        };
        let with = |providers: Vec<ProviderHealth>| ChainHealth {
            providers,
            ..ChainHealth::default()
        };
        let cases = [
            // The standby carries everything but S1 after a takeover.
            (
                vec![member(Stale, false, false), member(Fresh, true, true)],
                true,
            ),
            (
                vec![member(Down, false, false), member(Fresh, true, true)],
                true,
            ),
            // A fresh hot provider not carrying yet, before its fail-back.
            (
                vec![member(Fresh, false, false), member(Fresh, true, true)],
                true,
            ),
            // The hot provider carries S1 again.
            (
                vec![member(Fresh, true, false), member(Fresh, true, true)],
                false,
            ),
            // The standby carries S1.
            (
                vec![member(Stale, false, false), member(Fresh, true, false)],
                false,
            ),
            // No heads: the chain is down, which is not this.
            (
                vec![member(Stale, false, false), member(Stale, true, true)],
                false,
            ),
            (vec![member(Fresh, true, false)], false),
            (Vec::new(), false),
        ];
        for (providers, moved_off) in cases {
            let health = with(providers);
            assert_eq!(trades_moved_off(&health), moved_off, "{health:?}");
        }
    }
}
