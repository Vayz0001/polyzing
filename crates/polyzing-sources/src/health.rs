//! Health per source part for `/readyz` and the health page, and the `system.feed_stale`,
//! `feed_degraded`, `feed_recovered` and `clock_skew` events, one per transition (A §3.9).
//!
//! [`Monitor`] keeps the state of every [`SourcePart`]: `Off` when `POLYZING_SOURCES` switched
//! it off, `Idle` while no compiled rule needs it (A §3.12), and otherwise what its source reports
//! as a [`Reading`]: [`ChainWatch`] from the chain task's health and counters,
//! [`ReconcileWatch`] from the reconciler's, and readings the wiring reports for the parts that
//! publish none of their own (the CLOB sockets, the catalogue, the resolutions poller). A needed
//! part nothing reports on stays `Starting`, so `/readyz` never passes on a part no one watches.
//!
//! **Events.** A part that turns degraded, or stale (stale, down), opens an incident, and a check
//! raises one `system.feed_stale` (warn) for the parts whose incident became stale and one
//! `system.feed_degraded` (warn) for those whose incident became degraded. Only a healthy part
//! closes its incident with a recovery: one `system.feed_recovered` (info) for the parts that did,
//! with the class each left in `recovered_from`. Starting is not ready, so a part reconnecting
//! keeps its incident open: down, starting and down again raises nothing new. A part that goes
//! idle or off is no longer served, not recovered, so its incident closes without any event; the
//! health page shows why, and a failure once it is needed again opens a new incident. The
//! built-in system rule alerts only from `warn`, so a recovery is a stored event, not an alert.
//! Parts that change at the same check share their event: a chain outage that stops every chain
//! part is one `feed_stale`, as A §3.9 raises one. A part that stays in its incident raises nothing
//! more. Events go to every active tenant as its own system event, in order. They wait in a queue
//! of 1,024 for the facts lane, so a slow lane delays them and never a check. Below capacity each
//! transition is one event, stamped when the check saw it. While the queue is full, the board,
//! `/health` and `/readyz` keep following the sources, but no transition is announced: the first
//! check with room announces the net change since the last announcement, stamped at that check.
//! Flaps that start and end while the queue is full are not announced, but every announced
//! incident still gets its recovery or its move, and the last event for a part always matches its
//! state then. The skew check skips heads while announcements wait, so its run starts again
//! afterwards.
//!
//! **Clock skew** is measured only on a fresh head (A §3.9): a head newer than the last one seen,
//! read within [`READ_WITHIN`] of its receipt, and received within [`HEADS_EVERY`] of the head
//! before it (heads were flowing). Receipt time minus header time beyond [`SKEW_LIMIT`] raises
//! `system.clock_skew` once fresh heads in a row have shown it for [`SKEW_CONFIRM`] of receipt
//! time, during which header times advanced no more than receipt times plus [`HEADER_SLACK`]; a
//! head that is not fresh ends the run, so a run never reaches across a stall. A provider
//! catching up after a stall delivers old headers faster than blocks are made, so its lag shrinks
//! and the run starts again, while a skewed clock shows the same offset on every head. Fresh heads
//! within the limit for as long raise its recovery: an `info` `system.clock_skew` with `status:
//! recovered`. It stays of its own kind, not `feed_recovered`, because the clock is the host's and
//! no source part recovers. A hot provider that stalls for 30 s and then delivers its backlog
//! never raises it.
//!
//! The wallet page's and market search's web parts live here too, beside the health board,
//! because the sources module tree is frozen (U2C) and this is U37's module: [`Catalogue`] is the
//! [`MarketSearch`], and [`TrackedWallets`] the [`WalletStatusView`] over the position tracker's
//! [`WalletBoard`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{EventKind, SystemEvent, SystemKind};
use polyzing_core::ids::{EventId, TenantId, Wallet};
use polyzing_core::rules::ast::ListItem;
use polyzing_core::rules::interest::{SourceInterest, SourcePart as Needed};
use polyzing_core::seams::{
    ChainBlock, EngineStopped, FactSink, FactsItem, HealthView, MarketHit, MarketQuery,
    MarketSearch, MarketSearchError, MarketSlug, Measurement, PartHealth, PartState, Seeding,
    SourceHealth, SourcePart, StopSignal, WalletStatus, WalletStatusError, WalletStatusView,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_store::error::StoreError;
use polyzing_store::rules::ListStore;
use polyzing_store::tenancy::{TenantStatus, TenantStore};
use serde_json::{Map, Value};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::chain::finality::FinalityState;
use crate::chain::pipeline::ChainStats;
use crate::chain::provider::ProviderRole;
use crate::chain::{ChainHealth, ProviderState};
use crate::data_api::failover::{self, PollerScope, Scope as FailoverScope};
use crate::data_api::reconcile::ReconcileStats;
use crate::gamma::catalogue::Catalogue;
use crate::positions::tracker::{CHAIN_DOWN_AFTER, WalletBoard, chain_down};

/// How often the monitor checks every part.
pub const CHECK_EVERY: Duration = Duration::from_secs(1);

/// A chain part whose newest head arrived longer ago than this is stale: the hot provider is
/// stale after 10 s (A §3.9).
pub const HEADS_STALE_AFTER: Duration = CHAIN_DOWN_AFTER;

/// S1 silent this long while heads arrive makes trades Degraded: the chain task has resubscribed
/// it after 5 s, and until it delivers again only the 10 s sweeps find its trades, late.
pub const TRADES_SILENT_AFTER: Duration = Duration::from_secs(30);

/// A followed wallet's S2/S3 block group open longer than this is Degraded.
pub const GROUP_OPEN_AFTER: Duration = Duration::from_secs(10);

/// No reconciler turn for longer than this is Degraded: Data API lag over 60 s (A §3.9).
pub const RECONCILE_LATE_AFTER: Duration = Duration::from_secs(60);

/// Reconciler turns in a row whose reads failed before it is Degraded (A §3.9).
pub const RECONCILE_FAILURES: u32 = 5;

/// Receipt time minus header time beyond this is clock skew (A §3.9).
pub const SKEW_LIMIT: Duration = Duration::from_secs(5);

/// How long, in receipt time, fresh heads must show a skew (or its end) before it is raised (or
/// cleared).
pub const SKEW_CONFIRM: Duration = Duration::from_secs(20);

/// A head is measured only when the monitor reads it this soon after its receipt.
pub const READ_WITHIN: Duration = Duration::from_secs(2);

/// A head is measured only when the head before it was received this shortly before: heads
/// arrive within 5 s while the provider is healthy (A §3.9).
pub const HEADS_EVERY: Duration = Duration::from_secs(5);

/// How much further header time may advance than receipt time over a run of fresh heads: header
/// times have whole-second resolution and delivery delays vary.
pub const HEADER_SLACK: Duration = Duration::from_secs(2);

/// The most raised events waiting for the facts lane or for the tenant list. A check announces
/// only when the queue has room for all it can raise; while it is full, transitions wait
/// unannounced, and the first check with room announces the net change since the last
/// announcement (see the module doc). No queued event is dropped.
const MAX_QUEUED: usize = 1024;

/// The most events one check can raise, the room it reserves before announcing: one
/// `feed_stale`, one `feed_degraded` and one `feed_recovered` from the parts (parts that move
/// alike share their event), and one `clock_skew` from the head.
const MOST_EVENTS_PER_CHECK: usize = 4;

/// `finality_lag_blocks`: blocks between the head and the chain cursor (on `chain_heads`).
pub const FINALITY_LAG_BLOCKS: &str = "finality_lag_blocks";
/// `sweep_found_unseen_total`: sweeps that found logs the live subscriptions missed.
pub const SWEEP_FOUND_UNSEEN_TOTAL: &str = "sweep_found_unseen_total";
/// `engine_backpressure`: 1 while the chain task waits on a full facts lane.
pub const ENGINE_BACKPRESSURE: &str = "engine_backpressure";
/// `cu_days_left`: the fewest whole days a provider's compute-unit quota is projected to last.
pub const CU_DAYS_LEFT: &str = "cu_days_left";
/// `trades_moved_off`: 1 while the CU governor keeps S1 off the standby (on `chain_trades`).
pub const TRADES_MOVED_OFF: &str = "trades_moved_off";
/// `trades_silent_seconds`: seconds since S1 last delivered a log.
pub const TRADES_SILENT_SECONDS: &str = "trades_silent_seconds";
/// `oldest_open_group_seconds`: age of the oldest open S2/S3 block group.
pub const OLDEST_OPEN_GROUP_SECONDS: &str = "oldest_open_group_seconds";
/// `stalled_wallets`: wallets marked `Unknown(finality_stalled)` in this stall.
pub const STALLED_WALLETS: &str = "stalled_wallets";
/// `reconcile_failed_reads_total`.
pub const RECONCILE_FAILED_READS_TOTAL: &str = "reconcile_failed_reads_total";
/// `reconcile_api_only_total`.
pub const RECONCILE_API_ONLY_TOTAL: &str = "reconcile_api_only_total";
/// `reconcile_chain_only_total`.
pub const RECONCILE_CHAIN_ONLY_TOTAL: &str = "reconcile_chain_only_total";
/// `reconcile_mismatch_total`.
pub const RECONCILE_MISMATCH_TOTAL: &str = "reconcile_mismatch_total";

/// The state a needed part's source can report; `Off` and `Idle` come from configuration and
/// demand, never from a source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Condition {
    /// Connecting, seeding or backfilling.
    Starting,
    /// Fresh.
    Healthy,
    /// Serving, but behind or on a fallback.
    Degraded,
    /// Its data stopped arriving.
    Stale,
    /// Failing to connect.
    Down,
}

impl Condition {
    const fn state(self) -> PartState {
        match self {
            Self::Starting => PartState::Starting,
            Self::Healthy => PartState::Healthy,
            Self::Degraded => PartState::Degraded,
            Self::Stale => PartState::Stale,
            Self::Down => PartState::Down,
        }
    }
}

/// What a needed part's source says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    /// Its condition.
    pub condition: Condition,
    /// How far behind its newest data is, when it has a notion of lag.
    pub lag: Option<Duration>,
    /// Why it is not healthy, or what it is doing; never a secret or a followed wallet.
    pub note: Option<String>,
    /// Its numbers for the health page.
    pub measurements: Vec<Measurement>,
}

impl From<Condition> for Reading {
    fn from(condition: Condition) -> Self {
        Self {
            condition,
            lag: None,
            note: None,
            measurements: Vec::new(),
        }
    }
}

impl Reading {
    /// `condition` because of `note`, with nothing measured.
    fn because(condition: Condition, note: &str) -> Self {
        Self {
            note: Some(note.to_owned()),
            ..Self::from(condition)
        }
    }

    fn noted(mut self, condition: Condition, note: String) -> Self {
        self.condition = condition;
        self.note = Some(note);
        self
    }
}

fn measure(name: &'static str, value: u64) -> Measurement {
    Measurement { name, value }
}

fn flag(set: bool) -> u64 {
    u64::from(set)
}

fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// The parts the rules' interest needs (A §3.12). Every chain part needs heads; the reconciler and
/// the failover serve S1 and the followed wallets.
#[must_use]
pub fn needed(interest: &SourceInterest) -> BTreeSet<SourcePart> {
    let mut parts = BTreeSet::new();
    for need in &interest.parts {
        let more: &[SourcePart] = match need {
            Needed::TakerTrades => &[
                SourcePart::ChainHeads,
                SourcePart::ChainTrades,
                SourcePart::Reconciler,
                SourcePart::Failover,
            ],
            Needed::WalletActivity => &[
                SourcePart::ChainHeads,
                SourcePart::ChainWalletFills,
                SourcePart::ChainWalletTransfers,
                SourcePart::Positions,
                SourcePart::Reconciler,
                SourcePart::Failover,
            ],
            Needed::Resolutions => &[
                SourcePart::ChainHeads,
                SourcePart::ChainResolutions,
                SourcePart::Resolutions,
            ],
            Needed::BookShards => &[SourcePart::ClobBooks],
            Needed::Lifecycle => &[SourcePart::ClobLifecycle],
            Needed::Catalogue => &[SourcePart::GammaCatalogue],
        };
        parts.extend(more.iter().copied());
    }
    parts
}

/// The chain feed: whether heads arrive, on receipt time (A §3.9).
fn feed(health: &ChainHealth, now: UtcMillis) -> Reading {
    let lag = health
        .head_received_at
        .map(|at| now.saturating_duration_since(at));
    let all_down = !health.providers.is_empty()
        && health
            .providers
            .iter()
            .all(|provider| provider.state == ProviderState::Down);
    let reading = Reading {
        lag,
        ..Reading::from(Condition::Healthy)
    };
    match lag {
        Some(lag) if lag <= HEADS_STALE_AFTER => reading,
        _ if all_down => reading.noted(
            Condition::Down,
            "every chain provider is failing to connect".to_owned(),
        ),
        None => reading.noted(Condition::Starting, "no head yet".to_owned()),
        Some(lag) => reading.noted(
            Condition::Stale,
            format!("no new head for {} s", lag.as_secs()),
        ),
    }
}

/// The chain parts' readings, check after check. It remembers since when a rule has wanted S1
/// while heads arrive. The chain task subscribes S1 once a probe has read the head and its
/// coverage is stored. Until U31 exports when S1 subscribed, an S1 that has delivered nothing is
/// silent from the first check at which a rule wanted it while heads arrived (A §3.9), so a
/// coverage write that keeps failing for 30 s shows as S1 silence.
#[derive(Clone, Debug, Default)]
pub struct ChainWatch {
    /// The first check of an unbroken run at which S1 was wanted and heads arrived.
    listening_since: Option<UtcMillis>,
    /// What a failover poller would read for, stepped as one steps it: the failover line's source
    /// while no poller runs on this chain.
    failover: Option<failover::Scope>,
}

impl ChainWatch {
    /// The chain parts' readings at `now`, from the chain task's health and counters: heads, the
    /// four log subscriptions, positions, and the failover, standing by or reading. `trades_wanted`
    /// says whether the chain trades part is needed and not switched off.
    pub fn read(
        &mut self,
        health: &ChainHealth,
        stats: &ChainStats,
        trades_wanted: bool,
        now: UtcMillis,
    ) -> BTreeMap<SourcePart, Reading> {
        self.read_with(health, stats, trades_wanted, PollerScope::Absent, now)
    }

    /// [`Self::read`], with the failover line taken from what the poller on this chain reads for
    /// (`poller`, from [`failover::scope_of`]). With none running, it is what one would read
    /// for: a chain-down episode while every provider is stale, S1 alone as one would step it.
    pub(crate) fn read_with(
        &mut self,
        health: &ChainHealth,
        stats: &ChainStats,
        trades_wanted: bool,
        poller: PollerScope,
        now: UtcMillis,
    ) -> BTreeMap<SourcePart, Reading> {
        let feed = feed(health, now);
        let since = self.listening_since.unwrap_or(now);
        self.listening_since =
            (trades_wanted && feed.condition == Condition::Healthy).then_some(since);
        let down = chain_down(health, now);
        self.failover = failover::next_scope(self.failover, health, down, trades_wanted);
        let failover = match poller {
            PollerScope::Reading(scope) => Some(scope),
            PollerScope::Idle => None,
            PollerScope::Absent if down => Some(FailoverScope::ChainDown),
            PollerScope::Absent => self
                .failover
                .filter(|scope| *scope == FailoverScope::Trades),
        };
        chain_readings(health, stats, feed, self.listening_since, failover, now)
    }
}

/// The chain parts' readings at `now` from `feed`; S1 has been listened to while heads arrive
/// since `listening_since`, and the failover poller reads for `failover`.
fn chain_readings(
    health: &ChainHealth,
    stats: &ChainStats,
    feed: Reading,
    listening_since: Option<UtcMillis>,
    failover: Option<FailoverScope>,
    now: UtcMillis,
) -> BTreeMap<SourcePart, Reading> {
    let flowing = feed.condition == Condition::Healthy;
    let mut readings = BTreeMap::new();

    let mut heads = feed.clone();
    if let Some(lag) = stats.finality_lag_blocks {
        heads.measurements.push(measure(FINALITY_LAG_BLOCKS, lag));
    }
    heads.measurements.extend([
        measure(SWEEP_FOUND_UNSEEN_TOTAL, health.sweep_found_unseen_total),
        measure(ENGINE_BACKPRESSURE, flag(health.engine_backpressure)),
    ]);
    if let Some(days) = health
        .providers
        .iter()
        .filter_map(|provider| provider.cu_days_left)
        .min()
    {
        heads
            .measurements
            .push(measure(CU_DAYS_LEFT, u64::from(days)));
    }
    let lag_blocks = stats.finality_lag_blocks.unwrap_or_default();
    let standby = health
        .providers
        .iter()
        .find(|provider| provider.carrying && provider.role == ProviderRole::Standby);
    if flowing {
        heads = match (stats.finality, standby) {
            (FinalityState::OtherProvider, _) => heads.noted(
                Condition::Stale,
                format!(
                    "finality is {lag_blocks} blocks behind: sweeps moved to the other provider"
                ),
            ),
            (FinalityState::Degraded, _) => heads.noted(
                Condition::Degraded,
                format!("finality is {lag_blocks} blocks behind"),
            ),
            (FinalityState::Healthy, Some(standby)) => heads.noted(
                Condition::Degraded,
                format!("the standby {} carries the subscriptions", standby.name),
            ),
            (FinalityState::Healthy, None) => heads,
        };
    }
    readings.insert(SourcePart::ChainHeads, heads);

    let mut trades = feed.clone();
    let moved_off = health
        .providers
        .iter()
        .find(|provider| provider.trades_moved_off);
    trades
        .measurements
        .push(measure(TRADES_MOVED_OFF, flag(moved_off.is_some())));
    // From S1's last log, or from the first check that wanted S1 while heads arrived if that is
    // later; the subscription itself starts once its coverage is stored, which U31 does not
    // export yet.
    let heard = match (health.last_trade_log_at, listening_since) {
        (Some(log), Some(since)) => Some(log.max(since)),
        (log, since) => log.or(since),
    };
    let silent = heard.map(|at| now.saturating_duration_since(at));
    if let Some(silent) = silent {
        trades
            .measurements
            .push(measure(TRADES_SILENT_SECONDS, silent.as_secs()));
    }
    if flowing {
        if let Some(provider) = moved_off {
            let days = provider.cu_days_left.map_or_else(
                || "an unknown number of".to_owned(),
                |days| days.to_string(),
            );
            trades = trades.noted(
                Condition::Degraded,
                format!(
                    "the CU governor moved S1 off {}: its quota lasts {days} days, so trades come at the Data API cadence",
                    provider.name
                ),
            );
        } else if let Some(silent) = silent.filter(|silent| *silent > TRADES_SILENT_AFTER) {
            trades = trades.noted(
                Condition::Degraded,
                format!(
                    "no trade log for {} s while heads arrive: sweeps deliver trades late",
                    silent.as_secs()
                ),
            );
        }
    }
    readings.insert(SourcePart::ChainTrades, trades);

    let mut wallets = feed.clone();
    if let Some(open) = health.oldest_open_group {
        wallets
            .measurements
            .push(measure(OLDEST_OPEN_GROUP_SECONDS, open.as_secs()));
        if flowing && open > GROUP_OPEN_AFTER {
            wallets = wallets.noted(
                Condition::Degraded,
                format!(
                    "a block's wallet logs have been open for {} s",
                    open.as_secs()
                ),
            );
        }
    }
    readings.insert(SourcePart::ChainWalletFills, wallets.clone());
    readings.insert(SourcePart::ChainWalletTransfers, wallets);
    readings.insert(SourcePart::ChainResolutions, feed);

    let down = chain_down(health, now);
    let mut positions = Reading::from(Condition::Healthy);
    positions
        .measurements
        .push(measure(STALLED_WALLETS, count(stats.stalled_wallets)));
    if down {
        positions = positions.noted(
            Condition::Degraded,
            "positions show Unknown(chain_down) while every chain provider is stale".to_owned(),
        );
    } else if stats.stalled_wallets > 0 {
        positions = positions.noted(
            Condition::Degraded,
            format!(
                "{} wallets are Unknown(finality_stalled) until re-baselined",
                stats.stalled_wallets
            ),
        );
    }
    readings.insert(SourcePart::Positions, positions);

    let failover = match failover {
        Some(FailoverScope::ChainDown) => Reading::because(
            Condition::Degraded,
            "every chain provider is stale: the Data API failover carries trades, provisionally",
        ),
        Some(FailoverScope::Trades) => Reading::because(
            Condition::Degraded,
            "no fresh chain provider carries S1: the Data API failover reads trades every 3 s, \
             provisionally",
        ),
        None => Reading::because(
            Condition::Healthy,
            "standing by while a chain provider is fresh",
        ),
    };
    readings.insert(SourcePart::Failover, failover);
    readings
}

/// The reconciler's reading, from its counters (A §3.8, §3.9). It remembers the previous
/// counters to tell turns whose reads failed.
#[derive(Clone, Debug, Default)]
pub struct ReconcileWatch {
    last: Option<ReconcileStats>,
    failing: u32,
}

impl ReconcileWatch {
    /// The reconciler's reading at `now` from `stats`.
    pub fn read(&mut self, stats: &ReconcileStats, now: UtcMillis) -> Reading {
        if let Some(last) = self.last.filter(|last| last.checked_at != stats.checked_at) {
            if stats.failed_reads > last.failed_reads {
                self.failing = self.failing.saturating_add(1);
            } else if stats.reads > last.reads {
                self.failing = 0;
            }
        }
        self.last = Some(*stats);
        let Some(checked_at) = stats.checked_at else {
            return Reading::from(Condition::Starting);
        };
        let lag = now.saturating_duration_since(checked_at);
        let reading = Reading {
            lag: Some(lag),
            measurements: vec![
                measure(RECONCILE_FAILED_READS_TOTAL, stats.failed_reads),
                measure(RECONCILE_API_ONLY_TOTAL, stats.api_only),
                measure(RECONCILE_CHAIN_ONLY_TOTAL, stats.chain_only),
                measure(RECONCILE_MISMATCH_TOTAL, stats.mismatched),
            ],
            ..Reading::from(Condition::Healthy)
        };
        if lag > RECONCILE_LATE_AFTER {
            reading.noted(
                Condition::Degraded,
                format!("no reconcile turn for {} s", lag.as_secs()),
            )
        } else if self.failing >= RECONCILE_FAILURES {
            reading.noted(
                Condition::Degraded,
                format!(
                    "the Data API reads of the last {} turns failed",
                    self.failing
                ),
            )
        } else {
            reading
        }
    }
}

/// What a part raised and has not recovered from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Incident {
    Degraded,
    Stale,
}

impl Incident {
    /// The incident as `recovered_from` names it.
    const fn name(self) -> &'static str {
        match self {
            Self::Degraded => "degraded",
            Self::Stale => "stale",
        }
    }
}

/// What a state does to a part's incident.
#[derive(Clone, Copy, Debug)]
enum Effect {
    /// Degraded, stale or down: opens this incident, or moves the open one to it.
    Open(Incident),
    /// Healthy: recovers from the open incident.
    Recover,
    /// Starting: not ready and not failing yet, so the open incident stays open.
    Keep,
    /// Off or idle: no longer served, so the open incident closes without a recovery.
    Close,
}

const fn effect(state: PartState) -> Effect {
    match state {
        PartState::Degraded => Effect::Open(Incident::Degraded),
        PartState::Stale | PartState::Down => Effect::Open(Incident::Stale),
        PartState::Healthy => Effect::Recover,
        PartState::Starting => Effect::Keep,
        PartState::Off | PartState::Idle => Effect::Close,
    }
}

/// The parts that moved to one class at one check, with their notes.
#[derive(Default)]
struct Moved(Vec<(SourcePart, Option<String>)>);

impl Moved {
    fn event(&self, kind: SystemKind, severity: Severity, status: &str) -> Option<SystemEvent> {
        if self.0.is_empty() {
            return None;
        }
        let names: Vec<&str> = self.0.iter().map(|(part, _)| part.as_str()).collect();
        let notes: Map<String, Value> = self
            .0
            .iter()
            .filter_map(|(part, note)| Some((part.as_str().to_owned(), Value::from(note.clone()?))))
            .collect();
        let mut details = Map::new();
        details.insert("status".to_owned(), Value::from(status));
        details.insert("source_parts".to_owned(), Value::from(names.clone()));
        if !notes.is_empty() {
            details.insert("notes".to_owned(), Value::Object(notes));
        }
        Some(SystemEvent {
            kind,
            severity,
            title: format!("Polymarket sources {status}: {}", names.join(", ")),
            details,
        })
    }
}

/// A head as the skew check last saw it.
#[derive(Clone, Copy, Debug)]
struct SeenHead {
    block: ChainBlock,
    received: UtcMillis,
}

/// The clock skew check (A §3.9).
#[derive(Clone, Debug, Default)]
struct Skew {
    last: Option<SeenHead>,
    skewed: bool,
    /// The first of the fresh heads in a row that disagree with `skewed`.
    run: Option<SeenHead>,
}

impl Skew {
    /// Measures `head`, received at `received` and read at `now`, when it is fresh; returns the
    /// event of a transition.
    fn observe(
        &mut self,
        now: UtcMillis,
        head: ChainBlock,
        received: UtcMillis,
    ) -> Option<SystemEvent> {
        if self
            .last
            .is_some_and(|last| head.number <= last.block.number)
        {
            return None;
        }
        let seen = SeenHead {
            block: head,
            received,
        };
        let previous = self.last.replace(seen)?;
        let fresh = now.saturating_duration_since(received) <= READ_WITHIN
            && received >= previous.received
            && received.saturating_duration_since(previous.received) <= HEADS_EVERY;
        if !fresh {
            // A gap or a late read ends the run: heads on either side of it say nothing together.
            self.run = None;
            return None;
        }
        let skew_ms = received.as_millis().saturating_sub(head.time.as_millis());
        let skewed = u128::from(skew_ms.unsigned_abs()) > SKEW_LIMIT.as_millis();
        if skewed == self.skewed {
            self.run = None;
            return None;
        }
        let start = *self.run.get_or_insert(seen);
        let receipts = received.saturating_duration_since(start.received);
        let headers = head.time.saturating_duration_since(start.block.time);
        if headers > receipts.saturating_add(HEADER_SLACK) {
            // Catching up a backlog: its lag is shrinking, so it says nothing about the clock.
            self.run = Some(seen);
            return None;
        }
        if receipts < SKEW_CONFIRM {
            return None;
        }
        self.run = None;
        self.skewed = skewed;
        let mut details = Map::new();
        details.insert("skew_ms".to_owned(), Value::from(skew_ms));
        details.insert("block".to_owned(), Value::from(head.number.get()));
        let (severity, status, title) = if skewed {
            let seconds = skew_ms.unsigned_abs() / 1000;
            (
                Severity::Warn,
                "skewed",
                format!("The host clock is {seconds} s off the chain head"),
            )
        } else {
            (
                Severity::Info,
                "recovered",
                "The host clock is back within 5 s of the chain head".to_owned(),
            )
        };
        details.insert("status".to_owned(), Value::from(status));
        Some(SystemEvent {
            kind: SystemKind::ClockSkew,
            severity,
            title,
            details,
        })
    }
}

/// The health of every source part, with the events of its transitions.
#[derive(Clone, Debug)]
pub struct Monitor {
    /// What was observed of every part: the board.
    parts: Vec<PartHealth>,
    /// The open incident announced for every part that has one.
    incidents: BTreeMap<SourcePart, Incident>,
    /// The clock skew as announced.
    skew: Skew,
}

impl Monitor {
    /// Every part idle since `now`.
    #[must_use]
    pub fn new(now: UtcMillis) -> Self {
        Self {
            parts: SourcePart::ALL
                .iter()
                .map(|part| PartHealth {
                    part: *part,
                    state: PartState::Idle,
                    since: now,
                    lag: None,
                    last_error: None,
                    measurements: Vec::new(),
                })
                .collect(),
            incidents: BTreeMap::new(),
            skew: Skew::default(),
        }
    }

    /// Takes every part's state at `now`: `Off` when in `off`, `Idle` unless in `needed`, else
    /// its reading in `readings`, or `Starting` when nothing reports on it. Returns the events
    /// of the transitions, at most one per kind and status, and records them as announced.
    pub fn check(
        &mut self,
        now: UtcMillis,
        needed: &BTreeSet<SourcePart>,
        off: &BTreeSet<SourcePart>,
        readings: &BTreeMap<SourcePart, Reading>,
    ) -> Vec<SystemEvent> {
        self.update(now, needed, off, readings);
        self.announce()
    }

    /// Takes every part's state at `now`, as `check` does, and announces nothing.
    fn update(
        &mut self,
        now: UtcMillis,
        needed: &BTreeSet<SourcePart>,
        off: &BTreeSet<SourcePart>,
        readings: &BTreeMap<SourcePart, Reading>,
    ) {
        for health in &mut self.parts {
            let (state, reading) = if off.contains(&health.part) {
                (PartState::Off, None)
            } else if !needed.contains(&health.part) {
                (PartState::Idle, None)
            } else {
                let reading = readings.get(&health.part).cloned().unwrap_or_else(|| {
                    Reading::because(Condition::Starting, "no health reported yet")
                });
                (reading.condition.state(), Some(reading))
            };
            if state != health.state {
                health.since = now;
            }
            health.state = state;
            // An off or idle part shows nothing beyond its state.
            health.lag = reading.as_ref().and_then(|reading| reading.lag);
            health.last_error = reading.as_ref().and_then(|reading| reading.note.clone());
            health.measurements = reading
                .map(|reading| reading.measurements)
                .unwrap_or_default();
        }
    }

    /// The events that bring what was announced in line with every part's state, at most one per
    /// kind and status; records them as announced.
    fn announce(&mut self) -> Vec<SystemEvent> {
        let mut stale = Moved::default();
        let mut degraded = Moved::default();
        let mut recovered = Moved::default();
        let mut recovered_from = Map::new();
        for health in &self.parts {
            let entry = (health.part, health.last_error.clone());
            match effect(health.state) {
                Effect::Open(incident) => {
                    if self.incidents.insert(health.part, incident) != Some(incident) {
                        match incident {
                            Incident::Stale => stale.0.push(entry),
                            Incident::Degraded => degraded.0.push(entry),
                        }
                    }
                }
                Effect::Recover => {
                    if let Some(from) = self.incidents.remove(&health.part) {
                        recovered_from
                            .insert(health.part.as_str().to_owned(), Value::from(from.name()));
                        recovered.0.push(entry);
                    }
                }
                Effect::Keep => {}
                Effect::Close => {
                    self.incidents.remove(&health.part);
                }
            }
        }
        let recovered = recovered
            .event(SystemKind::FeedRecovered, Severity::Info, "recovered")
            .map(|mut event| {
                event
                    .details
                    .insert("recovered_from".to_owned(), Value::Object(recovered_from));
                event
            });
        [
            stale.event(SystemKind::FeedStale, Severity::Warn, "stale"),
            degraded.event(SystemKind::FeedDegraded, Severity::Warn, "degraded"),
            recovered,
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Measures the clock skew on the chain's newest head when it is fresh (A §3.9); returns
    /// `system.clock_skew` or its recovery on a transition.
    pub fn head(&mut self, now: UtcMillis, chain: &ChainHealth) -> Option<SystemEvent> {
        let head = chain.head?;
        let received = chain.head_received_at?;
        self.skew.observe(now, head, received)
    }

    /// Every part's health, in [`SourcePart::ALL`] order.
    #[must_use]
    pub fn health(&self) -> SourceHealth {
        SourceHealth::Running(self.parts.clone())
    }
}

/// The health the monitor last published: the `health` web part.
#[derive(Clone, Debug)]
pub struct HealthBoard(watch::Receiver<SourceHealth>);

impl HealthView for HealthBoard {
    fn source_health(&self) -> SourceHealth {
        self.0.borrow().clone()
    }
}

/// The chain task's watches (`ChainTask::health` and `ChainTask::stats`).
#[derive(Clone, Debug)]
pub struct ChainWatches {
    /// Its health.
    pub health: watch::Receiver<ChainHealth>,
    /// Its counters.
    pub stats: watch::Receiver<ChainStats>,
}

/// What the health monitor reads, and where it raises its events.
pub struct HealthDeps<S> {
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The tenants to raise events for: every active one.
    pub store: Arc<S>,
    /// The facts lane.
    pub facts: Arc<dyn FactSink>,
    /// What the rules need (A §3.12).
    pub interest: watch::Receiver<Arc<SourceInterest>>,
    /// The parts `POLYZING_SOURCES` switched off.
    pub off: BTreeSet<SourcePart>,
    /// The chain task, when one runs.
    pub chain: Option<ChainWatches>,
    /// The reconciler's counters (`Reconciler::stats`), when one runs.
    pub reconciler: Option<watch::Receiver<ReconcileStats>>,
    /// Readings the wiring reports for parts with no watch of their own; a reading here for a
    /// part the chain or the reconciler reports is replaced by theirs.
    pub reports: watch::Receiver<BTreeMap<SourcePart, Reading>>,
}

/// The running health monitor.
#[derive(Debug)]
pub struct HealthTask {
    /// Its board, the `health` web part.
    pub board: HealthBoard,
    /// The task. It ends on stop, or once a send finds the engine stopped. An engine that stops
    /// while nothing waits to be sent is seen through the stop signal, which the app's supervisor
    /// triggers for every component once any task ends.
    pub task: JoinHandle<()>,
}

/// Starts the health monitor: it checks every [`CHECK_EVERY`] and raises its events as every
/// active tenant's system events. It ends on stop, or once a send finds the engine stopped (see
/// [`HealthTask::task`]).
pub fn spawn<S: TenantStore + 'static>(deps: HealthDeps<S>, stop: StopSignal) -> HealthTask {
    let monitor = Monitor::new(deps.clock.now());
    let (board, receiver) = watch::channel(monitor.health());
    HealthTask {
        board: HealthBoard(receiver),
        task: tokio::spawn(run(deps, monitor, board, stop)),
    }
}

/// Checks and publishes, and delivers the events it raises, side by side: a full facts lane
/// slows delivery and never a check. Ends on stop, or once a send finds the engine stopped:
/// delivery ends then, and the checks after it.
async fn run<S: TenantStore>(
    deps: HealthDeps<S>,
    monitor: Monitor,
    board: watch::Sender<SourceHealth>,
    stop: StopSignal,
) {
    let (queue, raised) = mpsc::channel(MAX_QUEUED);
    tokio::join!(
        observe(&deps, monitor, &board, &stop, queue),
        deliver(&deps, &stop, raised),
    );
}

/// An event the monitor raised, and when.
struct Raised {
    at: UtcMillis,
    event: SystemEvent,
}

/// Checks every [`CHECK_EVERY`] and publishes the board; announces the transitions, without
/// waiting, at each check with room in the queue for all it can raise. Ends on stop or once
/// delivery has ended.
async fn observe<S: TenantStore>(
    deps: &HealthDeps<S>,
    mut monitor: Monitor,
    board: &watch::Sender<SourceHealth>,
    stop: &StopSignal,
    queue: mpsc::Sender<Raised>,
) {
    let mut interval = deps.clock.interval(CHECK_EVERY);
    let mut chain_watch = ChainWatch::default();
    let mut reconcile = ReconcileWatch::default();
    let mut deferring = false;
    loop {
        let now = tokio::select! {
            () = stop.stopped() => return,
            // Delivery ended: the engine stopped.
            () = queue.closed() => return,
            now = interval.tick() => now,
        };
        let needed = needed(&deps.interest.borrow());
        let mut readings = deps.reports.borrow().clone();
        let mut chain_health = None;
        if let Some(chain) = &deps.chain {
            let health = chain.health.borrow().clone();
            let stats = chain.stats.borrow().clone();
            let trades_wanted = needed.contains(&SourcePart::ChainTrades)
                && !deps.off.contains(&SourcePart::ChainTrades);
            let poller = failover::scope_of(&chain.health);
            readings.extend(chain_watch.read_with(&health, &stats, trades_wanted, poller, now));
            chain_health = Some(health);
        }
        if let Some(stats) = &deps.reconciler {
            let stats = *stats.borrow();
            readings.insert(SourcePart::Reconciler, reconcile.read(&stats, now));
        }
        monitor.update(now, &needed, &deps.off, &readings);
        board.send_replace(monitor.health());
        // Only a check with room for all it can raise announces, so a transition is either queued
        // or still unannounced for the first check with room.
        let permits = match queue.try_reserve_many(MOST_EVENTS_PER_CHECK) {
            Ok(permits) => permits,
            Err(TrySendError::Full(())) => {
                if !deferring {
                    warn!(
                        "health: the facts lane is behind; transitions are announced once its queue has room"
                    );
                    deferring = true;
                }
                continue;
            }
            Err(TrySendError::Closed(())) => return,
        };
        deferring = false;
        let skew = chain_health
            .as_ref()
            .and_then(|health| monitor.head(now, health));
        // At most MOST_EVENTS_PER_CHECK: three from the parts and one from the head.
        for (permit, event) in permits.zip(monitor.announce().into_iter().chain(skew)) {
            permit.send(Raised { at: now, event });
        }
    }
}

/// Sends each queued event to every active tenant, in order, waiting while the facts lane is
/// full and retrying every [`CHECK_EVERY`] while the tenants cannot be read. Ends on stop, once a
/// send finds the engine stopped, or once the queue closes. `FactSink` tells of a stopped engine
/// only when a send fails, so one that stops while nothing waits to be sent is seen through the
/// stop signal.
async fn deliver<S: TenantStore>(
    deps: &HealthDeps<S>,
    stop: &StopSignal,
    mut raised: mpsc::Receiver<Raised>,
) {
    loop {
        let next = tokio::select! {
            () = stop.stopped() => return,
            next = raised.recv() => next,
        };
        let Some(next) = next else { return };
        loop {
            let sent = tokio::select! {
                () = stop.stopped() => return,
                sent = raise(deps, &next) => sent,
            };
            match sent {
                Ok(()) => break,
                Err(Unraised::Stopped) => return,
                Err(Unraised::Store(error)) => {
                    warn!(%error, "health: the tenants could not be read; raising later");
                    tokio::select! {
                        () = stop.stopped() => return,
                        () = deps.clock.sleep(CHECK_EVERY) => {}
                    }
                }
            }
        }
    }
}

enum Unraised {
    Stopped,
    Store(StoreError),
}

/// Sends `raised` to every active tenant.
async fn raise<S: TenantStore>(deps: &HealthDeps<S>, raised: &Raised) -> Result<(), Unraised> {
    let tenants = deps.store.tenants().await.map_err(Unraised::Store)?;
    let active = tenants
        .iter()
        .filter(|tenant| tenant.status == TenantStatus::Active);
    for tenant in active {
        let envelope = system_envelope(tenant.id, raised.at, raised.event.clone());
        deps.facts
            .send(FactsItem::Fact(Box::new(envelope)))
            .await
            .map_err(|EngineStopped| Unraised::Stopped)?;
    }
    Ok(())
}

/// `event` as `tenant`'s system event at `now`.
#[must_use]
pub fn system_envelope(tenant: TenantId, now: UtcMillis, event: SystemEvent) -> Envelope {
    let id = EventId::new(now);
    Envelope {
        schema: SchemaVersion::V1,
        id,
        fact_key: FactKey::event(id),
        revision: 0,
        scope: Scope::Tenant(tenant),
        source: SourceRef::System,
        occurred_at: now,
        observed_at: now,
        finality: Finality::NotApplicable,
        delayed: false,
        kind: EventKind::System(event),
    }
}

impl MarketSearch for Catalogue {
    fn search<'a>(
        &'a self,
        query: &'a MarketQuery,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, Result<Vec<MarketHit>, MarketSearchError>> {
        Box::pin(Self::search(self, query, limit))
    }

    fn by_slug<'a>(
        &'a self,
        slug: &'a MarketSlug,
    ) -> BoxFuture<'a, Result<Option<MarketHit>, MarketSearchError>> {
        Box::pin(Self::by_slug(self, slug))
    }
}

/// The wallet page's view (A §5, §9): a wallet as the position tracker's board shows it, for a
/// tenant one of whose lists holds it. A wallet the tracker does not cover yet, because no rule
/// needs it or its coverage starts later, is `Queued` with nothing tracked.
#[derive(Clone, Debug)]
pub struct TrackedWallets<S> {
    board: WalletBoard,
    store: Arc<S>,
}

impl<S> TrackedWallets<S> {
    /// The view of `board` for the tenants whose lists `store` keeps.
    #[must_use]
    pub const fn new(board: WalletBoard, store: Arc<S>) -> Self {
        Self { board, store }
    }
}

impl<S: ListStore + 'static> WalletStatusView for TrackedWallets<S> {
    fn wallet_status(
        &self,
        tenant: TenantId,
        wallet: Wallet,
    ) -> BoxFuture<'_, Result<WalletStatus, WalletStatusError>> {
        Box::pin(async move {
            let lists = self.store.lists(tenant).await.map_err(|error| {
                warn!(%error, "the wallet page could not read the tenant's lists");
                WalletStatusError::Unavailable
            })?;
            let followed = ListItem::Wallet(wallet);
            let follows = lists
                .iter()
                .flat_map(|list| &list.members)
                .any(|member| member.item == followed);
            if !follows {
                return Err(WalletStatusError::NotFollowed);
            }
            // Only the pointer is cloned under the borrow; the positions are copied after it.
            let tracked = self.board.borrow().get(&wallet).cloned();
            Ok(tracked.map_or_else(
                || WalletStatus {
                    wallet,
                    seeding: Seeding::Queued,
                    covered_from: None,
                    positions: Vec::new(),
                    last_audit: None,
                    last_audit_outcome: None,
                },
                |status| WalletStatus::clone(&status),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{ProviderHealth, ProviderName};

    const START: UtcMillis = UtcMillis::from_millis(1_796_181_500_000);

    fn provider(name: &str, role: ProviderRole, state: ProviderState) -> ProviderHealth {
        ProviderHealth {
            name: ProviderName::new(name).unwrap(),
            role,
            carrying: role == ProviderRole::Hot,
            state,
            last_head_at: None,
            cu_days_left: None,
            trades_moved_off: false,
        }
    }

    /// Both providers in `state`, the newest head received `head_age` before START.
    fn chain(state: ProviderState, head_age: Duration) -> ChainHealth {
        ChainHealth {
            head_received_at: Some(START.saturating_sub(head_age)),
            providers: vec![
                provider("hot", ProviderRole::Hot, state),
                provider("standby", ProviderRole::Standby, state),
            ],
            ..ChainHealth::default()
        }
    }

    /// The failover line at `seconds` after START while the poller reads for `poller`.
    fn line(
        watch: &mut ChainWatch,
        health: &ChainHealth,
        poller: PollerScope,
        seconds: u64,
    ) -> Reading {
        let now = START.saturating_add(Duration::from_secs(seconds));
        watch
            .read_with(health, &ChainStats::default(), true, poller, now)
            .remove(&SourcePart::Failover)
            .unwrap()
    }

    fn says(reading: &Reading, words: &str) -> bool {
        reading
            .note
            .as_deref()
            .is_some_and(|note| note.contains(words))
    }

    #[test]
    fn a_recovery_health_sees_before_the_pollers_turn_shows_the_poller_still_reading() {
        let mut watch = ChainWatch::default();
        let recovered = chain(ProviderState::Fresh, Duration::ZERO);
        for second in 0..3 {
            let reading = line(
                &mut watch,
                &recovered,
                PollerScope::Reading(FailoverScope::ChainDown),
                second,
            );
            assert_eq!(reading.condition, Condition::Degraded, "at {second} s");
            assert!(
                says(&reading, "every chain provider is stale"),
                "{reading:?}"
            );
        }
        let reading = line(&mut watch, &recovered, PollerScope::Idle, 3);
        assert_eq!(reading.condition, Condition::Healthy);
        assert!(says(&reading, "standing by"), "{reading:?}");
    }

    #[test]
    fn a_provider_connecting_for_long_shows_the_chain_down_reads_the_poller_makes() {
        let mut watch = ChainWatch::default();
        let connecting = chain(ProviderState::Connecting, Duration::from_secs(60));
        for second in 0..10 {
            let reading = line(
                &mut watch,
                &connecting,
                PollerScope::Reading(FailoverScope::ChainDown),
                second,
            );
            assert_eq!(reading.condition, Condition::Degraded, "at {second} s");
        }
    }

    #[test]
    fn the_line_follows_the_pollers_s1_reads_not_the_health_it_has_not_turned_on() {
        let mut watch = ChainWatch::default();
        // The hot provider carries S1 again; the poller's last turn still read S1.
        let carried = chain(ProviderState::Fresh, Duration::ZERO);
        let reading = line(
            &mut watch,
            &carried,
            PollerScope::Reading(FailoverScope::Trades),
            0,
        );
        assert!(says(&reading, "reads trades every 3 s"), "{reading:?}");
        // S1 moved off, the poller not yet turned on it.
        let mut moved = chain(ProviderState::Fresh, Duration::ZERO);
        moved.providers[0].state = ProviderState::Stale;
        moved.providers[0].carrying = false;
        moved.providers[1].carrying = true;
        moved.providers[1].trades_moved_off = true;
        let reading = line(&mut watch, &moved, PollerScope::Idle, 1);
        assert!(says(&reading, "standing by"), "{reading:?}");
    }
}
