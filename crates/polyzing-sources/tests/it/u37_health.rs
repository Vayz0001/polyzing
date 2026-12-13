//! U37 (milestone 2): source health transitions under ManualClock, one system event per transition,
//! no clock skew from a stalled provider; and the wallet page's view of the position tracker.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::envelope::SourceRef;
use polyzing_core::event::kinds::{EventKind, MarketLink, SystemEvent, SystemKind};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ProtocolVersion, TenantId, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Shares, Usdc};
use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember};
use polyzing_core::rules::interest::{SourceInterest, SourcePart as Needed};
use polyzing_core::seams::{
    AuditOutcome, ChainBlock, EngineStopped, FactSink, FactsItem, FinalizedPosition, MarketQuery,
    MarketSearch, MarketSearchError, MarketSlug, PartHealth, PartState, PositionState, Seeding,
    SourceHealth, SourcePart, UnknownReason, WalletStatus, WalletStatusError, WalletStatusView,
    stop_signal,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::{ChainEvent, DecodedLog, Transfer, TransferItem};
use polyzing_sources::chain::finality::FinalityState;
use polyzing_sources::chain::pipeline::{ChainStats, LedgerLogs, WalletLedger};
use polyzing_sources::chain::provider::ProviderRole;
use polyzing_sources::chain::sequencer::{LogKey, Release, SequencedLog, Stream, Subscription};
use polyzing_sources::chain::{ChainHealth, ProviderHealth, ProviderName, ProviderState};
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::data_api::reconcile::ReconcileStats;
use polyzing_sources::data_api::tokens::TokenResolver;
use polyzing_sources::gamma::catalogue::Catalogue;
use polyzing_sources::gamma::client::GammaClient;
use polyzing_sources::health::{
    self, CU_DAYS_LEFT, ChainWatch, ChainWatches, Condition, ENGINE_BACKPRESSURE,
    FINALITY_LAG_BLOCKS, HealthDeps, Monitor, Reading, ReconcileWatch, STALLED_WALLETS,
    SWEEP_FOUND_UNSEEN_TOTAL, TRADES_MOVED_OFF, TRADES_SILENT_SECONDS, TrackedWallets, needed,
};
use polyzing_sources::positions::audit::AUDIT_EVERY;
use polyzing_sources::positions::tracker::{PositionTracker, RETRY_AFTER, WalletBoard};
use polyzing_store::error::StoreResult;
use polyzing_store::positions::PositionStore;
use polyzing_store::rules::ListStore;
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply};
use polyzing_testkit::tempdir::TempDir;
use serde_json::Value;
use tokio::sync::watch;
use tokio::time::timeout;
use url::Url;

use crate::common::Lane;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
const SECOND: Duration = Duration::from_secs(1);
const PATIENCE: Duration = Duration::from_secs(10);

fn at(seconds: u64) -> UtcMillis {
    START.saturating_add(Duration::from_secs(seconds))
}

fn at_ms(millis: u64) -> UtcMillis {
    START.saturating_add(Duration::from_millis(millis))
}

fn interest(parts: &[Needed]) -> SourceInterest {
    SourceInterest {
        parts: parts.iter().copied().collect(),
        ..SourceInterest::default()
    }
}

fn provider(name: &str, role: ProviderRole) -> TestResult<ProviderHealth> {
    Ok(ProviderHealth {
        name: ProviderName::new(name)?,
        role,
        carrying: role == ProviderRole::Hot,
        state: ProviderState::Fresh,
        last_head_at: None,
        cu_days_left: None,
        trades_moved_off: false,
    })
}

fn block(number: u64, time: UtcMillis) -> ChainBlock {
    let [low, ..] = number.to_le_bytes();
    ChainBlock {
        number: BlockNumber::new(number),
        hash: BlockHash::from_bytes([low; 32]),
        time,
    }
}

/// The chain task's health as a test drives it: a hot provider and a standby.
struct Chain {
    health: ChainHealth,
    stats: ChainStats,
}

impl Chain {
    fn new() -> TestResult<Self> {
        Ok(Self {
            health: ChainHealth {
                providers: vec![
                    provider("publicnode", ProviderRole::Hot)?,
                    provider("drpc", ProviderRole::Standby)?,
                ],
                ..ChainHealth::default()
            },
            stats: ChainStats {
                connected: true,
                finality_lag_blocks: Some(3),
                ..ChainStats::default()
            },
        })
    }

    /// Head `number` with header time `time`, received at `received`; S1 delivered with it.
    fn head(&mut self, number: u64, time: UtcMillis, received: UtcMillis) {
        self.health.head = Some(block(number, time));
        self.health.head_received_at = Some(received);
        self.health.last_trade_log_at = Some(received);
    }

    fn set_providers(&mut self, state: ProviderState) {
        for provider in &mut self.health.providers {
            provider.state = state;
        }
    }
}

/// A monitor checked against a chain as the health task would.
struct Probe {
    monitor: Monitor,
    watch: ChainWatch,
    needed: BTreeSet<SourcePart>,
    off: BTreeSet<SourcePart>,
}

impl Probe {
    fn new(parts: &[Needed]) -> Self {
        Self {
            monitor: Monitor::new(START),
            watch: ChainWatch::default(),
            needed: needed(&interest(parts)),
            off: BTreeSet::new(),
        }
    }

    fn check(&mut self, now: UtcMillis, chain: &Chain) -> Vec<SystemEvent> {
        let trades_wanted = self.needed.contains(&SourcePart::ChainTrades)
            && !self.off.contains(&SourcePart::ChainTrades);
        let readings = self
            .watch
            .read(&chain.health, &chain.stats, trades_wanted, now);
        let mut events = self.monitor.check(now, &self.needed, &self.off, &readings);
        events.extend(self.monitor.head(now, &chain.health));
        events
    }

    fn part(&self, part: SourcePart) -> Option<PartHealth> {
        parts(&self.monitor.health())
            .into_iter()
            .find(|health| health.part == part)
    }
}

fn parts(health: &SourceHealth) -> Vec<PartHealth> {
    match health {
        SourceHealth::Running(parts) => parts.clone(),
        SourceHealth::NotConfigured => Vec::new(),
    }
}

fn measured(health: &PartHealth, name: &str) -> Option<u64> {
    health
        .measurements
        .iter()
        .find(|measurement| measurement.name == name)
        .map(|measurement| measurement.value)
}

/// An event's kind, severity, `status` and `source_parts`.
fn summary(event: &SystemEvent) -> (SystemKind, Severity, String, Vec<String>) {
    // A value that is no string shows as its JSON, so a comparison with the expected text fails.
    let text = |value: &Value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let parts = event
        .details
        .get("source_parts")
        .and_then(Value::as_array)
        .map(|parts| parts.iter().map(text).collect())
        .unwrap_or_default();
    (
        event.kind,
        event.severity,
        text(&event.details["status"]),
        parts,
    )
}

fn names(parts: &[SourcePart]) -> Vec<String> {
    parts.iter().map(|part| part.as_str().to_owned()).collect()
}

/// Steady heads every 2 s with header times `skew_ms` behind receipt, checked every second from
/// second `from` to `to`; returns the next block number and every event.
fn steady(
    probe: &mut Probe,
    chain: &mut Chain,
    number: &mut u64,
    (from, to): (u64, u64),
    skew_ms: i64,
) -> Vec<SystemEvent> {
    let mut events = Vec::new();
    for second in from..to {
        let now = at(second);
        if second % 2 == 0 {
            *number += 1;
            let received = now.saturating_sub(Duration::from_millis(200));
            let time = UtcMillis::from_millis(received.as_millis() - skew_ms);
            chain.head(*number, time, received);
        }
        events.extend(probe.check(now, chain));
    }
    events
}

#[test]
fn nothing_needed_is_idle_a_switched_off_part_is_off_and_neither_raises_anything() {
    let mut probe = Probe::new(&[]);
    probe.off.insert(SourcePart::ClobBooks);
    let chain = Chain::new().unwrap();
    assert!(probe.check(at(1), &chain).is_empty());
    for health in parts(&probe.monitor.health()) {
        let expected = if health.part == SourcePart::ClobBooks {
            PartState::Off
        } else {
            PartState::Idle
        };
        assert_eq!(health.state, expected, "{}", health.part);
        assert!(health.measurements.is_empty());
    }
    assert!(probe.monitor.health().ready());
    // Off wins over need.
    probe.needed = needed(&interest(&[Needed::BookShards]));
    assert!(probe.check(at(2), &chain).is_empty());
    assert_eq!(
        probe.part(SourcePart::ClobBooks).unwrap().state,
        PartState::Off
    );
}

#[test]
fn needs_map_to_the_parts_that_serve_them() {
    assert!(needed(&SourceInterest::default()).is_empty());
    assert_eq!(
        needed(&interest(&[Needed::TakerTrades])),
        BTreeSet::from([
            SourcePart::ChainTrades,
            SourcePart::ChainHeads,
            SourcePart::Reconciler,
            SourcePart::Failover,
        ])
    );
    assert_eq!(
        needed(&interest(&[Needed::WalletActivity])),
        BTreeSet::from([
            SourcePart::ChainWalletFills,
            SourcePart::ChainWalletTransfers,
            SourcePart::ChainHeads,
            SourcePart::Positions,
            SourcePart::Reconciler,
            SourcePart::Failover,
        ])
    );
    assert_eq!(
        needed(&interest(&[Needed::Resolutions, Needed::Catalogue])),
        BTreeSet::from([
            SourcePart::ChainResolutions,
            SourcePart::ChainHeads,
            SourcePart::Resolutions,
            SourcePart::GammaCatalogue,
        ])
    );
    assert_eq!(
        needed(&interest(&[Needed::BookShards, Needed::Lifecycle])),
        BTreeSet::from([SourcePart::ClobBooks, SourcePart::ClobLifecycle])
    );
}

#[test]
fn a_needed_part_nothing_reports_on_is_starting_and_keeps_readyz_from_passing() {
    let mut probe = Probe::new(&[Needed::BookShards]);
    let events = probe.monitor.check(
        at(1),
        &probe.needed.clone(),
        &BTreeSet::new(),
        &BTreeMap::new(),
    );
    assert!(events.is_empty(), "starting is not a failure yet");
    let books = probe.part(SourcePart::ClobBooks).unwrap();
    assert_eq!(books.state, PartState::Starting);
    assert_eq!(books.since, at(1));
    assert!(books.last_error.is_some());
    assert!(!probe.monitor.health().ready());
}

#[test]
fn a_stall_raises_one_feed_stale_for_the_parts_it_stops_and_one_recovery() {
    let mut probe = Probe::new(&[Needed::TakerTrades, Needed::Resolutions]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    assert!(steady(&mut probe, &mut chain, &mut number, (0, 20), 800).is_empty());
    assert_eq!(
        probe.part(SourcePart::ChainHeads).unwrap().state,
        PartState::Healthy
    );
    // The last head arrived at 17.8 s; it is stale once more than 10 s old.
    let mut events = Vec::new();
    for second in 20..=27 {
        events.extend(probe.check(at(second), &chain));
    }
    assert!(events.is_empty(), "{events:?}");
    events.extend(probe.check(at(28), &chain));
    let stale = names(&[
        SourcePart::ChainTrades,
        SourcePart::ChainResolutions,
        SourcePart::ChainHeads,
    ]);
    assert_eq!(
        events.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedStale,
            Severity::Warn,
            "stale".to_owned(),
            stale.clone()
        )]
    );
    let heads = probe.part(SourcePart::ChainHeads).unwrap();
    assert_eq!((heads.state, heads.since), (PartState::Stale, at(28)));
    assert!(!heads.state.is_ready());
    // Staying stale raises nothing more, nor does the providers giving up.
    chain.set_providers(ProviderState::Down);
    let mut more = Vec::new();
    for second in 29..60 {
        more.extend(probe.check(at(second), &chain));
    }
    assert_eq!(
        probe.part(SourcePart::ChainHeads).unwrap().state,
        PartState::Down
    );
    assert_eq!(
        more.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedDegraded,
            Severity::Warn,
            "degraded".to_owned(),
            names(&[SourcePart::Failover])
        )],
        "only the failover taking over is new"
    );
    chain.set_providers(ProviderState::Fresh);
    let back = steady(&mut probe, &mut chain, &mut number, (60, 70), 800);
    // One system.feed_recovered for every part that came back, whichever class it left.
    assert_eq!(
        back.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedRecovered,
            Severity::Info,
            "recovered".to_owned(),
            names(&[
                SourcePart::ChainTrades,
                SourcePart::ChainResolutions,
                SourcePart::ChainHeads,
                SourcePart::Failover,
            ])
        )]
    );
    assert_eq!(
        back[0].details["recovered_from"],
        serde_json::json!({
            "chain_trades": "stale",
            "chain_resolutions": "stale",
            "chain_heads": "stale",
            "failover": "degraded",
        })
    );
    for part in [
        SourcePart::ChainHeads,
        SourcePart::ChainTrades,
        SourcePart::Failover,
    ] {
        assert_eq!(
            probe.part(part).unwrap().state,
            PartState::Healthy,
            "{part}"
        );
    }
}

#[test]
fn a_30_s_hot_provider_stall_then_its_backlog_raises_no_clock_skew() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    let mut events = steady(&mut probe, &mut chain, &mut number, (0, 20), 900);
    // The hot provider freezes for 30 s, then delivers its 15 old heads in a burst, which the
    // monitor happens to read one by one.
    for second in 20..50 {
        events.extend(probe.check(at(second), &chain));
    }
    for (offset, late) in (1..=15).zip((0..15).rev()) {
        number += 1;
        let received = at_ms(50_000 + offset * 20);
        let time = at(50).saturating_sub(Duration::from_secs(late * 2 + 1));
        chain.head(number, time, received);
        events.extend(probe.check(received, &chain));
    }
    events.extend(steady(&mut probe, &mut chain, &mut number, (51, 90), 900));
    assert!(
        events
            .iter()
            .all(|event| event.kind != SystemKind::ClockSkew),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| event.kind == SystemKind::FeedStale && event.severity == Severity::Warn),
        "the stall itself is reported"
    );
}

#[test]
fn a_backlog_caught_up_at_less_than_the_block_rate_raises_no_clock_skew() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    let mut events = steady(&mut probe, &mut chain, &mut number, (0, 20), 900);
    // After a 30 s stall, one old head a second until caught up: headers advance 2 s per 1 s of
    // receipts, so the skew shrinks from 30 s to 3 s over 27 s, longer than SKEW_CONFIRM.
    for step in 0..28 {
        number += 1;
        let received = at(50 + step);
        let time = at(20 + step * 2);
        chain.head(number, time, received);
        events.extend(probe.check(received, &chain));
    }
    events.extend(steady(&mut probe, &mut chain, &mut number, (78, 100), 900));
    assert!(
        events
            .iter()
            .all(|event| event.kind != SystemKind::ClockSkew),
        "{events:?}"
    );
}

#[test]
fn a_steady_skew_raises_clock_skew_once_after_20_s_of_fresh_heads_and_recovers_once() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    assert!(steady(&mut probe, &mut chain, &mut number, (0, 10), 900).is_empty());
    // Header times 8 s behind receipt: the host clock is ahead. The first such head arrives at
    // 9.8 s, so 18 s of them are not enough.
    let skewed = steady(&mut probe, &mut chain, &mut number, (10, 30), 8_000);
    assert!(skewed.is_empty(), "{skewed:?}");
    let skewed = steady(&mut probe, &mut chain, &mut number, (30, 50), 8_000);
    assert_eq!(skewed.len(), 1, "{skewed:?}");
    let event = &skewed[0];
    assert_eq!(
        (event.kind, event.severity),
        (SystemKind::ClockSkew, Severity::Warn)
    );
    assert_eq!(event.details["status"], "skewed");
    assert_eq!(event.details["skew_ms"], 8_000);
    // The clock is set right again.
    let back = steady(&mut probe, &mut chain, &mut number, (50, 90), 900);
    assert_eq!(back.len(), 1, "{back:?}");
    assert_eq!(
        (
            back[0].kind,
            back[0].severity,
            back[0].details["status"].clone()
        ),
        (
            SystemKind::ClockSkew,
            Severity::Info,
            Value::from("recovered")
        )
    );
}

#[test]
fn a_host_clock_behind_the_chain_is_skew_too_and_five_seconds_is_not() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    let at_limit = steady(&mut probe, &mut chain, &mut number, (0, 30), 5_000);
    assert!(at_limit.is_empty(), "5 s is within the limit: {at_limit:?}");
    let behind = steady(&mut probe, &mut chain, &mut number, (30, 60), -6_000);
    assert_eq!(
        behind
            .iter()
            .map(|event| (event.kind, event.severity))
            .collect::<Vec<_>>(),
        [(SystemKind::ClockSkew, Severity::Warn)]
    );
    assert_eq!(behind[0].details["skew_ms"], -6_000);
}

#[test]
fn a_head_read_late_or_after_a_gap_is_not_measured() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut events = Vec::new();
    // Heads every 2 s, 20 s skewed, but each read 3 s after its receipt.
    for step in 0..10 {
        let received = at(step * 2);
        chain.head(
            100 + step,
            received.saturating_sub(Duration::from_secs(20)),
            received,
        );
        events.extend(probe.check(received.saturating_add(Duration::from_secs(3)), &chain));
    }
    // Heads 6 s apart: the provider was not flowing.
    for step in 0..10 {
        let received = at(100 + step * 6);
        chain.head(
            200 + step,
            received.saturating_sub(Duration::from_secs(20)),
            received,
        );
        events.extend(probe.check(received, &chain));
    }
    assert!(
        events
            .iter()
            .all(|event| event.kind != SystemKind::ClockSkew),
        "{events:?}"
    );
}

#[test]
fn a_skewed_head_before_a_stall_does_not_start_a_run_its_backlog_completes() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    let mut events = steady(&mut probe, &mut chain, &mut number, (0, 20), 900);
    // Two slow heads, the second 5.1 s behind its receipt, then a stall: the run that head starts
    // must not reach across the stall to the backlog's first fresh heads.
    for (time, received) in [(at_ms(18_900), at(22)), (at_ms(20_900), at(26))] {
        number += 1;
        chain.head(number, time, received);
        events.extend(probe.check(received, &chain));
    }
    for second in 27..56 {
        events.extend(probe.check(at(second), &chain));
    }
    for step in 1..=17 {
        number += 1;
        let received = at_ms(56_000 + step * 20);
        let time = at_ms(20_900 + step * 2_000);
        chain.head(number, time, received);
        events.extend(probe.check(received, &chain));
    }
    assert!(
        events
            .iter()
            .all(|event| event.kind != SystemKind::ClockSkew),
        "{events:?}"
    );
}

#[test]
fn a_run_ends_at_a_head_that_is_not_fresh() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut events = Vec::new();
    for (number, (received, time)) in (100..).zip([(16, 12), (20, 14), (50, 16), (51, 18)]) {
        chain.head(number, at(time), at(received));
        events.extend(probe.check(at(received), &chain));
    }
    assert!(
        events
            .iter()
            .all(|event| event.kind != SystemKind::ClockSkew),
        "{events:?}"
    );
}

#[test]
fn the_governor_moving_s1_off_the_standby_degrades_trades_once_and_shows_cu_days() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    chain.health.providers[1].cu_days_left = Some(31);
    assert!(steady(&mut probe, &mut chain, &mut number, (0, 4), 900).is_empty());
    let heads = probe.part(SourcePart::ChainHeads).unwrap();
    assert_eq!(measured(&heads, CU_DAYS_LEFT), Some(31));
    assert_eq!(
        measured(
            &probe.part(SourcePart::ChainTrades).unwrap(),
            TRADES_MOVED_OFF
        ),
        Some(0)
    );
    chain.health.providers[1].cu_days_left = Some(9);
    chain.health.providers[1].trades_moved_off = true;
    let events = steady(&mut probe, &mut chain, &mut number, (4, 20), 900);
    assert_eq!(
        events.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedDegraded,
            Severity::Warn,
            "degraded".to_owned(),
            names(&[SourcePart::ChainTrades])
        )]
    );
    let trades = probe.part(SourcePart::ChainTrades).unwrap();
    assert_eq!(trades.state, PartState::Degraded);
    assert_eq!(measured(&trades, TRADES_MOVED_OFF), Some(1));
    let note = trades.last_error.unwrap();
    assert!(note.contains("drpc") && note.contains("9 days"), "{note}");
    assert_eq!(
        measured(&probe.part(SourcePart::ChainHeads).unwrap(), CU_DAYS_LEFT),
        Some(9)
    );
    assert!(trades.state.is_ready(), "degraded still serves");
}

#[test]
fn finality_over_60_blocks_is_degraded_and_over_400_is_stale() {
    let mut probe = Probe::new(&[Needed::WalletActivity]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    assert!(steady(&mut probe, &mut chain, &mut number, (0, 4), 900).is_empty());
    chain.stats.finality_lag_blocks = Some(61);
    chain.stats.finality = FinalityState::Degraded;
    let degraded = steady(&mut probe, &mut chain, &mut number, (4, 10), 900);
    assert_eq!(
        degraded.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedDegraded,
            Severity::Warn,
            "degraded".to_owned(),
            names(&[SourcePart::ChainHeads])
        )]
    );
    let heads = probe.part(SourcePart::ChainHeads).unwrap();
    assert_eq!(measured(&heads, FINALITY_LAG_BLOCKS), Some(61));
    chain.stats.finality_lag_blocks = Some(401);
    chain.stats.finality = FinalityState::OtherProvider;
    chain.stats.stalled_wallets = 2;
    let stale = steady(&mut probe, &mut chain, &mut number, (10, 16), 900);
    assert_eq!(
        stale.iter().map(summary).collect::<Vec<_>>(),
        [
            (
                SystemKind::FeedStale,
                Severity::Warn,
                "stale".to_owned(),
                names(&[SourcePart::ChainHeads])
            ),
            (
                SystemKind::FeedDegraded,
                Severity::Warn,
                "degraded".to_owned(),
                names(&[SourcePart::Positions])
            ),
        ]
    );
    let positions = probe.part(SourcePart::Positions).unwrap();
    assert_eq!(measured(&positions, STALLED_WALLETS), Some(2));
    assert!(positions.last_error.unwrap().contains("finality_stalled"));
}

#[test]
fn a_takeover_by_the_standby_is_degraded() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    chain.health.providers[0].carrying = false;
    chain.health.providers[0].state = ProviderState::Stale;
    chain.health.providers[1].carrying = true;
    let events = steady(&mut probe, &mut chain, &mut number, (0, 4), 900);
    assert_eq!(events.len(), 1, "{events:?}");
    let heads = probe.part(SourcePart::ChainHeads).unwrap();
    assert_eq!(heads.state, PartState::Degraded);
    assert!(heads.last_error.unwrap().contains("drpc"));
}

#[test]
fn s1_silent_over_30_s_while_heads_arrive_degrades_trades() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    assert!(steady(&mut probe, &mut chain, &mut number, (0, 2), 900).is_empty());
    chain.health.last_trade_log_at = Some(at(1));
    let mut events = Vec::new();
    // Heads keep coming; S1 delivered its last log at 1 s.
    for second in 2..=31 {
        let now = at(second);
        if second % 2 == 0 {
            number += 1;
            let last_log = chain.health.last_trade_log_at;
            chain.head(number, now.saturating_sub(SECOND), now);
            chain.health.last_trade_log_at = last_log;
        }
        events.extend(probe.check(now, &chain));
    }
    assert!(events.is_empty(), "30 s is not over the limit: {events:?}");
    assert_eq!(
        measured(
            &probe.part(SourcePart::ChainTrades).unwrap(),
            TRADES_SILENT_SECONDS
        ),
        Some(30)
    );
    events.extend(probe.check(at_ms(31_001), &chain));
    assert_eq!(
        events.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedDegraded,
            Severity::Warn,
            "degraded".to_owned(),
            names(&[SourcePart::ChainTrades])
        )]
    );
    assert_eq!(
        probe.part(SourcePart::ChainHeads).unwrap().state,
        PartState::Healthy
    );
}

#[test]
fn an_s1_that_never_delivers_is_silent_from_when_a_rule_wanted_it_while_heads_arrive() {
    // Heads every 2 s; S1 never delivers a log.
    let heads_only = |probe: &mut Probe, chain: &mut Chain, seconds: std::ops::Range<u64>| {
        let mut events = Vec::new();
        for second in seconds {
            let now = at(second);
            if second % 2 == 0 {
                chain.health.head = Some(block(100 + second, now.saturating_sub(SECOND)));
                chain.health.head_received_at = Some(now);
            }
            events.extend(probe.check(now, chain));
        }
        events
    };
    let mut probe = Probe::new(&[Needed::WalletActivity]);
    let mut chain = Chain::new().unwrap();
    // Only wallet rules: no S1, however long heads arrive.
    let wallets = heads_only(&mut probe, &mut chain, 0..60);
    assert!(wallets.is_empty(), "{wallets:?}");
    // A trade rule arrives at 60 s, and the chain task subscribes S1.
    probe.needed = needed(&interest(&[Needed::WalletActivity, Needed::TakerTrades]));
    let quiet = heads_only(&mut probe, &mut chain, 60..91);
    assert!(quiet.is_empty(), "30 s is not over the limit: {quiet:?}");
    let trades = probe.part(SourcePart::ChainTrades).unwrap();
    assert_eq!(trades.state, PartState::Healthy);
    assert_eq!(measured(&trades, TRADES_SILENT_SECONDS), Some(30));
    let silent = probe.check(at_ms(90_001), &chain);
    assert_eq!(
        silent.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedDegraded,
            Severity::Warn,
            "degraded".to_owned(),
            names(&[SourcePart::ChainTrades])
        )]
    );
    assert_eq!(
        probe.part(SourcePart::ChainHeads).unwrap().state,
        PartState::Healthy
    );
}

#[test]
fn backpressure_and_unseen_sweeps_are_shown_and_change_no_state() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    chain.health.engine_backpressure = true;
    chain.health.sweep_found_unseen_total = 7;
    assert!(steady(&mut probe, &mut chain, &mut number, (0, 4), 900).is_empty());
    let heads = probe.part(SourcePart::ChainHeads).unwrap();
    assert_eq!(heads.state, PartState::Healthy);
    assert_eq!(measured(&heads, ENGINE_BACKPRESSURE), Some(1));
    assert_eq!(measured(&heads, SWEEP_FOUND_UNSEEN_TOTAL), Some(7));
    assert_eq!(heads.lag, Some(Duration::from_millis(1_200)));
}

#[test]
fn a_part_changing_class_twice_raises_twice_and_one_staying_raises_nothing() {
    let mut probe = Probe::new(&[Needed::BookShards]);
    let mut readings = BTreeMap::new();
    let needed = probe.needed.clone();
    let mut check =
        |second: u64, condition: Condition, readings: &mut BTreeMap<SourcePart, Reading>| {
            readings.insert(SourcePart::ClobBooks, Reading::from(condition));
            probe
                .monitor
                .check(at(second), &needed, &BTreeSet::new(), readings)
                .iter()
                .map(summary)
                .map(|(kind, severity, status, _)| (kind, severity, status))
                .collect::<Vec<_>>()
        };
    assert!(check(1, Condition::Starting, &mut readings).is_empty());
    assert!(check(2, Condition::Healthy, &mut readings).is_empty());
    let stale = (SystemKind::FeedStale, Severity::Warn, "stale".to_owned());
    assert_eq!(
        check(3, Condition::Stale, &mut readings),
        std::slice::from_ref(&stale)
    );
    assert!(
        check(4, Condition::Down, &mut readings).is_empty(),
        "still stale"
    );
    assert_eq!(
        check(5, Condition::Degraded, &mut readings),
        [(
            SystemKind::FeedDegraded,
            Severity::Warn,
            "degraded".to_owned()
        )]
    );
    assert_eq!(check(6, Condition::Down, &mut readings), [stale]);
    // Reconnecting keeps the incident open; only healthy recovers from it.
    assert!(check(7, Condition::Starting, &mut readings).is_empty());
    let back = check(8, Condition::Healthy, &mut readings);
    assert_eq!(
        back,
        [(
            SystemKind::FeedRecovered,
            Severity::Info,
            "recovered".to_owned()
        )]
    );
    // A degraded part no rule needs any more goes idle without claiming a recovery.
    assert!(!check(9, Condition::Degraded, &mut readings).is_empty());
    let left = probe
        .monitor
        .check(at(10), &BTreeSet::new(), &BTreeSet::new(), &readings);
    assert!(left.is_empty(), "{left:?}");
}

/// The events a check of the books part in `condition` raises at `second`.
fn books(probe: &mut Probe, second: u64, condition: Condition) -> Vec<SystemEvent> {
    let readings = BTreeMap::from([(SourcePart::ClobBooks, Reading::from(condition))]);
    probe
        .monitor
        .check(at(second), &probe.needed, &probe.off, &readings)
}

/// Each event's kind and `status`.
fn kinds(events: &[SystemEvent]) -> Vec<(SystemKind, String)> {
    events
        .iter()
        .map(summary)
        .map(|(kind, _, status, _)| (kind, status))
        .collect()
}

#[test]
fn a_part_reconnecting_between_failures_stays_in_its_incident() {
    let mut probe = Probe::new(&[Needed::BookShards]);
    let stale = (SystemKind::FeedStale, "stale".to_owned());
    let recovered = (SystemKind::FeedRecovered, "recovered".to_owned());
    assert!(books(&mut probe, 1, Condition::Healthy).is_empty());
    assert_eq!(
        kinds(&books(&mut probe, 2, Condition::Down)),
        std::slice::from_ref(&stale)
    );
    // Reconnecting is not ready: no recovery, and failing again opens nothing new.
    assert!(books(&mut probe, 3, Condition::Starting).is_empty());
    assert_eq!(
        probe.part(SourcePart::ClobBooks).unwrap().state,
        PartState::Starting
    );
    assert!(books(&mut probe, 4, Condition::Down).is_empty());
    assert!(books(&mut probe, 5, Condition::Starting).is_empty());
    let back = books(&mut probe, 6, Condition::Healthy);
    assert_eq!(kinds(&back), std::slice::from_ref(&recovered));
    assert_eq!(
        back[0].details["recovered_from"],
        serde_json::json!({"clob_books": "stale"})
    );
    // An incident that worsens while the part reconnects raises its new class.
    assert_eq!(
        kinds(&books(&mut probe, 7, Condition::Degraded)),
        [(SystemKind::FeedDegraded, "degraded".to_owned())]
    );
    assert!(books(&mut probe, 8, Condition::Starting).is_empty());
    assert_eq!(kinds(&books(&mut probe, 9, Condition::Stale)), [stale]);
    let back = books(&mut probe, 10, Condition::Healthy);
    assert_eq!(kinds(&back), [recovered]);
    assert_eq!(
        back[0].details["recovered_from"],
        serde_json::json!({"clob_books": "stale"})
    );
}

#[test]
fn a_part_going_idle_or_off_closes_its_incident_without_claiming_a_recovery() {
    let mut probe = Probe::new(&[Needed::BookShards]);
    assert_eq!(
        kinds(&books(&mut probe, 1, Condition::Stale)),
        [(SystemKind::FeedStale, "stale".to_owned())]
    );
    // No rule needs the books any more: nothing serves them, so nothing recovered.
    let needed = std::mem::take(&mut probe.needed);
    let idle = books(&mut probe, 2, Condition::Stale);
    assert!(idle.is_empty(), "{idle:?}");
    assert_eq!(
        probe.part(SourcePart::ClobBooks).unwrap().state,
        PartState::Idle
    );
    // Needed again, a failure is a new incident.
    probe.needed = needed;
    assert!(books(&mut probe, 3, Condition::Starting).is_empty());
    assert_eq!(
        kinds(&books(&mut probe, 4, Condition::Degraded)),
        [(SystemKind::FeedDegraded, "degraded".to_owned())]
    );
    probe.off.insert(SourcePart::ClobBooks);
    let off = books(&mut probe, 5, Condition::Degraded);
    assert!(off.is_empty(), "{off:?}");
    assert_eq!(
        probe.part(SourcePart::ClobBooks).unwrap().state,
        PartState::Off
    );
    probe.off.clear();
    let healthy = books(&mut probe, 6, Condition::Healthy);
    assert!(
        healthy.is_empty(),
        "the closed incident has nothing to recover from: {healthy:?}"
    );
}

#[test]
fn the_reconciler_is_degraded_after_five_failed_turns_or_a_minute_without_one() {
    let mut watch = ReconcileWatch::default();
    let mut stats = ReconcileStats::default();
    assert_eq!(watch.read(&stats, at(0)).condition, Condition::Starting);
    let mut turn = |stats: &mut ReconcileStats, second: u64, failed: bool| {
        stats.checked_at = Some(at(second));
        stats.reads += 1;
        if failed {
            stats.failed_reads += 1;
        }
        watch.read(stats, at(second))
    };
    assert_eq!(turn(&mut stats, 15, false).condition, Condition::Healthy);
    for (index, second) in [30, 45, 60, 75].into_iter().enumerate() {
        assert_eq!(
            turn(&mut stats, second, true).condition,
            Condition::Healthy,
            "{index}"
        );
    }
    let fifth = turn(&mut stats, 90, true);
    assert_eq!(fifth.condition, Condition::Degraded);
    assert!(fifth.note.unwrap().contains('5'));
    assert_eq!(turn(&mut stats, 105, false).condition, Condition::Healthy);
    let late = watch.read(&stats, at(166));
    assert_eq!(late.condition, Condition::Degraded);
    assert_eq!(late.lag, Some(Duration::from_secs(61)));
    // Exactly one minute is not late.
    assert_eq!(watch.read(&stats, at(165)).condition, Condition::Healthy);
}

/// How the engine's facts lane takes items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    Open,
    /// Full: every send waits.
    Shut,
    /// The engine stopped: every send fails.
    Stopped,
}

/// A facts lane behind a [`Gate`].
struct Gated {
    lane: Arc<Lane>,
    gate: watch::Receiver<Gate>,
}

impl FactSink for Gated {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            let mut gate = self.gate.clone();
            let gate = *gate
                .wait_for(|gate| *gate != Gate::Shut)
                .await
                .map_err(|_| EngineStopped)?;
            if gate == Gate::Stopped {
                return Err(EngineStopped);
            }
            self.lane.send(item).await
        })
    }
}

/// A health task on a ManualClock over a real store with the default tenant.
struct Running {
    clock: ManualClock,
    lane: Arc<Lane>,
    gate: watch::Sender<Gate>,
    task: tokio::task::JoinHandle<()>,
    chain: watch::Sender<ChainHealth>,
    board: health::HealthBoard,
    _stats: watch::Sender<ChainStats>,
    _interest: watch::Sender<Arc<SourceInterest>>,
    reports: watch::Sender<BTreeMap<SourcePart, Reading>>,
    _stop: polyzing_core::seams::StopTrigger,
    tenant: polyzing_core::ids::TenantId,
    _dir: TempDir,
}

impl Running {
    async fn start(parts: &[Needed], reports: BTreeMap<SourcePart, Reading>) -> TestResult<Self> {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let dir = TempDir::new()?;
        // The store's read time limit runs on the host clock: on the manual clock, two ticks
        // during one tenant read would time it out, and delivery would wait for the next tick.
        let store = Arc::new(
            SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(SystemClock)).await?,
        );
        let tenant = store.ensure_default_tenant(START).await?;
        let lane = Lane::new(Arc::clone(&store));
        let start = Chain::new()?;
        let (chain, health) = watch::channel(start.health);
        let (stats_tx, stats) = watch::channel(start.stats);
        let (interest_tx, interest) = watch::channel(Arc::new(interest(parts)));
        let (reports_tx, reports) = watch::channel(reports);
        let (gate, gated) = watch::channel(Gate::Open);
        let facts = Arc::new(Gated {
            lane: Arc::clone(&lane),
            gate: gated,
        });
        let (stop, signal) = stop_signal();
        let task = health::spawn(
            HealthDeps {
                clock: shared,
                store,
                facts,
                interest,
                off: BTreeSet::new(),
                chain: Some(ChainWatches { health, stats }),
                reconciler: None,
                reports,
            },
            signal,
        );
        timeout(PATIENCE, clock.wait_for_sleepers(1)).await?;
        Ok(Self {
            clock,
            lane,
            gate,
            task: task.task,
            chain,
            board: task.board,
            _stats: stats_tx,
            _interest: interest_tx,
            reports: reports_tx,
            _stop: stop,
            tenant,
            _dir: dir,
        })
    }

    /// One second on, once the task has checked and waits again.
    async fn tick(&self) -> TestResult {
        self.clock.advance(SECOND);
        timeout(PATIENCE, self.clock.wait_for_sleepers(1)).await?;
        Ok(())
    }

    fn now(&self) -> UtcMillis {
        self.clock.now()
    }

    /// Every event in the lane once delivery has caught up, which a tick does not wait for: raises
    /// a `feed_degraded` on `sentinel`, a needed part the test leaves alone otherwise, ticks, and
    /// waits until that event is in the lane. The queue is first in, first out, so every event
    /// raised before it is there too, and nothing is raised after it.
    async fn settled(&self, sentinel: SourcePart) -> TestResult<Vec<SystemEvent>> {
        self.reports.send_modify(|reports| {
            reports.insert(sentinel, Reading::from(Condition::Degraded));
        });
        self.tick().await?;
        let mut items = self.lane.items.subscribe();
        let raised = |item: &FactsItem| match item {
            FactsItem::Fact(envelope) => match &envelope.kind {
                EventKind::System(event) => {
                    let (kind, _, _, parts) = summary(event);
                    kind == SystemKind::FeedDegraded && parts == [sentinel.as_str()]
                }
                _ => false,
            },
            _ => false,
        };
        // Each look reads only the items sent since the last: delivering a full queue sends about a
        // thousand, waking this loop hundreds of times, and rereading every item at each wake took
        // most of the patience on a loaded host.
        let mut looked = 0;
        timeout(PATIENCE, async {
            loop {
                let found = {
                    let sent = items.borrow_and_update();
                    let found = sent.get(looked..).is_some_and(|new| new.iter().any(raised));
                    looked = sent.len();
                    found
                };
                if found {
                    return Ok::<_, Box<dyn Error + Send + Sync>>(self.events());
                }
                items.changed().await?;
            }
        })
        .await?
    }

    fn events(&self) -> Vec<SystemEvent> {
        self.lane
            .facts()
            .into_iter()
            .map(|envelope| {
                assert_eq!(envelope.scope, Scope::Tenant(self.tenant));
                assert_eq!(envelope.source, SourceRef::System);
                match envelope.kind {
                    EventKind::System(event) => event,
                    other => unreachable!("not a system event: {other:?}"),
                }
            })
            .collect()
    }

    fn state(&self, part: SourcePart) -> Option<PartState> {
        parts(&polyzing_core::seams::HealthView::source_health(
            &self.board,
        ))
        .into_iter()
        .find(|health| health.part == part)
        .map(|health| health.state)
    }
}

#[tokio::test]
async fn under_a_manual_clock_a_30_s_stall_raises_one_feed_stale_one_recovery_and_no_skew() {
    let reports = BTreeMap::from([(SourcePart::Reconciler, Reading::from(Condition::Healthy))]);
    let running = Running::start(&[Needed::TakerTrades], reports)
        .await
        .unwrap();
    let mut number = 1_000;
    let head = |running: &Running, number: &mut u64| {
        *number += 1;
        let now = running.now();
        running.chain.send_modify(|health| {
            health.head = Some(block(*number, now.saturating_sub(SECOND)));
            health.head_received_at = Some(now);
            health.last_trade_log_at = Some(now);
        });
    };
    for second in 0..20 {
        if second % 2 == 0 {
            head(&running, &mut number);
        }
        running.tick().await.unwrap();
    }
    assert_eq!(
        running.state(SourcePart::ChainTrades).unwrap(),
        PartState::Healthy
    );
    assert!(running.events().is_empty());
    // The hot provider stalls for 30 s; U27 marks both providers stale after 10 s.
    for second in 0..30 {
        if second == 10 {
            running.chain.send_modify(|health| {
                for provider in &mut health.providers {
                    provider.state = ProviderState::Stale;
                }
            });
        }
        running.tick().await.unwrap();
    }
    assert_eq!(
        running.state(SourcePart::ChainTrades).unwrap(),
        PartState::Stale
    );
    // It comes back with its backlog in one burst, then flows again.
    running.chain.send_modify(|health| {
        for provider in &mut health.providers {
            provider.state = ProviderState::Fresh;
        }
    });
    for _ in 0..15 {
        number += 1;
        let now = running.now();
        let behind = Duration::from_secs((1_015 - number.min(1_015)) * 2 + 1);
        running.chain.send_modify(|health| {
            health.head = Some(block(number, now.saturating_sub(behind)));
            health.head_received_at = Some(now);
        });
    }
    for second in 0..30 {
        if second % 2 == 0 {
            head(&running, &mut number);
        }
        running.tick().await.unwrap();
    }
    assert_eq!(
        running.state(SourcePart::ChainTrades).unwrap(),
        PartState::Healthy
    );
    // The reconciler, reported healthy all along, is the sentinel.
    let events = running.settled(SourcePart::Reconciler).await.unwrap();
    let stale = names(&[SourcePart::ChainTrades, SourcePart::ChainHeads]);
    let failover = names(&[SourcePart::Failover]);
    assert_eq!(
        events.iter().map(summary).collect::<Vec<_>>(),
        [
            (
                SystemKind::FeedStale,
                Severity::Warn,
                "stale".to_owned(),
                stale.clone()
            ),
            (
                SystemKind::FeedDegraded,
                Severity::Warn,
                "degraded".to_owned(),
                failover.clone()
            ),
            (
                SystemKind::FeedRecovered,
                Severity::Info,
                "recovered".to_owned(),
                names(&[
                    SourcePart::ChainTrades,
                    SourcePart::ChainHeads,
                    SourcePart::Failover
                ])
            ),
            (
                SystemKind::FeedDegraded,
                Severity::Warn,
                "degraded".to_owned(),
                names(&[SourcePart::Reconciler])
            ),
        ]
    );
}

#[tokio::test]
async fn a_blocked_facts_lane_holds_no_check_up_and_gets_every_event_in_order_once_it_frees() {
    let books = |condition| BTreeMap::from([(SourcePart::ClobBooks, Reading::from(condition))]);
    // The lifecycle part, needed and starting, is the sentinel.
    let running = Running::start(
        &[Needed::BookShards, Needed::Lifecycle],
        books(Condition::Healthy),
    )
    .await
    .unwrap();
    running.tick().await.unwrap();
    // The engine's facts lane is full from here on: checks go on, and the board follows.
    running.gate.send_replace(Gate::Shut);
    let mut raised_at = Vec::new();
    for (condition, state) in [
        (Condition::Stale, PartState::Stale),
        (Condition::Healthy, PartState::Healthy),
        (Condition::Degraded, PartState::Degraded),
    ] {
        running.reports.send_replace(books(condition));
        running.tick().await.unwrap();
        assert_eq!(running.state(SourcePart::ClobBooks).unwrap(), state);
        raised_at.push(running.now());
    }
    assert!(running.events().is_empty(), "the lane took nothing");
    // Once it frees, every transition arrives once, in order, stamped when it happened.
    running.gate.send_replace(Gate::Open);
    let events = running.settled(SourcePart::ClobLifecycle).await.unwrap();
    raised_at.push(running.now());
    let books = names(&[SourcePart::ClobBooks]);
    assert_eq!(
        events.iter().map(summary).collect::<Vec<_>>(),
        [
            (
                SystemKind::FeedStale,
                Severity::Warn,
                "stale".to_owned(),
                books.clone()
            ),
            (
                SystemKind::FeedRecovered,
                Severity::Info,
                "recovered".to_owned(),
                books.clone()
            ),
            (
                SystemKind::FeedDegraded,
                Severity::Warn,
                "degraded".to_owned(),
                books
            ),
            (
                SystemKind::FeedDegraded,
                Severity::Warn,
                "degraded".to_owned(),
                names(&[SourcePart::ClobLifecycle])
            ),
        ]
    );
    assert_eq!(
        running
            .lane
            .facts()
            .iter()
            .map(|fact| fact.occurred_at)
            .collect::<Vec<_>>(),
        raised_at
    );
}

/// Flips the books part between stale and healthy at each of 2,100 checks while the facts lane is
/// shut, far past the 1,024 events the queue holds, then reports `last`. Once the lane opens, the
/// books' events alternate from `feed_stale`, and the last one announces `last`.
async fn a_full_queue_ends_on_the_announcement_of_the_part_s_state(last: Condition) -> TestResult {
    let reports = |books| {
        BTreeMap::from([
            (SourcePart::ClobBooks, Reading::from(books)),
            (SourcePart::ClobLifecycle, Reading::from(Condition::Healthy)),
        ])
    };
    let (shown, announced) = match last {
        Condition::Stale => (PartState::Stale, SystemKind::FeedStale),
        _ => (PartState::Healthy, SystemKind::FeedRecovered),
    };
    // The lifecycle part, healthy all along, is the sentinel.
    let running = Running::start(
        &[Needed::BookShards, Needed::Lifecycle],
        reports(Condition::Healthy),
    )
    .await?;
    running.tick().await?;
    running.gate.send_replace(Gate::Shut);
    for flip in 0..2_100 {
        let (condition, state) = if flip % 2 == 0 {
            (Condition::Stale, PartState::Stale)
        } else {
            (Condition::Healthy, PartState::Healthy)
        };
        running.reports.send_replace(reports(condition));
        running.tick().await?;
        assert_eq!(running.state(SourcePart::ClobBooks), Some(state), "{flip}");
    }
    running.reports.send_replace(reports(last));
    for _ in 0..3 {
        running.tick().await?;
        assert_eq!(running.state(SourcePart::ClobBooks), Some(shown));
    }
    // The lane opens. Once delivery has made room, a check announces what changed since the last
    // announcement; the sentinel comes after it.
    running.gate.send_replace(Gate::Open);
    let mut items = running.lane.items.subscribe();
    timeout(PATIENCE, items.wait_for(|items| items.len() >= 10))
        .await?
        .map(|_| ())?;
    running.tick().await?;
    let events = running.settled(SourcePart::ClobLifecycle).await?;
    let books: Vec<SystemKind> = events
        .iter()
        .map(summary)
        .filter(|(_, _, _, parts)| *parts == names(&[SourcePart::ClobBooks]))
        .map(|(kind, ..)| kind)
        .collect();
    let alternating = [SystemKind::FeedStale, SystemKind::FeedRecovered]
        .into_iter()
        .cycle();
    assert!(
        books.iter().copied().eq(alternating.take(books.len())),
        "{books:?}"
    );
    assert_eq!(books.last(), Some(&announced), "{} events", books.len());
    let (kind, _, _, parts) = summary(events.last().ok_or("no event")?);
    assert_eq!(
        (kind, parts),
        (
            SystemKind::FeedDegraded,
            names(&[SourcePart::ClobLifecycle])
        ),
        "the sentinel is last"
    );
    Ok(())
}

#[tokio::test]
async fn a_full_queue_ends_on_the_announcement_that_the_part_is_stale() {
    a_full_queue_ends_on_the_announcement_of_the_part_s_state(Condition::Stale)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_full_queue_ends_on_the_announcement_that_the_part_recovered() {
    a_full_queue_ends_on_the_announcement_of_the_part_s_state(Condition::Healthy)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_task_ends_once_the_engine_stops_taking_its_events() {
    let books = |condition| BTreeMap::from([(SourcePart::ClobBooks, Reading::from(condition))]);
    let mut running = Running::start(&[Needed::BookShards], books(Condition::Healthy))
        .await
        .unwrap();
    running.tick().await.unwrap();
    running.gate.send_replace(Gate::Stopped);
    running.reports.send_replace(books(Condition::Stale));
    running.clock.advance(SECOND);
    timeout(PATIENCE, &mut running.task).await.unwrap().unwrap();
    assert_eq!(
        running.state(SourcePart::ClobBooks).unwrap(),
        PartState::Stale,
        "the check that raised the event was published"
    );
}

#[tokio::test]
async fn the_board_starts_idle_and_shows_what_the_wiring_reports() {
    let reports = BTreeMap::from([(
        SourcePart::ClobBooks,
        Reading {
            note: Some("2 shards".to_owned()),
            ..Reading::from(Condition::Healthy)
        },
    )]);
    let running = Running::start(&[Needed::BookShards], reports)
        .await
        .unwrap();
    assert_eq!(
        running.state(SourcePart::ClobBooks).unwrap(),
        PartState::Idle
    );
    running.tick().await.unwrap();
    assert_eq!(
        running.state(SourcePart::ClobBooks).unwrap(),
        PartState::Healthy
    );
    assert_eq!(
        running.state(SourcePart::ChainHeads).unwrap(),
        PartState::Idle
    );
    assert!(running.events().is_empty());
}

#[tokio::test]
async fn the_catalogue_is_the_market_search_web_part() {
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let dir = TempDir::new().unwrap();
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&shared))
            .await
            .unwrap(),
    );
    let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
    let budget = Arc::new(Budget::new(Arc::clone(&shared), families).unwrap());
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&shared)).unwrap();
    // Never asked: the catalogue is not running, so it has not synced and calls nothing.
    let nowhere = Url::parse("http://127.0.0.1:9").unwrap();
    let api = DataApiClient::new(
        http.clone(),
        nowhere.clone(),
        Arc::clone(&budget),
        Arc::clone(&shared),
    )
    .unwrap();
    let tokens = TokenResolver::new(api, Arc::clone(&store), Arc::clone(&shared));
    let gamma = GammaClient::new(http, nowhere, budget, Arc::clone(&shared)).unwrap();
    let catalogue = Catalogue::new(gamma, tokens, Lane::new(store), shared);
    let searches = catalogue.searches();
    let search: Arc<dyn MarketSearch> = Arc::new(catalogue);
    let query = MarketQuery::new("rain").unwrap();
    let slug = MarketSlug::new("will-it-rain").unwrap();
    assert_eq!(
        search.search(&query, NonZeroU32::MIN).await,
        Err(MarketSearchError::Unavailable)
    );
    assert_eq!(
        search.by_slug(&slug).await,
        Err(MarketSearchError::Unavailable)
    );
    assert!(searches.borrow().is_some(), "a search is demand");
}

// --- The wallet page: the tracker's board through WalletStatusView -----------------------------

/// The block before every followed wallet's coverage, where its seed is read.
const SEED: u64 = 1_000;
const CONDITIONAL_TOKENS: &str = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";
const WHALE: Wallet = Wallet::from_bytes([0x11; 20]);
const OTHER: Wallet = Wallet::from_bytes([0x22; 20]);
const SOMEONE: Wallet = Wallet::from_bytes([0x33; 20]);
/// The zero address: shares sent to it are burned by a merge or a redeem, a settlement.
const BURNED: Wallet = Wallet::from_bytes([0; 20]);
/// Never asked: a wallet that resumes from its rows makes no OPEN read.
const NOWHERE: &str = "http://127.0.0.1:9";

fn position_token(n: u8) -> TokenId {
    TokenId::from_be_bytes([n; 32])
}

const fn micros(whole: i64) -> i64 {
    whole * 1_000_000
}

/// A finalized row of `size` micro-shares through the seed block.
fn stored(
    wallet: Wallet,
    token: TokenId,
    size: i64,
    state: PositionState,
) -> TestResult<FinalizedPosition> {
    Ok(FinalizedPosition {
        wallet,
        token,
        protocol: ProtocolVersion::CtfV1,
        size: Shares::from_micros(size).ok_or("size out of range")?,
        cost_basis: Usdc::ZERO,
        baseline_block: BlockNumber::new(SEED),
        applied_through: BlockNumber::new(SEED),
        state,
    })
}

/// Finalized rows the tracker reads when it loads a wallet.
#[derive(Default)]
struct Rows(Mutex<Vec<FinalizedPosition>>);

impl PositionStore for Rows {
    async fn finalized_positions(&self, wallets: &[Wallet]) -> StoreResult<Vec<FinalizedPosition>> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|row| wallets.contains(&row.wallet))
            .cloned()
            .collect())
    }

    async fn forget_wallets(&self, _wallets: Vec<Wallet>) -> StoreResult<u64> {
        Ok(0)
    }
}

/// A position tracker and the wallet page's view of it over the store's lists, as the sources
/// component wires them; the test plays the chain task, polling the tracker.
struct Tracked {
    tracker: PositionTracker<Rows>,
    board: WalletBoard,
    view: TrackedWallets<SqliteStore>,
    store: Arc<SqliteStore>,
    health: watch::Sender<ChainHealth>,
    now: UtcMillis,
    next_log: u32,
    _dir: TempDir,
}

impl Tracked {
    async fn start(rows: Vec<FinalizedPosition>, api: &str) -> TestResult<Self> {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock);
        let dir = TempDir::new()?;
        let store = Arc::new(
            SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&shared)).await?,
        );
        let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
        let budget = Arc::new(Budget::new(Arc::clone(&shared), families)?);
        let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&shared))?;
        let api = DataApiClient::new(http, Url::parse(api)?, budget, shared)?;
        let rows = Arc::new(Rows(Mutex::new(rows)));
        let tracker = PositionTracker::new(ContractRegistry::polygon(), rows, api);
        let (health, watched) = watch::channel(ChainHealth::default());
        if !tracker.health_link().attach(watched) {
            return Err("the health link was attached twice".into());
        }
        let board = tracker.wallet_board();
        let view = TrackedWallets::new(board.clone(), Arc::clone(&store));
        Ok(Self {
            tracker,
            board,
            view,
            store,
            health,
            now: START.saturating_add(SECOND),
            next_log: 0,
            _dir: dir,
        })
    }

    /// One poll at `now`, which publishes the board; its requests stay unanswered.
    fn poll(&mut self) {
        drop(self.tracker.poll(self.now));
    }

    /// Polls at `now`, letting the tracker's own reads run, until `check` holds of the board.
    async fn until(
        &mut self,
        what: &str,
        check: impl Fn(&BTreeMap<Wallet, Arc<WalletStatus>>) -> bool,
    ) -> TestResult {
        let polled = timeout(PATIENCE, async {
            loop {
                self.poll();
                if check(&self.board.borrow()) {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        polled.map_err(|_| format!("never: {what}").into())
    }

    /// Covers `wallet` from the block after the seed, as a rule needing it does.
    fn cover(&mut self, wallet: Wallet) {
        self.tracker.covered(wallet, BlockNumber::new(SEED + 1));
    }

    /// Covers `wallet` and polls until it is live.
    async fn follow(&mut self, wallet: Wallet) -> TestResult {
        self.cover(wallet);
        self.until("the wallet goes live", |board| {
            board
                .get(&wallet)
                .is_some_and(|status| matches!(status.seeding, Seeding::Done { .. }))
        })
        .await
    }

    /// A list of `tenant` holding `wallets`.
    async fn list(&self, tenant: TenantId, wallets: &[Wallet]) -> TestResult {
        let body = ListBody {
            name: "Followed".parse()?,
            kind: ListKind::Wallets,
        };
        let (list, _) = self.store.create_list(tenant, &body, START).await?;
        let members: Vec<ListMember> = wallets
            .iter()
            .map(|wallet| ListMember {
                item: ListItem::Wallet(*wallet),
                label: None,
            })
            .collect();
        self.store
            .add_members(tenant, list, &members, &Limits::default(), START)
            .await?;
        Ok(())
    }

    /// `amount` micro-shares of `token` moved from `from` to `to` in block `n`, released to the
    /// tracker and not final yet; then the next poll.
    fn transfer(
        &mut self,
        n: u64,
        moved: (Wallet, Wallet),
        token: TokenId,
        amount: i64,
    ) -> TestResult {
        let tx = u8::try_from(self.next_log.saturating_add(1))?;
        let log = self.log(n, tx, moved, token, amount)?;
        self.release(log)
    }

    /// A log of `amount` micro-shares of `token` moved from `from` to `to` in block `n`, in the
    /// transaction numbered `tx`.
    fn log(
        &mut self,
        n: u64,
        tx: u8,
        (from, to): (Wallet, Wallet),
        token: TokenId,
        amount: i64,
    ) -> TestResult<DecodedLog> {
        self.next_log = self.next_log.saturating_add(1);
        let [low, ..] = n.to_le_bytes();
        Ok(DecodedLog {
            key: LogKey {
                block_hash: BlockHash::from_bytes([low; 32]),
                tx: TxHash::from_bytes([tx; 32]),
                log_index: self.next_log,
            },
            block: BlockNumber::new(n),
            removed: false,
            event: ChainEvent::Transfer(Transfer {
                ledger: CONDITIONAL_TOKENS.parse()?,
                protocol: ProtocolVersion::CtfV1,
                operator: from,
                from,
                to,
                items: vec![TransferItem {
                    token,
                    amount: Shares::from_micros(amount).ok_or("amount out of range")?,
                }],
            }),
        })
    }

    /// `log` released to the tracker and not final yet; then the next poll.
    fn release(&mut self, log: DecodedLog) -> TestResult {
        let released = [Release::Log(SequencedLog {
            provider: ProviderName::new("publicnode")?,
            subscription: Subscription {
                stream: Stream::WalletTransfers,
                chunk: 0,
            },
            log,
            delayed: false,
            observed: 0,
        })];
        drop(self.tracker.apply(LedgerLogs::Released(&released)));
        self.poll();
        Ok(())
    }

    /// `logs` found late by a sweep; then the next poll.
    fn late(&mut self, logs: &[DecodedLog]) -> TestResult {
        let provider = ProviderName::new("publicnode")?;
        drop(self.tracker.apply(LedgerLogs::Late {
            provider: &provider,
            logs,
        }));
        self.poll();
        Ok(())
    }
}

/// Each position's token, size in micro-shares and state.
fn sized(status: &WalletStatus) -> Vec<(TokenId, i64, PositionState)> {
    status
        .positions
        .iter()
        .map(|position| (position.token, position.size.as_micros(), position.state))
        .collect()
}

#[tokio::test]
async fn the_wallet_view_shows_the_tracker_s_pending_changes_and_unknown_reasons() {
    let rows = vec![
        stored(WHALE, position_token(1), micros(10), PositionState::Known).unwrap(),
        stored(
            WHALE,
            position_token(2),
            micros(4),
            PositionState::Unknown(UnknownReason::LateLog),
        )
        .unwrap(),
        stored(
            WHALE,
            position_token(3),
            0,
            PositionState::Unknown(UnknownReason::AuditMismatch),
        )
        .unwrap(),
    ];
    let mut tracked = Tracked::start(rows, NOWHERE).await.unwrap();
    let tenant = tracked.store.ensure_default_tenant(START).await.unwrap();
    tracked.list(tenant, &[WHALE]).await.unwrap();
    tracked.follow(WHALE).await.unwrap();
    let live_at = tracked.now;
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [
            (position_token(1), micros(10), PositionState::Known),
            (
                position_token(2),
                micros(4),
                PositionState::Unknown(UnknownReason::LateLog)
            ),
            (
                position_token(3),
                0,
                PositionState::Unknown(UnknownReason::AuditMismatch)
            ),
        ]
    );
    // Not final yet: 5 shares in, and 1 more of the position whose size is not known.
    tracked.now = tracked.now.saturating_add(SECOND);
    tracked
        .transfer(SEED + 3, (SOMEONE, WHALE), position_token(1), micros(5))
        .unwrap();
    tracked
        .transfer(SEED + 4, (SOMEONE, WHALE), position_token(2), micros(1))
        .unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(status.wallet, WHALE);
    assert_eq!(
        status.seeding,
        Seeding::Done {
            at: live_at,
            block: BlockNumber::new(SEED)
        },
        "the time it went live stays"
    );
    assert_eq!(status.covered_from, Some(BlockNumber::new(SEED + 1)));
    assert_eq!(status.last_audit, None, "no audit ran");
    assert_eq!(
        sized(&status),
        [
            (position_token(1), micros(15), PositionState::Known),
            (
                position_token(2),
                micros(5),
                PositionState::Unknown(UnknownReason::LateLog)
            ),
            (
                position_token(3),
                0,
                PositionState::Unknown(UnknownReason::AuditMismatch)
            ),
        ]
    );
    assert!(
        status
            .positions
            .iter()
            .all(|position| position.market == MarketLink::Unknown),
        "CTF tokens are not looked up"
    );
    // A transfer out of the whole known position.
    tracked
        .transfer(SEED + 5, (WHALE, SOMEONE), position_token(1), micros(15))
        .unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status).first(),
        Some(&(position_token(1), 0, PositionState::Known))
    );
}

#[tokio::test]
async fn a_settlement_waiting_for_its_receipt_shows_as_a_pending_change() {
    let rows = vec![stored(WHALE, position_token(1), micros(10), PositionState::Known).unwrap()];
    let mut tracked = Tracked::start(rows, NOWHERE).await.unwrap();
    let tenant = tracked.store.ensure_default_tenant(START).await.unwrap();
    tracked.list(tenant, &[WHALE]).await.unwrap();
    tracked.follow(WHALE).await.unwrap();
    // 4 shares burned: a merge or a redeem, whose kind waits for the transaction's receipt, which
    // stays unanswered.
    tracked.now = tracked.now.saturating_add(SECOND);
    tracked
        .transfer(SEED + 3, (WHALE, BURNED), position_token(1), micros(4))
        .unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [(position_token(1), micros(6), PositionState::Known)]
    );
    // A transfer after it waits behind it, and shows too.
    tracked
        .transfer(SEED + 4, (SOMEONE, WHALE), position_token(1), micros(1))
        .unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [(position_token(1), micros(7), PositionState::Known)]
    );
}

#[tokio::test]
async fn a_part_added_to_a_drafted_transaction_while_its_receipt_waits_counts() {
    let rows = vec![stored(WHALE, position_token(1), micros(10), PositionState::Known).unwrap()];
    let mut tracked = Tracked::start(rows, NOWHERE).await.unwrap();
    let tenant = tracked.store.ensure_default_tenant(START).await.unwrap();
    tracked.list(tenant, &[WHALE]).await.unwrap();
    tracked.follow(WHALE).await.unwrap();
    tracked.now = tracked.now.saturating_add(SECOND);
    let received = tracked
        .log(
            SEED + 3,
            0xA1,
            (SOMEONE, WHALE),
            position_token(1),
            micros(2),
        )
        .unwrap();
    tracked.release(received).unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [(position_token(1), micros(12), PositionState::Known)],
        "the +2 transfer is drafted"
    );
    // A sweep finds a burn in the same transaction: a settlement, whose receipt stays unanswered.
    // The +2 draft no longer describes the change.
    let burned = tracked
        .log(
            SEED + 3,
            0xA1,
            (WHALE, BURNED),
            position_token(1),
            micros(4),
        )
        .unwrap();
    tracked.late(&[burned]).unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [(position_token(1), micros(8), PositionState::Known)],
        "10 + 2 - 4 while the receipt waits"
    );
}

#[tokio::test]
async fn a_drafted_change_behind_a_late_earlier_settlement_is_stepped() {
    let rows = vec![stored(WHALE, position_token(1), micros(10), PositionState::Known).unwrap()];
    let mut tracked = Tracked::start(rows, NOWHERE).await.unwrap();
    let tenant = tracked.store.ensure_default_tenant(START).await.unwrap();
    tracked.list(tenant, &[WHALE]).await.unwrap();
    tracked.follow(WHALE).await.unwrap();
    tracked.now = tracked.now.saturating_add(SECOND);
    let received = tracked
        .log(
            SEED + 5,
            0xB1,
            (SOMEONE, WHALE),
            position_token(1),
            micros(1),
        )
        .unwrap();
    tracked.release(received).unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [(position_token(1), micros(11), PositionState::Known)],
        "the +1 transfer is drafted"
    );
    // A sweep finds an earlier burn: the +1 draft followed a size the position no longer had.
    let burned = tracked
        .log(
            SEED + 3,
            0xB2,
            (WHALE, BURNED),
            position_token(1),
            micros(4),
        )
        .unwrap();
    tracked.late(&[burned]).unwrap();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [(position_token(1), micros(7), PositionState::Known)],
        "10 - 4 + 1 while the earlier receipt waits"
    );
}

#[tokio::test]
async fn while_every_chain_provider_is_stale_the_view_shows_chain_down_and_then_the_states_again() {
    let rows = vec![
        stored(WHALE, position_token(1), micros(10), PositionState::Known).unwrap(),
        stored(
            WHALE,
            position_token(2),
            micros(4),
            PositionState::Unknown(UnknownReason::Gap),
        )
        .unwrap(),
    ];
    let mut tracked = Tracked::start(rows, NOWHERE).await.unwrap();
    let tenant = tracked.store.ensure_default_tenant(START).await.unwrap();
    tracked.list(tenant, &[WHALE]).await.unwrap();
    tracked.follow(WHALE).await.unwrap();
    let mut stale = provider("publicnode", ProviderRole::Hot).unwrap();
    stale.state = ProviderState::Stale;
    tracked.health.send_replace(ChainHealth {
        providers: vec![stale],
        ..ChainHealth::default()
    });
    tracked.poll();
    let down = PositionState::Unknown(UnknownReason::ChainDown);
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [
            (position_token(1), micros(10), down),
            (position_token(2), micros(4), down),
        ]
    );
    tracked.health.send_replace(ChainHealth::default());
    tracked.poll();
    let status = tracked.view.wallet_status(tenant, WHALE).await.unwrap();
    assert_eq!(
        sized(&status),
        [
            (position_token(1), micros(10), PositionState::Known),
            (
                position_token(2),
                micros(4),
                PositionState::Unknown(UnknownReason::Gap)
            ),
        ],
        "chain_down is shown, never kept"
    );
}

#[tokio::test]
async fn a_wallet_outside_the_tenant_s_lists_is_not_followed_and_two_tenants_see_only_their_own() {
    let rows = vec![stored(WHALE, position_token(1), micros(10), PositionState::Known).unwrap()];
    let mut tracked = Tracked::start(rows, NOWHERE).await.unwrap();
    let first = tracked.store.ensure_default_tenant(START).await.unwrap();
    let second = tracked
        .store
        .create_tenant(&TenantSlug::new("second").unwrap(), START)
        .await
        .unwrap();
    tracked.list(first, &[WHALE]).await.unwrap();
    tracked.list(second, &[OTHER]).await.unwrap();
    tracked.follow(WHALE).await.unwrap();
    let mine = tracked.view.wallet_status(first, WHALE).await.unwrap();
    assert_eq!(
        sized(&mine),
        [(position_token(1), micros(10), PositionState::Known)]
    );
    // The tracker follows WHALE for the first tenant only; nobody follows SOMEONE.
    for (tenant, wallet) in [
        (first, OTHER),
        (first, SOMEONE),
        (second, WHALE),
        (second, SOMEONE),
    ] {
        assert_eq!(
            tracked.view.wallet_status(tenant, wallet).await,
            Err(WalletStatusError::NotFollowed),
            "{wallet}"
        );
    }
    // A wallet the tenant follows that no rule covers yet waits its turn, with nothing tracked.
    assert_eq!(
        tracked.view.wallet_status(second, OTHER).await,
        Ok(WalletStatus {
            wallet: OTHER,
            seeding: Seeding::Queued,
            covered_from: None,
            positions: Vec::new(),
            last_audit: None,
            last_audit_outcome: None,
        })
    );
    // A tenant without lists follows nothing.
    let third = tracked
        .store
        .create_tenant(&TenantSlug::new("third").unwrap(), START)
        .await
        .unwrap();
    assert_eq!(
        tracked.view.wallet_status(third, WHALE).await,
        Err(WalletStatusError::NotFollowed)
    );
}

#[tokio::test]
async fn the_board_shows_when_and_how_each_wallet_s_last_audit_ended() {
    let api = FakeDataApi::spawn().await.unwrap();
    // WHALE's OPEN read is whole, OTHER's has a row that does not parse, SOMEONE's fails.
    let (whole, partial) = (WHALE.to_string(), OTHER.to_string());
    api.on("/v2/positions", move |request| {
        let user = request
            .query
            .iter()
            .find_map(|(key, value)| (key == "user").then_some(value));
        let (status, body): (u16, &[u8]) = match user {
            Some(user) if *user == whole => {
                (200, br#"{"data":[],"pagination":{"has_more":false}}"#)
            }
            Some(user) if *user == partial => {
                (200, br#"{"data":[{}],"pagination":{"has_more":false}}"#)
            }
            _ => (404, b""),
        };
        Reply::Body {
            status,
            headers: Vec::new(),
            body: body.to_vec(),
        }
    });
    let wallets = [WHALE, OTHER, SOMEONE];
    let rows = wallets
        .iter()
        .map(|wallet| stored(*wallet, position_token(1), micros(1), PositionState::Known))
        .collect::<TestResult<Vec<_>>>()
        .unwrap();
    let mut tracked = Tracked::start(rows, &api.origin()).await.unwrap();
    let tenant = tracked.store.ensure_default_tenant(START).await.unwrap();
    tracked.list(tenant, &wallets).await.unwrap();
    for wallet in wallets {
        tracked.follow(wallet).await.unwrap();
    }
    let audits = |tracked: &Tracked| {
        wallets.map(|wallet| {
            tracked
                .board
                .borrow()
                .get(&wallet)
                .map(|status| (status.last_audit, status.last_audit_outcome))
        })
    };
    assert_eq!(audits(&tracked), [Some((None, None)); 3]);
    // An hour on, with the chain cursor known, every wallet is audited.
    let cursor = block(SEED + 1, tracked.now);
    tracked
        .health
        .send_modify(|health| health.cursor = Some(cursor));
    tracked.now = tracked.now.saturating_add(AUDIT_EVERY);
    let at = tracked.now;
    tracked
        .until("every audit ended", |board| {
            wallets.iter().all(|wallet| {
                board
                    .get(wallet)
                    .is_some_and(|status| status.last_audit.is_some())
            })
        })
        .await
        .unwrap();
    assert_eq!(
        audits(&tracked),
        [
            AuditOutcome::Complete,
            AuditOutcome::Incomplete,
            AuditOutcome::Failed
        ]
        .map(|outcome| Some((Some(at), Some(outcome))))
    );
    let status = tracked.view.wallet_status(tenant, OTHER).await.unwrap();
    assert_eq!(
        (status.last_audit, status.last_audit_outcome),
        (Some(at), Some(AuditOutcome::Incomplete))
    );
}

#[tokio::test]
async fn the_wallet_view_follows_each_seeding_stage() {
    let api = FakeDataApi::spawn().await.unwrap();
    // OTHER's OPEN read never answers; SOMEONE's fails at once.
    let hanging = OTHER.to_string();
    api.on("/v2/positions", move |request| {
        if request
            .query
            .iter()
            .any(|(key, value)| key == "user" && *value == hanging)
        {
            Reply::Hang
        } else {
            Reply::Body {
                status: 404,
                headers: Vec::new(),
                body: Vec::new(),
            }
        }
    });
    let mut tracked = Tracked::start(Vec::new(), &api.origin()).await.unwrap();
    let tenant = tracked.store.ensure_default_tenant(START).await.unwrap();
    tracked.list(tenant, &[OTHER, SOMEONE]).await.unwrap();
    tracked.cover(OTHER);
    tracked.cover(SOMEONE);
    // Their stored rows are being read.
    tracked.poll();
    for wallet in [OTHER, SOMEONE] {
        let status = tracked.view.wallet_status(tenant, wallet).await.unwrap();
        assert_eq!(status.seeding, Seeding::Queued, "{wallet}");
        assert_eq!(status.covered_from, Some(BlockNumber::new(SEED + 1)));
    }
    let first = tracked.now;
    tracked
        .until("one read runs and one failed", |board| {
            board.get(&OTHER).map(|status| status.seeding)
                == Some(Seeding::Running { since: first })
                && board.get(&SOMEONE).map(|status| status.seeding)
                    == Some(Seeding::Failed { at: first })
        })
        .await
        .unwrap();
    // The failed read is tried again; the running one keeps its start.
    tracked.now = tracked.now.saturating_add(RETRY_AFTER);
    let second = tracked.now;
    tracked
        .until("the second try failed", |board| {
            board.get(&SOMEONE).map(|status| status.seeding) == Some(Seeding::Failed { at: second })
        })
        .await
        .unwrap();
    assert_eq!(
        tracked
            .board
            .borrow()
            .get(&OTHER)
            .map(|status| status.seeding),
        Some(Seeding::Running { since: first })
    );
    // The third failure gives the OPEN read up: only tokens that move are seeded.
    tracked.now = tracked.now.saturating_add(RETRY_AFTER);
    let third = tracked.now;
    tracked
        .until("seeding is done", |board| {
            board.get(&SOMEONE).map(|status| status.seeding)
                == Some(Seeding::Done {
                    at: third,
                    block: BlockNumber::new(SEED),
                })
        })
        .await
        .unwrap();
    let status = tracked.view.wallet_status(tenant, SOMEONE).await.unwrap();
    assert!(status.positions.is_empty());
}

#[test]
fn the_failover_line_says_it_reads_s1_while_no_fresh_provider_carries_it() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    assert!(steady(&mut probe, &mut chain, &mut number, (0, 4), 900).is_empty());
    let standing_by = probe.part(SourcePart::Failover).unwrap();
    assert_eq!(standing_by.state, PartState::Healthy);
    // A takeover, and the CU governor moves S1 off the standby: the poller reads S1.
    chain.health.providers[0].state = ProviderState::Stale;
    chain.health.providers[0].carrying = false;
    chain.health.providers[1].carrying = true;
    chain.health.providers[1].cu_days_left = Some(9);
    chain.health.providers[1].trades_moved_off = true;
    let events = steady(&mut probe, &mut chain, &mut number, (4, 20), 900);
    assert!(
        events
            .iter()
            .any(|event| summary(event).3.contains(&"failover".to_owned())),
        "{events:?}"
    );
    let reading = probe.part(SourcePart::Failover).unwrap();
    assert_eq!(reading.state, PartState::Degraded);
    let note = reading.last_error.unwrap();
    assert!(
        note.contains("reads trades every 3 s") && !note.contains("standing by"),
        "{note}"
    );
    // The hot provider carries S1 again: the poller stops, and so does the line.
    chain.health.providers[0].state = ProviderState::Fresh;
    chain.health.providers[0].carrying = true;
    chain.health.providers[1].carrying = false;
    chain.health.providers[1].trades_moved_off = false;
    steady(&mut probe, &mut chain, &mut number, (20, 40), 900);
    assert_eq!(
        probe.part(SourcePart::Failover).unwrap().state,
        PartState::Healthy
    );
}

#[test]
fn the_failover_line_stands_by_for_s1_moved_off_with_no_taker_rule() {
    let mut probe = Probe::new(&[Needed::WalletActivity]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    chain.health.providers[0].state = ProviderState::Stale;
    chain.health.providers[0].carrying = false;
    chain.health.providers[1].carrying = true;
    chain.health.providers[1].trades_moved_off = true;
    steady(&mut probe, &mut chain, &mut number, (0, 20), 900);
    assert_eq!(
        probe.part(SourcePart::Failover).unwrap().state,
        PartState::Healthy
    );
}

#[test]
fn the_failover_line_follows_s1_reads_through_the_last_fresh_providers_loss() {
    let mut probe = Probe::new(&[Needed::TakerTrades]);
    let mut chain = Chain::new().unwrap();
    let mut number = 100;
    chain.health.providers[0].state = ProviderState::Stale;
    chain.health.providers[0].carrying = false;
    chain.health.providers[1].carrying = true;
    chain.health.providers[1].trades_moved_off = true;
    steady(&mut probe, &mut chain, &mut number, (0, 20), 900);
    assert_eq!(
        probe.part(SourcePart::Failover).unwrap().state,
        PartState::Degraded
    );
    // The standby goes stale too: the poller reads S1 on, then for the chain-down episode.
    chain.health.providers[1].state = ProviderState::Stale;
    let mut notes = Vec::new();
    for second in 20..40 {
        probe.check(at(second), &chain);
        let reading = probe.part(SourcePart::Failover).unwrap();
        assert_eq!(reading.state, PartState::Degraded, "at {second} s");
        notes.push(reading.last_error.unwrap_or_default());
    }
    assert!(
        notes.iter().all(|note| !note.contains("standing by")),
        "{notes:?}"
    );
    assert!(notes[0].contains("reads trades every 3 s"), "{notes:?}");
    assert!(
        notes
            .last()
            .is_some_and(|note| note.contains("every chain provider is stale")),
        "{notes:?}"
    );
}
