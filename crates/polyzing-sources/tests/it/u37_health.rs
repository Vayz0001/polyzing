//! U37 (milestone 2): source health transitions under ManualClock, one system event per transition,
//! no clock skew from a stalled provider.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::SourceRef;
use polyzing_core::event::kinds::{EventKind, SystemEvent, SystemKind};
use polyzing_core::ids::{BlockHash, BlockNumber};
use polyzing_core::rules::interest::{SourceInterest, SourcePart as Needed};
use polyzing_core::seams::{
    ChainBlock, MarketQuery, MarketSearch, MarketSearchError, MarketSlug, PartHealth, PartState,
    SourceHealth, SourcePart, stop_signal,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::chain::finality::FinalityState;
use polyzing_sources::chain::pipeline::ChainStats;
use polyzing_sources::chain::provider::ProviderRole;
use polyzing_sources::chain::{ChainHealth, ProviderHealth, ProviderName, ProviderState};
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::data_api::reconcile::ReconcileStats;
use polyzing_sources::data_api::tokens::TokenResolver;
use polyzing_sources::gamma::catalogue::Catalogue;
use polyzing_sources::gamma::client::GammaClient;
use polyzing_sources::health::{
    self, CU_DAYS_LEFT, ChainWatches, Condition, ENGINE_BACKPRESSURE, FINALITY_LAG_BLOCKS,
    HealthDeps, Monitor, Reading, ReconcileWatch, STALLED_WALLETS, SWEEP_FOUND_UNSEEN_TOTAL,
    TRADES_MOVED_OFF, TRADES_SILENT_SECONDS, chain_readings, needed,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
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

    fn readings(&self, now: UtcMillis) -> BTreeMap<SourcePart, Reading> {
        chain_readings(&self.health, &self.stats, now)
    }
}

/// A monitor checked against a chain as the health task would.
struct Probe {
    monitor: Monitor,
    needed: BTreeSet<SourcePart>,
    off: BTreeSet<SourcePart>,
}

impl Probe {
    fn new(parts: &[Needed]) -> Self {
        Self {
            monitor: Monitor::new(START),
            needed: needed(&interest(parts)),
            off: BTreeSet::new(),
        }
    }

    fn check(&mut self, now: UtcMillis, chain: &Chain) -> Vec<SystemEvent> {
        let readings = chain.readings(now);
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
    assert_eq!(
        check(7, Condition::Starting, &mut readings),
        [(
            SystemKind::FeedRecovered,
            Severity::Info,
            "recovered".to_owned()
        )]
    );
    assert!(check(8, Condition::Healthy, &mut readings).is_empty());
    // A degraded part no rule needs any more recovers by going idle.
    assert!(!check(9, Condition::Degraded, &mut readings).is_empty());
    let left = probe
        .monitor
        .check(at(10), &BTreeSet::new(), &BTreeSet::new(), &readings);
    assert_eq!(
        left.iter().map(summary).collect::<Vec<_>>(),
        [(
            SystemKind::FeedRecovered,
            Severity::Info,
            "recovered".to_owned(),
            names(&[SourcePart::ClobBooks])
        )]
    );
    assert_eq!(
        left[0].details["recovered_from"],
        serde_json::json!({"clob_books": "degraded"})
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

/// A health task on a ManualClock over a real store with the default tenant.
struct Running {
    clock: ManualClock,
    lane: Arc<Lane>,
    chain: watch::Sender<ChainHealth>,
    board: health::HealthBoard,
    _stats: watch::Sender<ChainStats>,
    _interest: watch::Sender<Arc<SourceInterest>>,
    _reports: watch::Sender<BTreeMap<SourcePart, Reading>>,
    _stop: polyzing_core::seams::StopTrigger,
    tenant: polyzing_core::ids::TenantId,
    _dir: TempDir,
}

impl Running {
    async fn start(parts: &[Needed], reports: BTreeMap<SourcePart, Reading>) -> TestResult<Self> {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let dir = TempDir::new()?;
        let store = Arc::new(
            SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&shared)).await?,
        );
        let tenant = store.ensure_default_tenant(START).await?;
        let lane = Lane::new(Arc::clone(&store));
        let start = Chain::new()?;
        let (chain, health) = watch::channel(start.health);
        let (stats_tx, stats) = watch::channel(start.stats);
        let (interest_tx, interest) = watch::channel(Arc::new(interest(parts)));
        let (reports_tx, reports) = watch::channel(reports);
        let (stop, signal) = stop_signal();
        let task = health::spawn(
            HealthDeps {
                clock: shared,
                store,
                facts: Arc::clone(&lane) as _,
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
            chain,
            board: task.board,
            _stats: stats_tx,
            _interest: interest_tx,
            _reports: reports_tx,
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
    let events = running.events();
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
        ]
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
