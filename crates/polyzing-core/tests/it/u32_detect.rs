//! U32 (milestone 2): detector windows and edges.

#![cfg(test)]

use std::time::Duration;

use polyzing_core::book::{
    Best, Book, ChangeOutcome, Level, LevelChange, Origin, PriceChange, Snapshot, SnapshotOutcome,
    Tick,
};
use polyzing_core::clock::UtcMillis;
use polyzing_core::detect::depth::DepthChange;
use polyzing_core::detect::price_move::PriceMove;
use polyzing_core::detect::registry::{
    Detector, DetectorSpec, RegisterError, Registration, Registry, SpecError,
};
use polyzing_core::detect::window::{Bucket, DetectorWindow, MAX_SKEW, Window, observation_time};
use polyzing_core::entitlements::{Cap, LimitExceeded, LimitKind, Limits};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::kinds::{Edge, EventKind, SignalEdge};
use polyzing_core::ids::{
    DestinationId, EventId, ListId, RuleId, RuleVersion, SourceId, TenantId, TokenId,
};
use polyzing_core::money::{Bps, Price, Shares, SignedUsdc, Usdc, parse_strict};
use polyzing_core::rules::ast::{BookPrice, ListKind, OnUnknown, RuleBody};
use polyzing_core::rules::catalog::{FactType, TriggerKind, facts, facts_schema};
use polyzing_core::rules::compile::{
    AnyRules, BookSide, CompiledFrequency, CompiledRule, CompiledSeverity, CompiledTrigger,
    DepthDirection, DestinationRef, FireMode, MoveDirection, Rearm, RefResolver, Selector, compile,
    parse_json,
};
use polyzing_core::severity::{Scope, Severity};
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::RngSeed;
use serde_json::{Value, json};
use uuid::Uuid;

/// 2025-11-30T12:00:00Z.
const T0: i64 = 1_764_504_000_000;

fn at(seconds: i64) -> UtcMillis {
    UtcMillis::from_millis(T0 + seconds * 1_000)
}

/// A price in thousandths: `p(495)` is 0.495.
fn p(thousandths: u32) -> Price {
    Price::from_micros(thousandths * 1_000).unwrap()
}

fn shares(whole: i64) -> Shares {
    Shares::from_micros(whole * 1_000_000).unwrap()
}

fn usd(whole: i64) -> Usdc {
    Usdc::from_micros(whole * 1_000_000).unwrap()
}

fn tick(thousandths: u32) -> Tick {
    Tick::new(p(thousandths)).unwrap()
}

fn rule(n: u128) -> RuleId {
    RuleId::from_uuid(Uuid::from_u128(n))
}

fn tenant(n: u128) -> TenantId {
    TenantId::from_uuid(Uuid::from_u128(n))
}

fn version(n: u32) -> RuleVersion {
    RuleVersion::new(n).unwrap()
}

const TOKEN: TokenId = TokenId::from_be_bytes([0x9d; 32]);

fn rearm(clear_after: u64) -> Rearm {
    Rearm {
        clear_after: Duration::from_secs(clear_after),
        clear_ratio: "0.8".parse().unwrap(),
    }
}

/// A best-bid move of `delta` thousandths over one minute.
fn bid_move(direction: MoveDirection, delta: u32, clear_after: u64) -> DetectorSpec {
    DetectorSpec {
        detector: Detector::PriceMove(PriceMove {
            price: BookPrice::BestBid,
            direction,
            delta: p(delta),
        }),
        window: DetectorWindow::OneMinute,
        rearm: rearm(clear_after),
    }
}

/// Bid depth within 0.02 of the best bid growing by `delta` dollars over 10 seconds.
fn bid_wall(delta: i64) -> DetectorSpec {
    DetectorSpec {
        detector: Detector::DepthChange(DepthChange {
            side: BookSide::Bid,
            band_width: p(20),
            direction: DepthDirection::Grow,
            delta_usd: usd(delta),
        }),
        window: DetectorWindow::TenSeconds,
        rearm: rearm(10),
    }
}

fn levels(levels: &[(u32, i64)]) -> Vec<Level> {
    levels
        .iter()
        .map(|&(price, size)| Level {
            price: p(price),
            size: shares(size),
        })
        .collect()
}

/// One token's book and detectors, as a market-state shard holds them.
struct Shard {
    token: TokenId,
    book: Book,
    registry: Registry,
}

impl Shard {
    fn new(tick: Tick) -> Self {
        Self {
            token: TOKEN,
            book: Book::new(tick),
            registry: Registry::new(),
        }
    }

    fn register(&mut self, rule_id: RuleId, spec: DetectorSpec) {
        self.registry
            .register(
                Registration {
                    tenant: tenant(1),
                    rule_id,
                    rule_version: version(1),
                    token: self.token,
                    spec,
                },
                &Limits::default(),
            )
            .unwrap();
    }

    fn observe(&mut self, seconds: i64) -> Vec<SignalEdge> {
        let mut edges = Vec::new();
        self.registry
            .observe(&self.token, &self.book, at(seconds), &mut edges);
        edges
    }

    fn snapshot(
        &mut self,
        seconds: i64,
        bids: &[(u32, i64)],
        asks: &[(u32, i64)],
    ) -> Vec<SignalEdge> {
        let snapshot = Snapshot {
            timestamp: at(seconds),
            bids: levels(bids),
            asks: levels(asks),
            tick: None,
        };
        self.book.apply_snapshot(&snapshot, Origin::Socket);
        self.observe(seconds)
    }

    /// A `price_change` frame setting bid levels, reporting the best levels the book will have.
    fn bids(&mut self, seconds: i64, changes: &[(u32, i64)]) -> Vec<SignalEdge> {
        let mut expected = self.book.clone();
        let mut frame = PriceChange {
            timestamp: at(seconds),
            changes: changes
                .iter()
                .map(|&(price, size)| LevelChange {
                    side: BookSide::Bid,
                    price: p(price),
                    size: shares(size),
                })
                .collect(),
            reported: None,
        };
        expected.apply_price_change(&frame);
        frame.reported = Some(expected.best());
        assert_eq!(self.book.apply_price_change(&frame), ChangeOutcome::Applied);
        self.observe(seconds)
    }
}

/// Each edge as `(rule, edge, incident)`.
fn summary(edges: &[SignalEdge]) -> Vec<(RuleId, Edge, u32)> {
    edges
        .iter()
        .map(|edge| (edge.rule_id, edge.edge, edge.incident))
        .collect()
}

/// Bids 0.50, 0.47, 0.44 and 0.38, 100 each; one ask at 0.60.
fn ladder(shard: &mut Shard) -> Vec<SignalEdge> {
    shard.snapshot(
        0,
        &[(500, 100), (470, 100), (440, 100), (380, 100)],
        &[(600, 100)],
    )
}

// The window against a brute force over every value it saw, on generated sequences.

/// What a generated step does to the window.
#[derive(Clone, Copy, Debug)]
enum Step {
    Observe(u32),
    Interrupt,
    Advance,
}

fn steps() -> impl Strategy<Value = Vec<(i64, Step)>> {
    // Mostly a few seconds on, sometimes backwards, sometimes past a window or two.
    let seconds = prop_oneof![18 => 0..4_i64, 1 => -5..0_i64, 1 => 10..7_200_i64];
    // Small values make ties common; a few span the whole price range.
    let value = prop_oneof![3 => 0..8_u32, 1 => 0..=1_000_000_u32];
    let step = prop_oneof![
        8 => value.prop_map(Step::Observe),
        1 => Just(Step::Interrupt),
        1 => Just(Step::Advance),
    ];
    prop::collection::vec((seconds, step), 1..600)
}

/// The current value, minimum and maximum over `log` at bucket `now` with `span` buckets: each
/// observed value holds from its bucket up to the bucket of the next observation or
/// interruption, both included, and the last one holds until `now` unless interrupted.
fn brute(log: &[(i64, Step)], now: i64, span: i64) -> (Option<u32>, Option<u32>, Option<u32>) {
    let ends: Vec<_> = log
        .iter()
        .filter(|(_, step)| !matches!(step, Step::Advance))
        .collect();
    let mut values = Vec::new();
    for (index, (bucket, step)) in ends.iter().enumerate() {
        let Step::Observe(value) = step else { continue };
        let end = ends.get(index + 1).map_or(now, |(next, _)| *next);
        if *bucket <= now && end > now - span {
            values.push(*value);
        }
    }
    let current = match ends.last() {
        Some((_, Step::Observe(value))) => Some(*value),
        _ => None,
    };
    (
        current,
        values.iter().copied().min(),
        values.iter().copied().max(),
    )
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        rng_seed: RngSeed::Fixed(32),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn window_extrema_equal_brute_force(
        window in select(DetectorWindow::ALL.to_vec()),
        steps in steps(),
    ) {
        let span = i64::from(window.seconds());
        let mut sut = Window::new(window);
        let mut log = Vec::new();
        let mut now = 1_000_000_i64;
        for (round, (seconds, step)) in steps.into_iter().enumerate() {
            let proposed = now + seconds;
            // Any millisecond of a second falls in that second's bucket.
            let bucket = Bucket::of(UtcMillis::from_millis(proposed * 1_000 + 999));
            prop_assert_eq!(bucket.get(), proposed);
            now = now.max(proposed);
            match step {
                Step::Observe(value) => sut.observe(bucket, value),
                Step::Interrupt => sut.interrupt(bucket),
                Step::Advance => prop_assert_eq!(sut.advance(bucket).get(), now),
            }
            log.push((now, step));
            prop_assert_eq!(
                (sut.current(), sut.low(), sut.high()),
                brute(&log, now, span),
                "round {}", round
            );
        }
        sut.clear();
        prop_assert_eq!((sut.current(), sut.low(), sut.high()), (None, None, None));
    }

    #[test]
    fn any_token_makes_a_group_key(bytes in any::<[u8; 32]>()) {
        let mut registry = Registry::new();
        for token in [TokenId::from_be_bytes(bytes), TokenId::from_be_bytes([0xff; 32])] {
            let registration = Registration {
                tenant: tenant(1),
                rule_id: rule(1),
                rule_version: version(1),
                token,
                spec: bid_wall(100),
            };
            prop_assert_eq!(registry.register(registration, &Limits::default()), Ok(()));
            prop_assert!(registry.watches(&token));
        }
    }

    #[test]
    fn registration_order_does_not_change_any_rule_s_edges(
        order in Just(order_specs()).prop_shuffle(),
    ) {
        prop_assert_eq!(edges_by_rule(&order), edges_by_rule(&order_specs()));
    }
}

fn order_specs() -> Vec<(RuleId, DetectorSpec)> {
    vec![
        (rule(1), bid_move(MoveDirection::Down, 50, 10)),
        (rule(2), bid_move(MoveDirection::Down, 30, 30)),
        (rule(3), bid_move(MoveDirection::Either, 60, 10)),
        (rule(4), bid_wall(100)),
        (rule(5), bid_move(MoveDirection::Up, 30, 10)),
    ]
}

/// The edges of rules registered in `order` over one fixed sequence of frames, by rule.
fn edges_by_rule(order: &[(RuleId, DetectorSpec)]) -> Vec<(RuleId, Edge, u32)> {
    let mut shard = Shard::new(tick(10));
    for (id, spec) in order {
        shard.register(*id, *spec);
    }
    let mut edges = ladder(&mut shard);
    edges.extend(shard.bids(10, &[(500, 0)]));
    edges.extend(shard.bids(20, &[(470, 0)]));
    edges.extend(shard.bids(25, &[(490, 100)]));
    for second in (30..=150).step_by(5) {
        edges.extend(shard.observe(second));
    }
    let mut edges = summary(&edges);
    edges.sort_by_key(|(id, _, _)| *id);
    edges
}

#[test]
fn the_fixed_frames_give_rules_edges_to_compare() {
    let edges = edges_by_rule(&order_specs());
    assert!(edges.len() >= 6, "{edges:?}");
}

#[test]
fn buckets_are_whole_seconds_rounded_down() {
    assert_eq!(Bucket::of(UtcMillis::from_millis(1_999)).get(), 1);
    assert_eq!(Bucket::of(UtcMillis::from_millis(2_000)).get(), 2);
    assert_eq!(Bucket::of(UtcMillis::from_millis(-1)).get(), -1);
}

#[test]
fn observations_use_server_time_unless_it_is_more_than_five_seconds_off() {
    let local = at(100);
    assert_eq!(observation_time(at(98), local), at(98));
    assert_eq!(observation_time(local, local), local);
    let edge = UtcMillis::from_millis(local.as_millis() + 5_000);
    assert_eq!(observation_time(edge, local), edge);
    let ahead = UtcMillis::from_millis(local.as_millis() + 5_001);
    assert_eq!(observation_time(ahead, local), local);
    assert_eq!(observation_time(at(94), local), local);
    assert_eq!(MAX_SKEW, Duration::from_secs(5));
}

#[test]
fn detector_windows_are_the_fixed_set() {
    let names: Vec<_> = DetectorWindow::ALL.iter().map(|w| w.as_str()).collect();
    assert_eq!(names, ["10s", "30s", "1m", "5m", "15m", "1h"]);
    for window in DetectorWindow::ALL {
        assert_eq!(
            DetectorWindow::from_duration(window.as_duration()),
            Some(window)
        );
        assert_eq!(
            window.as_duration(),
            Duration::from_secs(u64::from(window.seconds()))
        );
    }
    for seconds in [0, 1, 9, 11, 45, 59, 61, 7_200] {
        assert_eq!(
            DetectorWindow::from_duration(Duration::from_secs(seconds)),
            None
        );
    }
    assert_eq!(
        DetectorWindow::from_duration(Duration::from_millis(10_500)),
        None
    );
}

fn compiled(trigger: CompiledTrigger, rearm: Option<Rearm>) -> CompiledRule {
    CompiledRule {
        trigger,
        condition: None,
        notional_floor: None,
        frequency: CompiledFrequency {
            mode: FireMode::EveryTime,
            max_fires: None,
            max_age: None,
            rearm,
        },
        severity: CompiledSeverity::Fixed(Severity::Warn),
        on_unknown: OnUnknown::Skip,
        expires_at: None,
        routes: Vec::new(),
        labels: Vec::new(),
        any_subject: false,
    }
}

fn price_trigger(window: u64) -> CompiledTrigger {
    CompiledTrigger::BookPriceMove {
        tokens: Selector::Ids(vec![TOKEN]),
        price: BookPrice::BestAsk,
        direction: MoveDirection::Up,
        delta: p(30),
        window: Duration::from_secs(window),
    }
}

#[test]
fn a_spec_comes_from_a_compiled_detector_rule_and_only_with_a_fixed_window() {
    let spec = DetectorSpec::from_rule(&compiled(price_trigger(60), Some(rearm(20)))).unwrap();
    assert_eq!(
        spec,
        DetectorSpec {
            detector: Detector::PriceMove(PriceMove {
                price: BookPrice::BestAsk,
                direction: MoveDirection::Up,
                delta: p(30),
            }),
            window: DetectorWindow::OneMinute,
            rearm: rearm(20),
        }
    );
    let depth = CompiledTrigger::BookDepthChange {
        tokens: Selector::Ids(vec![TOKEN]),
        side: BookSide::Ask,
        band_width: p(20),
        direction: DepthDirection::Shrink,
        delta_usd: usd(5_000),
        window: Duration::from_secs(900),
    };
    let spec = DetectorSpec::from_rule(&compiled(depth, Some(rearm(900)))).unwrap();
    assert_eq!(spec.window, DetectorWindow::FifteenMinutes);
    assert!(
        matches!(spec.detector, Detector::DepthChange(change) if change.delta_usd == usd(5_000))
    );

    assert_eq!(
        DetectorSpec::from_rule(&compiled(price_trigger(45), Some(rearm(45)))),
        Err(SpecError::Window(Duration::from_secs(45)))
    );
    assert_eq!(
        DetectorSpec::from_rule(&compiled(price_trigger(60), None)),
        Err(SpecError::NoRearm)
    );
    let system = CompiledTrigger::System { kinds: Vec::new() };
    assert_eq!(
        DetectorSpec::from_rule(&compiled(system, None)),
        Err(SpecError::NotADetector(TriggerKind::System))
    );
}

/// A tenant with no destinations, lists or sources.
struct NoRefs;

impl RefResolver for NoRefs {
    fn destination(&self, _id: DestinationId) -> Option<DestinationRef<'_>> {
        None
    }

    fn list(&self, _id: ListId) -> Option<ListKind> {
        None
    }

    fn has_source(&self, _id: SourceId) -> bool {
        false
    }

    fn auto_route(&self) -> &[DestinationId] {
        &[]
    }

    fn any_rules(&self) -> AnyRules {
        AnyRules {
            tenant: 0,
            instance: 0,
            instance_cap: Cap::Unlimited,
        }
    }
}

/// Whether compile accepts a `kind` detector rule with `window`, which must then make a detector
/// spec; compile may refuse only the window.
fn compiles_with_window(kind: &str, window: &str) -> bool {
    let trigger = match kind {
        "book.price_move" => json!({"kind": kind, "tokens": {"ids": [TOKEN.to_string()]},
            "price": "best_bid", "direction": "down", "delta": "0.05", "window": window}),
        _ => json!({"kind": kind, "tokens": {"ids": [TOKEN.to_string()]}, "side": "bid",
            "band": {"from": "best", "width": "0.02"}, "direction": "grow",
            "delta_usd": "20000", "window": window}),
    };
    let rule = json!({"schema": "polyzing.rule/v1", "name": "Window", "trigger": trigger,
        "severity": "warn", "routes": []});
    let body: RuleBody = parse_json(&rule).unwrap();
    match compile(&body, &NoRefs, &Limits::default()) {
        Ok(compiled) => {
            // from_rule refuses a window that is not a DetectorWindow.
            let spec = DetectorSpec::from_rule(&compiled);
            assert!(spec.is_ok(), "{kind} {window}: {spec:?}");
            true
        }
        Err(errors) => {
            assert!(
                errors
                    .iter()
                    .all(|error| error.pointer == "/trigger/window"),
                "{kind} {window}: {errors:?}"
            );
            false
        }
    }
}

#[test]
fn every_window_compile_accepts_is_a_detector_window() {
    let accepted: Vec<_> = (1..=7_200_u64)
        .filter(|seconds| compiles_with_window("book.price_move", &format!("{seconds}s")))
        .map(Duration::from_secs)
        .collect();
    let windows: Vec<_> = DetectorWindow::ALL
        .iter()
        .map(|window| window.as_duration())
        .collect();
    assert_eq!(accepted, windows);
    for window in DetectorWindow::ALL {
        for kind in ["book.price_move", "book.depth_change"] {
            assert!(
                compiles_with_window(kind, window.as_str()),
                "{kind} {window:?}"
            );
        }
    }
    for refused in ["2m", "90m", "2h", "1d"] {
        assert!(
            !compiles_with_window("book.depth_change", refused),
            "{refused}"
        );
    }
}

#[test]
fn a_rule_registered_on_a_known_false_reading_fires_at_the_next_crossing() {
    let mut shard = Shard::new(tick(10));
    let edited = rule(1);
    let added = rule(2);
    shard.register(edited, bid_move(MoveDirection::Down, 50, 10));
    ladder(&mut shard);
    assert!(shard.bids(10, &[(500, 0)]).is_empty(), "0.03 is not 0.05");
    // A new rule on the shared key, and an edit: version 2 comes before version 1 goes.
    shard.register(added, bid_move(MoveDirection::Down, 50, 10));
    shard
        .registry
        .register(
            Registration {
                tenant: tenant(1),
                rule_id: edited,
                rule_version: version(2),
                token: TOKEN,
                spec: bid_move(MoveDirection::Down, 50, 10),
            },
            &Limits::default(),
        )
        .unwrap();
    shard.registry.unregister(edited, version(1));
    let fired = shard.bids(20, &[(470, 0)]);
    assert_eq!(
        summary(&fired),
        [(added, Edge::Crossed, 1), (edited, Edge::Crossed, 1)]
    );
    assert_eq!(fired[1].rule_version, version(2));
}

#[test]
fn a_depth_rule_registered_on_a_known_false_reading_fires_at_the_next_crossing() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_wall(100));
    wall_book(&mut shard);
    assert!(
        shard.bids(1, &[(490, 1_090)]).is_empty(),
        "$44.10 more is not $100"
    );
    shard.register(rule(2), bid_wall(100));
    assert_eq!(
        summary(&shard.bids(2, &[(490, 1_300)])),
        [(rule(1), Edge::Crossed, 1), (rule(2), Edge::Crossed, 1)]
    );
}

#[test]
fn a_waiting_rule_arms_below_its_threshold_not_only_below_its_clear_level() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_move(MoveDirection::Down, 50, 10));
    shard.snapshot(
        0,
        &[(500, 100), (460, 100), (450, 100), (440, 100)],
        &[(600, 100)],
    );
    assert!(shard.bids(10, &[(500, 0)]).is_empty(), "0.04 is not 0.05");
    assert_eq!(
        summary(&shard.bids(20, &[(460, 0)])),
        [(rule(1), Edge::Crossed, 1)]
    );
    // Registered while the move is exactly the threshold, it waits: a deeper fall without a
    // reading below 0.05 first fires nothing.
    shard.register(rule(2), bid_move(MoveDirection::Down, 50, 10));
    assert!(shard.observe(21).is_empty());
    assert!(shard.bids(22, &[(450, 0)]).is_empty());
    // 0.04 is below the threshold, though not below the clear level (0.8 x 0.05): it arms.
    assert!(shard.bids(30, &[(460, 100)]).is_empty());
    assert_eq!(
        summary(&shard.bids(31, &[(460, 0)])),
        [(rule(2), Edge::Crossed, 1)]
    );
}

#[test]
fn an_older_rest_snapshot_does_not_roll_back_a_newer_tick() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_wall(100));
    wall_book(&mut shard);
    shard.book.tick_size_change(tick(1), at(1));
    let rest = Snapshot {
        timestamp: at(0),
        bids: levels(&[(500, 1_000), (490, 1_000), (470, 1_000)]),
        asks: levels(&[(550, 1_000)]),
        tick: Some(tick(10)),
    };
    assert_eq!(
        shard.book.apply_snapshot(&rest, Origin::Rest),
        SnapshotOutcome::Stale
    );
    assert_eq!(shard.book.tick(), tick(1));
    assert!(shard.observe(1).is_empty());
    // The best bid moves two 0.001 ticks: Unknown, though the band gains $1,004.
    assert!(shard.bids(2, &[(502, 2_000)]).is_empty());
}

#[test]
fn a_size_only_change_at_a_desynced_best_keeps_its_clear_timer() {
    let run = |size: i64| {
        let mut shard = Shard::new(tick(10));
        let falls = rule(1);
        shard.register(falls, bid_move(MoveDirection::Down, 50, 10));
        ladder(&mut shard);
        shard.bids(10, &[(500, 0)]);
        assert_eq!(
            summary(&shard.bids(20, &[(470, 0)])),
            [(falls, Edge::Crossed, 1)]
        );
        // At 70 the move is 0.03, under the clear level: the 10 s start.
        assert!(shard.observe(70).is_empty());
        // A frame reports another best ask: the book desyncs, and the bid stays the reported 0.44.
        let mismatch = PriceChange {
            timestamp: at(71),
            changes: vec![LevelChange {
                side: BookSide::Ask,
                price: p(600),
                size: shares(50),
            }],
            reported: Some(Best {
                bid: Some(p(440)),
                ask: Some(p(590)),
            }),
        };
        assert_eq!(
            shard.book.apply_price_change(&mismatch),
            ChangeOutcome::Mismatch
        );
        assert!(shard.observe(71).is_empty());
        // A frame without a report changes the level at the reported best bid.
        let at_best = PriceChange {
            timestamp: at(75),
            changes: vec![LevelChange {
                side: BookSide::Bid,
                price: p(440),
                size: shares(size),
            }],
            reported: None,
        };
        assert_eq!(
            shard.book.apply_price_change(&at_best),
            ChangeOutcome::Applied
        );
        assert!(shard.observe(75).is_empty());
        summary(&shard.observe(80))
    };
    assert_eq!(
        run(50),
        [(rule(1), Edge::Cleared, 1)],
        "a new size keeps the best and the timer"
    );
    assert_eq!(
        run(0),
        [],
        "a removal leaves the bid unknown and restarts the timer"
    );
}

#[test]
fn a_rule_registered_while_its_side_is_unknown_waits() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_move(MoveDirection::Down, 50, 10));
    ladder(&mut shard);
    assert!(
        shard
            .bids(5, &[(500, 0), (470, 0), (440, 0), (380, 0)])
            .is_empty()
    );
    shard.register(rule(2), bid_move(MoveDirection::Down, 50, 10));
    // The bids come back 0.10 under the window's high: the armed rule fires, the new one waits.
    assert_eq!(
        summary(&shard.bids(7, &[(400, 100)])),
        [(rule(1), Edge::Crossed, 1)]
    );
}

#[test]
fn a_depth_rule_registered_after_a_tick_change_arms_by_the_new_tick() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_wall(100));
    wall_book(&mut shard);
    shard.book.tick_size_change(tick(1), at(1));
    assert!(shard.observe(1).is_empty());
    // The best bid moves 0.002: two ticks now, so Unknown, though within the old 0.01 tick.
    assert!(shard.bids(2, &[(502, 10)]).is_empty());
    shard.register(rule(2), bid_wall(100));
    // Once the old best leaves the window the reading is known again, and already crossed: only
    // the rule armed before the move fires.
    assert_eq!(
        summary(&shard.bids(13, &[(490, 1_300)])),
        [(rule(1), Edge::Crossed, 1)]
    );
}

#[test]
fn incident_numbers_increase_per_open() {
    let mut shard = Shard::new(tick(10));
    let falls = rule(1);
    shard.register(falls, bid_move(MoveDirection::Down, 50, 10));
    assert!(ladder(&mut shard).is_empty());
    assert!(shard.bids(10, &[(500, 0)]).is_empty(), "0.03 is not 0.05");
    let fired = shard.bids(20, &[(470, 0)]);
    assert_eq!(summary(&fired), [(falls, Edge::Crossed, 1)]);
    let edge = &fired[0];
    assert_eq!(edge.at, at(20));
    assert_eq!(edge.rule_version, version(1));
    assert_eq!(edge.token, TOKEN);
    assert_eq!(edge.group.as_str(), TOKEN.to_string());
    assert_eq!(
        Value::Object(edge.facts.clone()),
        json!({"price": "0.440000", "reference_price": "0.500000", "move": "0.060000", "window": "1m"})
    );
    // The 0.50 bid held into second 10, so it leaves the minute at 70; then the move is 0.03,
    // under 0.8 x 0.05, and must stay there for 10 s.
    for second in [30, 50, 69, 70, 79] {
        assert!(shard.observe(second).is_empty(), "second {second}");
    }
    let cleared = shard.observe(80);
    assert_eq!(summary(&cleared), [(falls, Edge::Cleared, 1)]);
    assert_eq!(cleared[0].facts["move"], json!("0.000000"));
    // The next fall is a new incident.
    assert!(shard.bids(90, &[(470, 100)]).is_empty());
    let fired = shard.bids(100, &[(470, 0), (440, 0)]);
    assert_eq!(summary(&fired), [(falls, Edge::Crossed, 2)]);
    assert_eq!(fired[0].facts["reference_price"], json!("0.470000"));
}

#[test]
fn two_rules_on_one_key_fire_and_clear_independently() {
    let mut shard = Shard::new(tick(10));
    let wide = rule(1);
    let narrow = rule(2);
    shard.register(wide, bid_move(MoveDirection::Down, 50, 10));
    shard.register(narrow, bid_move(MoveDirection::Down, 30, 30));
    assert_eq!(shard.registry.key_count(&TOKEN), 1, "one shared key");
    ladder(&mut shard);
    assert_eq!(
        summary(&shard.bids(10, &[(500, 0)])),
        [(narrow, Edge::Crossed, 1)]
    );
    assert_eq!(
        summary(&shard.bids(20, &[(470, 0)])),
        [(wide, Edge::Crossed, 1)]
    );
    // At 70 the move is 0.03: under the wide rule's clear level, still the narrow one's threshold.
    assert!(shard.observe(70).is_empty());
    assert_eq!(summary(&shard.observe(80)), [(wide, Edge::Cleared, 1)]);
    assert!(shard.observe(100).is_empty());
    assert!(shard.observe(109).is_empty());
    assert_eq!(summary(&shard.observe(110)), [(narrow, Edge::Cleared, 1)]);
}

#[test]
fn a_rule_created_while_its_condition_is_true_waits_for_the_next_crossing() {
    let mut shard = Shard::new(tick(10));
    let first = rule(1);
    let late = rule(2);
    shard.register(first, bid_move(MoveDirection::Down, 50, 10));
    ladder(&mut shard);
    shard.bids(10, &[(500, 0)]);
    assert_eq!(
        summary(&shard.bids(20, &[(470, 0)])),
        [(first, Edge::Crossed, 1)]
    );
    shard.register(late, bid_move(MoveDirection::Down, 50, 10));
    for second in [25, 30, 60] {
        assert!(shard.observe(second).is_empty(), "second {second}");
    }
    // At 70 the move falls to 0.03, which arms the late rule without an edge.
    assert!(shard.observe(70).is_empty());
    assert_eq!(summary(&shard.observe(80)), [(first, Edge::Cleared, 1)]);
    shard.bids(90, &[(470, 100)]);
    assert_eq!(
        summary(&shard.bids(100, &[(470, 0), (440, 0)])),
        [(first, Edge::Crossed, 2), (late, Edge::Crossed, 1)]
    );
}

#[test]
fn after_a_reconnect_windows_evaluate_on_partial_data() {
    let mut shard = Shard::new(tick(10));
    let falls = rule(1);
    shard.register(falls, bid_move(MoveDirection::Down, 50, 10));
    ladder(&mut shard);
    shard.bids(10, &[(500, 0)]);
    shard.book.reconnect();
    assert!(shard.observe(15).is_empty());
    // The fall from 0.50 to 0.44 straddles the reconnect: the new epoch never sees it.
    assert!(
        shard
            .snapshot(16, &[(440, 100), (380, 100)], &[(600, 100)])
            .is_empty()
    );
    // 14 s of data are enough for a fall within them.
    let fired = shard.bids(30, &[(440, 0)]);
    assert_eq!(summary(&fired), [(falls, Edge::Crossed, 1)]);
    assert_eq!(fired[0].facts["reference_price"], json!("0.440000"));
}

#[test]
fn an_empty_side_is_unknown_and_pauses_the_detector() {
    let mut shard = Shard::new(tick(10));
    let falls = rule(1);
    shard.register(falls, bid_move(MoveDirection::Down, 50, 10));
    ladder(&mut shard);
    shard.bids(10, &[(500, 0)]);
    assert_eq!(
        summary(&shard.bids(20, &[(470, 0)])),
        [(falls, Edge::Crossed, 1)]
    );
    // Every bid goes: no fire, and no clear however long it lasts.
    assert!(shard.bids(25, &[(440, 0), (380, 0)]).is_empty());
    for second in (30..=300).step_by(10) {
        assert!(shard.observe(second).is_empty(), "second {second}");
    }
    // Back at 0.44 after the window: no move, so it clears after clear_after.
    assert!(shard.bids(310, &[(440, 100)]).is_empty());
    assert_eq!(summary(&shard.observe(320)), [(falls, Edge::Cleared, 1)]);
}

#[test]
fn a_clear_needs_clear_after_of_unbroken_readings_below_the_clear_level() {
    let mut shard = Shard::new(tick(10));
    let falls = rule(1);
    shard.register(falls, bid_move(MoveDirection::Down, 50, 10));
    shard.snapshot(
        0,
        &[(500, 100), (470, 100), (460, 100), (450, 100)],
        &[(600, 100)],
    );
    // A move of exactly the threshold crosses.
    assert_eq!(
        summary(&shard.bids(20, &[(500, 0), (470, 0), (460, 0)])),
        [(falls, Edge::Crossed, 1)]
    );
    // The window keeps 0.50 until second 80. A move of 0.03 is under the clear level (0.04).
    assert!(shard.bids(21, &[(470, 100)]).is_empty());
    // 0.04 is not under it: the 10 s start again.
    assert!(shard.bids(25, &[(460, 100), (470, 0)]).is_empty());
    assert!(shard.bids(26, &[(470, 100)]).is_empty());
    assert!(shard.observe(31).is_empty());
    // An Unknown reading, here an empty bid side, starts them again too.
    assert!(shard.bids(32, &[(470, 0), (460, 0), (450, 0)]).is_empty());
    assert!(shard.bids(33, &[(470, 100)]).is_empty());
    assert!(shard.observe(36).is_empty());
    assert!(shard.observe(42).is_empty());
    assert_eq!(summary(&shard.observe(43)), [(falls, Edge::Cleared, 1)]);
}

#[test]
fn a_rest_snapshot_that_corrects_the_band_re_epochs_instead_of_faking_a_change() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_wall(100));
    wall_book(&mut shard);
    // The book missed a size change inside the band; the best bid is right, so no frame
    // mismatches. The quiet-token REST snapshot shows $200 more at 0.49.
    let rest = Snapshot {
        timestamp: at(2),
        bids: levels(&[(500, 1_000), (490, 1_408), (470, 1_000)]),
        asks: levels(&[(550, 1_000)]),
        tick: None,
    };
    shard.book.apply_snapshot(&rest, Origin::Rest);
    assert!(shard.observe(2).is_empty());
    // Growth after the repair counts from the repaired depth.
    let fired = shard.bids(3, &[(480, 500)]);
    assert_eq!(summary(&fired), [(rule(1), Edge::Crossed, 1)]);
    assert_eq!(fired[0].facts["reference_depth_usd"], json!("1189.920000"));
}

/// Bids 0.50, 0.49 and 0.47, 1,000 each: $990 within 0.02 of the best bid. One ask at 0.55.
fn wall_book(shard: &mut Shard) -> Vec<SignalEdge> {
    shard.snapshot(
        0,
        &[(500, 1_000), (490, 1_000), (470, 1_000)],
        &[(550, 1_000)],
    )
}

#[test]
fn depth_change_fires_on_growth_within_the_band() {
    let mut shard = Shard::new(tick(10));
    let wall = rule(1);
    shard.register(wall, bid_wall(100));
    assert!(wall_book(&mut shard).is_empty());
    assert!(
        shard.bids(1, &[(490, 1_090)]).is_empty(),
        "$44.10 more is not $100"
    );
    let fired = shard.bids(2, &[(490, 1_300)]);
    assert_eq!(summary(&fired), [(wall, Edge::Crossed, 1)]);
    assert_eq!(
        Value::Object(fired[0].facts.clone()),
        json!({"side": "bid", "depth_usd": "1137.000000", "reference_depth_usd": "990.000000",
               "change_usd": "147.000000", "window": "10s"})
    );
}

#[test]
fn depth_is_unknown_when_the_best_price_moved_more_than_a_tick() {
    // One tick: the band moves with the best bid, and the change counts.
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_wall(100));
    wall_book(&mut shard);
    assert_eq!(
        summary(&shard.bids(1, &[(510, 2_000)])),
        [(rule(1), Edge::Crossed, 1)]
    );

    // Two ticks: Unknown, even though the band now holds $550 more.
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_wall(100));
    wall_book(&mut shard);
    assert!(shard.bids(1, &[(520, 2_000)]).is_empty());
    // Once the old best leaves the window, the reading is known again, from the new band only.
    for second in 2..=30 {
        assert!(shard.observe(second).is_empty(), "second {second}");
    }
}

#[test]
fn tick_size_change_changes_the_tick_of_the_unknown_rule() {
    let run = |new_tick: Option<Tick>| {
        let mut shard = Shard::new(tick(10));
        shard.register(rule(1), bid_wall(100));
        wall_book(&mut shard);
        if let Some(new_tick) = new_tick {
            shard.book.tick_size_change(new_tick, at(1));
        }
        assert!(shard.observe(1).is_empty());
        // The best bid moves 0.002 and the band gains $1,004.
        summary(&shard.bids(2, &[(502, 2_000)]))
    };
    assert_eq!(
        run(None),
        [(rule(1), Edge::Crossed, 1)],
        "within a 0.01 tick"
    );
    assert_eq!(run(Some(tick(1))), [], "two 0.001 ticks");
}

#[test]
fn a_skipped_price_change_re_epochs_depth_detectors_but_not_price_ones() {
    let mut shard = Shard::new(tick(10));
    let wall = rule(1);
    let falls = rule(2);
    shard.register(wall, bid_wall(100));
    shard.register(falls, bid_move(MoveDirection::Down, 10, 10));
    assert!(wall_book(&mut shard).is_empty());
    // Missed at t=1: the 0.50 bid was cancelled. The next frame reports 0.49 as the best bid.
    let next = PriceChange {
        timestamp: at(2),
        changes: vec![LevelChange {
            side: BookSide::Bid,
            price: p(490),
            size: shares(1_300),
        }],
        reported: Some(Best {
            bid: Some(p(490)),
            ask: Some(p(550)),
        }),
    };
    assert_eq!(
        shard.book.apply_price_change(&next),
        ChangeOutcome::Mismatch
    );
    // The stale book would show $1,137 in the band, a fake $147 growth: the depth detector
    // starts a new epoch and is Unknown, while the price detector reads the reported best bid.
    let edges = shard.observe(2);
    assert_eq!(summary(&edges), [(falls, Edge::Crossed, 1)]);
    assert_eq!(edges[0].facts["price"], json!("0.490000"));
    // The REST repair has $1,107 in the band; the old $990 belongs to an older epoch.
    let repair = Snapshot {
        timestamp: at(3),
        bids: levels(&[(490, 1_300), (470, 1_000)]),
        asks: levels(&[(550, 1_000)]),
        tick: None,
    };
    shard.book.apply_snapshot(&repair, Origin::Rest);
    assert!(shard.observe(3).is_empty());
    // Real growth after the repair is seen.
    let fired = shard.bids(4, &[(480, 500)]);
    assert_eq!(summary(&fired), [(wall, Edge::Crossed, 1)]);
    assert_eq!(fired[0].facts["reference_depth_usd"], json!("1107.000000"));
}

#[test]
fn detector_keys_per_token_are_capped_per_tenant_and_shared_keys_are_free() {
    let limits = Limits {
        detectors_per_token: Cap::AtMost(2),
        ..Limits::default()
    };
    let mut registry = Registry::new();
    let register = |registry: &mut Registry, owner: u128, n: u128, v: u32, token: TokenId, spec| {
        registry.register(
            Registration {
                tenant: tenant(owner),
                rule_id: rule(n),
                rule_version: version(v),
                token,
                spec,
            },
            &limits,
        )
    };
    let falls = bid_move(MoveDirection::Down, 50, 10);
    let rises = bid_move(MoveDirection::Up, 20, 30);
    let ask = DetectorSpec {
        detector: Detector::PriceMove(PriceMove {
            price: BookPrice::BestAsk,
            direction: MoveDirection::Up,
            delta: p(50),
        }),
        ..falls
    };
    assert_eq!(register(&mut registry, 1, 1, 1, TOKEN, falls), Ok(()));
    assert_eq!(
        register(&mut registry, 1, 2, 1, TOKEN, rises),
        Ok(()),
        "same key"
    );
    assert_eq!(
        register(&mut registry, 1, 3, 1, TOKEN, bid_wall(100)),
        Ok(())
    );
    assert_eq!(
        register(&mut registry, 1, 4, 1, TOKEN, ask),
        Err(RegisterError::Limit(LimitExceeded {
            kind: LimitKind::DetectorsPerToken,
            max: 2
        }))
    );
    assert!(
        !registry.watches(&TokenId::from_be_bytes([1; 32])),
        "a refusal adds nothing"
    );
    // Another tenant counts its own keys; another token is another count.
    assert_eq!(register(&mut registry, 2, 5, 1, TOKEN, ask), Ok(()));
    assert_eq!(
        register(&mut registry, 1, 4, 1, TokenId::from_be_bytes([1; 32]), ask),
        Ok(())
    );
    assert_eq!(registry.key_count(&TOKEN), 3);
    // A rule version watches a token once; its next version is another registration.
    assert_eq!(
        register(&mut registry, 1, 1, 1, TOKEN, falls),
        Err(RegisterError::Duplicate)
    );
    assert_eq!(register(&mut registry, 1, 1, 2, TOKEN, falls), Ok(()));
    // A plan without detectors refuses the first key.
    let none = Limits {
        detectors_per_token: Cap::AtMost(0),
        ..Limits::default()
    };
    let refused = Registry::new().register(
        Registration {
            tenant: tenant(1),
            rule_id: rule(1),
            rule_version: version(1),
            token: TOKEN,
            spec: falls,
        },
        &none,
    );
    assert!(matches!(refused, Err(RegisterError::Limit(_))));
}

#[test]
fn unregistering_drops_unwatched_keys_and_tokens_and_a_new_version_keeps_shared_ones() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_move(MoveDirection::Down, 50, 10));
    shard.register(rule(2), bid_wall(100));
    ladder(&mut shard);
    shard.bids(10, &[(500, 0)]);
    assert_eq!(
        summary(&shard.bids(20, &[(470, 0)])),
        [(rule(1), Edge::Crossed, 1)]
    );
    // Version 2 shares version 1's key: registered first, it inherits the observations and
    // waits, since its condition is already true; its incidents count from 1.
    shard
        .registry
        .register(
            Registration {
                tenant: tenant(1),
                rule_id: rule(1),
                rule_version: version(2),
                token: TOKEN,
                spec: bid_move(MoveDirection::Down, 50, 10),
            },
            &Limits::default(),
        )
        .unwrap();
    shard.registry.unregister(rule(1), version(1));
    assert_eq!(shard.registry.key_count(&TOKEN), 2);
    assert!(shard.observe(30).is_empty());
    assert!(shard.observe(80).is_empty());
    shard.bids(90, &[(470, 100)]);
    let fired = shard.bids(100, &[(470, 0), (440, 0)]);
    assert_eq!(summary(&fired), [(rule(1), Edge::Crossed, 1)]);
    assert_eq!(fired[0].rule_version, version(2));

    shard.registry.unregister(rule(2), version(1));
    assert_eq!(shard.registry.key_count(&TOKEN), 1);
    shard.registry.unregister(rule(1), version(2));
    assert!(!shard.registry.watches(&TOKEN));
    assert_eq!(shard.registry.key_count(&TOKEN), 0);
    assert!(shard.observe(110).is_empty());
}

#[test]
fn a_late_observation_counts_as_the_newest() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_move(MoveDirection::Down, 50, 10));
    ladder(&mut shard);
    assert!(shard.observe(10).is_empty());
    let change = PriceChange {
        timestamp: at(11),
        changes: vec![
            LevelChange {
                side: BookSide::Bid,
                price: p(500),
                size: Shares::ZERO,
            },
            LevelChange {
                side: BookSide::Bid,
                price: p(470),
                size: Shares::ZERO,
            },
        ],
        reported: None,
    };
    shard.book.apply_price_change(&change);
    let fired = shard.observe(5);
    assert_eq!(summary(&fired), [(rule(1), Edge::Crossed, 1)]);
    assert_eq!(fired[0].at, at(10));
    assert_eq!(shard.registry.late_observations(), 1);
}

/// `facts` keyed and typed as `facts_schema(kind)` says, as Machine payloads carry them.
fn assert_follows_schema(kind: TriggerKind, edge: SignalEdge) {
    for identity in ["token", "edge", "incident"] {
        assert!(
            !edge.facts.contains_key(identity),
            "{identity} comes from the edge"
        );
    }
    let envelope = Envelope {
        schema: SchemaVersion::V1,
        id: EventId::new(edge.at),
        fact_key: edge.fact_key(),
        revision: 0,
        scope: Scope::Public,
        source: SourceRef::Clob,
        occurred_at: edge.at,
        observed_at: edge.at,
        finality: Finality::NotApplicable,
        delayed: false,
        kind: EventKind::SignalEdge(edge),
    };
    let facts = facts(&envelope).unwrap();
    let mut keys: Vec<_> = facts.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected: Vec<_> = facts_schema(kind).iter().map(|spec| spec.key).collect();
    expected.sort_unstable();
    assert_eq!(keys, expected, "{kind}");
    for spec in facts_schema(kind) {
        let value = &facts[spec.key];
        let typed = match spec.ty {
            FactType::Decimal => value
                .as_str()
                .is_some_and(|text| parse_strict::<SignedUsdc>(text).is_ok()),
            FactType::Id | FactType::Name | FactType::Text | FactType::Time => value.is_string(),
            FactType::Integer => value.is_u64(),
            FactType::Pct => value
                .as_str()
                .is_some_and(|text| parse_strict::<Bps>(text).is_ok()),
            FactType::Bool => value.is_boolean(),
            FactType::Tags | FactType::Amounts | FactType::Details => false,
        };
        assert!(
            typed || (spec.nullable && value.is_null()),
            "{kind} {}: {value}",
            spec.key
        );
    }
}

#[test]
fn detector_edges_follow_the_catalog_facts_schema() {
    let mut shard = Shard::new(tick(10));
    shard.register(rule(1), bid_move(MoveDirection::Either, 50, 10));
    shard.register(rule(2), bid_wall(100));
    ladder(&mut shard);
    shard.bids(10, &[(500, 0)]);
    let mut fired = shard.bids(20, &[(470, 0)]);
    assert_eq!(summary(&fired), [(rule(1), Edge::Crossed, 1)]);
    assert_follows_schema(TriggerKind::BookPriceMove, fired.remove(0));
    assert!(shard.observe(70).is_empty());
    let mut cleared = shard.observe(80);
    assert_eq!(summary(&cleared), [(rule(1), Edge::Cleared, 1)]);
    assert_follows_schema(TriggerKind::BookPriceMove, cleared.remove(0));

    let mut shard = Shard::new(tick(10));
    shard.register(rule(2), bid_wall(100));
    wall_book(&mut shard);
    let mut fired = shard.bids(1, &[(490, 1_300)]);
    assert_eq!(summary(&fired), [(rule(2), Edge::Crossed, 1)]);
    assert_follows_schema(TriggerKind::BookDepthChange, fired.remove(0));
}
