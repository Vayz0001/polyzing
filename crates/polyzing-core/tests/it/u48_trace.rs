//! U48: dry-run traces equal evaluation.
//!
//! The property test generates rules and connector events with the U0T PRNG and checks every
//! trace against the engine's evaluation order, built from the same core pieces the engine calls
//! (candidates through the index, `eval_where`, the gate on a batch overlay, route policy), so
//! a trace that drifted from evaluation fails here. The real engine end to end is in
//! polyzing-web's `u48_tuning`.

#![cfg(test)]

use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationClass, DestinationStatus};
use polyzing_core::entitlements::{Cap, LimitKind, Limits};
use polyzing_core::event::envelope::Envelope;
use polyzing_core::event::kinds::{EventKind, MarketLink};
use polyzing_core::ids::{ConfigRevision, MuteId};
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_core::rules::eval::{Tri, eval_where};
use polyzing_core::rules::firing::{FiringState, Gate, GateTimes, Matched, Overlay, Suppression};
use polyzing_core::rules::index::{CompiledSet, RuleMode, Scratch, SetRule};
use polyzing_core::rules::mute::MuteSet;
use polyzing_core::rules::policy::{
    DestinationPolicy, DigestCause, Notify, PolicySnapshot, RouteOutcome,
};
use polyzing_core::rules::trace::{
    Decision, LeafTrace, RouteTrace, coverage, dry_run, fires_per_day,
};
use polyzing_core::seams::{Coverage, ReplayCoverage};
use polyzing_core::severity::Severity;
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::RngSeed;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::u10_eval::{
    DISCORD, HOOK, S, at, compiled, connector_event, connector_rule, destinations, dst, known,
    market, rule_id, set_rule, token, trade, wallet,
};

/// How long the engine remembers a chain fact: `polyzing_store::seen::SEEN_HORIZON`, which this
/// crate cannot depend on.
const SEEN: Duration = Duration::from_secs(2 * 3_600);

const KINDS: [&str; 4] = ["app.deploy", "app.fill", "ci.build", "ops.page"];
const TAGS: [&str; 3] = ["a", "b", "c"];
const LEVELS: [&str; 4] = ["info", "warn", "error", "critical"];

/// A leaf on a connector field; amounts are often absent, so leaves are often `Unknown`.
fn leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        select(LEVELS.to_vec())
            .prop_map(|level| json!({"field": "event.severity", "op": "gte", "value": level})),
        select(KINDS.to_vec())
            .prop_map(|kind| json!({"field": "event.kind", "op": "glob", "value": kind})),
        (0..100_u32).prop_map(
            |size| json!({"field": "event.amount.size", "op": "gt", "value": size.to_string()})
        ),
        select(TAGS.to_vec())
            .prop_map(|tag| json!({"field": "event.tags", "op": "contains_any", "value": [tag]})),
        Just(json!({"field": "event.title", "op": "contains_text", "value": "a"})),
    ]
}

/// A `where` tree of `all`, `any` and `not` over [`leaf`]s, at most three deep.
fn condition() -> impl Strategy<Value = Value> {
    leaf().prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 1..4).prop_map(|all| json!({"all": all})),
            prop::collection::vec(inner.clone(), 1..4).prop_map(|any| json!({"any": any})),
            inner.prop_map(|not| json!({"not": not})),
        ]
    })
}

/// A connector rule on source A: every frequency mode, `on_unknown` both ways, active or
/// shadow, routed to the Human destination and, at `error` and above, the Machine one.
fn rule() -> impl Strategy<Value = (RuleMode, Value)> {
    let frequency = select(vec![
        json!({"mode": "every_time"}),
        json!({"mode": "once"}),
        json!({"mode": "cooldown", "window": "1m", "group_by": ["event.kind"]}),
        json!({"mode": "every_time", "max_fires": 3}),
    ]);
    let mode = prop_oneof![3 => Just(RuleMode::Active), 1 => Just(RuleMode::Shadow)];
    (
        mode,
        frequency,
        any::<bool>(),
        prop::option::weighted(0.8, condition()),
    )
        .prop_map(|(mode, frequency, skip, condition)| {
            let mut extra = json!({
                "frequency": frequency,
                "on_unknown": if skip { "skip" } else { "fire" },
                "severity": "from_event",
                "routes": [{"destination": DISCORD}, {"destination": HOOK, "min_severity": "error"}],
            });
            if let Some(condition) = condition {
                extra["where"] = condition;
            }
            (mode, extra)
        })
}

/// A connector event body from source A and how many seconds after the previous one it
/// arrives: several a second, so cooldowns and `once` stop some.
fn event() -> impl Strategy<Value = (u64, Value)> {
    (
        0..2_u64,
        select(KINDS.to_vec()),
        select(vec!["a deploy", "build"]),
        select(LEVELS.to_vec()),
        select(TAGS.to_vec()),
        prop::option::of(0..100_u32),
    )
        .prop_map(|(gap, kind, title, severity, tag, size)| {
            let mut body =
                json!({"kind": kind, "title": title, "severity": severity, "tags": [tag]});
            if let Some(size) = size {
                body["amounts"] = json!({"size": size.to_string()});
            }
            (gap, body)
        })
}

/// What one rule did with one event, as both sides can say it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    NotMatched,
    Suppressed(Suppression),
    Fires { incomplete: bool },
}

/// The trace's decision, or `None` when the trigger did not select the event.
fn seen_in_trace(decision: &Decision) -> Option<Seen> {
    match decision {
        Decision::NotTriggered => None,
        Decision::NotMatched => Some(Seen::NotMatched),
        Decision::Suppressed { reason, .. } => Some(Seen::Suppressed(*reason)),
        Decision::Fires { matched, .. } => Some(Seen::Fires {
            incomplete: *matched == Matched::Unknown,
        }),
    }
}

/// What the engine does with each rule on each event, in its order: the index's candidates,
/// `eval_where`, the gate on the batch overlay, a fire's state staged for later events.
fn evaluated(set: &CompiledSet, events: &[Envelope]) -> Vec<(usize, usize, Seen)> {
    let state = FiringState::new();
    let mut overlay = Overlay::new();
    let mut scratch = Scratch::new();
    let mut out = Vec::new();
    for (index, event) in events.iter().enumerate() {
        for slot in set.candidates(event, &mut scratch).to_vec() {
            let rule = &set.rules()[slot];
            let seen = match Matched::of(eval_where(&rule.rule, event)) {
                None => Seen::NotMatched,
                Some(matched) => {
                    match state.gate(
                        &overlay,
                        rule,
                        event,
                        matched,
                        GateTimes::batch(event.observed_at),
                    ) {
                        Gate::Suppressed(reason) => Seen::Suppressed(reason),
                        Gate::Fire { delta, incomplete } => {
                            overlay.stage(delta);
                            Seen::Fires { incomplete }
                        }
                    }
                }
            };
            out.push((index, slot, seen));
        }
    }
    out
}

/// A fire's routes, or `None` for any other decision.
fn fired_routes(decision: &Decision) -> Option<&[RouteTrace]> {
    match decision {
        Decision::Fires { routes, .. } => Some(routes),
        _ => None,
    }
}

/// The suppression of a decision, or `None` when it fires; any other decision is not a match.
fn stopped(decision: &Decision) -> Option<Option<Suppression>> {
    match decision {
        Decision::Suppressed { reason, .. } => Some(Some(*reason)),
        Decision::Fires { .. } => Some(None),
        Decision::NotTriggered | Decision::NotMatched => None,
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        rng_seed: RngSeed::Fixed(48),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn traces_equal_evaluation_on_generated_rules_and_events(
        rules in prop::collection::vec(rule(), 1..12),
        bodies in prop::collection::vec(event(), 0..120),
    ) {
        let rules: Vec<SetRule> = rules
            .into_iter()
            .zip(1..)
            .map(|((mode, extra), n)| set_rule(n, mode, connector_rule(extra)))
            .collect();
        let set = CompiledSet::build(ConfigRevision::new(1), rules, Vec::new(), destinations())
            .unwrap();
        let mut second = 0;
        let events: Vec<Envelope> = bodies
            .into_iter()
            .map(|(gap, body)| {
                second += gap;
                connector_event(body, at(second))
            })
            .collect();
        let width = set.rules().len();
        let traces = dry_run(&set, &events, &Limits::default(), SEEN);
        prop_assert_eq!(traces.len(), events.len() * width);
        let traced: Vec<(usize, usize, Seen)> = traces
            .iter()
            .enumerate()
            .filter_map(|(n, trace)| {
                seen_in_trace(&trace.decision).map(|seen| (trace.event, n % width, seen))
            })
            .collect();
        prop_assert_eq!(traced, evaluated(&set, &events));
        for (n, trace) in traces.iter().enumerate() {
            prop_assert_eq!(trace.rule, set.rules()[n % width].id);
            let Some(routes) = fired_routes(&trace.decision) else {
                continue;
            };
            let Decision::Fires { severity, .. } = trace.decision else {
                continue;
            };
            let EventKind::Connector(connector) = &events[trace.event].kind else {
                continue;
            };
            prop_assert_eq!(severity, connector.severity(), "from_event");
            let hook = routes.iter().find(|route| route.destination == dst(HOOK));
            prop_assert_eq!(
                hook.is_some_and(|route| route.outcome != RouteOutcome::Filtered),
                severity >= Severity::Error
            );
        }
    }
}

#[test]
fn every_gate_stop_and_a_fire_show_in_traces() {
    let rule = |n, mode, extra| set_rule(n, mode, connector_rule(extra));
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![
            rule(1, RuleMode::Active, json!({"frequency": {"mode": "once"}})),
            rule(
                2,
                RuleMode::Active,
                json!({"frequency": {"mode": "every_time", "max_fires": 1}}),
            ),
            rule(3, RuleMode::Shadow, json!({})),
            rule(
                4,
                RuleMode::Active,
                json!({"where": {"field": "event.amount.size", "op": "gt", "value": "1"}}),
            ),
            rule(
                5,
                RuleMode::Active,
                json!({"frequency": {"mode": "every_time", "max_age": "1m"}}),
            ),
        ],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let mut late = connector_event(
        json!({"kind": "app.deploy", "title": "t", "occurred_at": "2025-11-30T11:00:00Z"}),
        at(0),
    );
    late.observed_at = at(0);
    let fresh = connector_event(json!({"kind": "app.deploy", "title": "t"}), at(1));
    let stops: Vec<Option<Option<Suppression>>> =
        dry_run(&set, &[late, fresh], &Limits::default(), SEEN)
            .iter()
            .map(|trace| stopped(&trace.decision))
            .collect();
    assert_eq!(
        stops,
        [
            Some(None),
            Some(None),
            Some(Some(Suppression::Shadow)),
            Some(Some(Suppression::Unknown)),
            Some(Some(Suppression::MaxAge)),
            Some(Some(Suppression::Once)),
            Some(Some(Suppression::MaxFires)),
            Some(Some(Suppression::Shadow)),
            Some(Some(Suppression::Unknown)),
            Some(None),
        ]
    );
}

#[test]
fn leaves_carry_their_pointers_and_their_own_results() {
    let rule = connector_rule(json!({
        "where": {"all": [
            {"field": "event.severity", "op": "gte", "value": "warn"},
            {"not": {"field": "event.amount.size", "op": "gt", "value": "5"}},
            {"any": [
                {"field": "event.kind", "op": "glob", "value": "ci.*"},
                {"field": "event.title", "op": "contains_text", "value": "deploy"},
            ]},
        ]},
    }));
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, rule)],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let event = connector_event(
        json!({"kind": "app.deploy", "title": "deploy done", "severity": "info"}),
        at(0),
    );
    let traces = dry_run(&set, std::slice::from_ref(&event), &Limits::default(), SEEN);
    assert_eq!(traces.len(), 1, "{traces:?}");
    let trace = &traces[0];
    let leaves: Vec<(&str, String, Tri)> = trace
        .leaves
        .iter()
        .map(
            |LeafTrace {
                 pointer,
                 field,
                 result,
             }| (pointer.as_str(), field.to_string(), *result),
        )
        .collect();
    assert_eq!(
        leaves,
        [
            ("/where/all/0", "event.severity".to_owned(), Tri::False),
            (
                "/where/all/1/not",
                "event.amount.size".to_owned(),
                Tri::Unknown
            ),
            ("/where/all/2/any/0", "event.kind".to_owned(), Tri::False),
            ("/where/all/2/any/1", "event.title".to_owned(), Tri::True),
        ]
    );
    assert_eq!(trace.decision, Decision::NotMatched);
}

#[test]
fn an_empty_run_and_a_rule_on_another_kind_trace_nothing_or_not_triggered() {
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, connector_rule(json!({})))],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    assert!(dry_run(&set, &[], &Limits::default(), SEEN).is_empty());
    let leg = trade(wallet(1), token(1), known(market(1), &["a"]), 5_000_000, 1);
    let traces = dry_run(&set, &[leg], &Limits::default(), SEEN);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].decision, Decision::NotTriggered);
    assert!(traces[0].leaves.is_empty());
    let empty = CompiledSet::build(
        ConfigRevision::new(1),
        Vec::new(),
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let event = connector_event(json!({"kind": "app.deploy", "title": "t"}), at(0));
    assert!(dry_run(&empty, &[event], &Limits::default(), SEEN).is_empty());
}

#[test]
fn a_cooldown_stops_repeats_within_its_window_and_frees_after_it() {
    let rule = connector_rule(json!({
        "frequency": {"mode": "cooldown", "window": "1m", "group_by": ["event.kind"]},
    }));
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, rule)],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let deploy = |second| connector_event(json!({"kind": "app.deploy", "title": "t"}), at(second));
    let build = connector_event(json!({"kind": "ci.build", "title": "t"}), at(10));
    // Out of order on purpose: each event is decided at its own observed time, in input order.
    let events = [deploy(0), deploy(30), build, deploy(61), deploy(30)];
    let decisions: Vec<Option<Option<Suppression>>> =
        dry_run(&set, &events, &Limits::default(), SEEN)
            .iter()
            .map(|trace| stopped(&trace.decision))
            .collect();
    assert_eq!(
        decisions,
        [
            Some(None),
            Some(Some(Suppression::Cooldown)),
            Some(None),
            Some(None),
            Some(Some(Suppression::Cooldown)),
        ]
    );
}

#[test]
fn routes_predict_filters_mutes_digests_and_disabled_destinations() {
    let human = DestinationPolicy {
        class: DestinationClass::Human,
        status: DestinationStatus::Active,
        digest_every: None,
        quiet: None,
    };
    let disabled = DestinationPolicy {
        class: DestinationClass::Machine,
        status: DestinationStatus::Disabled,
        ..human.clone()
    };
    let mute_id = MuteId::from_uuid(Uuid::from_u128(0x3));
    let mute = MuteBody {
        subject: MuteSubject::Rule(rule_id(1)),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    let policy = |mutes| {
        PolicySnapshot::new(
            vec![(dst(DISCORD), human.clone()), (dst(HOOK), disabled.clone())],
            mutes,
        )
    };
    let rule = connector_rule(json!({
        "severity": "from_event",
        "routes": [
            {"destination": DISCORD, "delivery": {"mode": "digest"}},
            {"destination": HOOK},
        ],
    }));
    let routes_of = |mutes| {
        let set = CompiledSet::build(
            ConfigRevision::new(1),
            vec![set_rule(1, RuleMode::Active, rule.clone())],
            Vec::new(),
            policy(mutes),
        )
        .unwrap();
        let event = connector_event(
            json!({"kind": "app.deploy", "title": "t", "severity": "warn"}),
            at(0),
        );
        let traces = dry_run(&set, &[event], &Limits::default(), SEEN);
        fired_routes(&traces[0].decision)
            .expect("fires")
            .iter()
            .map(|route| (route.destination, route.outcome))
            .collect::<Vec<_>>()
    };
    let unmuted = routes_of(MuteSet::default());
    assert!(matches!(
        unmuted[0],
        (
            _,
            RouteOutcome::Digested {
                cause: DigestCause::Route,
                ..
            }
        )
    ));
    assert_eq!(unmuted[1], (dst(HOOK), RouteOutcome::Skipped));
    let muted = routes_of(MuteSet::new(vec![(mute_id, mute)]));
    assert_eq!(muted[0], (dst(DISCORD), RouteOutcome::Muted(mute_id)));
    // An immediate route to a Human destination with nothing in the way pushes.
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(
            2,
            RuleMode::Active,
            connector_rule(json!({"routes": [{"destination": DISCORD}]})),
        )],
        Vec::new(),
        policy(MuteSet::default()),
    )
    .unwrap();
    let event = connector_event(json!({"kind": "app.deploy", "title": "t"}), at(0));
    let traces = dry_run(&set, &[event], &Limits::default(), SEEN);
    let routes = fired_routes(&traces[0].decision).expect("fires");
    assert_eq!(routes[0].outcome, RouteOutcome::Pending(Notify::Push));
}

#[test]
fn a_flood_of_matches_trips_the_guard_as_the_engine_would() {
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(
            1,
            RuleMode::Active,
            connector_rule(json!({"routes": [{"destination": DISCORD}]})),
        )],
        Vec::new(),
        destinations(),
    )
    .unwrap();
    let events: Vec<Envelope> = (0..25)
        .map(|_| connector_event(json!({"kind": "app.deploy", "title": "t"}), at(1)))
        .collect();
    let outcomes: Vec<RouteOutcome> = dry_run(&set, &events, &Limits::default(), SEEN)
        .into_iter()
        .filter_map(|trace| {
            fired_routes(&trace.decision)
                .and_then(|routes| routes.first().map(|route| route.outcome))
        })
        .collect();
    assert_eq!(outcomes.len(), 25);
    assert!(
        outcomes[..20]
            .iter()
            .all(|outcome| matches!(outcome, RouteOutcome::Pending(_)))
    );
    assert!(outcomes[20..].iter().all(|outcome| matches!(
        outcome,
        RouteOutcome::Digested {
            cause: DigestCause::Flood,
            ..
        }
    )));
}

#[test]
fn coverage_is_full_for_tenant_events_and_the_replays_for_public_kinds() {
    let public = ReplayCoverage {
        trade: Coverage::Partial,
        position_changed: Coverage::Full,
        book_price_move: Coverage::None,
        book_depth_change: Coverage::None,
        market_created: Coverage::Full,
        market_resolution: Coverage::Partial,
    };
    for kind in TriggerKind::ALL {
        let expected = match kind {
            TriggerKind::Connector | TriggerKind::System => Coverage::Full,
            other => public.of(other).unwrap(),
        };
        assert_eq!(coverage(kind, Some(&public)), expected, "{kind:?}");
        let without = match kind {
            TriggerKind::Connector | TriggerKind::System => Coverage::Full,
            _ => Coverage::None,
        };
        assert_eq!(coverage(kind, None), without, "{kind:?}");
    }
}

#[test]
fn fires_per_day_rounds_half_up_and_survives_edges() {
    let day = Duration::from_secs(86_400);
    let week = day * 7;
    assert_eq!(fires_per_day(0, day), 0);
    assert_eq!(fires_per_day(5, day), 5);
    assert_eq!(fires_per_day(3, week), 0);
    assert_eq!(fires_per_day(4, week), 1);
    assert_eq!(fires_per_day(10, week), 1);
    assert_eq!(fires_per_day(11, week), 2);
    assert_eq!(fires_per_day(7, Duration::ZERO), 0);
    assert_eq!(fires_per_day(u64::MAX, Duration::from_millis(1)), u64::MAX);
}

#[test]
fn a_chain_facts_max_age_is_measured_against_the_newest_block_as_the_engine_measures_it() {
    let rule = compiled(json!({
        "schema": S,
        "name": "Whales",
        "trigger": {"kind": "trade", "markets": "any"},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "10"},
        "frequency": {"mode": "every_time", "max_age": "1m"},
        "routes": [],
    }));
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, rule)],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let leg = |tx: u8, block: UtcMillis, observed: UtcMillis| {
        let mut event = trade(wallet(1), token(1), MarketLink::Unknown, 900, tx);
        event.occurred_at = block;
        event.observed_at = observed;
        event
    };
    let minutes = |n: u64| Duration::from_secs(n * 60);
    let events = [
        // A feed ten minutes behind: aged against its own block, the newest so far, so fresh.
        leg(1, at(0), at(600)),
        // Older than the seen horizon: aged against the time it was taken.
        leg(2, at(0).saturating_sub(SEEN + minutes(1)), at(601)),
        // A block time ahead of the clock counts only up to the time it was taken...
        leg(3, at(3_600), at(660)),
        // ...so a leg of an older block after it is eleven minutes old.
        leg(4, at(0), at(720)),
    ];
    let stops: Vec<Option<Option<Suppression>>> = dry_run(&set, &events, &Limits::default(), SEEN)
        .iter()
        .map(|trace| stopped(&trace.decision))
        .collect();
    assert_eq!(
        stops,
        [
            Some(None),
            Some(Some(Suppression::MaxAge)),
            Some(None),
            Some(Some(Suppression::MaxAge)),
        ]
    );
    let stops = |events: &[Envelope]| -> Vec<Option<Option<Suppression>>> {
        dry_run(&set, events, &Limits::default(), SEEN)
            .iter()
            .map(|trace| stopped(&trace.decision))
            .collect()
    };
    // The block ahead of the clock is counted only up to the time it was taken, so a leg of a
    // block just before its own time stays fresh after it.
    assert_eq!(
        stops(&[leg(3, at(3_600), at(660)), leg(5, at(690), at(700))]),
        [Some(None), Some(None)]
    );
    // A leg older than the seen horizon is aged against the time it was taken, never against
    // the newest block, which is only thirty seconds newer than its own.
    assert_eq!(
        stops(&[
            leg(6, at(0), at(0)),
            leg(
                7,
                at(0).saturating_sub(Duration::from_secs(30)),
                at(0).saturating_add(SEEN + minutes(10)),
            ),
        ]),
        [Some(None), Some(Some(Suppression::MaxAge))]
    );
}

#[test]
fn each_event_is_decided_alone_not_with_the_rest_of_its_batch() {
    let rule = compiled(json!({
        "schema": S,
        "name": "Whales",
        "trigger": {"kind": "trade", "markets": "any"},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "10"},
        "frequency": {"mode": "every_time", "max_age": "1m"},
        "routes": [],
    }));
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, rule)],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let leg = |tx: u8, block: UtcMillis, observed: UtcMillis| {
        let mut event = trade(wallet(1), token(1), MarketLink::Unknown, 900, tx);
        event.occurred_at = block;
        event.observed_at = observed;
        event
    };
    // Two legs two minutes apart, taken together. The engine measures both against the newest
    // block of their batch and stops the first as two minutes old; stored rows do not keep the
    // batch, so the dry run measures the first against its own block and says so in its answer.
    let events = [leg(1, at(0), at(120)), leg(2, at(120), at(120))];
    let stops: Vec<Option<Option<Suppression>>> = dry_run(&set, &events, &Limits::default(), SEEN)
        .iter()
        .map(|trace| stopped(&trace.decision))
        .collect();
    assert_eq!(stops, [Some(None), Some(None)]);
}

#[test]
fn the_daily_delivery_cap_counts_each_utc_day_from_zero() {
    let limits = Limits {
        deliveries_per_day: Cap::AtMost(1),
        ..Limits::default()
    };
    let rule = connector_rule(json!({"routes": [{"destination": HOOK}]}));
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, rule)],
        Vec::new(),
        destinations(),
    )
    .unwrap();
    // T0 is noon UTC: two events that day, then one a minute past midnight.
    let events: Vec<Envelope> = [0, 60, 12 * 3_600 + 60]
        .into_iter()
        .map(|seconds| connector_event(json!({"kind": "app.deploy", "title": "t"}), at(seconds)))
        .collect();
    let outcomes: Vec<RouteOutcome> = dry_run(&set, &events, &limits, SEEN)
        .iter()
        .filter_map(|trace| fired_routes(&trace.decision))
        .map(|routes| routes[0].outcome)
        .collect();
    assert_eq!(
        outcomes,
        [
            RouteOutcome::Pending(Notify::Push),
            RouteOutcome::Held(LimitKind::DeliveriesPerDay),
            RouteOutcome::Pending(Notify::Push),
        ]
    );
}

#[test]
fn the_daily_delivery_cap_keeps_each_days_count_when_days_come_out_of_order() {
    let limits = Limits {
        deliveries_per_day: Cap::AtMost(1),
        ..Limits::default()
    };
    let rule = connector_rule(json!({"routes": [{"destination": HOOK}]}));
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, rule)],
        Vec::new(),
        destinations(),
    )
    .unwrap();
    // In commit order, observed days can go back: a minute past midnight (day D), noon the day
    // before (D - 1), then two minutes past midnight (D again), whose delivery D already spent.
    let events: Vec<Envelope> = [12 * 3_600 + 60, 0, 12 * 3_600 + 120]
        .into_iter()
        .map(|seconds| connector_event(json!({"kind": "app.deploy", "title": "t"}), at(seconds)))
        .collect();
    let outcomes: Vec<RouteOutcome> = dry_run(&set, &events, &limits, SEEN)
        .iter()
        .filter_map(|trace| fired_routes(&trace.decision))
        .map(|routes| routes[0].outcome)
        .collect();
    assert_eq!(
        outcomes,
        [
            RouteOutcome::Pending(Notify::Push),
            RouteOutcome::Pending(Notify::Push),
            RouteOutcome::Held(LimitKind::DeliveriesPerDay),
        ]
    );
}
