//! U07: the rule grammar, compile errors with pointers, limits, generations, schema and goldens.
//!
//! The golden rules and facts are the files in docs/openapi/examples and the grammar is
//! docs/openapi/rule.schema.json. After a deliberate facts change, run the tests with
//! UPDATE_GOLDENS=1 to rewrite the facts goldens, then review the diff.

use std::path::PathBuf;
use std::time::Duration;

use polyzing_core::destination::DestinationClass;
use polyzing_core::entitlements::{Cap, LimitExceeded, LimitKind, Limits};
use polyzing_core::event::kinds::PositionChangeKind;
use polyzing_core::ids::{DestinationId, ListId, SourceId, Wallet};
use polyzing_core::money::Usdc;
use polyzing_core::rules::ast::{
    Frequency, KindPattern, ListBody, ListKind, ListMember, MentionId, MuteBody, MuteSubject,
    MuteTarget, Ratio, RuleBody, RuleStatus,
};
use polyzing_core::rules::catalog::{
    FactType, FieldId, Op, TriggerKind, example_facts, facts_schema,
};
use polyzing_core::rules::compile::{
    AnyRules, CompiledRule, CompiledSeverity, CompiledTrigger, DestinationRef, FieldTest, FireMode,
    IdTest, IdValue, NumberTest, Predicate, RefResolver, RuleError, RuleProblem, Selector, Test,
    TextTest, compile, parse_json, state_generation_changes,
};
use polyzing_core::rules::summary::summary;
use polyzing_core::schedule::QuietBehaviour;
use polyzing_core::severity::Severity;
use serde_json::{Value, json};

/// The U0T JSON Schema checker, compiled in from the testkit: polyzing-core cannot take the
/// testkit as a dev-dependency without a manifest change, and this reuses its source as is.
#[path = "../../../polyzing-testkit/src/schema_check.rs"]
mod schema_check;

use schema_check::{Keyword, Schema};

const S: &str = "polyzing.rule/v1";
const DST_DISCORD: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0001";
const DST_FARM: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0002";
const DST_BOT: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0003";
const DST_DM: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0004";
const DST_OTHER_TENANT: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d9999";
const SRC_APP: &str = "src_0190f0e4b9a87c3d8e2f1a2b3c4d0011";
const SRC_FARM: &str = "src_0190f0e4b9a87c3d8e2f1a2b3c4d0012";
const SRC_OTHER_TENANT: &str = "src_0190f0e4b9a87c3d8e2f1a2b3c4d9999";
const LST_MARKETS: &str = "lst_0190f0e4b9a87c3d8e2f1a2b3c4d0021";
const LST_OTHER_TENANT: &str = "lst_0190f0e4b9a87c3d8e2f1a2b3c4d9999";
const COND: &str = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const TOKEN: &str = "71321045679252212594626385532706912750332728571942532289631379312455583992563";
const ROLE: &str = "123456789012345678";
const WALLET: &str = "0x1111111111111111111111111111111111111111";

const GOLDEN_RULES: [&str; 12] = [
    "rule_a1_big_trades",
    "rule_a2_bid_wall",
    "rule_a3_app_warnings",
    "rule_e1_wallet_opens",
    "rule_e2_big_trades",
    "rule_e3_bid_falling",
    "rule_e4_bid_wall",
    "rule_e5_new_markets",
    "rule_e6_resolving",
    "rule_e7_farm_warnings",
    "rule_inbox_only",
    "rule_system_warnings",
];

/// A tenant with two Discord destinations (the main one allows role ROLE and inherits a quiet
/// digest schedule), two webhooks (the bot one inherits a quiet skip schedule), two sources and
/// a market list; ids of another tenant are simply absent.
struct Refs {
    /// Id, class, allowed role mentions, and the quiet behaviour a route with `quiet: inherit`
    /// gets from the destination's or the tenant's default schedule.
    destinations: Vec<(
        DestinationId,
        DestinationClass,
        Vec<MentionId>,
        Option<QuietBehaviour>,
    )>,
    lists: Vec<(ListId, ListKind)>,
    sources: Vec<SourceId>,
    auto_route: Vec<DestinationId>,
    any: AnyRules,
}

impl RefResolver for Refs {
    fn destination(&self, id: DestinationId) -> Option<DestinationRef<'_>> {
        self.destinations
            .iter()
            .find(|(candidate, _, _, _)| *candidate == id)
            .map(|(_, class, roles, quiet)| DestinationRef {
                class: *class,
                mention_roles: roles,
                mention_users: &[],
                inherited_quiet: *quiet,
            })
    }

    fn list(&self, id: ListId) -> Option<ListKind> {
        self.lists
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, kind)| *kind)
    }

    fn has_source(&self, id: SourceId) -> bool {
        self.sources.contains(&id)
    }

    fn auto_route(&self) -> &[DestinationId] {
        &self.auto_route
    }

    fn any_rules(&self) -> AnyRules {
        self.any
    }
}

#[cfg(test)]
fn refs() -> Refs {
    Refs {
        destinations: vec![
            (
                DST_DISCORD.parse().unwrap(),
                DestinationClass::Human,
                vec![ROLE.parse().unwrap()],
                Some(QuietBehaviour::Digest),
            ),
            (
                DST_FARM.parse().unwrap(),
                DestinationClass::Machine,
                vec![],
                None,
            ),
            (
                DST_BOT.parse().unwrap(),
                DestinationClass::Machine,
                vec![],
                Some(QuietBehaviour::Skip),
            ),
            (
                DST_DM.parse().unwrap(),
                DestinationClass::Human,
                vec![],
                None,
            ),
        ],
        lists: vec![(LST_MARKETS.parse().unwrap(), ListKind::Markets)],
        sources: vec![SRC_APP.parse().unwrap(), SRC_FARM.parse().unwrap()],
        auto_route: vec![DST_DISCORD.parse().unwrap()],
        any: AnyRules {
            tenant: 0,
            instance: 0,
            instance_cap: Cap::Unlimited,
        },
    }
}

fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/openapi/examples")
}

#[cfg(test)]
fn read_json(path: PathBuf) -> Value {
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn golden_rule(name: &str) -> Value {
    read_json(examples_dir().join(format!("{name}.json")))
}

#[cfg(test)]
fn rule_schema() -> Schema {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/openapi/rule.schema.json");
    Schema::compile(&read_json(path)).unwrap()
}

fn compile_with(json: &Value, refs: &Refs) -> Result<CompiledRule, Vec<RuleError>> {
    let body: RuleBody = parse_json(json).map_err(|error| vec![error])?;
    compile(&body, refs, &Limits::default())
}

#[track_caller]
#[cfg(test)]
fn compiles(json: &Value) -> CompiledRule {
    compile_with(json, &refs()).unwrap()
}

/// The problem reported at `pointer`; fails when there is none.
#[track_caller]
fn rejected_at(json: &Value, pointer: &str) -> RuleProblem {
    rejected_with(json, &refs(), pointer)
}

#[track_caller]
#[cfg(test)]
fn rejected_with(json: &Value, refs: &Refs, pointer: &str) -> RuleProblem {
    let errors = compile_with(json, refs).unwrap_err();
    let found = errors.iter().find(|error| error.pointer == pointer);
    assert!(found.is_some(), "no error at {pointer}: {errors:?}");
    found.unwrap().problem.clone()
}

/// A taker trade rule in one market with this `where`.
fn trade_where(condition: Value) -> Value {
    json!({
        "schema": S, "name": "t",
        "trigger": {"kind": "trade", "markets": {"ids": [COND]}},
        "where": condition,
        "routes": [],
    })
}

fn leaf() -> Value {
    json!({"field": "trade.notional_usd", "op": "gt", "value": "10"})
}

fn route_rule(route: Value) -> Value {
    json!({
        "schema": S, "name": "t",
        "trigger": {"kind": "trade", "markets": {"ids": [COND]}},
        "routes": [route],
    })
}

#[test]
fn golden_rules_validate_parse_round_trip_and_compile() {
    let schema = rule_schema();
    for name in GOLDEN_RULES {
        let json = golden_rule(name);
        assert_eq!(schema.validate(&json), Ok(()), "{name}");
        let by_serde: RuleBody = serde_json::from_value(json.clone()).unwrap();
        let by_pointer: RuleBody = parse_json(&json).unwrap();
        assert_eq!(by_serde, by_pointer, "{name}");
        let written = serde_json::to_value(&by_serde).unwrap();
        assert_eq!(schema.validate(&written), Ok(()), "{name} as written");
        assert_eq!(
            serde_json::from_value::<RuleBody>(written).unwrap(),
            by_serde,
            "{name}"
        );
        assert!(
            compile(&by_serde, &refs(), &Limits::default()).is_ok(),
            "{name}"
        );
    }
}

#[test]
fn schema_invalid_samples_fail_schema_and_serde() {
    let schema = rule_schema();
    let mut silent = golden_rule("rule_a1_big_trades");
    silent["routes"][0]["silent"] = json!(true);
    let violations = schema.validate(&silent).unwrap_err();
    assert!(violations.iter().any(|violation| {
        violation.instance == "/routes/0/silent"
            && violation.keyword == Keyword::AdditionalProperties
    }));
    assert!(serde_json::from_value::<RuleBody>(silent.clone()).is_err());
    let error = parse_json::<RuleBody>(&silent).unwrap_err();
    assert_eq!(error.pointer, "/routes/0/silent");
    assert_eq!(
        error.problem,
        RuleProblem::UnknownField("silent".to_owned())
    );

    // nd §4.5 wrote one detector token as `token`; v1 has `tokens` only.
    let mut singular = golden_rule("rule_e3_bid_falling");
    singular["trigger"]["token"] = json!(TOKEN);
    let violations = schema.validate(&singular).unwrap_err();
    assert!(
        violations
            .iter()
            .any(|violation| violation.instance == "/trigger")
    );
    assert!(serde_json::from_value::<RuleBody>(singular.clone()).is_err());
    assert_eq!(
        parse_json::<RuleBody>(&singular).unwrap_err().pointer,
        "/trigger/token"
    );
}

#[test]
fn examples_compile_to_the_intended_rules() {
    let a1 = compiles(&golden_rule("rule_a1_big_trades"));
    assert_eq!(a1.notional_floor, Usdc::from_micros(50_000_000_000));
    assert!(!a1.any_subject);
    assert!(
        matches!(&a1.severity, CompiledSeverity::Tiered { default: Severity::Info, tiers } if tiers.len() == 1)
    );
    assert_eq!(a1.frequency.max_age, Some(Duration::from_secs(120)));
    let route = &a1.routes[0];
    assert_eq!(route.silent_below, Some(Severity::Critical));
    assert_eq!(route.class, DestinationClass::Human);

    let e1 = compiles(&golden_rule("rule_e1_wallet_opens"));
    assert!(
        matches!(&e1.trigger, CompiledTrigger::PositionChanged { actions, .. } if *actions == [PositionChangeKind::Open])
    );

    let e3 = compiles(&golden_rule("rule_e3_bid_falling"));
    let rearm = e3.frequency.rearm.unwrap();
    assert_eq!(rearm.clear_after, Duration::from_secs(60));
    assert_eq!(rearm.clear_ratio, Ratio::DEFAULT_CLEAR);
    assert_eq!(e3.frequency.max_age, None);

    let a2 = compiles(&golden_rule("rule_a2_bid_wall"));
    assert_eq!(
        a2.frequency.rearm.unwrap().clear_after,
        Duration::from_secs(10)
    );

    let a3 = compiles(&golden_rule("rule_a3_app_warnings"));
    assert_eq!(a3.severity, CompiledSeverity::FromEvent);
    assert!(
        matches!(&a3.trigger, CompiledTrigger::Connector { event_kinds, .. } if *event_kinds == ["app.*".parse::<KindPattern>().unwrap()])
    );
    assert_eq!(
        a3.frequency.max_age, None,
        "connector rules have no max_age unless set"
    );

    let inbox = compiles(&golden_rule("rule_inbox_only"));
    assert!(inbox.routes.is_empty());
}

#[test]
fn absent_routes_take_the_auto_route_destinations() {
    let mut json = golden_rule("rule_e2_big_trades");
    json.as_object_mut().unwrap().remove("routes");
    let rule = compiles(&json);
    assert_eq!(rule.routes.len(), 1);
    assert_eq!(rule.routes[0].destination, DST_DISCORD.parse().unwrap());
}

#[test]
fn absent_severity_is_from_event_only_for_event_triggers() {
    let mut connector = golden_rule("rule_inbox_only");
    connector.as_object_mut().unwrap().remove("severity");
    assert_eq!(compiles(&connector).severity, CompiledSeverity::FromEvent);
    let trade = golden_rule("rule_e2_big_trades");
    assert_eq!(
        compiles(&trade).severity,
        CompiledSeverity::Fixed(Severity::Info)
    );
    let mut from_event = trade;
    from_event["severity"] = json!("from_event");
    assert_eq!(
        rejected_at(&from_event, "/severity"),
        RuleProblem::NoEventSeverity
    );
}

fn nested_not(depth: usize) -> Value {
    (1..depth).fold(leaf(), |inner, _| json!({"not": inner}))
}

#[test]
fn where_depth_rejects_at_five() {
    compiles(&trade_where(nested_not(4)));
    let pointer = "/where/not/not/not/not";
    assert_eq!(
        rejected_at(&trade_where(nested_not(5)), pointer),
        RuleProblem::TooDeep { max: 4 }
    );
}

#[test]
fn where_leaves_reject_at_thirty_three() {
    let sixteen = json!({"any": vec![leaf(); 16]});
    compiles(&trade_where(
        json!({"all": [sixteen.clone(), sixteen.clone()]}),
    ));
    let over = trade_where(json!({"all": [sixteen.clone(), sixteen, leaf()]}));
    assert_eq!(
        rejected_at(&over, "/where/all/2"),
        RuleProblem::TooMany { max: 32 }
    );
}

#[test]
fn where_children_reject_at_seventeen() {
    compiles(&trade_where(json!({"any": vec![leaf(); 16]})));
    let over = trade_where(json!({"any": vec![leaf(); 17]}));
    assert_eq!(
        rejected_at(&over, "/where/any"),
        RuleProblem::TooMany { max: 16 }
    );
    let empty = trade_where(json!({"all": []}));
    assert_eq!(rejected_at(&empty, "/where/all"), RuleProblem::Empty);
}

fn wallets(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("0x{index:040x}")).collect()
}

#[test]
fn list_values_reject_at_five_hundred_and_one() {
    let at_limit = json!({"field": "wallet", "op": "in", "value": wallets(500)});
    compiles(&trade_where(at_limit));
    let over = json!({"field": "wallet", "op": "in", "value": wallets(501)});
    assert_eq!(
        rejected_at(&trade_where(over), "/where/value"),
        RuleProblem::TooMany { max: 500 }
    );
    let mut ids = trade_where(leaf());
    ids["trigger"]["wallets"] = json!({"ids": wallets(501)});
    assert_eq!(
        rejected_at(&ids, "/trigger/wallets/ids"),
        RuleProblem::TooMany { max: 500 }
    );
}

#[test]
fn strings_reject_at_two_hundred_and_one_characters() {
    let text = |length: usize| json!({"field": "market.question", "op": "contains_text", "value": "é".repeat(length)});
    compiles(&trade_where(text(200)));
    assert_eq!(
        rejected_at(&trade_where(text(201)), "/where/value"),
        RuleProblem::TooLong { max: 200 }
    );
}

#[test]
fn routes_labels_and_tiers_reject_one_over_the_limit() {
    let mut routes = golden_rule("rule_e2_big_trades");
    routes["routes"] = json!(vec![json!({"destination": DST_DISCORD}); 10]);
    compiles(&routes);
    routes["routes"] = json!(vec![json!({"destination": DST_DISCORD}); 11]);
    assert_eq!(
        rejected_at(&routes, "/routes"),
        RuleProblem::TooMany { max: 10 }
    );

    let labels = |count: usize| {
        (0..count)
            .map(|index| format!("label-{index}"))
            .collect::<Vec<_>>()
    };
    let mut labelled = golden_rule("rule_e2_big_trades");
    labelled["labels"] = json!(labels(10));
    compiles(&labelled);
    labelled["labels"] = json!(labels(11));
    assert_eq!(
        rejected_at(&labelled, "/labels"),
        RuleProblem::TooMany { max: 10 }
    );

    let tier = json!({"when": leaf(), "level": "warn"});
    let mut tiered = golden_rule("rule_e2_big_trades");
    tiered["severity"] = json!({"default": "info", "tiers": vec![tier.clone(); 5]});
    compiles(&tiered);
    tiered["severity"] = json!({"default": "info", "tiers": vec![tier; 6]});
    assert_eq!(
        rejected_at(&tiered, "/severity/tiers"),
        RuleProblem::TooMany { max: 5 }
    );
}

#[test]
fn cooldown_windows_and_max_age_hold_their_ranges() {
    let with_frequency = |frequency: Value| {
        let mut rule = golden_rule("rule_e2_big_trades");
        rule["frequency"] = frequency;
        rule
    };
    for window in ["1s", "7d", "168h"] {
        compiles(&with_frequency(
            json!({"mode": "cooldown", "window": window}),
        ));
    }
    for window in ["0s", "8d", "169h"] {
        let rule = with_frequency(json!({"mode": "cooldown", "window": window}));
        assert_eq!(
            rejected_at(&rule, "/frequency/window"),
            RuleProblem::OutOfRange {
                min: "1s",
                max: "7d"
            },
            "{window}"
        );
    }
    for age in ["10s", "1h", "60m"] {
        compiles(&with_frequency(
            json!({"mode": "every_time", "max_age": age}),
        ));
    }
    for age in ["9s", "61m", "0s"] {
        let rule = with_frequency(json!({"mode": "every_time", "max_age": age}));
        assert_eq!(
            rejected_at(&rule, "/frequency/max_age"),
            RuleProblem::OutOfRange {
                min: "10s",
                max: "1h"
            },
            "{age}"
        );
    }
    let missing = with_frequency(json!({"mode": "cooldown"}));
    assert_eq!(
        rejected_at(&missing, "/frequency/window"),
        RuleProblem::Required
    );
    let stray = with_frequency(json!({"mode": "once", "window": "5m"}));
    assert!(matches!(
        rejected_at(&stray, "/frequency/window"),
        RuleProblem::NotAllowed(_)
    ));
    let zero = with_frequency(json!({"mode": "once", "max_fires": 0}));
    assert!(matches!(
        rejected_at(&zero, "/frequency/max_fires"),
        RuleProblem::OutOfRange { .. }
    ));
    let bad = with_frequency(json!({"mode": "cooldown", "window": "5 minutes"}));
    assert!(matches!(
        rejected_at(&bad, "/frequency/window"),
        RuleProblem::Invalid(_)
    ));
    let negative = with_frequency(json!({"mode": "cooldown", "window": "-5m"}));
    assert!(matches!(
        rejected_at(&negative, "/frequency/window"),
        RuleProblem::Invalid(_)
    ));
    let group = with_frequency(
        json!({"mode": "cooldown", "window": "5m", "group_by": ["wallet", "event.kind"]}),
    );
    assert_eq!(
        rejected_at(&group, "/frequency/group_by/1"),
        RuleProblem::NotForTrigger(TriggerKind::Trade)
    );
    let unknown_key =
        with_frequency(json!({"mode": "cooldown", "window": "5m", "group_by": ["wallet", "nope"]}));
    assert!(matches!(
        rejected_at(&unknown_key, "/frequency/group_by/1"),
        RuleProblem::Invalid(_)
    ));
    let clear = with_frequency(json!({"mode": "every_time", "clear_after": "1m"}));
    assert_eq!(
        rejected_at(&clear, "/frequency/clear_after"),
        RuleProblem::NotForTrigger(TriggerKind::Trade)
    );
}

#[test]
fn detector_windows_are_the_fixed_set() {
    let mut price_move = golden_rule("rule_e3_bid_falling");
    for window in ["10s", "30s", "60s", "1m", "5m", "15m", "1h"] {
        price_move["trigger"]["window"] = json!(window);
        compiles(&price_move);
    }
    for window in ["7s", "2m", "2h"] {
        price_move["trigger"]["window"] = json!(window);
        assert!(
            matches!(
                rejected_at(&price_move, "/trigger/window"),
                RuleProblem::Window(_)
            ),
            "{window}"
        );
    }
    // Both detectors share the fixed set of A §5, so rules share observations.
    let mut depth = golden_rule("rule_e4_bid_wall");
    for window in ["10s", "30s", "1m", "5m", "15m", "1h"] {
        depth["trigger"]["window"] = json!(window);
        compiles(&depth);
    }
    for window in ["5s", "10m"] {
        depth["trigger"]["window"] = json!(window);
        assert!(
            matches!(
                rejected_at(&depth, "/trigger/window"),
                RuleProblem::Window(_)
            ),
            "{window}"
        );
    }
    depth["trigger"]["window"] = json!("10s");
    depth["trigger"]["delta_usd"] = json!("0");
    assert_eq!(
        rejected_at(&depth, "/trigger/delta_usd"),
        RuleProblem::NotPositive
    );
    let mut missing = golden_rule("rule_e3_bid_falling");
    missing["trigger"].as_object_mut().unwrap().remove("delta");
    assert_eq!(
        rejected_at(&missing, "/trigger/delta"),
        RuleProblem::Required
    );
    let mut any_token = golden_rule("rule_e3_bid_falling");
    any_token["trigger"]["tokens"] = json!("any");
    assert!(matches!(
        rejected_at(&any_token, "/trigger/tokens"),
        RuleProblem::NotAllowed(_)
    ));
}

fn trade_with_wallets_any(floor: &str) -> Value {
    json!({
        "schema": S, "name": "Whales anywhere",
        "trigger": {"kind": "trade", "wallets": "any"},
        "where": {"field": "trade.notional_usd", "op": "gte", "value": floor},
        "routes": [],
    })
}

#[test]
fn every_trade_is_refused_and_a_floor_allows_any() {
    let bare =
        json!({"schema": S, "name": "Every trade", "trigger": {"kind": "trade"}, "routes": []});
    assert_eq!(rejected_at(&bare, "/trigger"), RuleProblem::EveryTrade);
    assert_eq!(
        rejected_at(&trade_with_wallets_any("0"), "/trigger"),
        RuleProblem::EveryTrade
    );
    let floored = compiles(&trade_with_wallets_any("100000"));
    assert!(floored.any_subject);
    assert_eq!(floored.notional_floor, Usdc::from_micros(100_000_000_000));
    let nested =
        trade_where(json!({"all": [{"field": "trade.side", "op": "eq", "value": "buy"}, leaf()]}));
    assert_eq!(
        compiles(&nested).notional_floor,
        Usdc::from_micros(10_000_000)
    );
}

#[test]
fn the_any_rule_cap_counts_the_tenant_and_the_instance() {
    let rule = trade_with_wallets_any("100000");
    let mut at_cap = refs();
    at_cap.any.tenant = 199;
    assert!(compile_with(&rule, &at_cap).is_ok(), "the 200th any rule");
    at_cap.any.tenant = 200;
    assert_eq!(
        rejected_with(&rule, &at_cap, "/trigger/wallets"),
        RuleProblem::Limit(LimitExceeded {
            kind: LimitKind::AnyRules,
            max: 200
        })
    );
    let mut instance = refs();
    instance.any = AnyRules {
        tenant: 0,
        instance: 1_000,
        instance_cap: Cap::AtMost(1_000),
    };
    assert_eq!(
        rejected_with(&rule, &instance, "/trigger/wallets"),
        RuleProblem::Limit(LimitExceeded {
            kind: LimitKind::InstanceCapacity,
            max: 1_000
        })
    );
    let new_markets = json!({"schema": S, "name": "All new markets", "trigger": {"kind": "market.created"}, "routes": []});
    assert_eq!(
        rejected_with(&new_markets, &at_cap, "/trigger"),
        RuleProblem::Limit(LimitExceeded {
            kind: LimitKind::AnyRules,
            max: 200
        })
    );
    assert!(compile_with(&golden_rule("rule_a1_big_trades"), &at_cap).is_ok());
}

#[test]
fn wrong_operators_fields_and_values_have_pointers() {
    let wrong_op = json!({"field": "trade.notional_usd", "op": "contains_text", "value": "5"});
    assert_eq!(
        rejected_at(&trade_where(wrong_op), "/where/op"),
        RuleProblem::WrongOp(Op::ContainsText)
    );
    let unordered = json!({"field": "trade.side", "op": "gte", "value": "buy"});
    assert_eq!(
        rejected_at(&trade_where(unordered), "/where/op"),
        RuleProblem::WrongOp(Op::Gte)
    );
    let not_crossable = json!({"field": "trade.notional_usd", "op": "crosses_above", "value": "5"});
    assert_eq!(
        rejected_at(&trade_where(not_crossable), "/where/op"),
        RuleProblem::WrongOp(Op::CrossesAbove)
    );
    let unknown = json!({"field": "trade.bogus", "op": "eq", "value": "5"});
    assert!(matches!(
        rejected_at(&trade_where(unknown), "/where/field"),
        RuleProblem::Invalid(_)
    ));
    let other_trigger =
        json!({"all": [leaf(), {"field": "event.severity", "op": "gte", "value": "warn"}]});
    assert_eq!(
        rejected_at(&trade_where(other_trigger), "/where/all/1/field"),
        RuleProblem::NotForTrigger(TriggerKind::Trade)
    );
    let number = json!({"field": "trade.notional_usd", "op": "gt", "value": 50000});
    assert!(matches!(
        rejected_at(&trade_where(number), "/where/value"),
        RuleProblem::Invalid(_)
    ));
    let negative = json!({"field": "trade.notional_usd", "op": "gt", "value": "-5"});
    assert!(matches!(
        rejected_at(&trade_where(negative), "/where/value"),
        RuleProblem::Invalid(_)
    ));
    let reversed = json!({"field": "trade.price", "op": "between", "value": ["0.9", "0.1"]});
    assert!(matches!(
        rejected_at(&trade_where(reversed), "/where/value"),
        RuleProblem::Invalid(_)
    ));
    let price = json!({"field": "trade.price", "op": "between", "value": ["0.1", "1.5"]});
    assert!(matches!(
        rejected_at(&trade_where(price), "/where/value/1"),
        RuleProblem::Invalid(_)
    ));
    let enum_value = json!({"field": "trade.side", "op": "in", "value": ["buy", "hold"]});
    assert!(matches!(
        rejected_at(&trade_where(enum_value), "/where/value/1"),
        RuleProblem::Invalid(_)
    ));
    let glob = json!({"field": "market.question", "op": "glob", "value": "will*rain"});
    assert!(matches!(
        rejected_at(&trade_where(glob), "/where/value"),
        RuleProblem::Invalid(_)
    ));
    let tier = json!({"default": "info", "tiers": [{"when": {"field": "trade.size", "op": "gt", "value": "abc"}, "level": "warn"}]});
    let mut tiered = golden_rule("rule_e2_big_trades");
    tiered["severity"] = tier;
    assert!(matches!(
        rejected_at(&tiered, "/severity/tiers/0/when/value"),
        RuleProblem::Invalid(_)
    ));
}

#[test]
fn compiled_tests_are_typed_sorted_and_deduplicated() {
    let duplicate = json!({"field": "wallet", "op": "in", "value": ["0x00000000000000000000000000000000000000ff", "0x00000000000000000000000000000000000000FF", "0x0000000000000000000000000000000000000001"]});
    let rule = compiles(&trade_where(duplicate));
    let ids = match rule.condition {
        Some(Predicate::Test(FieldTest {
            test: Test::Id(IdTest::In(ids)),
            ..
        })) => ids,
        other => vec![IdValue::Wallet(Wallet::from_bytes([0; 20])); usize::from(other.is_some())],
    };
    assert_eq!(ids.len(), 2, "one id test of two distinct wallets");
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
    let amount = json!({"schema": S, "name": "Big fills", "trigger": {"kind": "connector", "sources": {"ids": [SRC_APP, SRC_APP]}}, "where": {"field": "event.amount.notional", "op": "lt", "value": "-0.5"}, "routes": []});
    let rule = compiles(&amount);
    assert!(
        matches!(&rule.trigger, CompiledTrigger::Connector { sources: Selector::Ids(ids), .. } if ids.len() == 1)
    );
    assert!(
        matches!(rule.condition, Some(Predicate::Test(ref test)) if test.field == "event.amount.notional".parse::<FieldId>().unwrap() && test.test == Test::Number(NumberTest::Lt(-500_000)))
    );
}

#[test]
fn unknown_fields_such_as_silent_and_throttle_have_pointers() {
    let silent = route_rule(json!({"destination": DST_DISCORD, "silent": true}));
    assert_eq!(
        rejected_at(&silent, "/routes/0/silent"),
        RuleProblem::UnknownField("silent".to_owned())
    );
    let throttle =
        route_rule(json!({"destination": DST_DISCORD, "throttle": {"max": 10, "per": "1m"}}));
    assert_eq!(
        rejected_at(&throttle, "/routes/0/throttle"),
        RuleProblem::UnknownField("throttle".to_owned())
    );
    let nested = route_rule(
        json!({"destination": DST_DISCORD, "delivery": {"mode": "immediate", "throttle": {"max": 10}}}),
    );
    assert_eq!(
        rejected_at(&nested, "/routes/0/delivery/throttle"),
        RuleProblem::UnknownField("throttle".to_owned())
    );
    let every = route_rule(
        json!({"destination": DST_DISCORD, "delivery": {"mode": "digest", "every": "1h"}}),
    );
    assert_eq!(
        rejected_at(&every, "/routes/0/delivery/every"),
        RuleProblem::UnknownField("every".to_owned())
    );
    let mut top = golden_rule("rule_e2_big_trades");
    top["id"] = json!("rul_x");
    assert_eq!(
        rejected_at(&top, "/id"),
        RuleProblem::UnknownField("id".to_owned())
    );
    let mut band = golden_rule("rule_e4_bid_wall");
    band["trigger"]["band"]["anchor"] = json!("mid");
    assert_eq!(
        rejected_at(&band, "/trigger/band/anchor"),
        RuleProblem::UnknownField("anchor".to_owned())
    );
    let mut param = golden_rule("rule_e2_big_trades");
    param["trigger"]["stages"] = json!(["resolved"]);
    assert_eq!(
        rejected_at(&param, "/trigger/stages"),
        RuleProblem::NotForTrigger(TriggerKind::Trade)
    );
    let mut subjects = golden_rule("rule_e2_big_trades");
    subjects["trigger"]["markets"] = json!({"ids": [COND], "list": LST_MARKETS});
    assert!(matches!(
        rejected_at(&subjects, "/trigger/markets/list"),
        RuleProblem::Invalid(_)
    ));
    // Keys arrive sorted, so the group key comes first and the leaf's keys are the extras.
    let mut leaf_mix =
        trade_where(json!({"field": "trade.size", "op": "gt", "value": "1", "all": []}));
    assert!(matches!(
        rejected_at(&leaf_mix, "/where/field"),
        RuleProblem::Invalid(_)
    ));
    // The value is optional in the grammar (is_true and is_false take none), so compile
    // reports a missing operand; a missing op is a parse error.
    leaf_mix["where"] = json!({"field": "trade.size", "op": "gt"});
    assert_eq!(
        rejected_at(&leaf_mix, "/where/value"),
        RuleProblem::Required
    );
    leaf_mix["where"] = json!({"field": "trade.size", "value": "1"});
    assert_eq!(
        rejected_at(&leaf_mix, "/where"),
        RuleProblem::MissingField("op".to_owned())
    );
    let missing_kind = json!({"schema": S, "name": "t", "trigger": {"markets": "any"}});
    assert_eq!(
        rejected_at(&missing_kind, "/trigger"),
        RuleProblem::MissingField("kind".to_owned())
    );
}

#[test]
fn references_of_other_tenants_are_not_found() {
    let destination = route_rule(json!({"destination": DST_OTHER_TENANT}));
    assert_eq!(
        rejected_at(&destination, "/routes/0/destination"),
        RuleProblem::NotFound
    );
    let mut list = golden_rule("rule_e6_resolving");
    list["trigger"]["markets"] = json!({"list": LST_OTHER_TENANT});
    assert_eq!(
        rejected_at(&list, "/trigger/markets/list"),
        RuleProblem::NotFound
    );
    list["trigger"]["tags"] = json!({"list": LST_MARKETS});
    assert_eq!(
        rejected_at(&list, "/trigger/tags/list"),
        RuleProblem::WrongListKind {
            expected: ListKind::Tags,
            found: ListKind::Markets
        }
    );
    let mut source = golden_rule("rule_e7_farm_warnings");
    source["trigger"]["sources"] = json!({"ids": [SRC_FARM, SRC_OTHER_TENANT]});
    assert_eq!(
        rejected_at(&source, "/trigger/sources/ids/1"),
        RuleProblem::NotFound
    );
    source["trigger"]["sources"] = json!({"list": LST_MARKETS});
    assert!(matches!(
        rejected_at(&source, "/trigger/sources/list"),
        RuleProblem::NotAllowed(_)
    ));
    let mut leaf_source = golden_rule("rule_e7_farm_warnings");
    leaf_source["where"] = json!({"field": "source", "op": "in", "value": [SRC_OTHER_TENANT]});
    assert_eq!(
        rejected_at(&leaf_source, "/where/value/0"),
        RuleProblem::NotFound
    );
}

#[test]
fn class_rules_come_from_each_destination() {
    let digest = route_rule(json!({"destination": DST_FARM, "delivery": {"mode": "digest"}}));
    assert_eq!(
        rejected_at(&digest, "/routes/0/delivery/mode"),
        RuleProblem::DigestOnMachine
    );
    let quiet = route_rule(json!({"destination": DST_FARM, "quiet": "digest"}));
    assert_eq!(
        rejected_at(&quiet, "/routes/0/quiet"),
        RuleProblem::DigestOnMachine
    );
    let human = compiles(&route_rule(
        json!({"destination": DST_DISCORD, "delivery": {"mode": "digest"}}),
    ));
    assert_eq!(
        human.routes[0].quiet,
        polyzing_core::rules::ast::RouteQuiet::Inherit
    );
    let machine = compiles(&route_rule(json!({"destination": DST_FARM})));
    assert_eq!(
        machine.routes[0].quiet,
        polyzing_core::rules::ast::RouteQuiet::Ignore
    );
    assert!(machine.routes[0].notify_clear);
}

#[test]
fn mentions_must_be_allowed_by_the_destination() {
    let allowed = route_rule(json!({"destination": DST_DISCORD, "mention": {"roles": [ROLE]}}));
    compiles(&allowed);
    let role = route_rule(json!({"destination": DST_DISCORD, "mention": {"roles": [ROLE, "999"]}}));
    assert_eq!(
        rejected_at(&role, "/routes/0/mention/roles/1"),
        RuleProblem::MentionNotAllowed
    );
    let user = route_rule(json!({"destination": DST_DISCORD, "mention": {"users": [ROLE]}}));
    assert_eq!(
        rejected_at(&user, "/routes/0/mention/users/0"),
        RuleProblem::MentionNotAllowed
    );
    let webhook = route_rule(json!({"destination": DST_FARM, "mention": {"roles": [ROLE]}}));
    assert_eq!(
        rejected_at(&webhook, "/routes/0/mention/roles/0"),
        RuleProblem::MentionNotAllowed
    );
    let empty = route_rule(json!({"destination": DST_DISCORD, "mention": {}}));
    assert_eq!(rejected_at(&empty, "/routes/0/mention"), RuleProblem::Empty);
    let malformed =
        route_rule(json!({"destination": DST_DISCORD, "mention": {"roles": ["@everyone"]}}));
    assert!(matches!(
        rejected_at(&malformed, "/routes/0/mention/roles/0"),
        RuleProblem::Invalid(_)
    ));
}

#[test]
fn format_fields_come_from_the_trigger_catalog() {
    let fields = |names: Value| {
        route_rule(
            json!({"destination": DST_DISCORD, "format": {"style": "detailed", "fields": names}}),
        )
    };
    compiles(&fields(json!([
        "trade.notional_usd",
        "wallet",
        "market.question"
    ])));
    assert_eq!(
        rejected_at(
            &fields(json!(["wallet", "event.severity"])),
            "/routes/0/format/fields/1"
        ),
        RuleProblem::NotForTrigger(TriggerKind::Trade)
    );
    assert!(matches!(
        rejected_at(&fields(json!(["trade.nope"])), "/routes/0/format/fields/0"),
        RuleProblem::Invalid(_)
    ));
    let style = route_rule(json!({"destination": DST_DISCORD, "format": {"style": "fancy"}}));
    assert!(matches!(
        rejected_at(&style, "/routes/0/format/style"),
        RuleProblem::Invalid(_)
    ));
}

#[test]
fn kind_patterns_are_exact_or_trailing_globs() {
    let pattern: KindPattern = "app.*".parse().unwrap();
    assert!(pattern.matches("app.deploy"));
    assert!(pattern.matches("app.ci.failed"));
    assert!(!pattern.matches("app"));
    assert!(!pattern.matches("apps.deploy"));
    let exact: KindPattern = "app.deploy".parse().unwrap();
    assert!(exact.matches("app.deploy") && !exact.matches("app.deploy.x"));
    for bad in ["", "*", "app*", "app.*.x", "App.deploy", ".*", "app..x"] {
        assert!(bad.parse::<KindPattern>().is_err(), "{bad:?}");
    }
    let mut system = golden_rule("rule_system_warnings");
    system["trigger"]["event_kinds"] = json!(["system.flood", "system.flood"]);
    assert!(
        matches!(&compiles(&system).trigger, CompiledTrigger::System { kinds } if kinds.len() == 1)
    );
    system["trigger"]["event_kinds"] = json!(["system.*"]);
    assert!(matches!(
        rejected_at(&system, "/trigger/event_kinds/0"),
        RuleProblem::Invalid(_)
    ));
    system["trigger"]["event_kinds"] = json!([]);
    assert_eq!(
        rejected_at(&system, "/trigger/event_kinds"),
        RuleProblem::Empty
    );
}

#[test]
fn a_routes_only_edit_keeps_the_generation_and_a_where_edit_changes_it() {
    let old: RuleBody = parse_json(&golden_rule("rule_a1_big_trades")).unwrap();
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut json = golden_rule("rule_a1_big_trades");
        change(&mut json);
        parse_json::<RuleBody>(&json).unwrap()
    };
    let keeps = [
        edit(&|json| json["routes"] = json!([{"destination": DST_FARM}])),
        edit(&|json| json["routes"] = json!([])),
        edit(&|json| json["name"] = json!("Renamed")),
        edit(&|json| json["severity"] = json!("warn")),
        edit(&|json| json["labels"] = json!(["whales"])),
        edit(&|json| json["routes"][0]["format"] = json!({"style": "detailed"})),
    ];
    for new in &keeps {
        assert!(!state_generation_changes(&old, new));
    }
    let changes = [
        edit(&|json| json["where"]["value"] = json!("60000")),
        edit(&|json| json["trigger"]["role"] = json!("maker")),
        edit(&|json| json["frequency"]["window"] = json!("10m")),
        edit(&|json| {
            json.as_object_mut().unwrap().remove("where");
        }),
    ];
    for new in &changes {
        assert!(state_generation_changes(&old, new));
    }
    let implicit = parse_json::<RuleBody>(&golden_rule("rule_e2_big_trades")).unwrap();
    let mut explicit = implicit.clone();
    explicit.frequency = Some(Frequency::EVERY_TIME);
    assert!(!state_generation_changes(&implicit, &explicit));
}

fn facts_file(kind: TriggerKind) -> String {
    format!("facts_{}.json", kind.as_str().replace('.', "_"))
}

/// Compares `value`, pretty-printed, with the example file `name` byte for byte.
#[cfg(test)]
fn golden(name: &str, value: &Value) {
    let path = examples_dir().join(name);
    let rendered = serde_json::to_string_pretty(value).unwrap() + "\n";
    if std::env::var_os("UPDATE_GOLDENS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    let expected = std::fs::read_to_string(&path).expect("golden file; UPDATE_GOLDENS=1 writes it");
    assert_eq!(rendered, expected, "{name}");
}

#[test]
fn facts_examples_equal_the_catalog_and_follow_its_schema() {
    for kind in TriggerKind::ALL {
        let facts = example_facts(kind).unwrap();
        golden(&facts_file(kind), &Value::Object(facts.clone()));
        let schema = facts_schema(kind);
        let keys: Vec<_> = facts.keys().map(String::as_str).collect();
        let mut expected: Vec<_> = schema.iter().map(|spec| spec.key).collect();
        expected.sort_unstable();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, expected, "{kind}");
        for spec in schema {
            let value = &facts[spec.key];
            let typed = match spec.ty {
                FactType::Decimal => value.as_str().is_some_and(|text| {
                    polyzing_core::money::parse_strict::<polyzing_core::money::SignedUsdc>(text)
                        .is_ok()
                }),
                FactType::Id | FactType::Name | FactType::Text | FactType::Time => {
                    value.is_string()
                }
                FactType::Tags => value
                    .as_array()
                    .is_some_and(|tags| tags.iter().all(Value::is_string)),
                FactType::Integer => value.is_u64(),
                FactType::Amounts | FactType::Details => value.is_object(),
                FactType::Pct => value.as_str().is_some_and(|text| {
                    polyzing_core::money::parse_strict::<polyzing_core::money::Bps>(text).is_ok()
                }),
                FactType::Bool => value.is_boolean(),
            };
            assert!(
                typed || (spec.nullable && value.is_null()),
                "{kind} {}: {value}",
                spec.key
            );
        }
    }
}

#[test]
fn every_catalog_field_has_its_facts_key_in_some_trigger_kind() {
    for kind in TriggerKind::ALL {
        let keys: Vec<_> = facts_schema(kind).iter().map(|spec| spec.key).collect();
        for name in [
            "wallet",
            "market",
            "token",
            "source",
            "trade.role",
            "trade.side",
            "trade.price",
            "trade.size",
            "trade.notional_usd",
            "fill.notional_usd",
            "fill.price",
            "fill.size",
            "fill.side",
            "position.action",
            "position.size",
            "position.cost_usd",
            "position.change_pct",
            "wallet.is_new",
            "market.neg_risk",
            "market.question",
            "market.outcome",
            "market.tags",
            "market.end_date",
            "market.stage",
            "event.kind",
            "event.severity",
            "event.title",
            "event.body",
            "event.tags",
            "event.amount.fee",
        ] {
            let field: FieldId = name.parse().unwrap();
            assert_eq!(field.to_string(), name);
            if field.applies_to(kind) {
                assert!(keys.contains(&field.facts_key()), "{kind} {name}");
            }
        }
    }
}

#[test]
fn summaries_golden() {
    let expected = [
        (
            "rule_a1_big_trades",
            "Taker trades in 1 market where trade.notional_usd > 50000; at most once per 5m per wallet; severity info, critical if trade.notional_usd > 1000000; 1 route",
        ),
        (
            "rule_a2_bid_wall",
            "Bid depth within 0.02 of best grows by $20000 within 10s on 1 token; at most once per 2m; severity warn; 2 routes",
        ),
        (
            "rule_a3_app_warnings",
            "Events app.* from 1 source where event.severity >= warn and event.tags contains any of [prod]; at most once per 10m per event.kind, market; severity from event; 1 route",
        ),
        (
            "rule_e1_wallet_opens",
            "Position changes (open) by 1 wallet where fill.notional_usd > 5000 and market.tags contains any of [politics]; every time; severity info; 1 route",
        ),
        (
            "rule_e2_big_trades",
            "Taker trades in 1 market where trade.notional_usd > 50000; every time; severity info; 1 route",
        ),
        (
            "rule_e3_bid_falling",
            "Best bid falls 0.05 within 1m on 1 token; at most once per 5m; severity warn; 2 routes",
        ),
        (
            "rule_e4_bid_wall",
            "Bid depth within 0.02 of best grows by $20000 within 10s on 1 token; at most once per 2m; severity warn; 1 route",
        ),
        (
            "rule_e5_new_markets",
            "New markets tagged politics where not (market.question contains \"up or down\"); every time; severity info; 1 route",
        ),
        (
            "rule_e6_resolving",
            "Market resolutions (proposed, disputed, resolved) in markets in lst_0190f0e4b9a87c3d8e2f1a2b3c4d0021; every time; severity info; 1 route",
        ),
        (
            "rule_e7_farm_warnings",
            "Events polyfarmer.* from 1 source where event.severity >= warn; at most once per 10m per event.kind, market; severity from event; 1 route",
        ),
        (
            "rule_inbox_only",
            "Events from 1 source; every time; severity from event; no destination routes (inbox, SSE and pull)",
        ),
        (
            "rule_system_warnings",
            "System events where event.severity >= warn; every time; severity from event; 1 route",
        ),
    ];
    for (name, line) in expected {
        let body: RuleBody = parse_json(&golden_rule(name)).unwrap();
        assert_eq!(summary(&body), line, "{name}");
    }
    let mut auto = golden_rule("rule_e2_big_trades");
    auto.as_object_mut().unwrap().remove("routes");
    assert!(summary(&parse_json(&auto).unwrap()).ends_with("; auto routes"));
}

#[test]
fn mutes_carry_subject_target_and_spare_at() {
    let label: MuteBody = parse_json(
        &json!({"subject": {"label": "whales"}, "target": "human", "spare_at": "critical"}),
    )
    .unwrap();
    assert_eq!(label.subject, MuteSubject::Label("whales".parse().unwrap()));
    assert_eq!(label.target, MuteTarget::Human);
    assert_eq!(label.expires_at, None);
    let below: MuteBody = parse_json(&json!({"subject": {"below_usd": "1000"}, "target": {"destination": DST_DISCORD}, "spare_at": "error", "expires_at": "2026-12-01T08:00:00Z"})).unwrap();
    assert_eq!(
        below.subject,
        MuteSubject::BelowUsd(Usdc::from_micros(1_000_000_000).unwrap())
    );
    assert_eq!(
        below.target,
        MuteTarget::Destination(DST_DISCORD.parse().unwrap())
    );
    let written = serde_json::to_value(&below).unwrap();
    assert_eq!(written["expires_at"], "2026-12-01T08:00:00.000Z");
    assert_eq!(serde_json::from_value::<MuteBody>(written).unwrap(), below);
    let source_kind: MuteBody = parse_json(
        &json!({"subject": {"source_kind": "chain"}, "target": "human", "spare_at": "critical"}),
    )
    .unwrap();
    assert!(matches!(source_kind.subject, MuteSubject::SourceKind(_)));

    let everywhere = parse_json::<MuteBody>(
        &json!({"subject": {"label": "whales"}, "target": "everywhere", "spare_at": "critical"}),
    )
    .unwrap_err();
    assert_eq!(everywhere.pointer, "/target");
    let negative = parse_json::<MuteBody>(
        &json!({"subject": {"below_usd": "-1"}, "target": "human", "spare_at": "critical"}),
    )
    .unwrap_err();
    assert_eq!(negative.pointer, "/subject/below_usd");
    let two = parse_json::<MuteBody>(
        &json!({"subject": {"label": "a", "tag": "b"}, "target": "human", "spare_at": "critical"}),
    )
    .unwrap_err();
    assert_eq!(two.pointer, "/subject");
    let label = parse_json::<MuteBody>(
        &json!({"subject": {"label": "Whales!"}, "target": "human", "spare_at": "critical"}),
    )
    .unwrap_err();
    assert_eq!(label.pointer, "/subject/label");
    let missing =
        parse_json::<MuteBody>(&json!({"subject": {"label": "a"}, "target": "human"})).unwrap_err();
    assert_eq!(
        missing.problem,
        RuleProblem::MissingField("spare_at".to_owned())
    );
}

#[test]
fn rule_status_names() {
    for (status, name) in [
        (RuleStatus::Active, "active"),
        (RuleStatus::Paused, "paused"),
        (RuleStatus::Shadow, "shadow"),
        (RuleStatus::Suspended, "suspended"),
    ] {
        assert_eq!(status.as_str(), name);
        assert_eq!(serde_json::to_value(status).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<RuleStatus>(json!(name)).unwrap(),
            status
        );
    }
}

#[test]
fn texts_and_values_keep_their_own_limits() {
    let long_name = json!({"schema": S, "name": "x".repeat(101), "trigger": {"kind": "system"}});
    assert!(matches!(
        rejected_at(&long_name, "/name"),
        RuleProblem::Invalid(_)
    ));
    let empty_name = json!({"schema": S, "name": "", "trigger": {"kind": "system"}});
    assert!(matches!(
        rejected_at(&empty_name, "/name"),
        RuleProblem::Invalid(_)
    ));
    compiles(
        &json!({"schema": S, "name": "x".repeat(100), "trigger": {"kind": "system"}, "routes": []}),
    );
    let version = json!({"schema": "polyzing.rule/v2", "name": "t", "trigger": {"kind": "system"}});
    assert!(matches!(
        rejected_at(&version, "/schema"),
        RuleProblem::Invalid(_)
    ));
    let mut ids = golden_rule("rule_e2_big_trades");
    ids["trigger"]["markets"] = json!({"ids": []});
    assert_eq!(
        rejected_at(&ids, "/trigger/markets/ids"),
        RuleProblem::Empty
    );
    ids["trigger"]["markets"] = json!({"ids": [COND, "0x12"]});
    assert!(matches!(
        rejected_at(&ids, "/trigger/markets/ids/1"),
        RuleProblem::Invalid(_)
    ));
    let mut ratio = golden_rule("rule_e3_bid_falling");
    for bad in ["0", "1", "1.5", "-0.5", "0.0000001"] {
        ratio["frequency"]["clear_ratio"] = json!(bad);
        assert!(
            matches!(
                rejected_at(&ratio, "/frequency/clear_ratio"),
                RuleProblem::Invalid(_)
            ),
            "{bad}"
        );
    }
    ratio["frequency"]["clear_ratio"] = json!("0.5");
    assert_eq!(
        compiles(&ratio)
            .frequency
            .rearm
            .unwrap()
            .clear_ratio
            .as_micros(),
        500_000
    );
    let mut actions = golden_rule("rule_e1_wallet_opens");
    actions["trigger"]["actions"] = json!(["open", "teleport"]);
    assert!(matches!(
        rejected_at(&actions, "/trigger/actions/1"),
        RuleProblem::Invalid(_)
    ));
    actions["trigger"]["actions"] = json!([]);
    assert_eq!(
        rejected_at(&actions, "/trigger/actions"),
        RuleProblem::Empty
    );
    let once = golden_rule("rule_e2_big_trades");
    let mut once = once;
    once["frequency"] = json!({"mode": "once", "max_fires": 1});
    assert_eq!(compiles(&once).frequency.mode, FireMode::Once);
}

/// `json` with the key at `path` set to `value`, or removed for `None`.
#[cfg(test)]
fn edited(mut json: Value, path: &[&str], value: Option<Value>) -> Value {
    let (last, parents) = path.split_last().unwrap();
    let object = parents
        .iter()
        .fold(&mut json, |node, key| &mut node[*key])
        .as_object_mut()
        .unwrap();
    match value {
        Some(value) => object.insert((*last).to_owned(), value),
        None => object.remove(*last),
    };
    json
}

/// The test of a rule whose `where` is one leaf.
fn single_test(rule: &CompiledRule) -> Option<Test> {
    match &rule.condition {
        Some(Predicate::Test(test)) => Some(test.test.clone()),
        _ => None,
    }
}

/// Fails the schema, plain serde and `parse_json`, the last at `pointer`.
#[track_caller]
fn refused_everywhere(json: &Value, pointer: &str) -> RuleProblem {
    assert!(rule_schema().validate(json).is_err(), "schema took {json}");
    assert!(
        serde_json::from_value::<RuleBody>(json.clone()).is_err(),
        "serde took {json}"
    );
    rejected_at(json, pointer)
}

#[test]
fn explicit_null_is_an_error_never_absent() {
    let base = golden_rule("rule_e2_big_trades");

    let omitted = compiles(&edited(base.clone(), &["routes"], None));
    assert_eq!(omitted.routes.len(), 1, "the auto_route destination");
    assert_eq!(omitted.routes[0].destination, DST_DISCORD.parse().unwrap());
    let empty = compiles(&edited(base.clone(), &["routes"], Some(json!([]))));
    assert!(empty.routes.is_empty());
    let null = edited(base.clone(), &["routes"], Some(Value::Null));
    assert_eq!(refused_everywhere(&null, "/routes"), RuleProblem::Null);

    assert_eq!(
        compiles(&edited(base.clone(), &["where"], None)).condition,
        None
    );
    let array = edited(base.clone(), &["where"], Some(json!([])));
    assert!(matches!(
        refused_everywhere(&array, "/where"),
        RuleProblem::Invalid(_)
    ));
    let null = edited(base.clone(), &["where"], Some(Value::Null));
    assert_eq!(refused_everywhere(&null, "/where"), RuleProblem::Null);

    let wallets = ["trigger", "wallets"];
    compiles(&edited(base.clone(), &wallets, None));
    let array = edited(base.clone(), &wallets, Some(json!([])));
    assert!(matches!(
        refused_everywhere(&array, "/trigger/wallets"),
        RuleProblem::Invalid(_)
    ));
    let null = edited(base.clone(), &wallets, Some(Value::Null));
    assert_eq!(
        refused_everywhere(&null, "/trigger/wallets"),
        RuleProblem::Null
    );

    for (path, pointer) in [
        (&["labels"][..], "/labels"),
        (&["enabled"][..], "/enabled"),
        (&["severity"][..], "/severity"),
        (&["frequency"][..], "/frequency"),
        (&["trigger", "role"][..], "/trigger/role"),
    ] {
        let null = edited(base.clone(), path, Some(Value::Null));
        assert_eq!(
            refused_everywhere(&null, pointer),
            RuleProblem::Null,
            "{pointer}"
        );
    }
    let route = edited(
        base.clone(),
        &["routes"],
        Some(json!([{"destination": DST_DISCORD, "min_severity": null}])),
    );
    assert_eq!(
        refused_everywhere(&route, "/routes/0/min_severity"),
        RuleProblem::Null
    );
    let delta = edited(
        golden_rule("rule_e3_bid_falling"),
        &["trigger", "delta"],
        Some(Value::Null),
    );
    assert_eq!(
        refused_everywhere(&delta, "/trigger/delta"),
        RuleProblem::Null
    );
    let fires = edited(
        base,
        &["frequency"],
        Some(json!({"mode": "once", "max_fires": null})),
    );
    assert_eq!(
        refused_everywhere(&fires, "/frequency/max_fires"),
        RuleProblem::Null
    );

    let operand = trade_where(json!({"field": "trade.size", "op": "gt", "value": null}));
    assert_eq!(rejected_at(&operand, "/where/value"), RuleProblem::Null);

    let mute = json!({"subject": {"label": "whales"}, "target": "human", "spare_at": "critical"});
    let forever: MuteBody = parse_json(&mute).unwrap();
    assert_eq!(forever.expires_at, None);
    let null = edited(mute, &["expires_at"], Some(Value::Null));
    assert!(serde_json::from_value::<MuteBody>(null.clone()).is_err());
    let error = parse_json::<MuteBody>(&null).unwrap_err();
    assert_eq!(
        (error.pointer.as_str(), error.problem),
        ("/expires_at", RuleProblem::Null)
    );
}

/// The resolver with `count` more Human destinations, all flagged `auto_route`.
#[cfg(test)]
fn auto_routed(count: usize) -> Refs {
    let mut refs = refs();
    refs.auto_route = (1..=count)
        .map(|index| format!("dst_{index:032x}").parse().unwrap())
        .collect();
    for id in &refs.auto_route {
        refs.destinations
            .push((*id, DestinationClass::Human, vec![], None));
    }
    refs
}

#[test]
fn the_route_cap_counts_auto_routes() {
    let rule = edited(golden_rule("rule_e2_big_trades"), &["routes"], None);
    assert_eq!(
        compile_with(&rule, &auto_routed(10)).unwrap().routes.len(),
        10
    );
    assert_eq!(
        rejected_with(&rule, &auto_routed(11), "/routes"),
        RuleProblem::TooMany { max: 10 }
    );
}

fn position_where(condition: Value) -> Value {
    json!({
        "schema": S, "name": "p",
        "trigger": {"kind": "position.changed", "wallets": {"ids": [WALLET]}},
        "where": condition,
        "routes": [],
    })
}

#[test]
fn percent_and_boolean_fields() {
    let pct = position_where(json!({"field": "position.change_pct", "op": "lt", "value": "-12.5"}));
    assert_eq!(
        single_test(&compiles(&pct)),
        Some(Test::Number(NumberTest::Lt(-1_250)))
    );
    let precise =
        position_where(json!({"field": "position.change_pct", "op": "gt", "value": "1.234"}));
    assert!(matches!(
        rejected_at(&precise, "/where/value"),
        RuleProblem::Invalid(_)
    ));
    let between = position_where(
        json!({"field": "position.change_pct", "op": "between", "value": ["-5", "5"]}),
    );
    assert_eq!(
        single_test(&compiles(&between)),
        Some(Test::Number(NumberTest::Between(-500, 500)))
    );

    let neg_risk = trade_where(json!({"field": "market.neg_risk", "op": "is_true"}));
    assert_eq!(rule_schema().validate(&neg_risk), Ok(()));
    assert_eq!(single_test(&compiles(&neg_risk)), Some(Test::Bool(true)));
    let is_new = trade_where(json!({"field": "wallet.is_new", "op": "is_false"}));
    assert_eq!(single_test(&compiles(&is_new)), Some(Test::Bool(false)));
    let operand = trade_where(json!({"field": "market.neg_risk", "op": "is_true", "value": true}));
    assert!(matches!(
        rejected_at(&operand, "/where/value"),
        RuleProblem::NotAllowed(_)
    ));
    let eq = trade_where(json!({"field": "market.neg_risk", "op": "eq", "value": "true"}));
    assert_eq!(rejected_at(&eq, "/where/op"), RuleProblem::WrongOp(Op::Eq));
    let numeric = trade_where(json!({"field": "trade.size", "op": "is_true"}));
    assert_eq!(
        rejected_at(&numeric, "/where/op"),
        RuleProblem::WrongOp(Op::IsTrue)
    );
    let missing = trade_where(json!({"field": "trade.size", "op": "gt"}));
    assert_eq!(rejected_at(&missing, "/where/value"), RuleProblem::Required);
    let system = json!({"schema": S, "name": "s", "trigger": {"kind": "system"}, "where": {"field": "market.neg_risk", "op": "is_true"}, "routes": []});
    assert_eq!(
        rejected_at(&system, "/where/field"),
        RuleProblem::NotForTrigger(TriggerKind::System)
    );

    let trade = example_facts(TriggerKind::Trade).unwrap();
    assert_eq!(
        (&trade["market_neg_risk"], &trade["wallet_is_new"]),
        (&Value::Null, &Value::Null)
    );
    let position = example_facts(TriggerKind::PositionChanged).unwrap();
    assert_eq!(position["change_pct"], Value::Null);
}

#[test]
fn market_outcome_takes_exact_equality() {
    let outcome = |op: &str, value: Value| {
        single_test(&compiles(&trade_where(
            json!({"field": "market.outcome", "op": op, "value": value}),
        )))
    };
    let yes = TextTest::Equals("Yes".to_owned());
    assert_eq!(outcome("eq", json!("Yes")), Some(Test::Text(yes.clone())));
    assert!(yes.matches("Yes"));
    assert!(!yes.matches("Yes, conditionally"));
    assert!(!yes.matches("yes"));
    let conditional = TextTest::Equals("Yes, conditionally".to_owned());
    assert_eq!(
        outcome("eq", json!("Yes, conditionally")),
        Some(Test::Text(conditional.clone()))
    );
    assert!(conditional.matches("Yes, conditionally") && !conditional.matches("Yes"));
    let contains = TextTest::Contains("yes".to_owned());
    assert_eq!(
        outcome("contains_text", json!("Yes")),
        Some(Test::Text(contains.clone()))
    );
    assert!(contains.matches("Yes") && contains.matches("Yes, conditionally"));
    let any = TextTest::In(vec!["No".to_owned(), "Yes".to_owned()]);
    assert_eq!(
        outcome("in", json!(["Yes", "No", "Yes"])),
        Some(Test::Text(any.clone()))
    );
    assert!(any.matches("No") && !any.matches("Yes, conditionally"));
    let question = trade_where(json!({"field": "market.question", "op": "eq", "value": "Yes"}));
    assert_eq!(
        rejected_at(&question, "/where/op"),
        RuleProblem::WrongOp(Op::Eq)
    );
}

#[test]
fn named_objects_are_never_positional_arrays() {
    let base = golden_rule("rule_a1_big_trades");
    for (path, value, pointer) in [
        (&["frequency"][..], json!(["once"]), "/frequency"),
        (&["trigger"][..], json!(["trade"]), "/trigger"),
        (&["routes"][..], json!([[DST_DISCORD]]), "/routes/0"),
        (
            &["severity"][..],
            json!({"default": "info", "tiers": [[leaf(), "warn"]]}),
            "/severity/tiers/0",
        ),
        (
            &["routes"][..],
            json!([{"destination": DST_DISCORD, "delivery": ["digest"]}]),
            "/routes/0/delivery",
        ),
        (
            &["routes"][..],
            json!([{"destination": DST_DISCORD, "mention": [[ROLE]]}]),
            "/routes/0/mention",
        ),
        (
            &["routes"][..],
            json!([{"destination": DST_DISCORD, "format": ["compact"]}]),
            "/routes/0/format",
        ),
    ] {
        let json = edited(base.clone(), path, Some(value));
        assert!(
            matches!(refused_everywhere(&json, pointer), RuleProblem::Invalid(_)),
            "{pointer}"
        );
    }
    let band = edited(
        golden_rule("rule_e4_bid_wall"),
        &["trigger", "band"],
        Some(json!(["best", "0.02"])),
    );
    assert!(matches!(
        refused_everywhere(&band, "/trigger/band"),
        RuleProblem::Invalid(_)
    ));
    let positional = json!([S, "t", true, [], {"kind": "system"}]);
    assert!(matches!(
        refused_everywhere(&positional, ""),
        RuleProblem::Invalid(_)
    ));

    let mute = json!([{"label": "whales"}, "human", "critical"]);
    assert!(serde_json::from_value::<MuteBody>(mute.clone()).is_err());
    assert_eq!(parse_json::<MuteBody>(&mute).unwrap_err().pointer, "");
    let list = json!(["Whales", "wallets"]);
    assert!(serde_json::from_value::<ListBody>(list.clone()).is_err());
    assert!(parse_json::<ListBody>(&list).is_err());
    let member = json!([{"wallet": WALLET}, "Whale A"]);
    assert!(serde_json::from_value::<ListMember>(member.clone()).is_err());
    assert!(parse_json::<ListMember>(&member).is_err());
}

#[test]
fn machine_routes_check_the_inherited_quiet_behaviour() {
    let inherit =
        |destination: &str| route_rule(json!({"destination": destination, "quiet": "inherit"}));
    let skip = compiles(&inherit(DST_BOT));
    assert_eq!(
        skip.routes[0].quiet,
        polyzing_core::rules::ast::RouteQuiet::Inherit
    );
    let mut digest = refs();
    digest.destinations[1].3 = Some(QuietBehaviour::Digest);
    assert_eq!(
        rejected_with(&inherit(DST_FARM), &digest, "/routes/0/quiet"),
        RuleProblem::DigestOnMachine
    );
    // A Machine route ignores quiet hours unless it asks to inherit them.
    assert!(compile_with(&route_rule(json!({"destination": DST_FARM})), &digest).is_ok());
    // Human routes may inherit a digest schedule.
    compiles(&inherit(DST_DISCORD));
}

#[test]
fn machine_routes_take_only_include_event() {
    for (route, pointer) in [
        (
            json!({"destination": DST_FARM, "format": {"style": "compact"}}),
            "/routes/0/format/style",
        ),
        (
            json!({"destination": DST_FARM, "format": {"fields": ["wallet"]}}),
            "/routes/0/format/fields",
        ),
        (
            json!({"destination": DST_FARM, "silent_below": "critical"}),
            "/routes/0/silent_below",
        ),
    ] {
        assert_eq!(
            rejected_at(&route_rule(route), pointer),
            RuleProblem::HumanOnly,
            "{pointer}"
        );
    }
    compiles(&route_rule(
        json!({"destination": DST_FARM, "format": {"include_event": true}}),
    ));
    compiles(&route_rule(
        json!({"destination": DST_DISCORD, "silent_below": "critical", "format": {"style": "compact", "fields": ["wallet"], "include_event": false}}),
    ));
}
