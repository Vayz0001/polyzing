//! The fill, cost and change percentage a position change carries, in its facts and in
//! where-eval alike.

use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::{Cap, Limits};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{
    EventKind, MarketLink, PositionChange, PositionChangeKind, PositionFill,
};
use polyzing_core::ids::{
    BlockNumber, DestinationId, EventId, ListId, SourceId, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{FillAmounts, Price, Shares, Side, Usdc};
use polyzing_core::rules::ast::{ListKind, RuleBody};
use polyzing_core::rules::catalog::facts;
use polyzing_core::rules::compile::{AnyRules, DestinationRef, RefResolver, compile, parse_json};
use polyzing_core::rules::eval::{Tri, eval};
use polyzing_core::severity::Scope;
use serde_json::{Value, json};

const T0: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);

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

fn wallet() -> Wallet {
    Wallet::from_bytes([0x11; 20])
}

/// Wallet 0x11's position change from `before` to `after` micro-shares, with `fill` and a cost
/// going from `cost.0` to `cost.1` micro-USDC, when it is known.
fn changed(
    before: i64,
    after: i64,
    fill: Option<PositionFill>,
    cost: Option<(i64, i64)>,
) -> Envelope {
    let id = EventId::new(T0);
    Envelope {
        schema: SchemaVersion::V1,
        id,
        fact_key: FactKey::event(id),
        revision: 0,
        scope: Scope::Public,
        source: SourceRef::Chain {
            provider: "test".to_owned(),
        },
        occurred_at: T0,
        observed_at: T0,
        finality: Finality::Pending,
        delayed: false,
        kind: EventKind::PositionChanged(PositionChange {
            wallet: wallet(),
            token: TokenId::from_be_bytes([7; 32]),
            tx: TxHash::from_bytes([0xab; 32]),
            block: BlockNumber::new(1),
            change: PositionChangeKind::Reduce,
            size_before: Shares::from_micros(before).unwrap(),
            size_after: Shares::from_micros(after).unwrap(),
            fill,
            cost_before: cost.map(|(before, _)| Usdc::from_micros(before).unwrap()),
            cost_after: cost.map(|(_, after)| Usdc::from_micros(after).unwrap()),
            market: MarketLink::Unknown,
        }),
    }
}

/// Whether `field op value` holds for `event` in a position rule on wallet 0x11.
fn holds(field: &str, op: &str, value: &str, event: &Envelope) -> Tri {
    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "t",
        "trigger": {"kind": "position.changed", "wallets": {"ids": [wallet().to_string()]}},
        "where": {"field": field, "op": op, "value": value},
        "routes": [],
    });
    let body: RuleBody = parse_json(&rule).unwrap();
    let compiled = compile(&body, &NoRefs, &Limits::default()).unwrap();
    eval(&compiled.condition.unwrap(), event)
}

#[test]
fn a_position_change_carries_its_fill_cost_and_the_change_pct_where_eval_computes() {
    let fill = PositionFill {
        side: Side::Sell,
        amounts: FillAmounts {
            notional: Usdc::from_micros(1_500_000).unwrap(),
            shares: Shares::from_micros(3_000_000).unwrap(),
            price: Price::from_micros(500_000).unwrap(),
        },
    };
    let sold = changed(
        9_000_000,
        6_000_000,
        Some(fill),
        Some((4_500_000, 3_000_000)),
    );
    let facts = facts(&sold).unwrap();
    let expected = [
        ("fill_notional_usd", "1.500000"),
        ("fill_price", "0.500000"),
        ("fill_size", "3.000000"),
        ("fill_side", "sell"),
        ("cost_usd", "3.000000"),
        ("change_pct", "-33.33"),
    ];
    for (key, value) in expected {
        assert_eq!(facts[key], Value::from(value), "{key}");
    }
    for (field, value) in [
        ("fill.notional_usd", "1.5"),
        ("fill.price", "0.5"),
        ("fill.size", "3"),
        ("fill.side", "sell"),
        ("position.cost_usd", "3"),
        ("position.change_pct", "-33.33"),
    ] {
        assert_eq!(holds(field, "eq", value, &sold), Tri::True, "{field}");
    }
}

#[test]
fn a_change_without_a_fill_or_from_zero_has_no_fill_cost_or_percentage() {
    let received = changed(0, 2_000_000, None, None);
    let received_facts = facts(&received).unwrap();
    for key in [
        "fill_notional_usd",
        "fill_price",
        "fill_size",
        "fill_side",
        "cost_usd",
        "change_pct",
    ] {
        assert_eq!(received_facts[key], Value::Null, "{key}");
    }
    assert_eq!(holds("fill.side", "eq", "buy", &received), Tri::Unknown);
    assert_eq!(
        holds("position.change_pct", "gt", "0", &received),
        Tri::Unknown
    );
    assert_eq!(
        holds("position.cost_usd", "gte", "0", &received),
        Tri::Unknown
    );
    let bought = changed(0, 2_000_000, None, Some((0, 1_000_000)));
    assert_eq!(facts(&bought).unwrap()["cost_usd"], Value::from("1.000000"));
    assert_eq!(holds("position.cost_usd", "eq", "1", &bought), Tri::True);
    // A change too large for a percentage fact is Unknown to where-eval too.
    let huge = changed(1, i64::MAX, None, None);
    assert_eq!(facts(&huge).unwrap()["change_pct"], Value::Null);
    assert_eq!(holds("position.change_pct", "gt", "0", &huge), Tri::Unknown);
}

#[test]
fn a_percentage_past_what_a_fact_writes_is_unknown_in_facts_and_where_eval_alike() {
    // 0.01 to 2,200 shares and 1 to 1,000,000 shares: past what a percentage fact holds.
    for (before, after) in [(10_000, 2_200_000_000), (1_000_000, 1_000_000_000_000)] {
        let grown = changed(before, after, None, None);
        assert_eq!(
            facts(&grown).unwrap()["change_pct"],
            Value::Null,
            "{before} to {after}"
        );
        assert_eq!(
            holds("position.change_pct", "gt", "0", &grown),
            Tri::Unknown,
            "{before} to {after}"
        );
    }
    // 1 to 214,748 shares is the largest whole-share growth a fact still writes: both agree.
    let largest = changed(1_000_000, 214_748_000_000, None, None);
    assert_eq!(
        facts(&largest).unwrap()["change_pct"],
        Value::from("21474700.00")
    );
    assert_eq!(
        holds("position.change_pct", "eq", "21474700", &largest),
        Tri::True
    );
}

#[test]
fn the_cost_crosses_above_and_below_from_its_cost_before() {
    let grew = changed(2_000_000, 6_000_000, None, Some((1_000_000, 3_000_000)));
    assert_eq!(
        holds("position.cost_usd", "crosses_above", "2", &grew),
        Tri::True
    );
    assert_eq!(
        holds("position.cost_usd", "crosses_below", "2", &grew),
        Tri::False
    );
    let shrank = changed(9_000_000, 6_000_000, None, Some((4_500_000, 3_000_000)));
    assert_eq!(
        holds("position.cost_usd", "crosses_below", "4", &shrank),
        Tri::True
    );
    assert_eq!(
        holds("position.cost_usd", "crosses_above", "4", &shrank),
        Tri::False
    );
    assert_eq!(holds("position.cost_usd", "eq", "3", &shrank), Tri::True);
}
