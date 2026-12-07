//! U39: rule evaluation throughput. #[ignore] benchmarks.
//!
//! A tenant with 10,000 rules (the RSS budget's rule count): 1,000 wallet-follow trade rules, one
//! per wallet, 8,600 trade rules on one market each with a notional `where`, and 400 connector
//! rules. Building the compiled set is what an activation pays; then one thread looks up the
//! candidates of trade legs (a tenth of them by followed wallets, a third in watched markets) and
//! evaluates each candidate's `where` and severity, as the engine does per fact before the gate
//! (A §6.3). The helpers are `u10_eval`'s.
//!
//! Times come from `SystemClock`, in whole milliseconds over the whole run. Run with `cargo test
//! --release -p polyzing-core --test it u39_bench -- --ignored --nocapture`.

#![cfg(test)]

use std::time::Duration;

use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::event::envelope::Envelope;
use polyzing_core::ids::{ConditionId, ConfigRevision, TokenId, Wallet};
use polyzing_core::rules::compile::CompiledRule;
use polyzing_core::rules::eval::{Tri, eval_where, severity};
use polyzing_core::rules::index::{CompiledSet, RuleMode, Scratch, SetRule};
use polyzing_core::rules::policy::PolicySnapshot;
use serde_json::json;

use crate::u10_eval::{S, compiled, connector_rule, known, set_rule, trade};

const WALLET_RULES: u32 = 1_000;
const MARKET_RULES: u32 = 8_600;
const CONNECTOR_RULES: u32 = 400;
/// Trade legs evaluated.
const EVENTS: u32 = 200_000;

/// Wallet `n`, distinct for every `u32`.
fn wallet(n: u32) -> Wallet {
    let mut bytes = [0xa1; 20];
    bytes[16..].copy_from_slice(&n.to_be_bytes());
    Wallet::from_bytes(bytes)
}

/// Market `n`, distinct for every `u32`.
fn market(n: u32) -> ConditionId {
    let mut bytes = [0xc1; 32];
    bytes[28..].copy_from_slice(&n.to_be_bytes());
    ConditionId::from_bytes(bytes)
}

fn token(n: u32) -> TokenId {
    let mut bytes = [0; 32];
    bytes[0] = 0x9d;
    bytes[28..].copy_from_slice(&n.to_be_bytes());
    TokenId::from_be_bytes(bytes)
}

fn trade_rule(trigger: serde_json::Value, floor: u32) -> CompiledRule {
    compiled(json!({
        "schema": S,
        "name": "bench",
        "trigger": trigger,
        "where": {"field": "trade.notional_usd", "op": "gte", "value": floor.to_string()},
        "routes": [],
    }))
}

fn rules() -> Vec<SetRule> {
    let wallets = (0..WALLET_RULES).map(|n| {
        trade_rule(
            json!({"kind": "trade", "wallets": {"ids": [wallet(n).to_string()]}}),
            0,
        )
    });
    let markets = (0..MARKET_RULES).map(|n| {
        trade_rule(
            json!({"kind": "trade", "wallets": "any", "markets": {"ids": [market(n).to_string()]}}),
            1_000 * (1 + n % 10),
        )
    });
    let connectors = (0..CONNECTOR_RULES).map(|_| connector_rule(json!({})));
    wallets
        .chain(markets)
        .chain(connectors)
        .enumerate()
        .map(|(n, rule)| set_rule(u128::try_from(n).unwrap() + 1, RuleMode::Active, rule))
        .collect()
}

/// Trade leg `n`: a followed wallet one time in ten, a watched market one time in three.
fn event(n: u32) -> Envelope {
    let by = if n.is_multiple_of(10) {
        wallet(n % WALLET_RULES)
    } else {
        wallet(1_000_000 + n)
    };
    let watched = if n.is_multiple_of(3) {
        market(n % MARKET_RULES)
    } else {
        market(1_000_000 + n)
    };
    let notional = i64::from(500 + (n * 37) % 20_000);
    trade(by, token(n), known(watched, &["politics"]), notional, 7)
}

#[test]
#[ignore = "benchmark: run in release with --ignored --nocapture"]
fn candidates_and_where_for_trade_legs_against_10k_rules() {
    let rules = rules();
    let count = rules.len();
    let begun = SystemClock.now();
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        rules,
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let built = SystemClock.now().saturating_duration_since(begun);
    let events: Vec<Envelope> = (0..EVENTS).map(event).collect();

    let mut scratch = Scratch::new();
    let (mut candidates, mut matched) = (0_u64, 0_u64);
    let begun = SystemClock.now();
    for event in &events {
        for &slot in set.candidates(event, &mut scratch) {
            candidates += 1;
            let rule = &set.rules()[slot].rule;
            if eval_where(rule, event) == Tri::True {
                matched += 1;
                let _ = severity(&rule.severity, event);
            }
        }
    }
    let took = SystemClock
        .now()
        .saturating_duration_since(begun)
        .max(Duration::from_millis(1));
    let per_second = u64::from(EVENTS) * 1_000 / u64::try_from(took.as_millis()).unwrap();
    println!(
        "eval: {count} rules built in {built:?}; {EVENTS} trade legs in {took:?}: {per_second} events/s on one core, {candidates} candidates, {matched} matched"
    );
    assert!(matched > 0 && matched <= candidates);
}
