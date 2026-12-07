//! U33 (milestone 2): positions: crash-safe sizes, ordering, baselines, seeding inside the state
//! window, classification shapes, audits and `Unknown` reasons.
#![cfg(test)]

use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_sources::chain::provider::ProviderRole;
use polyzing_sources::chain::{ChainHealth, ProviderHealth, ProviderName, ProviderState};
use polyzing_sources::positions::tracker::{CHAIN_DOWN_AFTER, chain_down};

mod chain_down;
mod durable;
mod facts;
mod harness;
mod hygiene;
mod ledger;
mod rig;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);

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

/// The chain's health with the hot and standby providers in `hot` and `standby`, its newest head
/// received `age` ago (never, if `None`).
fn health(hot: ProviderState, standby: ProviderState, age: Option<Duration>) -> ChainHealth {
    ChainHealth {
        head_received_at: age.map(|age| NOW.saturating_sub(age)),
        providers: vec![
            provider("hot", ProviderRole::Hot, hot),
            provider("standby", ProviderRole::Standby, standby),
        ],
        ..ChainHealth::default()
    }
}

#[test]
fn the_chain_is_down_when_every_provider_is_stale_or_down_and_the_head_is_over_10_s_old() {
    use ProviderState::{Connecting, Down, Fresh, Stale};
    let over = Some(CHAIN_DOWN_AFTER + Duration::from_millis(1));
    let at_limit = Some(CHAIN_DOWN_AFTER);
    let recent = Some(Duration::from_secs(5));
    let cases = [
        (Stale, Stale, over, true),
        (Down, Stale, over, true),
        (Down, Down, over, true),
        // Never a head while every provider fails: down.
        (Down, Down, None, true),
        // Exactly 10 s is not over 10 s.
        (Stale, Stale, at_limit, false),
        (Stale, Down, recent, false),
        // One provider still fresh or connecting keeps the chain up.
        (Fresh, Down, over, false),
        (Stale, Fresh, over, false),
        (Connecting, Down, over, false),
        (Down, Connecting, None, false),
    ];
    for (hot, standby, age, down) in cases {
        assert_eq!(
            chain_down(&health(hot, standby, age), NOW),
            down,
            "{hot:?} {standby:?} {age:?}"
        );
    }
}

#[test]
fn no_provider_or_a_head_from_the_future_is_not_a_chain_down() {
    // No feed runs while no rule needs the chain: nothing is down.
    assert!(!chain_down(&ChainHealth::default(), NOW));
    let future = ChainHealth {
        head_received_at: Some(NOW.saturating_add(Duration::from_secs(60))),
        ..health(ProviderState::Down, ProviderState::Down, None)
    };
    assert!(!chain_down(&future, NOW));
}
