//! U13h: a chain trade leg replaces the Data API's provisional sighting of the same trade in the
//! other role (F1). A hashed trade leg whose other-role fact key holds a provisional alert of the
//! same rule, retracted as a role mismatch or not yet, fires past the rule's max_age and frequency
//! gates, so a role mismatch never leaves the user with no alert for a real trade.

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::{TransitionKind, alert_id};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::fact::{ChainId, FactKey};
use polyzing_core::event::kinds::{EventKind, RetractReason, Role};
use polyzing_core::ids::{BlockNumber, EventId, RuleId, TenantId, Wallet};
use polyzing_core::rules::ast::RuleStatus;
use polyzing_core::rules::firing::Suppression;
use polyzing_core::seams::{FactSink, FactsItem};
use polyzing_engine::engine::Engine;
use polyzing_store::alerts::{AlertDetail, AlertStore};
use polyzing_store::rules::RuleStateStore;
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use serde_json::{Value, json};

use super::{Running, World, every_time, transitions, whale_rule};

/// The block the Data API reports a provisional leg in.
const PROVISIONAL_BLOCK: u64 = 79_000_100;

/// Long enough after the trade for the chain to have moved past the default 2 min max_age.
const LATER: Duration = Duration::from_secs(600);

/// A cooldown of 5 min per wallet: the provisional leg's fire holds it when the chain leg comes.
fn cooldown() -> Value {
    json!({"mode": "cooldown", "window": "5m", "group_by": ["wallet"]})
}

/// Saves and activates in `tenant` a rule with `body` that routes to a webhook, so every
/// transition it delivers leaves a delivery row.
async fn watch_in(world: &World, running: &Running, tenant: TenantId, mut body: Value) -> RuleId {
    let hook = world
        .destination_in(tenant, DestinationKind::Webhook, "hook")
        .await;
    body["routes"] = json!([{"destination": hook.to_string()}]);
    let (rule, revision) = world.rule_in(tenant, body, RuleStatus::Active).await;
    running.activate(tenant, revision).await;
    rule
}

/// A whale rule with `frequency` in this world's tenant.
async fn watch(world: &World, running: &Running, frequency: Value) -> RuleId {
    watch_in(world, running, world.tenant, whale_rule(frequency)).await
}

/// A whale rule that only watches taker legs.
fn takers_only() -> Value {
    let mut body = whale_rule(every_time());
    body["trigger"]["role"] = json!("taker");
    body
}

/// `chain` with the wallet in `role`, under that role's fact key.
fn in_role(chain: &Envelope, role: Role) -> Envelope {
    let mut leg = chain.clone();
    match &mut leg.kind {
        EventKind::TradeLeg(trade) => {
            trade.role = role;
            leg.fact_key = trade.fact_key(ChainId::POLYGON);
        }
        _ => unreachable!("only a trade leg has a role"),
    }
    leg
}

/// `chain` as the Data API reports it before the chain does: provisional, without a block hash,
/// in another block and through another exchange.
fn provisional(world: &World, chain: &Envelope) -> Envelope {
    let mut leg = chain.clone();
    match &mut leg.kind {
        EventKind::TradeLeg(trade) => {
            trade.block_hash = None;
            trade.block = BlockNumber::new(PROVISIONAL_BLOCK);
            trade.exchange = Wallet::from_bytes([0xe1; 20]);
        }
        _ => unreachable!("a provisional sighting is of a trade leg"),
    }
    leg.source = SourceRef::DataApi;
    leg.finality = Finality::Provisional;
    leg.id = EventId::new(world.now());
    leg
}

/// The reconciler's retraction of the provisional leg `of`: the chain shows the other role.
fn role_mismatch(world: &World, of: &FactKey) -> Envelope {
    let mut retraction = world.retraction(of);
    retraction.kind = EventKind::Retraction {
        of: of.clone(),
        reason: RetractReason::RoleMismatch,
    };
    retraction
}

/// The trade the tests follow: the chain's taker leg, the Data API's maker leg of it, and the
/// reconciler's retraction of that maker leg.
struct Trade {
    taker: Envelope,
    maker: Envelope,
    mismatch: Envelope,
}

impl Trade {
    fn new(world: &World) -> Self {
        let taker = world.leg(1, 60_000, 0);
        let maker = provisional(world, &in_role(&taker, Role::Maker));
        let mismatch = role_mismatch(world, &maker.fact_key);
        assert_ne!(taker.fact_key, maker.fact_key);
        Self {
            taker,
            maker,
            mismatch,
        }
    }
}

/// A chain leg of another trade, made now and below the whale threshold: the chain has moved on,
/// so a leg of the trade above is past max_age.
fn chain_moved_on(world: &World) -> Envelope {
    world.leg(9, 1_000, 0)
}

/// Sends each envelope in its own batch.
async fn send_apart(world: &World, running: &Running, envelopes: &[&Envelope]) {
    for envelope in envelopes {
        running
            .handle
            .send(FactsItem::Fact(Box::new((*envelope).clone())))
            .await
            .unwrap();
        world.flush(&running.handle).await;
    }
}

/// Restarts the engine with `envelopes` queued before it runs: its first wake drains every
/// queued item into one batch.
async fn send_together(world: &World, running: Running, envelopes: &[&Envelope]) -> Running {
    running.stop().await;
    let (engine, handle) = Engine::new();
    for envelope in envelopes {
        handle
            .send(FactsItem::Fact(Box::new((*envelope).clone())))
            .await
            .unwrap();
    }
    let running = world.run(engine, handle, world.store.clone());
    world.flush(&running.handle).await;
    running
}

async fn alert_in(
    world: &World,
    tenant: TenantId,
    rule: RuleId,
    key: &FactKey,
) -> Option<AlertDetail> {
    world
        .store
        .alert(tenant, alert_id(tenant, rule, key))
        .await
        .unwrap()
}

async fn alert(world: &World, rule: RuleId, key: &FactKey) -> Option<AlertDetail> {
    alert_in(world, world.tenant, rule, key).await
}

/// The transitions of the alert of `rule` on `key`, none without one.
async fn history(world: &World, rule: RuleId, key: &FactKey) -> Vec<TransitionKind> {
    alert(world, rule, key)
        .await
        .map(|detail| transitions(&detail))
        .unwrap_or_default()
}

/// Why the gate stopped matches of `rule` on `key`.
async fn suppressions(
    world: &World,
    tenant: TenantId,
    rule: RuleId,
    key: &FactKey,
) -> Vec<Suppression> {
    let limit = NonZeroU32::new(100).unwrap();
    world
        .store
        .suppressions(tenant, rule, limit)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.fact == *key)
        .map(|row| row.reason)
        .collect()
}

/// The maker leg fires, the chain moves on, the reconciler retracts the maker leg, and the
/// chain's taker leg arrives past max_age.
async fn retract_then_replace_late(world: &World, running: &Running, trade: &Trade) {
    send_apart(world, running, &[&trade.maker]).await;
    world.clock.advance(LATER);
    let moved_on = chain_moved_on(world);
    send_apart(world, running, &[&moved_on, &trade.mismatch, &trade.taker]).await;
}

/// The maker alert stays retracted and the taker leg has one alert with one delivery.
async fn assert_replaced(world: &World, rule: RuleId, trade: &Trade) {
    assert_eq!(
        history(world, rule, &trade.maker.fact_key).await,
        vec![TransitionKind::Fired, TransitionKind::Retracted]
    );
    let taker = alert(world, rule, &trade.taker.fact_key)
        .await
        .expect("the chain's taker leg replaces the retracted maker alert");
    assert_eq!(transitions(&taker), vec![TransitionKind::Fired]);
    assert_eq!(taker.deliveries.len(), 1);
    assert_eq!(taker.summary.finality, Finality::Pending);
    assert!(
        suppressions(world, world.tenant, rule, &trade.taker.fact_key)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn a_chain_taker_leg_past_max_age_replaces_its_retracted_provisional_maker_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, every_time()).await;
    let trade = Trade::new(&world);
    retract_then_replace_late(&world, &running, &trade).await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

#[tokio::test]
async fn a_chain_maker_leg_past_max_age_replaces_its_retracted_provisional_taker_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, every_time()).await;
    let maker = in_role(&world.leg(1, 60_000, 0), Role::Maker);
    let taker = provisional(&world, &in_role(&maker, Role::Taker));
    let trade = Trade {
        mismatch: role_mismatch(&world, &taker.fact_key),
        taker: maker,
        maker: taker,
    };
    retract_then_replace_late(&world, &running, &trade).await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

#[tokio::test]
async fn a_cooldown_rule_still_replaces_the_retracted_provisional_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let trade = Trade::new(&world);
    send_apart(
        &world,
        &running,
        &[&trade.maker, &trade.mismatch, &trade.taker],
    )
    .await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

/// The replacement takes the provisional alert's place, so it consumes no frequency state: the
/// cooldown still runs from the provisional fire.
#[tokio::test]
async fn a_replacement_consumes_no_cooldown() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let trade = Trade::new(&world);
    send_apart(&world, &running, &[&trade.maker, &trade.mismatch]).await;
    world.clock.advance(Duration::from_secs(240));
    send_apart(&world, &running, &[&trade.taker]).await;
    world.clock.advance(Duration::from_secs(120));
    let next = world.leg(2, 70_000, 0);
    send_apart(&world, &running, &[&next]).await;

    assert_replaced(&world, rule, &trade).await;
    assert_eq!(
        history(&world, rule, &next.fact_key).await,
        vec![TransitionKind::Fired]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_once_rule_still_replaces_the_retracted_provisional_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, json!({"mode": "once"})).await;
    let trade = Trade::new(&world);
    send_apart(
        &world,
        &running,
        &[&trade.maker, &trade.mismatch, &trade.taker],
    )
    .await;

    assert_replaced(&world, rule, &trade).await;
    // Another trade is still stopped by the provisional fire.
    let next = world.leg(2, 70_000, 0);
    send_apart(&world, &running, &[&next]).await;
    assert_eq!(
        suppressions(&world, world.tenant, rule, &next.fact_key).await,
        vec![Suppression::Once]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_rule_at_max_fires_still_replaces_the_retracted_provisional_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(
        &world,
        &running,
        json!({"mode": "every_time", "max_fires": 1}),
    )
    .await;
    let trade = Trade::new(&world);
    send_apart(
        &world,
        &running,
        &[&trade.maker, &trade.mismatch, &trade.taker],
    )
    .await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

#[tokio::test]
async fn a_once_rule_past_max_age_still_replaces_the_retracted_provisional_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, json!({"mode": "once"})).await;
    let trade = Trade::new(&world);
    retract_then_replace_late(&world, &running, &trade).await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

#[tokio::test]
async fn the_provisional_maker_then_the_chain_taker_in_one_batch_both_fire() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let trade = Trade::new(&world);
    let running = send_together(&world, running, &[&trade.maker, &trade.taker]).await;
    assert_eq!(
        history(&world, rule, &trade.taker.fact_key).await,
        vec![TransitionKind::Fired]
    );
    send_apart(&world, &running, &[&trade.mismatch]).await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

#[tokio::test]
async fn the_provisional_maker_its_retraction_and_the_chain_taker_in_one_batch_replace_it() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let trade = Trade::new(&world);
    let running = send_together(
        &world,
        running,
        &[&trade.maker, &trade.mismatch, &trade.taker],
    )
    .await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

/// The chain taker fires first and holds the cooldown: the provisional maker after it has no
/// block hash, so it is gated as today and never fires.
#[tokio::test]
async fn the_chain_taker_then_the_provisional_maker_in_one_batch_fire_once() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let trade = Trade::new(&world);
    let running = send_together(
        &world,
        running,
        &[&trade.taker, &trade.maker, &trade.mismatch],
    )
    .await;

    assert_eq!(
        history(&world, rule, &trade.taker.fact_key).await,
        vec![TransitionKind::Fired]
    );
    assert!(
        history(&world, rule, &trade.maker.fact_key)
            .await
            .is_empty()
    );
    assert_eq!(
        suppressions(&world, world.tenant, rule, &trade.maker.fact_key).await,
        vec![Suppression::Cooldown]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_chain_taker_past_max_age_before_the_retraction_still_replaces_the_maker_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, every_time()).await;
    let trade = Trade::new(&world);
    send_apart(&world, &running, &[&trade.maker]).await;
    world.clock.advance(LATER);
    let moved_on = chain_moved_on(&world);
    send_apart(&world, &running, &[&moved_on, &trade.taker]).await;
    assert_eq!(
        history(&world, rule, &trade.maker.fact_key).await,
        vec![TransitionKind::Fired]
    );
    send_apart(&world, &running, &[&trade.mismatch]).await;

    assert_replaced(&world, rule, &trade).await;
    running.stop().await;
}

#[tokio::test]
async fn a_rule_without_the_provisional_alert_is_gated_as_today() {
    let world = World::new().await;
    let running = world.start();
    let replaced = watch(&world, &running, every_time()).await;
    let gated = watch_in(&world, &running, world.tenant, takers_only()).await;
    let trade = Trade::new(&world);
    retract_then_replace_late(&world, &running, &trade).await;

    assert_replaced(&world, replaced, &trade).await;
    assert!(alert(&world, gated, &trade.taker.fact_key).await.is_none());
    assert_eq!(
        suppressions(&world, world.tenant, gated, &trade.taker.fact_key).await,
        vec![Suppression::MaxAge]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_provisional_leg_of_the_other_role_replaces_nothing() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, every_time()).await;
    let trade = Trade {
        taker: provisional(&world, &world.leg(1, 60_000, 0)),
        ..Trade::new(&world)
    };
    retract_then_replace_late(&world, &running, &trade).await;

    assert_eq!(
        history(&world, rule, &trade.maker.fact_key).await,
        vec![TransitionKind::Fired, TransitionKind::Retracted]
    );
    assert!(alert(&world, rule, &trade.taker.fact_key).await.is_none());
    assert_eq!(
        suppressions(&world, world.tenant, rule, &trade.taker.fact_key).await,
        vec![Suppression::MaxAge]
    );
    running.stop().await;
}

/// A chain leg whose other role was already confirmed on chain is a second real leg, not a
/// replacement: it is gated as today.
#[tokio::test]
async fn a_chain_leg_beside_a_chain_confirmed_alert_is_gated_as_today() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let trade = Trade::new(&world);
    let maker_on_chain = in_role(&trade.taker, Role::Maker);
    send_apart(
        &world,
        &running,
        &[&trade.maker, &maker_on_chain, &trade.taker],
    )
    .await;

    let maker = alert(&world, rule, &trade.maker.fact_key).await.unwrap();
    assert_eq!(transitions(&maker), vec![TransitionKind::Fired]);
    assert_eq!(maker.summary.finality, Finality::Pending);
    assert!(alert(&world, rule, &trade.taker.fact_key).await.is_none());
    assert_eq!(
        suppressions(&world, world.tenant, rule, &trade.taker.fact_key).await,
        vec![Suppression::Cooldown]
    );
    running.stop().await;
}

#[tokio::test]
async fn each_tenant_replaces_only_its_own_provisional_alerts() {
    let world = World::new().await;
    let running = world.start();
    let other = world
        .store
        .create_tenant(&TenantSlug::new("other").unwrap(), world.now())
        .await
        .unwrap();
    let mine = watch(&world, &running, every_time()).await;
    let theirs = watch_in(&world, &running, other, whale_rule(every_time())).await;
    let their_takers = watch_in(&world, &running, other, takers_only()).await;
    let trade = Trade::new(&world);
    retract_then_replace_late(&world, &running, &trade).await;

    assert_replaced(&world, mine, &trade).await;
    let replaced = alert_in(&world, other, theirs, &trade.taker.fact_key)
        .await
        .expect("the other tenant's provisional alert is replaced too");
    assert_eq!(replaced.summary.tenant, other);
    assert_eq!(transitions(&replaced), vec![TransitionKind::Fired]);
    assert_eq!(replaced.deliveries.len(), 1);
    assert!(
        alert_in(&world, other, their_takers, &trade.taker.fact_key)
            .await
            .is_none()
    );
    assert_eq!(
        suppressions(&world, other, their_takers, &trade.taker.fact_key).await,
        vec![Suppression::MaxAge]
    );
    // No alert crossed tenants.
    assert!(
        alert_in(&world, other, mine, &trade.taker.fact_key)
            .await
            .is_none()
    );
    assert!(
        alert_in(&world, world.tenant, theirs, &trade.taker.fact_key)
            .await
            .is_none()
    );
    running.stop().await;
}

/// The chain-first race (G1): the chain's taker leg is seen first and stopped by a cooldown,
/// then the Data API's maker leg of it fires once the cooldown ends, and the reconciler retracts
/// it. A replay of the identical chain leg then replaces the maker alert, once, across a restart;
/// a rule without a provisional alert stays a no-op on the replay, though its cooldown is over.
#[tokio::test]
async fn a_replayed_chain_taker_suppressed_before_its_provisional_maker_fired_replaces_it() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let mut takers = takers_only();
    takers["frequency"] = cooldown();
    let gated = watch_in(&world, &running, world.tenant, takers).await;
    let earlier = world.leg(2, 70_000, 0);
    send_apart(&world, &running, &[&earlier]).await;
    world.clock.advance(Duration::from_secs(299));
    let trade = Trade::new(&world);
    send_apart(&world, &running, &[&trade.taker]).await;
    assert!(
        history(&world, rule, &trade.taker.fact_key)
            .await
            .is_empty()
    );
    world.clock.advance(Duration::from_secs(2));
    send_apart(&world, &running, &[&trade.maker, &trade.mismatch]).await;
    assert_eq!(
        history(&world, rule, &trade.maker.fact_key).await,
        vec![TransitionKind::Fired, TransitionKind::Retracted]
    );

    send_apart(&world, &running, &[&trade.taker]).await;
    running.stop().await;
    let running = world.start();
    send_apart(&world, &running, &[&trade.taker]).await;

    assert_eq!(
        history(&world, rule, &trade.maker.fact_key).await,
        vec![TransitionKind::Fired, TransitionKind::Retracted]
    );
    let taker = alert(&world, rule, &trade.taker.fact_key)
        .await
        .expect("the replayed chain taker leg replaces the retracted maker alert");
    assert_eq!(transitions(&taker), vec![TransitionKind::Fired]);
    assert_eq!(taker.deliveries.len(), 1);
    assert_eq!(
        suppressions(&world, world.tenant, rule, &trade.taker.fact_key).await,
        vec![Suppression::Cooldown]
    );
    assert!(alert(&world, gated, &trade.taker.fact_key).await.is_none());
    assert_eq!(
        suppressions(&world, world.tenant, gated, &trade.taker.fact_key).await,
        vec![Suppression::Cooldown]
    );
    running.stop().await;
}

/// The provisional fire's cooldown is over when the chain leg replaces it, so the gate passes:
/// the replacement still starts no new cooldown, and the wallet's next trade right after it
/// fires too (O1).
#[tokio::test]
async fn a_replacement_past_the_cooldown_starts_no_new_one() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running, cooldown()).await;
    let trade = Trade::new(&world);
    send_apart(&world, &running, &[&trade.maker, &trade.mismatch]).await;
    world.clock.advance(Duration::from_secs(310));
    send_apart(&world, &running, &[&trade.taker]).await;
    world.clock.advance(Duration::from_secs(10));
    let next = world.leg(2, 70_000, 0);
    send_apart(&world, &running, &[&next]).await;

    assert_replaced(&world, rule, &trade).await;
    assert_eq!(
        history(&world, rule, &next.fact_key).await,
        vec![TransitionKind::Fired]
    );
    assert!(
        suppressions(&world, world.tenant, rule, &next.fact_key)
            .await
            .is_empty()
    );
    running.stop().await;
}
