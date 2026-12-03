//! U13g: a chain trade leg that confirms the Data API's provisional sighting of it with the same
//! amounts is silent (decision D4): the seen fact takes the chain's block and hash and the alert
//! its finality, with no `updated` transition and no delivery. Other amounts still revise.

use std::slice;
use std::time::Duration;

use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::{TransitionKind, alert_id};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::EventKind;
use polyzing_core::ids::{BlockHash, BlockNumber, EventId, RuleId, TenantId, Wallet};
use polyzing_core::money::Shares;
use polyzing_core::rules::ast::RuleStatus;
use polyzing_core::seams::{FactSink, FactsItem};
use polyzing_engine::engine::Engine;
use polyzing_store::alerts::{AlertDetail, AlertStore};
use polyzing_store::error::StoreError;
use polyzing_store::seen::{SeenBlock, SeenFact, SeenFacts};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::writer::WriteLane;
use serde_json::{Value, json};

use super::{Running, World, every_time, transitions, whale_rule};

/// The block the Data API reports a provisional leg in.
const PROVISIONAL_BLOCK: u64 = 79_000_100;

/// A minute past the 2 h `seen_facts` keeps a sighting for.
const PAST_THE_SEEN_HORIZON: Duration = Duration::from_secs(2 * 3_600 + 60);

/// Saves and activates in `tenant` a whale rule over `threshold` dollars that routes to a
/// webhook, so every transition it delivers leaves a delivery row.
async fn watch_in(world: &World, running: &Running, tenant: TenantId, threshold: &str) -> RuleId {
    let hook = world
        .destination_in(tenant, DestinationKind::Webhook, "hook")
        .await;
    let mut body = whale_rule(every_time());
    body["where"]["value"] = json!(threshold);
    body["routes"] = json!([{"destination": hook.to_string()}]);
    let (rule, revision) = world.rule_in(tenant, body, RuleStatus::Active).await;
    running.activate(tenant, revision).await;
    rule
}

async fn watch(world: &World, running: &Running) -> RuleId {
    watch_in(world, running, world.tenant, "50000").await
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

/// `chain` after a reorg put its transaction in the next block, with `hash`.
fn reincluded(world: &World, chain: &Envelope, hash: BlockHash) -> Envelope {
    let mut leg = chain.clone();
    match &mut leg.kind {
        EventKind::TradeLeg(trade) => {
            trade.block_hash = Some(hash);
            trade.block = BlockNumber::new(trade.block.get() + 1);
        }
        _ => unreachable!("a reorg moves a trade leg"),
    }
    leg.id = EventId::new(world.now());
    leg
}

/// Another sighting of `leg`, with `finality`.
fn resent(world: &World, leg: &Envelope, finality: Finality) -> Envelope {
    Envelope {
        id: EventId::new(world.now()),
        finality,
        ..leg.clone()
    }
}

/// The block a trade leg reports.
fn block_of(leg: &Envelope) -> SeenBlock {
    match &leg.kind {
        EventKind::TradeLeg(trade) => SeenBlock {
            number: trade.block,
            hash: trade.block_hash,
        },
        _ => unreachable!("only trade legs are compared"),
    }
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

/// Restarts the engine with `first` and `second` queued before it runs: its first wake drains
/// every queued item into one batch.
async fn send_together(
    world: &World,
    running: Running,
    first: &Envelope,
    second: &Envelope,
) -> Running {
    running.stop().await;
    let (engine, handle) = Engine::new();
    for envelope in [first, second] {
        handle
            .send(FactsItem::Fact(Box::new(envelope.clone())))
            .await
            .unwrap();
    }
    let running = world.run(engine, handle, world.store.clone());
    world.flush(&running.handle).await;
    running
}

async fn seen(world: &World, key: &FactKey) -> SeenFact {
    let mut facts = world
        .store
        .lookup(slice::from_ref(key), world.now())
        .await
        .unwrap();
    assert_eq!(facts.len(), 1);
    facts.remove(0)
}

async fn alert_in(world: &World, tenant: TenantId, rule: RuleId, key: &FactKey) -> AlertDetail {
    world
        .store
        .alert(tenant, alert_id(tenant, rule, key))
        .await
        .unwrap()
        .unwrap()
}

async fn alert(world: &World, rule: RuleId, key: &FactKey) -> AlertDetail {
    alert_in(world, world.tenant, rule, key).await
}

/// The id and payload of the one public event row a transition names.
async fn named_public_row(world: &World) -> (Vec<u8>, Value) {
    let (id, payload) = world
        .store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.query_row(
                "SELECT e.id, e.payload_json FROM alert_transitions t \
                 JOIN public_events e ON e.id = t.event_id",
                [],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?)),
            )
            .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap();
    (id, serde_json::from_str(&payload).unwrap())
}

/// Asserts the alert fired once, was delivered once and was never corrected.
fn assert_fired_once(detail: &AlertDetail) {
    assert_eq!(transitions(detail), vec![TransitionKind::Fired]);
    assert_eq!(detail.deliveries.len(), 1);
}

#[tokio::test]
async fn a_same_amount_chain_leg_confirms_a_provisional_leg_silently() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    send_apart(&world, &running, &[&early, &chain]).await;

    assert_eq!(
        seen(&world, &chain.fact_key).await.state.block,
        Some(block_of(&chain))
    );
    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_fired_once(&detail);
    // The chain has the leg now: the alert carries the chain's finality, not the Data API's.
    assert_eq!(detail.summary.finality, Finality::Pending);
    running.stop().await;
}

#[tokio::test]
async fn a_confirmed_alert_follows_the_chain_from_pending_to_final_silently() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    let mut finalities = Vec::new();
    for sighting in [
        early,
        resent(&world, &chain, Finality::Pending),
        resent(&world, &chain, Finality::Final),
    ] {
        send_apart(&world, &running, &[&sighting]).await;
        let detail = alert(&world, rule, &chain.fact_key).await;
        assert_fired_once(&detail);
        finalities.push(detail.summary.finality);
    }
    assert_eq!(
        finalities,
        vec![Finality::Provisional, Finality::Pending, Finality::Final]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_pending_replay_never_downgrades_a_confirmed_final_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = resent(&world, &world.leg(1, 60_000, 0), Finality::Final);
    let early = provisional(&world, &chain);
    let replay = resent(&world, &chain, Finality::Pending);
    send_apart(&world, &running, &[&early, &chain, &replay]).await;

    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_fired_once(&detail);
    assert_eq!(detail.summary.finality, Finality::Final);
    running.stop().await;
}

#[tokio::test]
async fn a_confirmed_leg_replayed_after_a_restart_stays_silent_and_finalizes() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    send_apart(&world, &running, &[&early, &chain]).await;
    running.stop().await;

    let running = world.start();
    let replay = resent(&world, &chain, Finality::Pending);
    let finalized = resent(&world, &chain, Finality::Final);
    send_apart(&world, &running, &[&replay, &finalized]).await;

    assert_eq!(
        seen(&world, &chain.fact_key).await.state.block,
        Some(block_of(&chain))
    );
    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_fired_once(&detail);
    assert_eq!(detail.summary.finality, Finality::Final);
    running.stop().await;
}

/// Past the seen horizon no sighting is left to compare the replay with: the alert's own facts
/// tell it is the trade it already reflects.
#[tokio::test]
async fn a_confirmed_leg_replayed_past_the_seen_horizon_stays_silent_and_finalizes() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    send_apart(&world, &running, &[&early, &chain]).await;
    running.stop().await;

    world.clock.advance(PAST_THE_SEEN_HORIZON);
    let running = world.start();
    let replay = resent(&world, &chain, Finality::Final);
    send_apart(&world, &running, &[&replay]).await;

    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_fired_once(&detail);
    assert_eq!(detail.summary.finality, Finality::Final);
    running.stop().await;
}

#[tokio::test]
async fn a_pending_replay_past_the_seen_horizon_never_downgrades_a_final_alert() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = resent(&world, &world.leg(1, 60_000, 0), Finality::Final);
    let early = provisional(&world, &chain);
    send_apart(&world, &running, &[&early, &chain]).await;
    running.stop().await;

    world.clock.advance(PAST_THE_SEEN_HORIZON);
    let running = world.start();
    let replay = resent(&world, &chain, Finality::Pending);
    send_apart(&world, &running, &[&replay]).await;

    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_fired_once(&detail);
    assert_eq!(detail.summary.finality, Finality::Final);
    running.stop().await;
}

#[tokio::test]
async fn a_final_chain_leg_confirms_a_provisional_leg_silently_and_finalizes_it() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = resent(&world, &world.leg(1, 60_000, 0), Finality::Final);
    let early = provisional(&world, &chain);
    send_apart(&world, &running, &[&early, &chain]).await;

    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_fired_once(&detail);
    assert_eq!(detail.summary.finality, Finality::Final);
    running.stop().await;
}

#[tokio::test]
async fn a_provisional_leg_and_its_same_amount_chain_leg_in_one_batch_fire_once() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    let running = send_together(&world, running, &early, &chain).await;

    assert_eq!(
        seen(&world, &chain.fact_key).await.state.block,
        Some(block_of(&chain))
    );
    assert_fired_once(&alert(&world, rule, &chain.fact_key).await);
    // One row for revision 0, under the provisional envelope's id, which only the firing names.
    assert_eq!(world.count("SELECT count(*) FROM public_events").await, 1);
    let naming = world
        .count("SELECT count(*) FROM alert_transitions t JOIN public_events e ON e.id = t.event_id")
        .await;
    assert_eq!(naming, 1);
    let (id, payload) = named_public_row(&world).await;
    assert_eq!(id, early.id.as_uuid().as_bytes());
    assert_eq!(payload["id"], json!(early.id.to_string()));
    assert_eq!(payload["payload"]["block"], json!(PROVISIONAL_BLOCK));
    assert_eq!(payload["payload"]["block_hash"], Value::Null);
    running.stop().await;
}

#[tokio::test]
async fn a_chain_leg_and_its_same_amount_provisional_leg_in_one_batch_fire_once() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let late = provisional(&world, &chain);
    let running = send_together(&world, running, &chain, &late).await;

    assert_eq!(
        seen(&world, &chain.fact_key).await.state.block,
        Some(block_of(&chain))
    );
    assert_fired_once(&alert(&world, rule, &chain.fact_key).await);
    running.stop().await;
}

#[tokio::test]
async fn a_chain_leg_with_another_notional_still_revises_a_provisional_leg() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 70_000, 0);
    let early = provisional(&world, &world.leg(1, 60_000, 0));
    send_apart(&world, &running, &[&early, &chain]).await;

    assert_eq!(
        seen(&world, &chain.fact_key).await.state.block,
        Some(block_of(&chain))
    );
    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    assert_eq!(detail.deliveries.len(), 2);
    running.stop().await;
}

#[tokio::test]
async fn a_chain_leg_with_another_size_still_revises_a_provisional_leg_in_one_batch() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let mut chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    match &mut chain.kind {
        EventKind::TradeLeg(trade) => {
            trade.shares = Shares::from_micros(trade.shares.as_micros() + 1_000_000).unwrap();
        }
        _ => unreachable!("the chain sighting is of a trade leg"),
    }
    let running = send_together(&world, running, &early, &chain).await;

    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    assert_eq!(detail.deliveries.len(), 2);
    running.stop().await;
}

#[tokio::test]
async fn a_reorg_after_a_silent_confirmation_still_revises_hashed_against_hashed() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    let moved = reincluded(&world, &chain, BlockHash::from_bytes([0xcc; 32]));
    send_apart(&world, &running, &[&early, &chain, &moved]).await;

    assert_eq!(
        seen(&world, &chain.fact_key).await.state.block,
        Some(block_of(&moved))
    );
    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_hashless_leg_after_a_silent_confirmation_is_stale() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    let later = provisional(&world, &world.leg(1, 70_000, 1));
    send_apart(&world, &running, &[&early, &chain, &later]).await;

    let fact = seen(&world, &chain.fact_key).await;
    assert_eq!(
        (fact.state.revision, fact.state.block),
        (0, Some(block_of(&chain)))
    );
    assert_fired_once(&alert(&world, rule, &chain.fact_key).await);
    running.stop().await;
}

/// A reinstatement tells receivers that saw the retraction the alert stands again, so it is
/// never silent, whatever the amounts.
#[tokio::test]
async fn a_same_amount_chain_leg_still_reinstates_a_retracted_provisional_leg() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    let retraction = world.retraction(&chain.fact_key);
    send_apart(&world, &running, &[&early, &retraction, &chain]).await;

    let fact = seen(&world, &chain.fact_key).await;
    assert!(!fact.retracted);
    assert_eq!(fact.state.block, Some(block_of(&chain)));
    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_eq!(
        transitions(&detail),
        vec![
            TransitionKind::Fired,
            TransitionKind::Retracted,
            TransitionKind::Updated
        ]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_silent_confirmation_is_silent_for_every_tenant_and_rule_on_the_fact() {
    let world = World::new().await;
    let running = world.start();
    let other = world
        .store
        .create_tenant(&TenantSlug::new("other").unwrap(), world.now())
        .await
        .unwrap();
    let first = watch(&world, &running).await;
    let second = watch_in(&world, &running, world.tenant, "40000").await;
    let theirs = watch_in(&world, &running, other, "50000").await;
    // Above the leg's notional: no alert on the fact, before or after the confirmation.
    let above = watch_in(&world, &running, other, "65000").await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain);
    send_apart(&world, &running, &[&early, &chain]).await;

    for (tenant, rule) in [
        (world.tenant, first),
        (world.tenant, second),
        (other, theirs),
    ] {
        let detail = alert_in(&world, tenant, rule, &chain.fact_key).await;
        assert_fired_once(&detail);
        assert_eq!(detail.summary.tenant, tenant);
    }
    let missing = world
        .store
        .alert(other, alert_id(other, above, &chain.fact_key))
        .await
        .unwrap();
    assert!(missing.is_none());
    // Neither tenant reads the other's alert.
    let foreign = world
        .store
        .alert(world.tenant, alert_id(other, theirs, &chain.fact_key))
        .await
        .unwrap();
    assert!(foreign.is_none());
    running.stop().await;
}
