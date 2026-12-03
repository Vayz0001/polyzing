//! U13f: a hashless trade leg, the Data API's provisional sighting, never revises a fact seen
//! with a block hash (decision D6), and two sightings of one new fact and revision in one batch
//! commit, both naming the one public event row the batch stores for that revision.

use std::slice;

use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::{TransitionKind, alert_id};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::EventKind;
use polyzing_core::ids::{BlockHash, BlockNumber, EventId, RuleId, Wallet};
use polyzing_core::seams::{FactSink, FactsItem};
use polyzing_engine::engine::Engine;
use polyzing_store::alerts::AlertDetail;
use polyzing_store::seen::{SeenBlock, SeenFact, SeenFacts};
use serde_json::json;

use super::{Running, World, every_time, transitions, whale_rule};

/// The block the Data API reports a provisional leg in.
const PROVISIONAL_BLOCK: u64 = 79_000_100;

/// Saves and activates a whale rule that routes to a webhook, so every transition it delivers
/// leaves a delivery row.
async fn watch(world: &World, running: &Running) -> RuleId {
    let hook = world.destination(DestinationKind::Webhook, "hook").await;
    let mut body = whale_rule(every_time());
    body["routes"] = json!([{"destination": hook.to_string()}]);
    let (rule, revision) = world.rule(body).await;
    running.activate(world.tenant, revision).await;
    rule
}

/// `chain` as the Data API reports it before the chain does: provisional, without a block hash,
/// in `block` and through another exchange.
fn provisional(world: &World, chain: &Envelope, block: u64) -> Envelope {
    let mut leg = chain.clone();
    match &mut leg.kind {
        EventKind::TradeLeg(trade) => {
            trade.block_hash = None;
            trade.block = BlockNumber::new(block);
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

async fn alert(world: &World, rule: RuleId, key: &FactKey) -> AlertDetail {
    world
        .detail(alert_id(world.tenant, rule, key))
        .await
        .unwrap()
}

/// How many transitions name a stored public event row.
async fn transitions_naming_a_public_row(world: &World) -> i64 {
    world
        .count("SELECT count(*) FROM alert_transitions t JOIN public_events e ON e.id = t.event_id")
        .await
}

#[tokio::test]
async fn a_provisional_leg_then_its_chain_leg_in_one_batch_commit_and_end_on_the_chain() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let early = provisional(&world, &chain, PROVISIONAL_BLOCK);
    let running = send_together(&world, running, &early, &chain).await;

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
    // One row for revision 0, under the first envelope's id; both transitions name it.
    assert_eq!(world.count("SELECT count(*) FROM public_events").await, 1);
    assert_eq!(transitions_naming_a_public_row(&world).await, 2);
    running.stop().await;
}

#[tokio::test]
async fn a_chain_leg_then_its_reincluded_leg_in_one_batch_commit_and_end_on_the_reorg() {
    let world = World::new().await;
    let running = world.start();
    let rule = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let moved = reincluded(&world, &chain, BlockHash::from_bytes([0xcc; 32]));
    let running = send_together(&world, running, &chain, &moved).await;

    assert_eq!(
        seen(&world, &chain.fact_key).await.state.block,
        Some(block_of(&moved))
    );
    let detail = alert(&world, rule, &chain.fact_key).await;
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    assert_eq!(world.count("SELECT count(*) FROM public_events").await, 1);
    assert_eq!(transitions_naming_a_public_row(&world).await, 2);
    running.stop().await;
}
