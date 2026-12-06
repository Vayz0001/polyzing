//! U13i: every transition names the public event row of the content it reflects, so an
//! `include_event` delivery carries the transition's own payload. A fact revision keeps one row
//! per content: a second content at the same revision gets a row of its own, in one batch or
//! across batches, and a content already stored is named again, never copied.

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::{TransitionKind, alert_id};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::EventKind;
use polyzing_core::ids::{
    BlockHash, BlockNumber, DestinationId, EventId, RuleId, TenantId, Wallet,
};
use polyzing_core::rules::ast::RuleStatus;
use polyzing_core::seams::{FactSink, FactsItem};
use polyzing_engine::engine::Engine;
use polyzing_store::alerts::AlertStore;
use polyzing_store::outbox::{ClaimToken, DeliveryContent, DeliveryQueue, LeaseOutcome};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use serde_json::{Value, json};

use super::{Running, World, every_time, transitions, whale_rule};

/// The block the Data API reports a provisional leg in.
const PROVISIONAL_BLOCK: u64 = 79_000_100;
/// How long a test holds a claimed row.
const LEASE: Duration = Duration::from_secs(60);

/// Saves and activates in `tenant` a whale rule routed to an `include_event` webhook, and
/// returns the rule and the webhook.
async fn watch_in(world: &World, running: &Running, tenant: TenantId) -> (RuleId, DestinationId) {
    let hook = world
        .destination_in(tenant, DestinationKind::Webhook, "hook")
        .await;
    let mut body = whale_rule(every_time());
    body["routes"] = json!([{"destination": hook.to_string(), "format": {"include_event": true}}]);
    let (rule, revision) = world.rule_in(tenant, body, RuleStatus::Active).await;
    running.activate(tenant, revision).await;
    (rule, hook)
}

async fn watch(world: &World, running: &Running) -> (RuleId, DestinationId) {
    watch_in(world, running, world.tenant).await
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

/// `leg` sighted again with the same content under a new envelope id.
fn again(world: &World, leg: &Envelope) -> Envelope {
    let mut again = leg.clone();
    again.id = EventId::new(world.now());
    again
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

/// The event every delivery of `hook` carries, by transition number, as the webhook actor
/// reads it: each row is claimed once the one before it was sent, which the outbox's per-alert
/// order requires.
async fn claimed_events(
    world: &World,
    tenant: TenantId,
    hook: DestinationId,
) -> Vec<(u32, Option<Value>)> {
    let mut events = Vec::new();
    loop {
        let now = world.now();
        let token = ClaimToken::new(now);
        let claimed = world
            .store
            .claim(tenant, hook, &token, now, LEASE, NonZeroU32::MIN)
            .await
            .unwrap();
        let Some(row) = claimed.into_iter().next() else {
            return events;
        };
        let DeliveryContent::Transition(transition) = &row.content else {
            unreachable!("an every-time route sends each transition on its own")
        };
        events.push((transition.n.get(), row.event.clone()));
        let sent = world
            .store
            .mark_sent(tenant, row.id, &token, now)
            .await
            .unwrap();
        assert_eq!(sent, LeaseOutcome::Applied);
        world
            .store
            .complete(tenant, row.id, &token, None, now)
            .await
            .unwrap();
    }
}

/// The `polyzing.event/v1` payload of `envelope`, as its stored row holds it.
fn event_of(envelope: &Envelope) -> Option<Value> {
    Some(event_v1(envelope).unwrap())
}

async fn kinds(
    world: &World,
    tenant: TenantId,
    rule: RuleId,
    leg: &Envelope,
) -> Vec<TransitionKind> {
    let detail = world
        .store
        .alert(tenant, alert_id(tenant, rule, &leg.fact_key))
        .await
        .unwrap()
        .unwrap();
    transitions(&detail)
}

async fn public_rows(world: &World) -> i64 {
    world.count("SELECT count(*) FROM public_events").await
}

/// T1.
#[tokio::test]
async fn a_provisional_leg_and_its_revising_chain_leg_in_one_batch_each_carry_their_own_event() {
    let world = World::new().await;
    let running = world.start();
    let (rule, hook) = watch(&world, &running).await;
    let early = provisional(&world, &world.leg(1, 60_000, 0));
    let chain = world.leg(1, 70_000, 0);
    let running = send_together(&world, running, &[&early, &chain]).await;

    assert_eq!(
        kinds(&world, world.tenant, rule, &chain).await,
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    assert_eq!(public_rows(&world).await, 2);
    let events = claimed_events(&world, world.tenant, hook).await;
    assert_eq!(events, vec![(1, event_of(&early)), (2, event_of(&chain))]);
    assert_eq!(
        events[1].1.as_ref().unwrap()["payload"]["notional"],
        json!("70000.000000")
    );
    running.stop().await;
}

/// T2, and T6 at the outbox: the claimed row carries the chain's event, so an `include_event`
/// webhook renders it instead of failing it as `failed(render)`.
#[tokio::test]
async fn a_chain_leg_revising_its_provisional_leg_in_a_later_batch_carries_the_chain_event() {
    let world = World::new().await;
    let running = world.start();
    let (rule, hook) = watch(&world, &running).await;
    let early = provisional(&world, &world.leg(1, 60_000, 0));
    let chain = world.leg(1, 70_000, 0);
    send_apart(&world, &running, &[&early, &chain]).await;

    assert_eq!(
        kinds(&world, world.tenant, rule, &chain).await,
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    assert_eq!(public_rows(&world).await, 2);
    let events = claimed_events(&world, world.tenant, hook).await;
    assert_eq!(events, vec![(1, event_of(&early)), (2, event_of(&chain))]);
    assert_eq!(
        events[1].1.as_ref().unwrap()["payload"]["notional"],
        json!("70000.000000")
    );
    running.stop().await;
}

/// T3.
#[tokio::test]
async fn a_reorg_reinclusion_in_a_later_batch_carries_its_new_block_hash() {
    let world = World::new().await;
    let running = world.start();
    let (rule, hook) = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let moved = reincluded(&world, &chain, BlockHash::from_bytes([0xcc; 32]));
    send_apart(&world, &running, &[&chain, &moved]).await;

    assert_eq!(
        kinds(&world, world.tenant, rule, &chain).await,
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    assert_eq!(public_rows(&world).await, 2);
    let events = claimed_events(&world, world.tenant, hook).await;
    assert_eq!(events, vec![(1, event_of(&chain)), (2, event_of(&moved))]);
    assert_ne!(
        events[0].1.as_ref().unwrap()["payload"]["block_hash"],
        events[1].1.as_ref().unwrap()["payload"]["block_hash"]
    );
    running.stop().await;
}

/// T4: the reinstatement names the row its content already has.
#[tokio::test]
async fn a_reinstatement_with_the_same_content_in_a_later_batch_names_the_original_row() {
    let world = World::new().await;
    let running = world.start();
    let (rule, hook) = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let retraction = world.retraction(&chain.fact_key);
    let back = again(&world, &chain);
    send_apart(&world, &running, &[&chain, &retraction, &back]).await;

    assert_eq!(
        kinds(&world, world.tenant, rule, &chain).await,
        vec![
            TransitionKind::Fired,
            TransitionKind::Retracted,
            TransitionKind::Updated
        ]
    );
    assert_eq!(public_rows(&world).await, 1);
    let events = claimed_events(&world, world.tenant, hook).await;
    assert_eq!(
        events,
        vec![(1, event_of(&chain)), (2, None), (3, event_of(&chain))]
    );
    running.stop().await;
}

/// T5: the same content twice in one batch is one row, named by both transitions.
#[tokio::test]
async fn the_same_content_twice_in_one_batch_is_one_row_both_transitions_name() {
    let world = World::new().await;
    let running = world.start();
    let (rule, hook) = watch(&world, &running).await;
    let chain = world.leg(1, 60_000, 0);
    let retraction = world.retraction(&chain.fact_key);
    let back = again(&world, &chain);
    let running = send_together(&world, running, &[&chain, &retraction, &back]).await;

    assert_eq!(
        kinds(&world, world.tenant, rule, &chain).await,
        vec![
            TransitionKind::Fired,
            TransitionKind::Retracted,
            TransitionKind::Updated
        ]
    );
    assert_eq!(public_rows(&world).await, 1);
    let events = claimed_events(&world, world.tenant, hook).await;
    assert_eq!(
        events,
        vec![(1, event_of(&chain)), (2, None), (3, event_of(&chain))]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_third_content_at_the_same_revision_gets_a_third_row() {
    let world = World::new().await;
    let running = world.start();
    let (rule, hook) = watch(&world, &running).await;
    let early = provisional(&world, &world.leg(1, 60_000, 0));
    let chain = world.leg(1, 70_000, 0);
    let moved = reincluded(&world, &chain, BlockHash::from_bytes([0xcc; 32]));
    send_apart(&world, &running, &[&early, &chain, &moved]).await;

    assert_eq!(
        kinds(&world, world.tenant, rule, &chain).await,
        vec![
            TransitionKind::Fired,
            TransitionKind::Updated,
            TransitionKind::Updated
        ]
    );
    assert_eq!(public_rows(&world).await, 3);
    let events = claimed_events(&world, world.tenant, hook).await;
    assert_eq!(
        events,
        vec![
            (1, event_of(&early)),
            (2, event_of(&chain)),
            (3, event_of(&moved))
        ]
    );
    running.stop().await;
}

#[tokio::test]
async fn two_tenants_firing_on_one_fact_share_its_one_row() {
    let world = World::new().await;
    let running = world.start();
    let other = world
        .store
        .create_tenant(&TenantSlug::new("other").unwrap(), world.now())
        .await
        .unwrap();
    let (ours, our_hook) = watch(&world, &running).await;
    let (theirs, their_hook) = watch_in(&world, &running, other).await;
    let chain = world.leg(1, 60_000, 0);
    let moved = reincluded(&world, &chain, BlockHash::from_bytes([0xcc; 32]));
    send_apart(&world, &running, &[&chain, &moved]).await;

    assert_eq!(public_rows(&world).await, 2);
    for (tenant, rule, hook) in [(world.tenant, ours, our_hook), (other, theirs, their_hook)] {
        assert_eq!(
            kinds(&world, tenant, rule, &chain).await,
            vec![TransitionKind::Fired, TransitionKind::Updated]
        );
        assert_eq!(
            claimed_events(&world, tenant, hook).await,
            vec![(1, event_of(&chain)), (2, event_of(&moved))]
        );
    }
    running.stop().await;
}
