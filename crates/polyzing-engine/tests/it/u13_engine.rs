//! U13: the engine end to end on a SQLite store: lanes, batches, dedup, revisions, activation,
//! edges, flood guard, system alerts and exit on fatal commit errors.

use std::num::NonZeroU32;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::{ConfigEntitlements, Limits};
use polyzing_core::event::alert::{AlertTransition, TransitionKind, alert_id, transition_id};
use polyzing_core::event::connector::{ConnectorEventIn, ItemOutcome};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ChainId, ContentHash, FactKey};
use polyzing_core::event::kinds::{
    Edge, EventKind, GroupKey, RetractReason, SignalEdge, SystemEvent, SystemKind,
};
use polyzing_core::ids::{
    AlertId, ConfigRevision, DestinationId, EventId, RuleId, RuleVersion, SourceId, TenantId,
    TokenId, TxHash,
};
use polyzing_core::money::Usdc;
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::rules::catalog::{TriggerKind, example_envelope};
use polyzing_core::rules::firing::Suppression;
use polyzing_core::rules::interest::SourcePart;
use polyzing_core::rules::policy::DigestCause;
use polyzing_core::seams::{
    Activation, EdgeSink, EngineControl, EngineUnavailable, FactSink, FactsItem, IngestBatch,
    IngestEvent, IngestSink, RuleTest, StopTrigger, stop_signal,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_engine::engine::{Engine, EngineDeps, EngineError, EngineHandle};
use polyzing_store::alerts::{AlertDetail, AlertFilter, AlertOrigin, AlertStore, NewAlert};
use polyzing_store::error::StoreError;
use polyzing_store::events::EventStore;
use polyzing_store::outbox::DeliveryStatus;
use polyzing_store::rules::{
    AllowedMentions, DestinationPatch, DestinationStore, NewDestination, RuleStateStore, RuleStore,
    SealedConfig, TenantSettingsPatch, TenantSettingsStore,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::alerts::insert_alert;
use polyzing_store_sqlite::batch::TxError;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Map, Value, json};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// 2025-11-30T12:00:00Z, the time of the catalog's example events.
const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
/// The wallet of the catalog's example trade leg.
const WALLET: &str = "0x1111111111111111111111111111111111111111";
/// How long a test waits in real time for the engine before it fails.
const PATIENCE: Duration = Duration::from_secs(30);
const MINUTE: Duration = Duration::from_secs(60);

struct World {
    clock: ManualClock,
    store: SqliteStore,
    tenant: TenantId,
    source: SourceId,
    _dir: TempDir,
}

struct Running {
    handle: EngineHandle,
    stop: StopTrigger,
    task: JoinHandle<Result<(), EngineError>>,
}

#[cfg(test)]
impl World {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let clock = ManualClock::new(START);
        let path = dir.path().join("polyzing.db");
        let store = SqliteStore::open(&path, Arc::new(clock.clone()))
            .await
            .unwrap();
        let tenant = store.ensure_default_tenant(START).await.unwrap();
        Self {
            clock,
            store,
            tenant,
            source: SourceId::new(START),
            _dir: dir,
        }
    }

    fn now(&self) -> UtcMillis {
        self.clock.now()
    }

    fn start(&self) -> Running {
        let (engine, handle) = Engine::new();
        let (stop, signal) = stop_signal();
        let deps = EngineDeps {
            store: self.store.clone(),
            clock: Arc::new(self.clock.clone()),
            entitlements: Arc::new(ConfigEntitlements::default()),
            stop: signal,
        };
        Running {
            handle,
            stop,
            task: tokio::spawn(engine.run(deps)),
        }
    }

    async fn rule(&self, body: Value) -> (RuleId, ConfigRevision) {
        self.rule_in(self.tenant, body, RuleStatus::Active).await
    }

    async fn rule_in(
        &self,
        tenant: TenantId,
        body: Value,
        status: RuleStatus,
    ) -> (RuleId, ConfigRevision) {
        let body: RuleBody = serde_json::from_value(body).unwrap();
        let saved = self
            .store
            .create_rule(tenant, &body, status, &Limits::default(), self.now())
            .await
            .unwrap();
        (saved.rule, saved.revision)
    }

    async fn destination(&self, kind: DestinationKind, name: &str) -> DestinationId {
        let destination = NewDestination {
            kind,
            class: kind.default_class(),
            name: name.parse().unwrap(),
            auto_route: false,
            config: SealedConfig {
                sealed: b"sealed".to_vec(),
                target: format!("https://hooks.test/{name}"),
            },
            mentions: AllowedMentions::default(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        let (id, _) = self
            .store
            .create_destination(self.tenant, &destination, &Limits::default(), self.now())
            .await
            .unwrap();
        id
    }

    /// A connector event of this world's source, accepted now.
    fn event(&self, body: Value) -> IngestEvent {
        let id = EventId::new(self.now());
        let event = serde_json::from_value::<ConnectorEventIn>(body)
            .unwrap()
            .parse(id, self.now())
            .unwrap();
        IngestEvent { id, event }
    }

    fn batch(&self, events: Vec<IngestEvent>) -> IngestBatch {
        IngestBatch::new(self.tenant, self.source, self.now(), events).unwrap()
    }

    /// The catalog's example trade leg in transaction `tx`, for `notional` dollars, now.
    fn leg(&self, tx: u8, notional: i64, revision: u16) -> Envelope {
        let mut envelope = example_envelope(TriggerKind::Trade).unwrap();
        let key = match &mut envelope.kind {
            EventKind::TradeLeg(leg) => {
                leg.tx = TxHash::from_bytes([tx; 32]);
                leg.notional = Usdc::from_micros(notional * 1_000_000).unwrap();
                leg.fills = revision + 1;
                leg.fact_key(ChainId::POLYGON)
            }
            _ => unreachable!("the trade example is a trade leg"),
        };
        envelope.fact_key = key;
        envelope.revision = revision;
        envelope.id = EventId::new(self.now());
        envelope.occurred_at = self.now();
        envelope.observed_at = self.now();
        envelope
    }

    fn system(&self, kind: SystemKind, severity: Severity) -> Envelope {
        let id = EventId::new(self.now());
        Envelope {
            schema: SchemaVersion::V1,
            id,
            fact_key: FactKey::event(id),
            revision: 0,
            scope: Scope::Tenant(self.tenant),
            source: SourceRef::System,
            occurred_at: self.now(),
            observed_at: self.now(),
            finality: Finality::NotApplicable,
            delayed: false,
            kind: EventKind::System(SystemEvent {
                kind,
                severity,
                title: "Destination disabled after repeated failures".to_owned(),
                details: Map::new(),
            }),
        }
    }

    /// Waits until everything sent to the engine before it has committed: a marker system event
    /// travels the facts lane behind it (the edges lane drains before facts).
    async fn flush(&self, handle: &EngineHandle) {
        let marker = self.system(SystemKind::FeedDegraded, Severity::Info);
        let id = marker.id;
        let mut high_water = self.store.writer().high_water();
        handle.send(FactsItem::Fact(marker)).await.unwrap();
        timeout(PATIENCE, async {
            while self.store.event(self.tenant, id).await.unwrap().is_none() {
                high_water.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    async fn detail(&self, id: AlertId) -> Option<AlertDetail> {
        self.store.alert(self.tenant, id).await.unwrap()
    }

    async fn alert_count(&self) -> usize {
        let limit = NonZeroU32::new(10_000).unwrap();
        self.store
            .recent_alerts(self.tenant, None, &AlertFilter::default(), limit)
            .await
            .unwrap()
            .len()
    }

    /// The first column of `sql`'s first row, read on the writer.
    async fn count(&self, sql: &'static str) -> i64 {
        self.store
            .writer()
            .run(WriteLane::Control, move |tx, _| {
                tx.query_row(sql, [], |row| row.get(0))
                    .map_err(|error| StoreError::Backend(error.into()))
            })
            .await
            .unwrap()
    }
}

#[cfg(test)]
impl Running {
    async fn activate(&self, tenant: TenantId, revision: ConfigRevision) {
        let activation = timeout(PATIENCE, self.handle.activate(tenant, revision))
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(activation, Activation::Active(active) if active >= revision),
            "{activation:?}"
        );
    }

    async fn submit(&self, batch: IngestBatch) -> Result<Vec<ItemOutcome>, EngineUnavailable> {
        timeout(PATIENCE, self.handle.submit(batch))
            .await
            .unwrap()
            .map(|outcome| outcome.items)
    }

    async fn stop(self) {
        self.stop.stop();
        self.task.await.unwrap().unwrap();
    }

    /// Ends the engine without its shutdown, as a crash would.
    async fn crash(self) {
        self.task.abort();
        assert!(self.task.await.is_err());
    }
}

fn transitions(detail: &AlertDetail) -> Vec<TransitionKind> {
    detail
        .transitions
        .iter()
        .map(|row| row.transition.kind)
        .collect()
}

fn connector_rule(source: SourceId, frequency: Value, routes: Value) -> Value {
    json!({
        "schema": "polyzing.rule/v1", "name": "App events",
        "trigger": {"kind": "connector", "sources": {"ids": [source.to_string()]}},
        "frequency": frequency,
        "routes": routes,
    })
}

fn whale_rule(frequency: Value) -> Value {
    json!({
        "schema": "polyzing.rule/v1", "name": "Whale",
        "trigger": {"kind": "trade", "wallets": {"ids": [WALLET]}},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "50000"},
        "frequency": frequency,
        "routes": [],
    })
}

fn every_time() -> Value {
    json!({"mode": "every_time"})
}

#[tokio::test]
async fn ingest_is_answered_after_commit_and_dedups_one_key_across_batches() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world
        .rule(connector_rule(world.source, every_time(), json!([])))
        .await;
    running.activate(world.tenant, revision).await;

    let first = world.event(json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k1"}));
    let first_id = first.id;
    let created = running.submit(world.batch(vec![first])).await.unwrap();
    assert_eq!(created, vec![ItemOutcome::Created(first_id)]);
    // The reply came after COMMIT: the event and its alert are already readable.
    assert!(
        world
            .store
            .event(world.tenant, first_id)
            .await
            .unwrap()
            .is_some()
    );
    let alert = alert_id(world.tenant, rule, &FactKey::event(first_id));
    assert!(world.detail(alert).await.is_some());

    // The same key and body in a later batch is a duplicate of the committed event.
    let again = world.event(json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k1"}));
    let again_id = again.id;
    let outcome = running.submit(world.batch(vec![again])).await.unwrap();
    assert_eq!(outcome, vec![ItemOutcome::Duplicate(first_id)]);
    assert!(
        world
            .store
            .event(world.tenant, again_id)
            .await
            .unwrap()
            .is_none()
    );

    // Two concurrent requests with one new key: one created, one duplicate of it.
    let a = world.event(json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k2"}));
    let b = world.event(json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k2"}));
    let (a_id, b_id) = (a.id, b.id);
    let (left, right) = tokio::join!(
        running.submit(world.batch(vec![a])),
        running.submit(world.batch(vec![b]))
    );
    let mut outcomes = [left.unwrap(), right.unwrap()].concat();
    outcomes.sort_by_key(|outcome| matches!(outcome, ItemOutcome::Duplicate(_)));
    let winner = match outcomes.first() {
        Some(ItemOutcome::Created(id)) => *id,
        other => unreachable!("expected one created, got {other:?}"),
    };
    assert!(winner == a_id || winner == b_id);
    assert_eq!(outcomes.get(1), Some(&ItemOutcome::Duplicate(winner)));

    // Within one request too, and an event without a key is never a duplicate.
    let one = world.event(json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k3"}));
    let two = world.event(json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k3"}));
    let bare = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    let (one_id, bare_id) = (one.id, bare.id);
    let outcome = running
        .submit(world.batch(vec![one, two, bare]))
        .await
        .unwrap();
    assert_eq!(
        outcome,
        vec![
            ItemOutcome::Created(one_id),
            ItemOutcome::Duplicate(one_id),
            ItemOutcome::Created(bare_id),
        ]
    );
    // k1, k2, k3 and the bare event fired; no duplicate did.
    assert_eq!(world.alert_count().await, 4);
    running.stop().await;
}

#[tokio::test]
async fn one_key_with_two_bodies_gives_created_and_conflict_with_alerts_only_from_the_first() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world
        .rule(connector_rule(world.source, every_time(), json!([])))
        .await;
    running.activate(world.tenant, revision).await;

    let first = world.event(json!({"kind": "app.deploy", "title": "First", "dedup_key": "k"}));
    let second = world.event(json!({"kind": "app.deploy", "title": "Second", "dedup_key": "k"}));
    let (first_id, second_id) = (first.id, second.id);
    assert_eq!(
        running.submit(world.batch(vec![first])).await.unwrap(),
        vec![ItemOutcome::Created(first_id)]
    );
    assert_eq!(
        running.submit(world.batch(vec![second])).await.unwrap(),
        vec![ItemOutcome::Conflict(first_id)]
    );
    assert_eq!(world.alert_count().await, 1);
    let alert = world
        .detail(alert_id(world.tenant, rule, &FactKey::event(first_id)))
        .await
        .unwrap();
    let facts = &alert.transitions.first().unwrap().transition.facts;
    assert_eq!(facts.get("title"), Some(&json!("First")));
    assert!(
        world
            .store
            .event(world.tenant, second_id)
            .await
            .unwrap()
            .is_none()
    );
    running.stop().await;
}

#[tokio::test]
async fn a_cooldown_suppressed_fact_replayed_after_the_cooldown_and_a_restart_does_nothing() {
    let world = World::new().await;
    let running = world.start();
    let cooldown = json!({"mode": "cooldown", "window": "5m", "group_by": ["wallet"]});
    let (rule, revision) = world.rule(whale_rule(cooldown)).await;
    running.activate(world.tenant, revision).await;

    let fired = world.leg(1, 60_000, 0);
    let suppressed = world.leg(2, 70_000, 0);
    running.handle.send(FactsItem::Fact(fired)).await.unwrap();
    running
        .handle
        .send(FactsItem::Fact(suppressed.clone()))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    assert_eq!(world.alert_count().await, 1);
    let counters = |world: &World| {
        let (store, tenant, now) = (world.store.clone(), world.tenant, world.now());
        async move {
            store
                .rule_counters(tenant, rule, START, now.saturating_add(MINUTE))
                .await
                .unwrap()
        }
    };
    let before = counters(&world).await;
    assert_eq!(
        before
            .iter()
            .map(|day| (day.matches, day.fires, day.suppressions))
            .collect::<Vec<_>>(),
        vec![(2, 1, 1)]
    );
    let limit = NonZeroU32::new(100).unwrap();
    let suppressions = world
        .store
        .suppressions(world.tenant, rule, limit)
        .await
        .unwrap();
    assert_eq!(suppressions.len(), 1);
    assert_eq!(suppressions.first().unwrap().reason, Suppression::Cooldown);

    world.clock.advance(Duration::from_secs(600));
    running.stop().await;
    let running = world.start();
    running
        .handle
        .send(FactsItem::Fact(suppressed))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    assert_eq!(world.alert_count().await, 1);
    assert_eq!(counters(&world).await, before);
    assert_eq!(
        world
            .store
            .suppressions(world.tenant, rule, limit)
            .await
            .unwrap()
            .len(),
        1
    );
    running.stop().await;
}

#[tokio::test]
async fn replaying_committed_facts_after_two_hours_of_downtime_creates_nothing() {
    let world = World::new().await;
    let running = world.start();
    let cooldown = json!({"mode": "cooldown", "window": "5m", "group_by": ["wallet"]});
    let (_, revision) = world.rule(whale_rule(cooldown)).await;
    running.activate(world.tenant, revision).await;
    let legs = [world.leg(1, 60_000, 0), world.leg(2, 70_000, 0)];
    for leg in &legs {
        running
            .handle
            .send(FactsItem::Fact(leg.clone()))
            .await
            .unwrap();
    }
    world.flush(&running.handle).await;
    running.stop().await;
    let tables = "SELECT (SELECT count(*) FROM alerts) * 1000000 + \
        (SELECT count(*) FROM alert_transitions) * 10000 + (SELECT count(*) FROM deliveries) * 100 + \
        (SELECT count(*) FROM suppressions)";
    let before = world.count(tables).await;
    assert_eq!(before, 1_010_001);

    // Two hours later the facts are still within the seen horizon: pure no-ops.
    world.clock.advance(Duration::from_secs(2 * 3_600));
    let running = world.start();
    for leg in &legs {
        running
            .handle
            .send(FactsItem::Fact(leg.clone()))
            .await
            .unwrap();
    }
    world.flush(&running.handle).await;
    assert_eq!(world.count(tables).await, before);
    let counters =
        "SELECT sum(matches) * 100 + sum(fires) * 10 + sum(suppressions) FROM rule_counters";
    assert_eq!(world.count(counters).await, 211);

    // Past the horizon the fired leg is still found through its alert, and the suppressed one is
    // older than the rule's max_age: no alert, transition or delivery either way.
    world.clock.advance(MINUTE);
    for leg in &legs {
        running
            .handle
            .send(FactsItem::Fact(leg.clone()))
            .await
            .unwrap();
    }
    world.flush(&running.handle).await;
    let alerts = "SELECT (SELECT count(*) FROM alerts) * 10000 + \
        (SELECT count(*) FROM alert_transitions) * 100 + (SELECT count(*) FROM deliveries)";
    assert_eq!(world.count(alerts).await, 10_100);
    running.stop().await;
}

#[tokio::test]
async fn a_late_fill_gives_one_updated_and_consumes_no_frequency_state() {
    let world = World::new().await;
    let running = world.start();
    let cooldown = json!({"mode": "cooldown", "window": "5m", "group_by": ["wallet"]});
    let (rule, revision) = world.rule(whale_rule(cooldown)).await;
    running.activate(world.tenant, revision).await;
    let generation = world
        .store
        .rule(world.tenant, rule)
        .await
        .unwrap()
        .unwrap()
        .current
        .generation;

    let leg = world.leg(1, 60_000, 0);
    let key = leg.fact_key.clone();
    running.handle.send(FactsItem::Fact(leg)).await.unwrap();
    world.flush(&running.handle).await;
    world.clock.advance(Duration::from_secs(10));
    let late = world.leg(1, 75_000, 1);
    running
        .handle
        .send(FactsItem::Fact(late.clone()))
        .await
        .unwrap();
    // The same revision again changes nothing.
    running.handle.send(FactsItem::Fact(late)).await.unwrap();
    world.flush(&running.handle).await;

    let alert = world
        .detail(alert_id(world.tenant, rule, &key))
        .await
        .unwrap();
    assert_eq!(
        transitions(&alert),
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    let updated = &alert.transitions.last().unwrap().transition;
    assert_eq!(
        updated.facts.get("notional_usd"),
        Some(&json!("75000.000000"))
    );
    assert_eq!(updated.facts.get("matches"), Some(&json!(true)));
    let state = world
        .store
        .load_rule_state(world.tenant, &[(rule, generation)])
        .await
        .unwrap();
    let fires: Vec<u32> = state.iter().map(|row| row.entry.state.fires).collect();
    assert_eq!(fires, vec![1]);
    running.stop().await;
}

#[tokio::test]
async fn a_revision_below_every_threshold_updates_its_alert_with_matches_false() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let key = leg.fact_key.clone();
    running.handle.send(FactsItem::Fact(leg)).await.unwrap();
    running
        .handle
        .send(FactsItem::Fact(world.leg(1, 40_000, 1)))
        .await
        .unwrap();
    world.flush(&running.handle).await;

    let alert = world
        .detail(alert_id(world.tenant, rule, &key))
        .await
        .unwrap();
    assert_eq!(
        transitions(&alert),
        vec![TransitionKind::Fired, TransitionKind::Updated]
    );
    let updated = &alert.transitions.last().unwrap().transition;
    assert_eq!(updated.facts.get("matches"), Some(&json!(false)));
    assert_eq!(
        updated.facts.get("notional_usd"),
        Some(&json!("40000.000000"))
    );
    assert_eq!(world.alert_count().await, 1);
    running.stop().await;
}

#[tokio::test]
async fn a_retracted_fact_seen_again_gives_one_reinstated_transition() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let key = leg.fact_key.clone();
    running
        .handle
        .send(FactsItem::Fact(leg.clone()))
        .await
        .unwrap();
    let mut retraction = world.leg(9, 1, 0);
    retraction.kind = EventKind::Retraction {
        of: key.clone(),
        reason: RetractReason::Reorg,
    };
    running
        .handle
        .send(FactsItem::Fact(retraction))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    let alert_key = alert_id(world.tenant, rule, &key);
    let alert = world.detail(alert_key).await.unwrap();
    assert_eq!(
        transitions(&alert),
        vec![TransitionKind::Fired, TransitionKind::Retracted]
    );
    let retracted = &alert.transitions.last().unwrap().transition.facts;
    assert_eq!(retracted.get("retract_reason"), Some(&json!("reorg")));
    assert_eq!(retracted.get("notional_usd"), Some(&json!("60000.000000")));

    for _ in 0..2 {
        running
            .handle
            .send(FactsItem::Fact(leg.clone()))
            .await
            .unwrap();
    }
    world.flush(&running.handle).await;
    let alert = world.detail(alert_key).await.unwrap();
    assert_eq!(
        transitions(&alert),
        vec![
            TransitionKind::Fired,
            TransitionKind::Retracted,
            TransitionKind::Updated
        ]
    );
    assert_eq!(world.alert_count().await, 1);
    running.stop().await;
}

#[tokio::test]
async fn an_injected_conflict_rolls_the_batch_back_and_the_second_event_still_fires() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world
        .rule(connector_rule(world.source, every_time(), json!([])))
        .await;
    running.activate(world.tenant, revision).await;
    let first = world.event(json!({"kind": "app.deploy", "title": "One"}));
    let second = world.event(json!({"kind": "app.deploy", "title": "Two"}));
    let (first_id, second_id) = (first.id, second.id);

    // An alert committed behind the engine's back under the first event's alert id but another
    // fact key, so the engine's lookups miss it and its insert conflicts.
    let hidden_id = alert_id(world.tenant, rule, &FactKey::event(first_id));
    let n = NonZeroU32::MIN;
    let hidden = NewAlert {
        tenant: world.tenant,
        fact_key: FactKey::event(EventId::new(world.now())),
        fact_revision: 0,
        content_hash: ContentHash::of_object(&Map::new()),
        finality: Finality::NotApplicable,
        origin: AlertOrigin::Rule,
        fired: AlertTransition {
            alert_id: hidden_id,
            id: transition_id(hidden_id, n),
            n,
            kind: TransitionKind::Fired,
            at: world.now(),
            rule_id: rule,
            rule_version: RuleVersion::new(1).unwrap(),
            severity: Severity::Info,
            facts: Map::new(),
            corrects: None,
        },
        event: None,
        deliveries: Vec::new(),
    };
    world
        .store
        .writer()
        .run(WriteLane::Control, move |tx, seqs| {
            insert_alert(tx, seqs, &hidden).map_err(|error| match error {
                TxError::Conflict => StoreError::Conflict,
                TxError::Sqlite(error) => StoreError::Backend(error.into()),
            })
        })
        .await
        .unwrap();

    let outcome = running
        .submit(world.batch(vec![first, second]))
        .await
        .unwrap();
    assert_eq!(
        outcome,
        vec![
            ItemOutcome::Duplicate(first_id),
            ItemOutcome::Created(second_id)
        ]
    );
    assert!(
        world
            .store
            .event(world.tenant, first_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        world
            .store
            .event(world.tenant, second_id)
            .await
            .unwrap()
            .is_some()
    );
    let second_alert = alert_id(world.tenant, rule, &FactKey::event(second_id));
    assert!(world.detail(second_alert).await.is_some());
    running.stop().await;
}

fn price_move_rule(token: &TokenId) -> Value {
    json!({
        "schema": "polyzing.rule/v1", "name": "Bid falling",
        "trigger": {"kind": "book.price_move", "tokens": {"ids": [token.to_string()]},
                    "price": "best_bid", "direction": "down", "delta": "0.05", "window": "1m"},
        "severity": "warn",
        "routes": [],
    })
}

#[cfg(test)]
fn edge(rule: RuleId, token: &TokenId, edge: Edge, incident: u32, at: UtcMillis) -> SignalEdge {
    let facts = json!({"price": "0.420000", "reference_price": "0.480000", "move": "0.060000",
                       "window": "1m"});
    SignalEdge {
        rule_id: rule,
        rule_version: RuleVersion::new(1).unwrap(),
        group: token.to_string().parse::<GroupKey>().unwrap(),
        token: *token,
        edge,
        at,
        incident,
        facts: facts.as_object().unwrap().clone(),
    }
}

#[tokio::test]
async fn coalesced_detector_edges_clear_the_old_alert_and_unmatched_clears_are_dropped() {
    let world = World::new().await;
    let running = world.start();
    let token = TokenId::from_be_bytes([0x9d; 32]);
    let (rule, revision) = world.rule(price_move_rule(&token)).await;
    running.activate(world.tenant, revision).await;
    let alert = |at: UtcMillis| {
        alert_id(
            world.tenant,
            rule,
            &edge(rule, &token, Edge::Crossed, 0, at).fact_key(),
        )
    };

    // Open, then (clear, open coalesced into) one open of a newer incident.
    let first_at = world.now();
    running
        .handle
        .try_send(edge(rule, &token, Edge::Crossed, 1, first_at))
        .unwrap();
    world.flush(&running.handle).await;
    world.clock.advance(Duration::from_secs(5));
    let second_at = world.now();
    running
        .handle
        .try_send(edge(rule, &token, Edge::Crossed, 3, second_at))
        .unwrap();
    world.flush(&running.handle).await;
    let first = world.detail(alert(first_at)).await.unwrap();
    assert_eq!(
        transitions(&first),
        vec![TransitionKind::Fired, TransitionKind::Cleared]
    );
    let cleared = &first.transitions.last().unwrap().transition.facts;
    assert_eq!(cleared.get("clear_reason"), Some(&json!("coalesced")));
    assert_eq!(cleared.get("edge"), Some(&json!("cleared")));
    let second = world.detail(alert(second_at)).await.unwrap();
    assert_eq!(transitions(&second), vec![TransitionKind::Fired]);

    // A stale crossing of an older incident does nothing; a clear closes the open alert, and a
    // clear with no open alert is dropped.
    world.clock.advance(Duration::from_secs(5));
    running
        .handle
        .try_send(edge(rule, &token, Edge::Crossed, 2, world.now()))
        .unwrap();
    world.clock.advance(Duration::from_secs(5));
    running
        .handle
        .try_send(edge(rule, &token, Edge::Cleared, 3, world.now()))
        .unwrap();
    world.clock.advance(Duration::from_secs(5));
    running
        .handle
        .try_send(edge(rule, &token, Edge::Cleared, 4, world.now()))
        .unwrap();
    world.flush(&running.handle).await;
    let second = world.detail(alert(second_at)).await.unwrap();
    assert_eq!(
        transitions(&second),
        vec![TransitionKind::Fired, TransitionKind::Cleared]
    );
    assert_eq!(world.alert_count().await, 2);

    // An alert open at a restart is cleared with reason restart.
    world.clock.advance(Duration::from_secs(5));
    let third_at = world.now();
    running
        .handle
        .try_send(edge(rule, &token, Edge::Crossed, 5, third_at))
        .unwrap();
    world.flush(&running.handle).await;
    running.stop().await;
    let running = world.start();
    world.flush(&running.handle).await;
    let third = world.detail(alert(third_at)).await.unwrap();
    assert_eq!(
        transitions(&third),
        vec![TransitionKind::Fired, TransitionKind::Cleared]
    );
    let cleared = &third.transitions.last().unwrap().transition.facts;
    assert_eq!(cleared.get("clear_reason"), Some(&json!("restart")));
    assert_eq!(cleared.get("price"), Some(&json!("0.420000")));
    running.stop().await;
}

#[tokio::test]
async fn a_crash_between_save_and_activation_loads_only_the_current_generation() {
    let world = World::new().await;
    let running = world.start();
    let cooldown = json!({"mode": "cooldown", "window": "1h"});
    let body = connector_rule(world.source, cooldown, json!([]));
    let (rule, revision) = world.rule(body.clone()).await;
    running.activate(world.tenant, revision).await;
    let submit_one = |running: &Running| {
        let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
        let id = event.id;
        let batch = world.batch(vec![event]);
        let handle = running.handle.clone();
        async move {
            assert_eq!(
                timeout(PATIENCE, handle.submit(batch))
                    .await
                    .unwrap()
                    .unwrap()
                    .items,
                vec![ItemOutcome::Created(id)]
            );
            id
        }
    };
    let fired = |world: &World, id: EventId| {
        let key = alert_id(world.tenant, rule, &FactKey::event(id));
        let store = world.store.clone();
        let tenant = world.tenant;
        async move { store.alert(tenant, key).await.unwrap().is_some() }
    };
    let id = submit_one(&running).await;
    assert!(fired(&world, id).await);
    let id = submit_one(&running).await;
    assert!(
        !fired(&world, id).await,
        "the cooldown suppresses the second event"
    );

    // A rename keeps the state generation: after a crash the cooldown still holds.
    let mut renamed: RuleBody = serde_json::from_value(body.clone()).unwrap();
    renamed.name = "Renamed".parse().unwrap();
    let saved = world
        .store
        .save_rule(
            world.tenant,
            rule,
            &renamed,
            &Limits::default(),
            world.now(),
        )
        .await
        .unwrap();
    assert_eq!(saved.generation.get(), 1);
    running.crash().await;
    let running = world.start();
    let id = submit_one(&running).await;
    assert!(
        !fired(&world, id).await,
        "the kept generation's state was reloaded"
    );

    // A new condition starts a new generation: after a crash none of the old state applies.
    let mut narrowed = renamed.clone();
    narrowed.condition = Some(
        serde_json::from_value(json!({"field": "event.severity", "op": "gte", "value": "info"}))
            .unwrap(),
    );
    let saved = world
        .store
        .save_rule(
            world.tenant,
            rule,
            &narrowed,
            &Limits::default(),
            world.now(),
        )
        .await
        .unwrap();
    assert_eq!(saved.generation.get(), 2);
    running.crash().await;
    let running = world.start();
    let id = submit_one(&running).await;
    assert!(
        fired(&world, id).await,
        "no state of the old generation was loaded"
    );
    running.stop().await;
}

#[tokio::test]
async fn with_every_web_read_connection_busy_the_engine_still_commits_and_answers() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world
        .rule(connector_rule(world.source, every_time(), json!([])))
        .await;
    running.activate(world.tenant, revision).await;

    let release = Arc::new(Barrier::new(5));
    let (started_tx, mut started) = tokio::sync::mpsc::channel(4);
    let mut readers = Vec::new();
    for _ in 0..4 {
        let (release, started_tx) = (Arc::clone(&release), started_tx.clone());
        let reads = world.store.reads().clone();
        readers.push(tokio::spawn(async move {
            reads
                .with(move |_| {
                    started_tx.blocking_send(()).unwrap();
                    release.wait();
                    Ok(())
                })
                .await
        }));
    }
    for _ in 0..4 {
        started.recv().await.unwrap();
    }

    let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    let id = event.id;
    let outcome = running.submit(world.batch(vec![event])).await.unwrap();
    assert_eq!(outcome, vec![ItemOutcome::Created(id)]);

    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    for reader in readers {
        reader.await.unwrap().unwrap();
    }
    let alert = alert_id(world.tenant, rule, &FactKey::event(id));
    assert!(world.detail(alert).await.is_some());
    running.stop().await;
}

#[tokio::test]
async fn an_io_failure_on_commit_ends_the_engine_with_a_fatal_error() {
    let world = World::new().await;
    let running = world.start();
    let (_, revision) = world
        .rule(connector_rule(world.source, every_time(), json!([])))
        .await;
    running.activate(world.tenant, revision).await;
    // Cap the database at its current size, so the next commit that grows it fails with
    // SQLITE_FULL, one of the errors that end the process with code 75.
    world
        .store
        .writer()
        .run(WriteLane::Control, |tx, _| {
            let pages: i64 = tx
                .query_row("PRAGMA page_count", [], |row| row.get(0))
                .map_err(|error| StoreError::Backend(error.into()))?;
            tx.execute_batch(&format!("PRAGMA max_page_count = {pages}"))
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap();
    let body = "x".repeat(2_000);
    let events = (0..20)
        .map(|n| {
            world.event(json!({"kind": "app.deploy", "title": format!("Big {n}"), "body": body}))
        })
        .collect();
    let outcome = running.submit(world.batch(events)).await;
    assert_eq!(outcome, Err(EngineUnavailable::Stopped));
    let ended = timeout(PATIENCE, running.task).await.unwrap().unwrap();
    assert!(
        matches!(ended, Err(EngineError::Fatal(StoreError::Fatal(_)))),
        "{ended:?}"
    );
}

#[tokio::test]
async fn the_third_flood_trip_keeps_human_routes_on_digest_while_the_machine_route_delivers() {
    let world = World::new().await;
    let running = world.start();
    let human = world
        .destination(DestinationKind::DiscordWebhook, "discord")
        .await;
    let machine = world.destination(DestinationKind::Webhook, "webhook").await;
    let routes = json!([{"destination": human.to_string()}, {"destination": machine.to_string()}]);
    let (rule, revision) = world
        .rule(connector_rule(world.source, every_time(), routes))
        .await;
    running.activate(world.tenant, revision).await;
    let burst = |running: &Running, count: usize| {
        let events: Vec<_> = (0..count)
            .map(|_| world.event(json!({"kind": "app.deploy", "title": "Deployed"})))
            .collect();
        let ids: Vec<EventId> = events.iter().map(|event| event.id).collect();
        let batch = world.batch(events);
        let handle = running.handle.clone();
        async move {
            timeout(PATIENCE, handle.submit(batch))
                .await
                .unwrap()
                .unwrap();
            ids
        }
    };
    let statuses = |world: &World, id: EventId| {
        let key = alert_id(world.tenant, rule, &FactKey::event(id));
        let store = world.store.clone();
        let tenant = world.tenant;
        async move {
            let detail = store.alert(tenant, key).await.unwrap().unwrap();
            let status = |destination| {
                detail
                    .deliveries
                    .iter()
                    .find(|row| row.destination == destination)
                    .map(|row| row.status)
            };
            (status(human), status(machine))
        }
    };
    let flood_digest = |status: Option<DeliveryStatus>| {
        matches!(
            status,
            Some(DeliveryStatus::Digested {
                cause: DigestCause::Flood,
                ..
            })
        )
    };

    // Three trips, each after more than 20 immediate deliveries in a minute, 11 minutes apart.
    for trip in 1..=3 {
        let ids = burst(&running, 21).await;
        let (twentieth, last) = (ids[19], ids[20]);
        assert_eq!(
            statuses(&world, twentieth).await,
            (Some(DeliveryStatus::Pending), Some(DeliveryStatus::Pending))
        );
        let (human_status, machine_status) = statuses(&world, last).await;
        assert!(flood_digest(human_status), "trip {trip}: {human_status:?}");
        assert_eq!(machine_status, Some(DeliveryStatus::Pending));
        let trips = world
            .store
            .flood_trips_since(UtcMillis::UNIX_EPOCH)
            .await
            .unwrap();
        assert_eq!(trips.len(), trip);
        assert_eq!(trips.last().unwrap().until_acknowledged, trip == 3);
        assert_eq!(trips.last().unwrap().destination, human);
        world.clock.advance(Duration::from_secs(11 * 60));
    }

    // An hour on, and after a restart, the Human route is still held while the Machine one
    // delivers.
    world.clock.advance(Duration::from_secs(3_600));
    let id = burst(&running, 1).await[0];
    let (human_status, machine_status) = statuses(&world, id).await;
    assert!(flood_digest(human_status), "{human_status:?}");
    assert_eq!(machine_status, Some(DeliveryStatus::Pending));
    running.stop().await;
    let running = world.start();
    let id = burst(&running, 1).await[0];
    assert!(flood_digest(statuses(&world, id).await.0));

    // Acknowledging the third trip releases it.
    let latched = world
        .store
        .flood_trips_since(UtcMillis::UNIX_EPOCH)
        .await
        .unwrap();
    let latched = latched.last().unwrap().alert;
    world
        .store
        .acknowledge(world.tenant, latched, world.now())
        .await
        .unwrap();
    timeout(
        PATIENCE,
        running.handle.acknowledge_flood(world.tenant, latched),
    )
    .await
    .unwrap()
    .unwrap();
    let id = burst(&running, 1).await[0];
    assert_eq!(
        statuses(&world, id).await,
        (Some(DeliveryStatus::Pending), Some(DeliveryStatus::Pending))
    );
    running.stop().await;
}

#[tokio::test]
async fn a_destination_disabled_event_creates_a_system_alert_routed_to_the_ops_destination() {
    let world = World::new().await;
    let running = world.start();
    let ops = world.destination(DestinationKind::Webhook, "ops").await;
    let patch = TenantSettingsPatch {
        ops_destination: Some(Some(ops)),
        ..TenantSettingsPatch::default()
    };
    let revision = world
        .store
        .update_tenant_settings(world.tenant, &patch, world.now())
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;
    let system_rule = world
        .store
        .ensure_system_rule(world.tenant, world.now())
        .await
        .unwrap();

    let disabled = world.system(SystemKind::DestinationDisabled, Severity::Warn);
    let quiet = world.system(SystemKind::FeedDegraded, Severity::Info);
    let (disabled_id, quiet_id) = (disabled.id, quiet.id);
    running
        .handle
        .send(FactsItem::Fact(disabled))
        .await
        .unwrap();
    running.handle.send(FactsItem::Fact(quiet)).await.unwrap();
    world.flush(&running.handle).await;

    let alert = world
        .detail(alert_id(
            world.tenant,
            system_rule,
            &FactKey::event(disabled_id),
        ))
        .await
        .unwrap();
    assert_eq!(alert.summary.severity, Severity::Warn);
    let deliveries: Vec<_> = alert
        .deliveries
        .iter()
        .map(|row| (row.destination, row.status))
        .collect();
    assert_eq!(deliveries, vec![(ops, DeliveryStatus::Pending)]);
    let facts = &alert.transitions.first().unwrap().transition.facts;
    assert_eq!(
        facts.get("kind"),
        Some(&json!("system.destination_disabled"))
    );
    // Both events are stored for pull and SSE; only the one at warn alerted.
    assert!(
        world
            .store
            .event(world.tenant, quiet_id)
            .await
            .unwrap()
            .is_some()
    );
    let quiet_alert = alert_id(world.tenant, system_rule, &FactKey::event(quiet_id));
    assert!(world.detail(quiet_alert).await.is_none());
    running.stop().await;
}

#[tokio::test]
async fn a_rule_test_fires_a_test_alert_through_the_real_routes() {
    let world = World::new().await;
    let running = world.start();
    let webhook = world.destination(DestinationKind::Webhook, "webhook").await;
    let routes = json!([{"destination": webhook.to_string()}]);
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    let (connector, _) = world
        .rule(connector_rule(world.source, every_time(), routes))
        .await;
    let revision = revision.checked_next().unwrap();
    running.activate(world.tenant, revision).await;

    let test = timeout(PATIENCE, running.handle.test_rule(world.tenant, connector))
        .await
        .unwrap()
        .unwrap();
    let RuleTest::Fired(id) = test else {
        unreachable!("expected a test alert, got {test:?}")
    };
    let alert = world.detail(id).await.unwrap();
    assert_eq!(alert.summary.origin, AlertOrigin::Test);
    assert_eq!(alert.summary.rule, connector);
    let deliveries: Vec<_> = alert.deliveries.iter().map(|row| row.destination).collect();
    assert_eq!(deliveries, vec![webhook]);
    let facts = &alert.transitions.first().unwrap().transition.facts;
    assert!(facts.contains_key("title"));
    // A trade rule tests with the trade example; an unknown rule is refused.
    let test = running.handle.test_rule(world.tenant, rule).await.unwrap();
    assert!(matches!(test, RuleTest::Fired(_)));
    let unknown = RuleId::new(world.now());
    assert_eq!(
        running.handle.test_rule(world.tenant, unknown).await,
        Ok(RuleTest::UnknownRule)
    );
    running.stop().await;
}

#[tokio::test]
async fn a_shadow_rule_records_suppressions_and_fires_nothing() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world
        .rule_in(
            world.tenant,
            connector_rule(world.source, every_time(), json!([])),
            RuleStatus::Shadow,
        )
        .await;
    running.activate(world.tenant, revision).await;
    let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    running.submit(world.batch(vec![event])).await.unwrap();
    assert_eq!(world.alert_count().await, 0);
    let limit = NonZeroU32::new(10).unwrap();
    let suppressions = world
        .store
        .suppressions(world.tenant, rule, limit)
        .await
        .unwrap();
    let reasons: Vec<_> = suppressions.iter().map(|row| row.reason).collect();
    assert_eq!(reasons, vec![Suppression::Shadow]);
    running.stop().await;
}

#[tokio::test]
async fn tenant_events_reach_only_their_own_tenants_rules() {
    let world = World::new().await;
    let running = world.start();
    let other = world
        .store
        .create_tenant(&TenantSlug::new("other").unwrap(), world.now())
        .await
        .unwrap();
    let body = connector_rule(world.source, every_time(), json!([]));
    let (_, mine) = world.rule(body.clone()).await;
    let (_, theirs) = world.rule_in(other, body, RuleStatus::Active).await;
    running.activate(world.tenant, mine).await;
    running.activate(other, theirs).await;

    let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    running.submit(world.batch(vec![event])).await.unwrap();
    assert_eq!(world.alert_count().await, 1);
    let limit = NonZeroU32::new(10).unwrap();
    let others = world
        .store
        .recent_alerts(other, None, &AlertFilter::default(), limit)
        .await
        .unwrap();
    assert!(others.is_empty());
    running.stop().await;
}

#[tokio::test]
async fn an_activation_waits_two_seconds_then_answers_pending_and_publishes_interest() {
    let world = World::new().await;
    let running = world.start();
    let (_, revision) = world.rule(whale_rule(every_time())).await;
    let mut interest = running.handle.source_interest();
    let active = match running.handle.activate(world.tenant, revision).await {
        Ok(Activation::Active(active)) => active,
        other => unreachable!("expected an activation, got {other:?}"),
    };
    assert!(active >= revision);
    interest.changed().await.unwrap();
    let wallet: polyzing_core::ids::Wallet = WALLET.parse().unwrap();
    {
        let current = interest.borrow();
        assert!(current.parts.contains(&SourcePart::WalletActivity));
        assert_eq!(current.wallets.get(&wallet), Some(&1));
    }
    // Asking again for what is active answers at once.
    assert_eq!(
        running.handle.activate(world.tenant, revision).await,
        Ok(Activation::Active(active))
    );

    // A revision never saved is not reached: after 2 s on the engine's clock, Pending.
    let ahead = ConfigRevision::new(active.get() + 10);
    let waiting = tokio::spawn({
        let handle = running.handle.clone();
        let tenant = world.tenant;
        async move { handle.activate(tenant, ahead).await }
    });
    timeout(PATIENCE, world.clock.wait_for_sleepers(1))
        .await
        .unwrap();
    world.clock.advance(Duration::from_secs(2));
    let answer = timeout(PATIENCE, waiting).await.unwrap().unwrap();
    assert_eq!(
        answer,
        Ok(Activation::Pending {
            active: Some(active)
        })
    );
    running.stop().await;
}

#[tokio::test]
async fn rule_state_keeps_at_most_ten_thousand_groups_per_rule_evicting_the_oldest() {
    let world = World::new().await;
    let running = world.start();
    let cooldown = json!({"mode": "cooldown", "window": "1h", "group_by": ["event.kind"]});
    let (rule, revision) = world
        .rule(connector_rule(world.source, cooldown, json!([])))
        .await;
    running.activate(world.tenant, revision).await;
    let kind = |n: usize| json!({"kind": format!("app.k{n:05}"), "title": "Deployed"});
    for chunk in 0..100 {
        let events = (chunk * 100..chunk * 100 + 100)
            .map(|n| world.event(kind(n)))
            .collect();
        running.submit(world.batch(events)).await.unwrap();
        world.clock.advance(Duration::from_millis(1));
    }
    let groups = "SELECT count(*) FROM rule_state";
    assert_eq!(world.count(groups).await, 10_000);

    // One more group evicts the least recently fired one, in the same commit.
    running
        .submit(world.batch(vec![world.event(kind(10_000))]))
        .await
        .unwrap();
    assert_eq!(world.count(groups).await, 10_000);

    // The evicted group's cooldown is gone; the next oldest still holds.
    let evicted = world.event(kind(0));
    let cooling = world.event(kind(1));
    let (evicted_id, cooling_id) = (evicted.id, cooling.id);
    running
        .submit(world.batch(vec![evicted, cooling]))
        .await
        .unwrap();
    let fired = |id: EventId| alert_id(world.tenant, rule, &FactKey::event(id));
    assert!(world.detail(fired(evicted_id)).await.is_some());
    assert!(world.detail(fired(cooling_id)).await.is_none());
    assert_eq!(world.count(groups).await, 10_000);
    running.stop().await;
}

#[tokio::test]
async fn a_rule_whose_routes_stopped_compiling_still_fires_without_them() {
    let world = World::new().await;
    let running = world.start();
    let digest = world
        .destination(DestinationKind::DiscordWebhook, "digest")
        .await;
    let deleted = world.destination(DestinationKind::Webhook, "deleted").await;
    let kept = world.destination(DestinationKind::Webhook, "kept").await;
    let routes = json!([
        {"destination": digest.to_string(), "delivery": {"mode": "digest"}},
        {"destination": deleted.to_string()},
        {"destination": kept.to_string()},
    ]);
    let (rule, _) = world
        .rule(connector_rule(world.source, every_time(), routes))
        .await;
    // Neither change re-checks the rule (U12): a Machine destination takes no digest route, and a
    // deleted one no route at all.
    let to_machine = DestinationPatch {
        class: Some(polyzing_core::destination::DestinationClass::Machine),
        ..DestinationPatch::default()
    };
    world
        .store
        .update_destination(world.tenant, digest, &to_machine, world.now())
        .await
        .unwrap();
    let revision = world
        .store
        .delete_destination(world.tenant, deleted, world.now())
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;

    let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    let id = event.id;
    running.submit(world.batch(vec![event])).await.unwrap();
    let alert = world
        .detail(alert_id(world.tenant, rule, &FactKey::event(id)))
        .await
        .unwrap();
    let destinations: Vec<_> = alert.deliveries.iter().map(|row| row.destination).collect();
    assert_eq!(destinations, vec![kept]);
    running.stop().await;
}

#[tokio::test]
async fn stopping_commits_what_the_lanes_hold_then_refuses_new_work() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let key = leg.fact_key.clone();
    running.handle.send(FactsItem::Fact(leg)).await.unwrap();
    let handle = running.handle.clone();
    running.stop().await;
    assert!(
        world
            .detail(alert_id(world.tenant, rule, &key))
            .await
            .is_some()
    );

    let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    assert_eq!(
        handle.submit(world.batch(vec![event])).await,
        Err(EngineUnavailable::Stopped)
    );
    assert!(
        handle
            .send(FactsItem::Fact(world.leg(2, 60_000, 0)))
            .await
            .is_err()
    );
    assert!(handle.ready().await.is_err());
}
