//! U13: the engine end to end on a SQLite store: lanes, batches, dedup, revisions, activation,
//! edges, flood guard, system alerts and exit on fatal commit errors.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::task::{Context, Waker};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::entitlements::{ConfigEntitlements, Limits};
use polyzing_core::event::alert::{AlertTransition, TransitionKind, alert_id, transition_id};
use polyzing_core::event::connector::{ConnectorEventIn, ItemOutcome};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ChainId, ContentHash, FactKey};
use polyzing_core::event::kinds::{
    Edge, EventKind, GroupKey, RetractReason, SignalEdge, SystemEvent, SystemKind,
};
use polyzing_core::ids::{
    AlertId, ConfigRevision, DeliveryId, DestinationId, DigestId, EventId, RuleId, RuleVersion,
    SourceId, TenantId, TokenId, TxHash,
};
use polyzing_core::ids::{
    BlockHash, BlockNumber, MuteId, ProtocolVersion, Seq, StateGeneration, Wallet,
};
use polyzing_core::money::{Shares, Usdc};
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::rules::catalog::{TriggerKind, example_envelope};
use polyzing_core::rules::firing::{FLOOD_LIMIT, Suppression};
use polyzing_core::rules::interest::SourcePart;
use polyzing_core::rules::policy::DigestCause;
use polyzing_core::seams::{
    Activation, ChainBlock, EdgeSink, EngineControl, EngineUnavailable, FactSink, FactsItem,
    FinalityCommit, FinalizedPosition, IngestBatch, IngestEvent, IngestSink, Lane, PositionState,
    RuleTest, SourceCursor, StopTrigger, TradeFeed, stop_signal,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_engine::engine::{Engine, EngineDeps, EngineError, EngineHandle, EngineStore};
use polyzing_engine::system::SYSTEM_NOTICE_POLL;
use polyzing_store::alerts::{
    AlertDetail, AlertFilter, AlertMatch, AlertOrigin, AlertStore, AlertSummary, FloodAssignment,
    FloodTrip, NewAlert, TransitionRow,
};
use polyzing_store::auth::AuditActor;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, CommitError, Committed};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{
    DedupHit, DedupLookup, EventFilter, EventStore, StoredEvent, StoredPublicEvent, StreamTopic,
};
use polyzing_store::outbox::{
    AttemptCommit, ClaimToken, ClaimedDelivery, DeliveryError, DeliveryQueue, DeliveryStatus,
    DigestClose, DigestMember, DueDigest, EXPIRY_REPORT_EVERY, EXPIRY_REPORT_GATHER, ExternalId,
    FailDisposition, LeaseOutcome, SkipReason, SystemNotice,
};
use polyzing_store::rules::{
    AllowedMentions, ConfigSnapshot, DestinationPatch, DestinationStore, MuteStore, NewDestination,
    NewSchedule, RuleCounters, RuleStateRow, RuleStateStore, RuleStatusChange, RuleStore,
    SavedRule, ScheduleStore, SealedConfig, StoredRule, StoredRuleVersion, SuppressionRow,
    TenantSettingsPatch, TenantSettingsStore,
};
use polyzing_store::seen::{SeenFact, SeenFacts};
use polyzing_store::tenancy::{Tenant, TenantSlug, TenantStore};
use polyzing_store_sqlite::alerts::insert_alert;
use polyzing_store_sqlite::batch::TxError;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Map, Value, json};
use tokio::task::JoinHandle;
use tokio::time::timeout;

#[cfg(test)]
mod u13f_hashless;
#[cfg(test)]
mod u13g_confirm;
#[cfg(test)]
mod u13h_replacement;
#[cfg(test)]
mod u13i_public_events;
#[cfg(test)]
mod u38a_progress;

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
        self.start_on(self.store.clone())
    }

    fn start_on<S: EngineStore>(&self, store: S) -> Running {
        let (engine, handle) = Engine::new();
        self.run(engine, handle, store)
    }

    /// Runs an engine made earlier, so a test can queue items before it starts.
    fn run<S: EngineStore>(&self, engine: Engine, handle: EngineHandle, store: S) -> Running {
        let (stop, signal) = stop_signal();
        let deps = EngineDeps {
            store,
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

    /// A store over this world's that fails on cue.
    fn faulty(&self) -> Faulty {
        Faulty {
            inner: self.store.clone(),
            faults: Arc::new(Faults::default()),
        }
    }

    /// Runs `sql` on the writer.
    async fn exec(&self, sql: &'static str) {
        self.store
            .writer()
            .run(WriteLane::Control, move |tx, _| {
                tx.execute_batch(sql)
                    .map_err(|error| StoreError::Backend(error.into()))
            })
            .await
            .unwrap();
    }

    /// A retraction of the public fact `of` after a reorg.
    fn retraction(&self, of: &FactKey) -> Envelope {
        let mut retraction = self.leg(0xee, 1, 0);
        retraction.kind = EventKind::Retraction {
            of: of.clone(),
            reason: RetractReason::Reorg,
        };
        retraction
    }

    /// Submits `count` connector events now and returns their ids.
    async fn burst(&self, running: &Running, count: usize) -> Vec<EventId> {
        let events: Vec<_> = (0..count)
            .map(|_| self.event(json!({"kind": "app.deploy", "title": "Deployed"})))
            .collect();
        let ids = events.iter().map(|event| event.id).collect();
        running.submit(self.batch(events)).await.unwrap();
        ids
    }

    /// The delivery rows of transition `n` of an alert, by destination.
    async fn rows(&self, alert: AlertId, n: usize) -> Vec<(DestinationId, DeliveryStatus)> {
        let detail = self.detail(alert).await.unwrap();
        let transition = detail.transitions.get(n - 1).unwrap().transition.id;
        detail
            .deliveries
            .iter()
            .filter(|row| row.transition == transition)
            .map(|row| (row.destination, row.status))
            .collect()
    }

    async fn summary(&self, id: AlertId) -> AlertSummary {
        self.detail(id).await.unwrap().summary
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
        self.destination_in(self.tenant, kind, name).await
    }

    async fn destination_in(
        &self,
        tenant: TenantId,
        kind: DestinationKind,
        name: &str,
    ) -> DestinationId {
        let destination = NewDestination {
            id: DestinationId::new(self.now()),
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
            .create_destination(
                tenant,
                &destination,
                &Limits::default(),
                AuditActor::System,
                self.now(),
            )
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
        handle
            .send(FactsItem::Fact(Box::new(marker)))
            .await
            .unwrap();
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
    running
        .handle
        .send(FactsItem::Fact(Box::new(fired)))
        .await
        .unwrap();
    running
        .handle
        .send(FactsItem::Fact(Box::new(suppressed.clone())))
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
        .send(FactsItem::Fact(Box::new(suppressed)))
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
            .send(FactsItem::Fact(Box::new(leg.clone())))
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
            .send(FactsItem::Fact(Box::new(leg.clone())))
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
            .send(FactsItem::Fact(Box::new(leg.clone())))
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
    running
        .handle
        .send(FactsItem::Fact(Box::new(leg)))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    world.clock.advance(Duration::from_secs(10));
    let late = world.leg(1, 75_000, 1);
    running
        .handle
        .send(FactsItem::Fact(Box::new(late.clone())))
        .await
        .unwrap();
    // The same revision again changes nothing.
    running
        .handle
        .send(FactsItem::Fact(Box::new(late)))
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
    running
        .handle
        .send(FactsItem::Fact(Box::new(leg)))
        .await
        .unwrap();
    running
        .handle
        .send(FactsItem::Fact(Box::new(world.leg(1, 40_000, 1))))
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
        .send(FactsItem::Fact(Box::new(leg.clone())))
        .await
        .unwrap();
    let mut retraction = world.leg(9, 1, 0);
    retraction.kind = EventKind::Retraction {
        of: key.clone(),
        reason: RetractReason::Reorg,
    };
    running
        .handle
        .send(FactsItem::Fact(Box::new(retraction)))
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
            .send(FactsItem::Fact(Box::new(leg.clone())))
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
    versioned_edge(rule, 1, token, edge, incident, at)
}

#[cfg(test)]
fn versioned_edge(
    rule: RuleId,
    version: u32,
    token: &TokenId,
    edge: Edge,
    incident: u32,
    at: UtcMillis,
) -> SignalEdge {
    let facts = json!({"price": "0.420000", "reference_price": "0.480000", "move": "0.060000",
                       "window": "1m"});
    SignalEdge {
        rule_id: rule,
        rule_version: RuleVersion::new(version).unwrap(),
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
        .send(FactsItem::Fact(Box::new(disabled)))
        .await
        .unwrap();
    running
        .handle
        .send(FactsItem::Fact(Box::new(quiet)))
        .await
        .unwrap();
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

/// How long the tests' stand-in delivery actor leases rows.
const LEASE: Duration = Duration::from_secs(60);

/// The `max_delivery_delay` the stand-in actor expires webhook rows under.
const DELAY: Duration = Duration::from_secs(24 * 3_600);

/// Makes a new webhook destination of `tenant` the one its system alerts go to and activates
/// the tenant: the destination and the built-in system rule.
#[cfg(test)]
async fn new_ops_destination(
    world: &World,
    running: &Running,
    tenant: TenantId,
) -> (DestinationId, RuleId) {
    let ops = world
        .destination_in(tenant, DestinationKind::Webhook, "ops")
        .await;
    (ops, ops_destination_in(world, running, tenant, ops).await)
}

/// Routes the tenant's connector events to `to` with a new rule, then ingests `count` events, so
/// `to` has that many rows queued.
#[cfg(test)]
async fn queue_rows(
    world: &World,
    running: &Running,
    tenant: TenantId,
    to: DestinationId,
    count: usize,
) {
    let routes = json!([{"destination": to.to_string()}]);
    let body = connector_rule(world.source, every_time(), routes);
    let (_, revision) = world.rule_in(tenant, body, RuleStatus::Active).await;
    running.activate(tenant, revision).await;
    ingest(world, running, tenant, count).await;
}

/// Ingests `count` connector events of the tenant now.
#[cfg(test)]
async fn ingest(world: &World, running: &Running, tenant: TenantId, count: usize) {
    let events = (0..count)
        .map(|_| world.event(json!({"kind": "app.deploy", "title": "Deployed"})))
        .collect();
    let batch = IngestBatch::new(tenant, world.source, world.now(), events).unwrap();
    running.submit(batch).await.unwrap();
}

/// The rows queued for the tenant's `destination`, claimed now as its delivery actor would.
#[cfg(test)]
async fn claim_queued(
    world: &World,
    tenant: TenantId,
    destination: DestinationId,
) -> (ClaimToken, Vec<DeliveryId>) {
    let now = world.now();
    let token = ClaimToken::new(now);
    let max = NonZeroU32::new(100).unwrap();
    let rows = world
        .store
        .claim(tenant, destination, &token, now, LEASE, max)
        .await
        .unwrap();
    (token, rows.into_iter().map(|row| row.id).collect())
}

/// Expires every row queued for the tenant's `destination` now, as its actor does with rows past
/// their `max_delivery_delay`, and counts them.
#[cfg(test)]
async fn expire_queued(world: &World, tenant: TenantId, destination: DestinationId) -> usize {
    let (token, rows) = claim_queued(world, tenant, destination).await;
    for row in &rows {
        let expired = world.store.expire(tenant, *row, &token, DELAY, world.now());
        assert_eq!(expired.await.unwrap(), LeaseOutcome::Applied);
    }
    rows.len()
}

/// Has the receiver of the tenant's `destination` refuse it, as Discord's 403 does, so the store
/// disables it; the actor's follow-up never runs, as after a crash.
#[cfg(test)]
async fn refuse_queued(world: &World, tenant: TenantId, destination: DestinationId) {
    refuse_queued_with(world, tenant, destination, 403).await;
}

/// As [`refuse_queued`], with Discord's answer `status`.
#[cfg(test)]
async fn refuse_queued_with(
    world: &World,
    tenant: TenantId,
    destination: DestinationId,
    status: u16,
) {
    let (token, rows) = claim_queued(world, tenant, destination).await;
    let row = *rows.first().unwrap();
    let now = world.now();
    let sent = world.store.mark_sent(tenant, row, &token, now).await;
    assert_eq!(sent.unwrap(), LeaseOutcome::Applied);
    let refused = DeliveryError::Http(status);
    let committed = world
        .store
        .fail(tenant, row, &token, &refused, FailDisposition::Refused, now)
        .await
        .unwrap();
    assert!(
        matches!(committed, AttemptCommit::Disabled { .. }),
        "{committed:?}"
    );
}

/// The tenant's stored events of `kind`.
#[cfg(test)]
async fn events_of(world: &World, tenant: TenantId, kind: &str) -> Vec<StoredEvent> {
    let limit = NonZeroU32::new(1_000).unwrap();
    let events = world
        .store
        .events_after(tenant, Seq::ZERO, &EventFilter::default(), limit)
        .await
        .unwrap();
    events
        .into_iter()
        .filter(|event| event.kind == kind)
        .collect()
}

/// Waits until the tenant has `count` stored events of `kind`, and returns them.
#[cfg(test)]
async fn wait_for_events(
    world: &World,
    tenant: TenantId,
    kind: &str,
    count: usize,
) -> Vec<StoredEvent> {
    let mut high_water = world.store.writer().high_water();
    timeout(PATIENCE, async {
        loop {
            let found = events_of(world, tenant, kind).await;
            if found.len() >= count {
                return found;
            }
            high_water.changed().await.unwrap();
        }
    })
    .await
    .unwrap()
}

/// The ops deliveries of the system alert the built-in rule raised for `event`.
#[cfg(test)]
async fn ops_rows(
    world: &World,
    system_rule: RuleId,
    event: &StoredEvent,
) -> Vec<(DestinationId, DeliveryStatus)> {
    let id = alert_id(event.tenant, system_rule, &event.fact_key);
    let alert = world.store.alert(event.tenant, id).await.unwrap().unwrap();
    alert
        .deliveries
        .iter()
        .map(|row| (row.destination, row.status))
        .collect()
}

/// An expiry report committed while the engine was down is raised at its start, once, to the ops
/// destination; neither a crash after that commit nor a clean restart raises it again (U08d).
#[tokio::test]
async fn an_expiry_report_survives_a_restart_and_is_raised_once() {
    let world = World::new().await;
    let running = world.start();
    let (ops, system_rule) = new_ops_destination(&world, &running, world.tenant).await;
    let chat = world.destination(DestinationKind::Webhook, "chat").await;
    queue_rows(&world, &running, world.tenant, chat, 3).await;
    running.stop().await;

    assert_eq!(expire_queued(&world, world.tenant, chat).await, 3);
    let due = world.now().saturating_add(EXPIRY_REPORT_GATHER);
    world.clock.advance(EXPIRY_REPORT_GATHER);
    let running = world.start();
    let raised = wait_for_events(&world, world.tenant, "system.deliveries_expired", 1).await;
    let [event] = raised.as_slice() else {
        unreachable!("one report: {raised:?}");
    };
    assert_eq!(unraised(&world, world.tenant).await, Vec::new());
    let details = &event.payload["payload"]["details"];
    assert_eq!(details["destination_id"], chat.to_string());
    assert_eq!(details["expired"], 3);
    assert_eq!(details["max_delivery_delay_s"], 24 * 3_600);
    assert_eq!((event.occurred_at, event.severity), (due, Severity::Warn));
    assert_eq!(
        ops_rows(&world, system_rule, event).await,
        vec![(ops, DeliveryStatus::Pending)]
    );
    running.crash().await;

    for _ in 0..2 {
        let running = world.start();
        world.flush(&running.handle).await;
        let again = events_of(&world, world.tenant, "system.deliveries_expired").await;
        assert_eq!(again, raised);
        assert_eq!(
            ops_rows(&world, system_rule, event).await,
            vec![(ops, DeliveryStatus::Pending)]
        );
        running.stop().await;
    }
}

/// While the engine runs, an expiry report is raised once due: a minute after the first expiry,
/// then an hour after the report before it, with what expired in between; never earlier (U08d).
#[tokio::test]
async fn running_expiry_reports_come_a_minute_after_the_first_expiry_then_hourly() {
    let world = World::new().await;
    let running = world.start();
    new_ops_destination(&world, &running, world.tenant).await;
    let chat = world.destination(DestinationKind::Webhook, "chat").await;
    queue_rows(&world, &running, world.tenant, chat, 1).await;
    assert_eq!(expire_queued(&world, world.tenant, chat).await, 1);
    let first = world.now().saturating_add(EXPIRY_REPORT_GATHER);
    let second = first.saturating_add(EXPIRY_REPORT_EVERY);
    let one_second = Duration::from_secs(1);
    let kind = "system.deliveries_expired";

    world.clock.advance(EXPIRY_REPORT_GATHER - one_second);
    world.flush(&running.handle).await;
    assert!(events_of(&world, world.tenant, kind).await.is_empty());
    world.clock.advance(SYSTEM_NOTICE_POLL);
    let raised = wait_for_events(&world, world.tenant, kind, 1).await;
    assert_eq!(raised[0].occurred_at, first);
    assert_eq!(raised[0].payload["payload"]["details"]["expired"], 1);

    world.clock.advance(Duration::from_secs(600));
    ingest(&world, &running, world.tenant, 2).await;
    assert_eq!(expire_queued(&world, world.tenant, chat).await, 2);
    world
        .clock
        .advance(second.saturating_duration_since(world.now()) - one_second);
    world.flush(&running.handle).await;
    assert_eq!(events_of(&world, world.tenant, kind).await.len(), 1);
    world.clock.advance(SYSTEM_NOTICE_POLL);
    let raised = wait_for_events(&world, world.tenant, kind, 2).await;
    assert_eq!(raised[1].occurred_at, second);
    assert_eq!(raised[1].payload["payload"]["details"]["expired"], 2);
    running.stop().await;
}

/// A disable the store committed survives a crash before its actor followed it up: the next start
/// raises its `system.destination_disabled` once, which reaches the ops destination once (U08d).
#[tokio::test]
async fn a_disable_notice_survives_a_crash_before_the_actor_follows_up_and_is_raised_once() {
    let world = World::new().await;
    let running = world.start();
    let (ops, system_rule) = new_ops_destination(&world, &running, world.tenant).await;
    let chat = world
        .destination(DestinationKind::DiscordWebhook, "chat")
        .await;
    queue_rows(&world, &running, world.tenant, chat, 1).await;
    running.crash().await;
    refuse_queued(&world, world.tenant, chat).await;

    let kind = "system.destination_disabled";
    let running = world.start();
    let raised = wait_for_events(&world, world.tenant, kind, 1).await;
    let [event] = raised.as_slice() else {
        unreachable!("one notice: {raised:?}");
    };
    assert_eq!(unraised(&world, world.tenant).await, Vec::new());
    let payload = &event.payload["payload"];
    assert_eq!(payload["title"], "Discord webhook disabled after HTTP 403");
    assert_eq!(payload["details"]["destination_id"], chat.to_string());
    assert_eq!(payload["details"]["status"], 403);
    assert_eq!(payload["details"]["error"], "http_403");
    assert_eq!(
        ops_rows(&world, system_rule, event).await,
        vec![(ops, DeliveryStatus::Pending)]
    );
    running.crash().await;
    let running = world.start();
    world.flush(&running.handle).await;
    assert_eq!(events_of(&world, world.tenant, kind).await, raised);
    assert_eq!(
        ops_rows(&world, system_rule, event).await,
        vec![(ops, DeliveryStatus::Pending)]
    );
    running.stop().await;
}

/// A bot channel disabled after HTTP 401 names the bot token's file in its notice's title, since
/// Discord refused the bot token, not the channel; a Discord webhook's 401 and a bot channel's
/// 403 keep the plain title (decision D2).
#[tokio::test]
async fn a_bot_channel_401_notice_names_the_token_file() {
    let world = World::new().await;
    let running = world.start();
    new_ops_destination(&world, &running, world.tenant).await;
    let cases = [
        (
            DestinationKind::DiscordBotChannel,
            401,
            "Discord channel disabled after HTTP 401: the bot token was rejected (check POLYZING_DISCORD_TOKEN_FILE)",
        ),
        (
            DestinationKind::DiscordWebhook,
            401,
            "Discord webhook disabled after HTTP 401",
        ),
        (
            DestinationKind::DiscordBotChannel,
            403,
            "Discord channel disabled after HTTP 403",
        ),
    ];
    let mut expected = Vec::new();
    for (index, (kind, status, title)) in cases.into_iter().enumerate() {
        let chat = world.destination(kind, &format!("chat{index}")).await;
        queue_rows(&world, &running, world.tenant, chat, 1).await;
        refuse_queued_with(&world, world.tenant, chat, status).await;
        expected.push((chat.to_string(), title.to_owned()));
    }
    world.clock.advance(SYSTEM_NOTICE_POLL);
    let raised = wait_for_events(&world, world.tenant, "system.destination_disabled", 3).await;
    let mut titles: Vec<(String, String)> = raised
        .iter()
        .map(|event| {
            let payload = &event.payload["payload"];
            let destination = payload["details"]["destination_id"].as_str().unwrap();
            (
                destination.to_owned(),
                payload["title"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    titles.sort();
    expected.sort();
    assert_eq!(titles, expected);
    running.stop().await;
}

/// A notice of a destination deleted before the engine raised it is still raised: at the next
/// start, and by a running engine too once its tenant has no destination left (U08d).
#[tokio::test]
async fn a_deleted_destinations_pending_notice_still_reports() {
    let world = World::new().await;
    let running = world.start();
    new_ops_destination(&world, &running, world.tenant).await;
    let chat = world.destination(DestinationKind::Webhook, "chat").await;
    queue_rows(&world, &running, world.tenant, chat, 1).await;
    running.stop().await;
    refuse_queued(&world, world.tenant, chat).await;
    world
        .store
        .delete_destination(world.tenant, chat, AuditActor::System, world.now())
        .await
        .unwrap();

    let running = world.start();
    let raised = wait_for_events(&world, world.tenant, "system.destination_disabled", 1).await;
    assert_eq!(
        raised[0].payload["payload"]["details"]["destination_id"],
        chat.to_string()
    );
    running.stop().await;

    // The only destination of a tenant is deleted before the engine looked again after its expiry
    // report or its disable notice was committed.
    for disable in [false, true] {
        let world = World::new().await;
        let running = world.start();
        world.flush(&running.handle).await;
        let chat = world.destination(DestinationKind::Webhook, "chat").await;
        queue_rows(&world, &running, world.tenant, chat, 1).await;
        let kind = if disable {
            refuse_queued(&world, world.tenant, chat).await;
            "system.destination_disabled"
        } else {
            assert_eq!(expire_queued(&world, world.tenant, chat).await, 1);
            "system.deliveries_expired"
        };
        let revision = world
            .store
            .delete_destination(world.tenant, chat, AuditActor::System, world.now())
            .await
            .unwrap();
        running.activate(world.tenant, revision).await;
        world.clock.advance(SYSTEM_NOTICE_POLL);
        let raised = wait_for_events(&world, world.tenant, kind, 1).await;
        assert_eq!(
            raised[0].payload["payload"]["details"]["destination_id"],
            chat.to_string()
        );
        running.stop().await;
    }
}

/// The judge's probe: the tenant's only destination is deleted while its expiry report is still
/// to come, with no look in between; the report is raised all the same (U08d).
#[tokio::test]
async fn a_report_to_come_when_the_last_destination_is_deleted_is_still_raised() {
    let world = World::new().await;
    let running = world.start();
    // Started with no destination: only the one created next keeps the engine looking.
    world.flush(&running.handle).await;
    let chat = world.destination(DestinationKind::Webhook, "chat").await;
    queue_rows(&world, &running, world.tenant, chat, 1).await;
    assert_eq!(expire_queued(&world, world.tenant, chat).await, 1);
    let revision = world
        .store
        .delete_destination(world.tenant, chat, AuditActor::System, world.now())
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;
    world.clock.advance(EXPIRY_REPORT_GATHER);
    world.flush(&running.handle).await;
    world.clock.advance(SYSTEM_NOTICE_POLL);
    let raised = wait_for_events(&world, world.tenant, "system.deliveries_expired", 1).await;
    assert_eq!(
        raised[0].payload["payload"]["details"]["destination_id"],
        chat.to_string()
    );
    running.stop().await;
}

/// A notice left due while the engine was down is raised at its start, for a tenant that has no
/// destination left to keep the engine looking, and is retired by its raise (U08d).
#[tokio::test]
async fn a_notice_due_at_start_is_raised_for_a_tenant_without_destinations() {
    let world = World::new().await;
    let running = world.start();
    let chat = world.destination(DestinationKind::Webhook, "chat").await;
    queue_rows(&world, &running, world.tenant, chat, 1).await;
    running.stop().await;
    refuse_queued(&world, world.tenant, chat).await;
    world
        .store
        .delete_destination(world.tenant, chat, AuditActor::System, world.now())
        .await
        .unwrap();

    let running = world.start();
    let raised = wait_for_events(&world, world.tenant, "system.destination_disabled", 1).await;
    assert_eq!(
        raised[0].payload["payload"]["details"]["destination_id"],
        chat.to_string()
    );
    assert_eq!(unraised(&world, world.tenant).await, Vec::new());
    running.stop().await;
}

/// The tenant's system notices not raised yet.
#[cfg(test)]
async fn unraised(world: &World, tenant: TenantId) -> Vec<SystemNotice> {
    world.store.unraised_system_notices(tenant).await.unwrap()
}

/// A tenant's notice is raised as that tenant's event, through its own system rule to its own ops
/// destination; another tenant sees nothing of it (U08d).
#[tokio::test]
async fn system_notices_are_raised_as_their_own_tenants_events_only() {
    let world = World::new().await;
    let running = world.start();
    let other = world
        .store
        .create_tenant(&TenantSlug::new("other").unwrap(), world.now())
        .await
        .unwrap();
    new_ops_destination(&world, &running, world.tenant).await;
    let (their_ops, their_rule) = new_ops_destination(&world, &running, other).await;
    let theirs = world
        .destination_in(other, DestinationKind::Webhook, "theirs")
        .await;
    queue_rows(&world, &running, other, theirs, 1).await;
    refuse_queued(&world, other, theirs).await;

    world.clock.advance(SYSTEM_NOTICE_POLL);
    let kind = "system.destination_disabled";
    let raised = wait_for_events(&world, other, kind, 1).await;
    assert_eq!(raised[0].tenant, other);
    assert_eq!(
        ops_rows(&world, their_rule, &raised[0]).await,
        vec![(their_ops, DeliveryStatus::Pending)]
    );
    world.flush(&running.handle).await;
    assert!(events_of(&world, world.tenant, kind).await.is_empty());
    assert!(
        world
            .store
            .event(world.tenant, raised[0].id)
            .await
            .unwrap()
            .is_none()
    );
    running.stop().await;
}

#[tokio::test]
async fn a_rule_test_fires_a_test_alert_through_the_real_routes() {
    let world = World::new().await;
    let running = world.start();
    let webhook = world.destination(DestinationKind::Webhook, "webhook").await;
    let routes = json!([{"destination": webhook.to_string()}]);
    let (rule, _) = world.rule(whale_rule(every_time())).await;
    // The engine's start may save the system rule between the two: activate what the second
    // save returned.
    let (connector, revision) = world
        .rule(connector_rule(world.source, every_time(), routes))
        .await;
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
        .update_destination(
            world.tenant,
            digest,
            &to_machine,
            AuditActor::System,
            world.now(),
        )
        .await
        .unwrap();
    let revision = world
        .store
        .delete_destination(world.tenant, deleted, AuditActor::System, world.now())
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
    running
        .handle
        .send(FactsItem::Fact(Box::new(leg)))
        .await
        .unwrap();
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
            .send(FactsItem::Fact(Box::new(world.leg(2, 60_000, 0))))
            .await
            .is_err()
    );
    assert!(handle.ready().await.is_err());
}

/// A finality step through `block` that finalizes one position of 12 shares.
#[cfg(test)]
fn finality_step(block: u64) -> FinalityCommit {
    FinalityCommit {
        through_block: ChainBlock {
            number: BlockNumber::new(block),
            hash: BlockHash::from_bytes([7; 32]),
            time: START,
        },
        positions: vec![FinalizedPosition {
            wallet: "0x1111111111111111111111111111111111111111"
                .parse()
                .unwrap(),
            token: TokenId::from_be_bytes([9; 32]),
            protocol: ProtocolVersion::CtfV1,
            size: Shares::from_micros(12_000_000).unwrap(),
            cost_basis: Usdc::from_micros(6_000_000).unwrap(),
            baseline_block: BlockNumber::new(block - 5),
            applied_through: BlockNumber::new(block),
            state: PositionState::Known,
        }],
    }
}

/// `count` distinct taker-feed cursor advances, in sending order.
#[cfg(test)]
fn cursor_advances(count: i64) -> Vec<SourceCursor> {
    (0..count)
        .map(|n| SourceCursor::ReconciledThrough {
            feed: TradeFeed::Taker,
            through: START.saturating_add(Duration::from_millis(n.unsigned_abs())),
        })
        .collect()
}

/// Runs `engine` on `store` with its stop already asked for, so it takes nothing in its loop and
/// only the shutdown drain commits what the lanes hold.
#[cfg(test)]
async fn run_stopped(world: &World, engine: Engine, store: Faulty) {
    let (stop, signal) = stop_signal();
    stop.stop();
    let deps = EngineDeps {
        store,
        clock: Arc::new(world.clock.clone()),
        entitlements: Arc::new(ConfigEntitlements::default()),
        stop: signal,
    };
    timeout(PATIENCE, engine.run(deps)).await.unwrap().unwrap();
}

#[tokio::test]
async fn a_lone_finality_step_commits_once_with_its_positions() {
    let world = World::new().await;
    let faulty = world.faulty();
    let running = world.start_on(faulty.clone());
    let step = finality_step(10);
    running
        .handle
        .send(FactsItem::Finality(step.clone()))
        .await
        .unwrap();
    // No fact goes with it, and it still commits.
    faulty.called("lane_writes", 1).await;
    // The next batch, a fact alone, does not carry it again.
    world.flush(&running.handle).await;
    let expected = BatchItem::FinalityCommit {
        through_block: step.through_block,
        positions: step.positions.into(),
    };
    assert_eq!(faulty.lane_writes(), [vec![expected]]);
    running.stop().await;
}

#[tokio::test]
async fn a_stop_commits_the_lane_writes_the_lanes_hold_without_a_fact() {
    let world = World::new().await;
    let faulty = world.faulty();
    let (engine, handle) = Engine::new();
    let cursors = cursor_advances(3);
    for cursor in &cursors {
        handle.send(FactsItem::Cursor(*cursor)).await.unwrap();
    }
    run_stopped(&world, engine, faulty.clone()).await;
    let committed: Vec<BatchItem> = cursors.into_iter().map(BatchItem::SourceCursor).collect();
    assert_eq!(faulty.lane_writes(), [committed]);
}

/// Waits until the lane writes committed so far number at least `count`.
#[cfg(test)]
async fn lane_writes_committed(faulty: &Faulty, count: usize) {
    let mut commits = 1;
    loop {
        faulty.called("lane_writes", commits).await;
        if faulty.lane_writes().iter().map(Vec::len).sum::<usize>() >= count {
            return;
        }
        commits += 1;
    }
}

#[tokio::test]
async fn lane_writes_queued_before_a_normal_run_fill_batches_of_at_most_256() {
    let world = World::new().await;
    let faulty = world.faulty();
    let (engine, handle) = Engine::new();
    let cursors = cursor_advances(300);
    for cursor in &cursors {
        handle.send(FactsItem::Cursor(*cursor)).await.unwrap();
    }
    // The loop takes the first cursor, then drains the rest: the one it already holds counts
    // toward the batch's 256 too.
    let running = world.run(engine, handle, faulty.clone());
    lane_writes_committed(&faulty, cursors.len()).await;
    let commits = faulty.lane_writes();
    let sizes: Vec<usize> = commits.iter().map(Vec::len).collect();
    assert!(sizes.iter().all(|size| *size <= 256), "{sizes:?}");
    let committed: Vec<BatchItem> = commits.into_iter().flatten().collect();
    let sent: Vec<BatchItem> = cursors.into_iter().map(BatchItem::SourceCursor).collect();
    assert_eq!(committed, sent);
    running.stop().await;
}

#[tokio::test]
async fn more_lane_writes_than_one_batch_takes_commit_in_order_across_batches() {
    let world = World::new().await;
    let faulty = world.faulty();
    let (engine, handle) = Engine::new();
    // A batch takes at most 256 events (A §6.7), and a lane write counts as one.
    let cursors = cursor_advances(300);
    for cursor in &cursors {
        handle.send(FactsItem::Cursor(*cursor)).await.unwrap();
    }
    run_stopped(&world, engine, faulty.clone()).await;
    let commits = faulty.lane_writes();
    assert!(commits.len() >= 2, "{} commits", commits.len());
    assert!(commits.iter().all(|commit| commit.len() <= 256));
    let committed: Vec<BatchItem> = commits.into_iter().flatten().collect();
    let sent: Vec<BatchItem> = cursors.into_iter().map(BatchItem::SourceCursor).collect();
    assert_eq!(committed, sent);
}

/// What the next commits answer instead of committing, in order.
#[derive(Debug)]
enum Fault {
    /// A conflict at the batch item that records a sighting of this fact; batches without it
    /// commit and leave the fault queued.
    ConflictOn(FactKey),
    /// A full writer queue.
    Saturated,
}

#[derive(Debug, Default)]
struct Faults {
    commits: Mutex<VecDeque<Fault>>,
    /// Whether recording first activations answers a full writer queue.
    activation_saturated: AtomicBool,
    /// Whether `event` answers that no event has the id, as a read racing a commit would.
    events_hidden: AtomicBool,
    /// How many times each counted store method was called, and a wake-up for each call.
    calls: Mutex<std::collections::HashMap<&'static str, usize>>,
    called: tokio::sync::Notify,
    /// The events each commit carried, in commit order, for commits that carried any.
    events_per_commit: Mutex<Vec<usize>>,
    /// The finality steps and source cursors each commit carried, in commit order, for commits
    /// that carried any. They are recorded and not written: the chain cursor, position and
    /// source cursor writes are later units' stubs.
    lane_writes: Mutex<Vec<Vec<BatchItem>>>,
    /// When set, `open_signal_alerts` waits for it before it reads.
    open_signals: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

/// A store over a world's SQLite store that fails on cue: commits as `Faults::commits` says,
/// and `record_activation` while `Faults::activation_saturated` is set.
#[derive(Clone, Debug)]
struct Faulty {
    inner: SqliteStore,
    faults: Arc<Faults>,
}

#[cfg(test)]
impl Faulty {
    fn fail_commits(&self, faults: impl IntoIterator<Item = Fault>) {
        self.faults.commits.lock().unwrap().extend(faults);
    }

    /// Records a call of `method`.
    fn count(&self, method: &'static str) {
        *self.faults.calls.lock().unwrap().entry(method).or_default() += 1;
        self.faults.called.notify_waiters();
    }

    /// How many times `method` was called so far.
    fn calls(&self, method: &'static str) -> usize {
        self.faults
            .calls
            .lock()
            .unwrap()
            .get(method)
            .copied()
            .unwrap_or(0)
    }

    /// Waits until `method` was called `count` times in all.
    async fn called(&self, method: &'static str, count: usize) {
        timeout(PATIENCE, async {
            loop {
                let called = self.faults.called.notified();
                tokio::pin!(called);
                called.as_mut().enable();
                if self.calls(method) >= count {
                    return;
                }
                called.await;
            }
        })
        .await
        .unwrap();
    }

    /// Waits until first activations were recorded or refused `count` times in all.
    async fn activation_attempts(&self, count: usize) {
        self.called("record_activation", count).await;
    }

    /// How many times first activations were recorded or refused so far.
    fn attempts(&self) -> usize {
        self.calls("record_activation")
    }

    /// The events each commit so far carried, leaving out commits without events.
    fn events_per_commit(&self) -> Vec<usize> {
        self.faults.events_per_commit.lock().unwrap().clone()
    }

    /// The lane writes each commit so far carried, leaving out commits without any.
    fn lane_writes(&self) -> Vec<Vec<BatchItem>> {
        self.faults.lane_writes.lock().unwrap().clone()
    }

    /// Holds the next `open_signal_alerts` (the restart clear's read) until the returned gate is
    /// notified.
    fn hold_open_signals(&self) -> Arc<tokio::sync::Notify> {
        let gate = Arc::new(tokio::sync::Notify::new());
        *self.faults.open_signals.lock().unwrap() = Some(Arc::clone(&gate));
        gate
    }

    fn hide_events(&self, hidden: bool) {
        self.faults.events_hidden.store(hidden, Ordering::SeqCst);
    }

    fn saturate_activations(&self, saturated: bool) {
        self.faults
            .activation_saturated
            .store(saturated, Ordering::SeqCst);
    }

    /// The fault the next commit of `batch` meets, taken off the queue.
    fn fault_for(&self, batch: &Batch) -> Option<CommitError> {
        let mut commits = self.faults.commits.lock().unwrap();
        let error = match commits.front()? {
            Fault::Saturated => CommitError::Store(StoreError::Saturated),
            Fault::ConflictOn(key) => {
                let index = batch.items.iter().position(
                    |item| matches!(item, BatchItem::SeenFact(write) if write.fact_key == *key),
                )?;
                CommitError::Conflict(index)
            }
        };
        commits.pop_front();
        Some(error)
    }
}

#[cfg(test)]
impl BatchCommitter for Faulty {
    async fn commit_batch(&self, batch: Batch) -> Result<Committed, CommitError> {
        if let Some(error) = self.fault_for(&batch) {
            return Err(error);
        }
        let events = batch
            .items
            .iter()
            .filter(|item| matches!(item, BatchItem::Event(_)))
            .count();
        if events > 0 {
            self.faults.events_per_commit.lock().unwrap().push(events);
        }
        let Batch { items, lane } = batch;
        let (lane_writes, items): (Vec<_>, Vec<_>) = items.into_iter().partition(|item| {
            matches!(
                item,
                BatchItem::FinalityCommit { .. } | BatchItem::SourceCursor(_)
            )
        });
        let committed = self.inner.commit_batch(Batch { items, lane }).await?;
        if !lane_writes.is_empty() {
            self.faults.lane_writes.lock().unwrap().push(lane_writes);
            self.count("lane_writes");
        }
        Ok(committed)
    }
}

impl AlertStore for Faulty {
    async fn alerts_for_facts(&self, keys: &[FactKey]) -> StoreResult<Vec<AlertMatch>> {
        self.inner.alerts_for_facts(keys).await
    }

    async fn flood_trips_since(&self, since: UtcMillis) -> StoreResult<Vec<FloodTrip>> {
        self.inner.flood_trips_since(since).await
    }

    async fn recent_flood_assignments(&self, now: UtcMillis) -> StoreResult<Vec<FloodAssignment>> {
        self.inner.recent_flood_assignments(now).await
    }

    async fn open_signal_alerts(&self) -> StoreResult<Vec<AlertMatch>> {
        self.count("open_signal_alerts");
        let gate = self
            .faults
            .open_signals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(gate) = gate {
            gate.notified().await;
        }
        self.inner.open_signal_alerts().await
    }

    async fn transitions_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<TransitionRow>> {
        self.inner
            .transitions_after(tenant, after, filter, limit)
            .await
    }

    async fn recent_alerts(
        &self,
        tenant: TenantId,
        before: Option<Seq>,
        filter: &AlertFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<AlertSummary>> {
        self.inner
            .recent_alerts(tenant, before, filter, limit)
            .await
    }

    async fn alert(&self, tenant: TenantId, id: AlertId) -> StoreResult<Option<AlertDetail>> {
        self.inner.alert(tenant, id).await
    }

    async fn alert_for_fact(
        &self,
        tenant: TenantId,
        rule: RuleId,
        fact: &FactKey,
    ) -> StoreResult<Option<AlertDetail>> {
        self.inner.alert_for_fact(tenant, rule, fact).await
    }

    async fn newest_alert_on_fact(
        &self,
        tenant: TenantId,
        fact: &FactKey,
    ) -> StoreResult<Option<AlertId>> {
        self.inner.newest_alert_on_fact(tenant, fact).await
    }

    async fn acknowledge(&self, tenant: TenantId, id: AlertId, now: UtcMillis) -> StoreResult<()> {
        self.inner.acknowledge(tenant, id, now).await
    }
}

impl EventStore for Faulty {
    async fn lookup_dedup(&self, keys: &[DedupLookup]) -> StoreResult<Vec<DedupHit>> {
        self.inner.lookup_dedup(keys).await
    }

    async fn public_events_for_facts(
        &self,
        keys: &[FactKey],
    ) -> StoreResult<Vec<StoredPublicEvent>> {
        self.inner.public_events_for_facts(keys).await
    }

    async fn events_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &EventFilter,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<StoredEvent>> {
        self.inner.events_after(tenant, after, filter, limit).await
    }

    async fn events_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<StoredEvent>> {
        self.inner.events_between(tenant, from, to, limit).await
    }

    async fn event(&self, tenant: TenantId, id: EventId) -> StoreResult<Option<StoredEvent>> {
        if self.faults.events_hidden.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.inner.event(tenant, id).await
    }

    async fn events_present(&self, tenant: TenantId, ids: &[EventId]) -> StoreResult<Vec<EventId>> {
        if self.faults.events_hidden.load(Ordering::SeqCst) {
            return Ok(Vec::new());
        }
        self.inner.events_present(tenant, ids).await
    }

    async fn pruned_through(
        &self,
        tenant: TenantId,
        topic: StreamTopic,
    ) -> StoreResult<Option<Seq>> {
        self.inner.pruned_through(tenant, topic).await
    }
}

impl SeenFacts for Faulty {
    async fn lookup(&self, keys: &[FactKey], now: UtcMillis) -> StoreResult<Vec<SeenFact>> {
        self.inner.lookup(keys, now).await
    }

    async fn in_blocks(
        &self,
        from: BlockNumber,
        through: BlockNumber,
    ) -> StoreResult<Vec<SeenFact>> {
        self.inner.in_blocks(from, through).await
    }
}

#[cfg(test)]
impl RuleStore for Faulty {
    async fn create_rule(
        &self,
        tenant: TenantId,
        body: &RuleBody,
        status: RuleStatus,
        limits: &Limits,
        now: UtcMillis,
    ) -> StoreResult<SavedRule> {
        self.inner
            .create_rule(tenant, body, status, limits, now)
            .await
    }

    async fn save_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
        body: &RuleBody,
        limits: &Limits,
        now: UtcMillis,
    ) -> StoreResult<SavedRule> {
        self.inner.save_rule(tenant, rule, body, limits, now).await
    }

    async fn set_rule_status(
        &self,
        tenant: TenantId,
        rule: RuleId,
        change: &RuleStatusChange,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        self.inner.set_rule_status(tenant, rule, change, now).await
    }

    async fn delete_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        self.inner.delete_rule(tenant, rule, now).await
    }

    async fn rule(&self, tenant: TenantId, rule: RuleId) -> StoreResult<Option<StoredRule>> {
        self.inner.rule(tenant, rule).await
    }

    async fn rules(&self, tenant: TenantId) -> StoreResult<Vec<StoredRule>> {
        self.inner.rules(tenant).await
    }

    async fn rule_versions(
        &self,
        tenant: TenantId,
        rule: RuleId,
    ) -> StoreResult<Vec<StoredRuleVersion>> {
        self.inner.rule_versions(tenant, rule).await
    }

    async fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> StoreResult<Option<StoredRuleVersion>> {
        self.inner.rule_version(tenant, rule, version).await
    }

    async fn ensure_system_rule(&self, tenant: TenantId, now: UtcMillis) -> StoreResult<RuleId> {
        self.inner.ensure_system_rule(tenant, now).await
    }

    async fn record_activation(
        &self,
        tenant: TenantId,
        versions: &[(RuleId, RuleVersion)],
        at: UtcMillis,
    ) -> StoreResult<()> {
        let recorded = if self.faults.activation_saturated.load(Ordering::SeqCst) {
            Err(StoreError::Saturated)
        } else {
            self.inner.record_activation(tenant, versions, at).await
        };
        self.count("record_activation");
        recorded
    }

    async fn snapshot(&self, tenant: TenantId) -> StoreResult<ConfigSnapshot> {
        let snapshot = self.inner.snapshot(tenant).await;
        self.count("snapshot");
        snapshot
    }
}

impl RuleStateStore for Faulty {
    async fn load_rule_state(
        &self,
        tenant: TenantId,
        rules: &[(RuleId, StateGeneration)],
    ) -> StoreResult<Vec<RuleStateRow>> {
        self.inner.load_rule_state(tenant, rules).await
    }

    async fn prune_rule_state(&self, now: UtcMillis) -> StoreResult<u64> {
        self.inner.prune_rule_state(now).await
    }

    async fn rule_counters(
        &self,
        tenant: TenantId,
        rule: RuleId,
        from: UtcMillis,
        to: UtcMillis,
    ) -> StoreResult<Vec<RuleCounters>> {
        self.inner.rule_counters(tenant, rule, from, to).await
    }

    async fn suppressions(
        &self,
        tenant: TenantId,
        rule: RuleId,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<SuppressionRow>> {
        self.inner.suppressions(tenant, rule, limit).await
    }

    async fn suppressions_for_fact(
        &self,
        tenant: TenantId,
        rule: RuleId,
        fact: &FactKey,
    ) -> StoreResult<Vec<SuppressionRow>> {
        self.inner.suppressions_for_fact(tenant, rule, fact).await
    }
}

impl TenantStore for Faulty {
    async fn ensure_default_tenant(&self, now: UtcMillis) -> StoreResult<TenantId> {
        self.inner.ensure_default_tenant(now).await
    }

    async fn create_tenant(&self, slug: &TenantSlug, now: UtcMillis) -> StoreResult<TenantId> {
        self.inner.create_tenant(slug, now).await
    }

    async fn tenant(&self, tenant: TenantId) -> StoreResult<Option<Tenant>> {
        self.inner.tenant(tenant).await
    }

    async fn tenants(&self) -> StoreResult<Vec<Tenant>> {
        self.inner.tenants().await
    }

    async fn config_revision(&self, tenant: TenantId) -> StoreResult<ConfigRevision> {
        self.inner.config_revision(tenant).await
    }
}

impl DeliveryQueue for Faulty {
    async fn claim(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        token: &ClaimToken,
        now: UtcMillis,
        lease: Duration,
        max: NonZeroU32,
    ) -> StoreResult<Vec<ClaimedDelivery>> {
        self.inner
            .claim(tenant, destination, token, now, lease, max)
            .await
    }

    async fn mark_sent(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        self.inner.mark_sent(tenant, delivery, token, now).await
    }

    async fn complete(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        external: Option<&ExternalId>,
        now: UtcMillis,
    ) -> StoreResult<AttemptCommit> {
        self.inner
            .complete(tenant, delivery, token, external, now)
            .await
    }

    async fn retry_at(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        at: UtcMillis,
        error: &DeliveryError,
        now: UtcMillis,
    ) -> StoreResult<AttemptCommit> {
        self.inner
            .retry_at(tenant, delivery, token, at, error, now)
            .await
    }

    async fn fail(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        error: &DeliveryError,
        disposition: FailDisposition,
        now: UtcMillis,
    ) -> StoreResult<AttemptCommit> {
        self.inner
            .fail(tenant, delivery, token, error, disposition, now)
            .await
    }

    async fn expire(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        max_delivery_delay: Duration,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        self.inner
            .expire(tenant, delivery, token, max_delivery_delay, now)
            .await
    }

    async fn skip(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        reason: &SkipReason,
        now: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        self.inner.skip(tenant, delivery, token, reason, now).await
    }

    async fn renew(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        until: UtcMillis,
    ) -> StoreResult<LeaseOutcome> {
        self.inner.renew(tenant, delivery, token, until).await
    }

    async fn next_due(
        &self,
        tenant: TenantId,
        destination: DestinationId,
    ) -> StoreResult<Option<UtcMillis>> {
        self.inner.next_due(tenant, destination).await
    }

    async fn release_all_leases(&self, now: UtcMillis) -> StoreResult<u64> {
        self.inner.release_all_leases(now).await
    }

    async fn due_digests(&self, now: UtcMillis) -> StoreResult<Vec<DueDigest>> {
        self.inner.due_digests(now).await
    }

    async fn digest_members(
        &self,
        tenant: TenantId,
        digest: DigestId,
    ) -> StoreResult<Vec<DigestMember>> {
        self.inner.digest_members(tenant, digest).await
    }

    async fn close_digest(
        &self,
        tenant: TenantId,
        digest: DigestId,
        decision: &DigestClose,
        now: UtcMillis,
    ) -> StoreResult<Option<DeliveryId>> {
        self.inner.close_digest(tenant, digest, decision, now).await
    }

    async fn requeue_skipped(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        now: UtcMillis,
    ) -> StoreResult<u64> {
        self.inner.requeue_skipped(tenant, destination, now).await
    }

    async fn due_system_notices(
        &self,
        tenant: TenantId,
        now: UtcMillis,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<SystemNotice>> {
        self.inner.due_system_notices(tenant, now, limit).await
    }
}

/// Polls `future` once, so a request reaches its lane before the engine runs.
fn poll_once<F: std::future::Future + Unpin>(future: &mut F) {
    let mut context = Context::from_waker(Waker::noop());
    assert!(std::pin::Pin::new(future).poll(&mut context).is_pending());
}

#[tokio::test]
async fn a_conflict_then_a_full_writer_queue_leave_out_only_the_conflicting_fact() {
    let world = World::new().await;
    let (rule, _) = world.rule(whale_rule(every_time())).await;
    let store = world.faulty();
    let conflicting = world.leg(1, 60_000, 0);
    let unrelated = world.leg(2, 70_000, 0);
    store.fail_commits([
        Fault::ConflictOn(conflicting.fact_key.clone()),
        Fault::Saturated,
    ]);
    // Queued before the engine runs, so all three form one batch: the request, then the facts.
    let (engine, handle) = Engine::new();
    let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    let mut request = handle.submit(world.batch(vec![event]));
    poll_once(&mut request);
    handle
        .send(FactsItem::Fact(Box::new(conflicting.clone())))
        .await
        .unwrap();
    handle
        .send(FactsItem::Fact(Box::new(unrelated.clone())))
        .await
        .unwrap();
    let running = world.run(engine, handle.clone(), store);

    // The batch's retry after the full queue waits on the engine's clock.
    timeout(PATIENCE, world.clock.wait_for_sleepers(1))
        .await
        .unwrap();
    world.clock.advance(Duration::from_millis(100));
    assert_eq!(
        timeout(PATIENCE, request).await.unwrap(),
        Err(EngineUnavailable::Saturated(Lane::Control))
    );
    world.flush(&running.handle).await;
    let alert = |key: &FactKey| alert_id(world.tenant, rule, key);
    assert!(world.detail(alert(&unrelated.fact_key)).await.is_some());
    assert!(world.detail(alert(&conflicting.fact_key)).await.is_none());
    running.stop().await;
}

#[tokio::test]
async fn a_clear_follows_the_notify_clear_of_the_version_that_fired() {
    let world = World::new().await;
    let running = world.start();
    let webhook = world.destination(DestinationKind::Webhook, "webhook").await;
    let token = TokenId::from_be_bytes([0x9d; 32]);
    let mut body = price_move_rule(&token);
    body["routes"] = json!([{"destination": webhook.to_string(), "notify_clear": false}]);
    let (rule, revision) = world.rule(body.clone()).await;
    running.activate(world.tenant, revision).await;
    let at = world.now();
    let crossing = edge(rule, &token, Edge::Crossed, 1, at);
    let alert = alert_id(world.tenant, rule, &crossing.fact_key());
    running.handle.try_send(crossing).unwrap();
    world.flush(&running.handle).await;

    // A version that would send clears supersedes the open incident, whose firing did not.
    body["routes"] = json!([{"destination": webhook.to_string(), "notify_clear": true}]);
    let body: RuleBody = serde_json::from_value(body).unwrap();
    let saved = world
        .store
        .save_rule(world.tenant, rule, &body, &Limits::default(), world.now())
        .await
        .unwrap();
    running.activate(world.tenant, saved.revision).await;
    let detail = world.detail(alert).await.unwrap();
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Cleared]
    );
    let cleared = &detail.transitions.get(1).unwrap().transition.facts;
    assert_eq!(cleared.get("clear_reason"), Some(&json!("superseded")));
    assert_eq!(
        world.rows(alert, 2).await,
        vec![(webhook, DeliveryStatus::Filtered)]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_retraction_after_a_pause_still_goes_to_the_firing_destinations() {
    let world = World::new().await;
    let running = world.start();
    let discord = world
        .destination(DestinationKind::DiscordWebhook, "discord")
        .await;
    let mut body = whale_rule(every_time());
    body["routes"] = json!([{"destination": discord.to_string()}]);
    let (rule, revision) = world.rule(body).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let alert = alert_id(world.tenant, rule, &leg.fact_key);
    running
        .handle
        .send(FactsItem::Fact(Box::new(leg.clone())))
        .await
        .unwrap();
    world.flush(&running.handle).await;

    let pause = RuleStatusChange {
        status: RuleStatus::Paused,
        reason: None,
    };
    let revision = world
        .store
        .set_rule_status(world.tenant, rule, &pause, world.now())
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;
    let retraction = world.retraction(&leg.fact_key);
    running
        .handle
        .send(FactsItem::Fact(Box::new(retraction)))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    let detail = world.detail(alert).await.unwrap();
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Retracted]
    );
    assert_eq!(
        world.rows(alert, 2).await,
        vec![(discord, DeliveryStatus::Pending)]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_machine_route_whose_inherited_schedule_became_a_digest_still_delivers_now() {
    let world = World::new().await;
    let running = world.start();
    let hook = world.destination(DestinationKind::Webhook, "hook").await;
    let routes = json!([{"destination": hook.to_string(), "quiet": "inherit"}]);
    let (rule, _) = world
        .rule(connector_rule(world.source, every_time(), routes))
        .await;
    // Quiet all day, digesting: saving the rule now would be refused, but a schedule given to the
    // destination after the save re-checks no rule (U12), and activation keeps the route.
    let days: Vec<Value> = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        .iter()
        .map(|day| json!({"day": day, "ranges": [{"start": "00:00", "end": "23:59"}]}))
        .collect();
    let schedule = json!({"tz": "UTC", "days": days, "behaviour": "digest"});
    let new = NewSchedule {
        name: "Always".parse().unwrap(),
        schedule: serde_json::from_value(schedule).unwrap(),
    };
    let (schedule, _) = world
        .store
        .create_schedule(world.tenant, &new, world.now())
        .await
        .unwrap();
    let quiet = DestinationPatch {
        quiet_schedule: Some(Some(schedule)),
        ..DestinationPatch::default()
    };
    let (revision, _) = world
        .store
        .update_destination(world.tenant, hook, &quiet, AuditActor::System, world.now())
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;

    let event = world.event(json!({"kind": "app.deploy", "title": "Deployed"}));
    let id = event.id;
    running.submit(world.batch(vec![event])).await.unwrap();
    let alert = alert_id(world.tenant, rule, &FactKey::event(id));
    assert_eq!(
        world.rows(alert, 1).await,
        vec![(hook, DeliveryStatus::Pending)]
    );
    let dropped = events_of(&world, world.tenant, "system.rule_route_dropped").await;
    assert!(dropped.is_empty(), "{dropped:?}");
    running.stop().await;
}

#[tokio::test]
async fn a_retraction_meets_mutes_on_the_alerts_own_wallet() {
    let world = World::new().await;
    let running = world.start();
    let discord = world
        .destination(DestinationKind::DiscordWebhook, "discord")
        .await;
    let mut body = whale_rule(every_time());
    body["routes"] = json!([{"destination": discord.to_string()}]);
    let (rule, revision) = world.rule(body).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let alert = alert_id(world.tenant, rule, &leg.fact_key);
    running
        .handle
        .send(FactsItem::Fact(Box::new(leg.clone())))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    assert_eq!(
        world.rows(alert, 1).await,
        vec![(discord, DeliveryStatus::Pending)]
    );

    let wallet: Wallet = WALLET.parse().unwrap();
    let mute = MuteBody {
        subject: MuteSubject::Wallet(wallet),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    let (mute, revision): (MuteId, ConfigRevision) = world
        .store
        .create_mute(world.tenant, &mute, world.now())
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;
    let retraction = world.retraction(&leg.fact_key);
    running
        .handle
        .send(FactsItem::Fact(Box::new(retraction)))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    assert_eq!(
        world.rows(alert, 2).await,
        vec![(discord, DeliveryStatus::Muted(mute))]
    );
    running.stop().await;
}

#[tokio::test]
async fn an_activation_retires_open_incidents_of_a_superseded_version() {
    let world = World::new().await;
    let running = world.start();
    let token = TokenId::from_be_bytes([0x9d; 32]);
    let mut body = price_move_rule(&token);
    let (rule, revision) = world.rule(body.clone()).await;
    running.activate(world.tenant, revision).await;
    let alert = |edge: &SignalEdge| alert_id(world.tenant, rule, &edge.fact_key());
    let old = versioned_edge(rule, 1, &token, Edge::Crossed, 7, world.now());
    running.handle.try_send(old.clone()).unwrap();
    world.flush(&running.handle).await;

    // Version 2 moves the threshold: a new detector, whose incidents count from 1.
    body["trigger"]["delta"] = json!("0.06");
    let body: RuleBody = serde_json::from_value(body).unwrap();
    let saved = world
        .store
        .save_rule(world.tenant, rule, &body, &Limits::default(), world.now())
        .await
        .unwrap();
    assert_eq!(saved.version.get(), 2);
    running.activate(world.tenant, saved.revision).await;
    let retired = world.detail(alert(&old)).await.unwrap();
    assert_eq!(
        transitions(&retired),
        vec![TransitionKind::Fired, TransitionKind::Cleared]
    );
    let facts = &retired.transitions.get(1).unwrap().transition.facts;
    assert_eq!(facts.get("clear_reason"), Some(&json!("superseded")));

    // A late edge of version 1 is refused; version 2's first crossing fires.
    world.clock.advance(Duration::from_secs(5));
    let late = versioned_edge(rule, 1, &token, Edge::Cleared, 7, world.now());
    running.handle.try_send(late).unwrap();
    world.clock.advance(Duration::from_secs(5));
    let new = versioned_edge(rule, 2, &token, Edge::Crossed, 1, world.now());
    running.handle.try_send(new.clone()).unwrap();
    world.flush(&running.handle).await;
    assert_eq!(
        transitions(&world.detail(alert(&old)).await.unwrap()).len(),
        2
    );
    let fired = world.detail(alert(&new)).await.unwrap();
    assert_eq!(transitions(&fired), vec![TransitionKind::Fired]);
    assert_eq!(world.alert_count().await, 2);
    running.stop().await;
}

#[tokio::test]
async fn a_latched_flood_hold_survives_a_restart_with_its_earlier_trips_pruned() {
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
    for _ in 0..3 {
        world.burst(&running, 21).await;
        world.clock.advance(Duration::from_secs(11 * 60));
    }
    // Retention removed the first two trips; the third keeps its latch in its own record.
    world
        .exec(
            "DELETE FROM alerts WHERE origin = 'flood_trip' AND created_at < \
             (SELECT max(created_at) FROM alerts WHERE origin = 'flood_trip')",
        )
        .await;
    let trips = world
        .store
        .flood_trips_since(UtcMillis::UNIX_EPOCH)
        .await
        .unwrap();
    assert_eq!(trips.len(), 1);
    assert!(trips.first().unwrap().until_acknowledged);

    world.clock.advance(Duration::from_secs(3_600));
    running.stop().await;
    let running = world.start();
    let id = *world.burst(&running, 1).await.first().unwrap();
    let rows = world
        .rows(alert_id(world.tenant, rule, &FactKey::event(id)), 1)
        .await;
    let human_row = rows.iter().find(|(destination, _)| *destination == human);
    assert!(
        matches!(
            human_row,
            Some((
                _,
                DeliveryStatus::Digested {
                    cause: DigestCause::Flood,
                    ..
                }
            ))
        ),
        "{rows:?}"
    );
    assert!(rows.contains(&(machine, DeliveryStatus::Pending)));
    running.stop().await;
}

#[tokio::test]
async fn queued_ingest_is_batched_by_events_and_keeps_the_group_cap() {
    let world = World::new().await;
    let cooldown = json!({"mode": "cooldown", "window": "1h", "group_by": ["event.kind"]});
    world
        .rule(connector_rule(world.source, cooldown, json!([])))
        .await;
    // 101 requests of 100 distinct groups each, all queued before the engine takes any.
    let (engine, handle) = Engine::new();
    let mut requests = Vec::new();
    for chunk in 0..101 {
        let events = (chunk * 100..chunk * 100 + 100)
            .map(|n| world.event(json!({"kind": format!("app.g{n:05}"), "title": "Deployed"})))
            .collect();
        let mut request = handle.submit(world.batch(events));
        poll_once(&mut request);
        requests.push(request);
    }
    let running = world.run(engine, handle.clone(), world.store.clone());
    for request in requests {
        assert!(timeout(PATIENCE, request).await.unwrap().is_ok());
    }
    assert_eq!(world.count("SELECT count(*) FROM rule_state").await, 10_000);
    running.stop().await;
}

#[tokio::test]
async fn an_activation_that_cannot_record_its_first_activation_keeps_the_old_set_and_retries() {
    let world = World::new().await;
    let store = world.faulty();
    let body = connector_rule(world.source, every_time(), json!([]));
    let (rule, _) = world.rule(body.clone()).await;
    let running = world.start_on(store.clone());
    let active = match running
        .handle
        .activate(world.tenant, ConfigRevision::new(0))
        .await
    {
        Ok(Activation::Active(active)) => active,
        other => unreachable!("expected an active set, got {other:?}"),
    };
    let fires = |world: &World, severity: &str| {
        let event = world.event(json!({"kind": "app.deploy", "title": "t", "severity": severity}));
        let (id, batch) = (event.id, world.batch(vec![event]));
        let (handle, store, tenant) = (running.handle.clone(), world.store.clone(), world.tenant);
        async move {
            timeout(PATIENCE, handle.submit(batch))
                .await
                .unwrap()
                .unwrap();
            let alert = alert_id(tenant, rule, &FactKey::event(id));
            store.alert(tenant, alert).await.unwrap().is_some()
        }
    };

    // Version 2 fires only from warn up; the writer has no room to record its first activation.
    let mut narrowed: RuleBody = serde_json::from_value(body).unwrap();
    narrowed.condition = Some(
        serde_json::from_value(json!({"field": "event.severity", "op": "gte", "value": "warn"}))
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
    store.saturate_activations(true);
    let waiting = tokio::spawn({
        let (handle, tenant, revision) = (running.handle.clone(), world.tenant, saved.revision);
        async move { handle.activate(tenant, revision).await }
    });
    // Startup recorded version 1; the second attempt is version 2's, refused.
    store.activation_attempts(2).await;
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
    // The retry due meanwhile was refused too.
    store.activation_attempts(3).await;
    assert!(
        fires(&world, "info").await,
        "the previous set stays installed"
    );
    let versions = world.store.rule_versions(world.tenant, rule).await.unwrap();
    assert_eq!(versions.last().unwrap().activated_at, None);

    // Once the writer has room, the retry installs it.
    store.saturate_activations(false);
    timeout(PATIENCE, world.clock.wait_for_sleepers(1))
        .await
        .unwrap();
    world.clock.advance(Duration::from_secs(1));
    running.activate(world.tenant, saved.revision).await;
    let versions = world.store.rule_versions(world.tenant, rule).await.unwrap();
    assert!(versions.last().unwrap().activated_at.is_some());
    assert!(!fires(&world, "info").await, "version 2 is installed");
    assert!(fires(&world, "warn").await);
    running.stop().await;
}

#[tokio::test]
async fn a_replayed_older_finality_never_downgrades_an_alert() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let alert = alert_id(world.tenant, rule, &leg.fact_key);
    let sighting = |finality: Finality| Envelope {
        finality,
        ..leg.clone()
    };
    let mut seen = Vec::new();
    for finality in [
        Finality::Pending,
        Finality::Provisional,
        Finality::Final,
        Finality::Pending,
        Finality::Provisional,
    ] {
        running
            .handle
            .send(FactsItem::Fact(Box::new(sighting(finality))))
            .await
            .unwrap();
        world.flush(&running.handle).await;
        seen.push(world.summary(alert).await.finality);
    }
    assert_eq!(
        seen,
        vec![
            Finality::Pending,
            Finality::Provisional,
            Finality::Final,
            Finality::Final,
            Finality::Final
        ]
    );
    assert_eq!(
        transitions(&world.detail(alert).await.unwrap()),
        vec![TransitionKind::Fired]
    );
    running.stop().await;
}

#[tokio::test]
async fn a_late_edge_of_a_superseded_version_leaves_the_new_versions_alert_alone() {
    let world = World::new().await;
    let running = world.start();
    let token = TokenId::from_be_bytes([0x9d; 32]);
    let mut body = price_move_rule(&token);
    let (rule, revision) = world.rule(body.clone()).await;
    running.activate(world.tenant, revision).await;
    body["trigger"]["delta"] = json!("0.06");
    let body: RuleBody = serde_json::from_value(body).unwrap();
    let saved = world
        .store
        .save_rule(world.tenant, rule, &body, &Limits::default(), world.now())
        .await
        .unwrap();
    running.activate(world.tenant, saved.revision).await;
    let crossing = versioned_edge(rule, 2, &token, Edge::Crossed, 1, world.now());
    let alert = alert_id(world.tenant, rule, &crossing.fact_key());
    running.handle.try_send(crossing).unwrap();
    world.flush(&running.handle).await;

    // Version 1's detector state is gone; its late edges must not touch version 2's incident.
    for (kind, incident) in [(Edge::Cleared, 7), (Edge::Crossed, 9)] {
        world.clock.advance(Duration::from_secs(5));
        let late = versioned_edge(rule, 1, &token, kind, incident, world.now());
        running.handle.try_send(late).unwrap();
    }
    world.flush(&running.handle).await;
    let detail = world.detail(alert).await.unwrap();
    assert_eq!(transitions(&detail), vec![TransitionKind::Fired]);
    assert_eq!(world.alert_count().await, 1);
    running.stop().await;
}

#[tokio::test]
async fn queued_requests_are_cut_into_batches_of_about_256_events() {
    let world = World::new().await;
    world
        .rule(connector_rule(world.source, every_time(), json!([])))
        .await;
    let store = world.faulty();
    let (engine, handle) = Engine::new();
    let mut requests = Vec::new();
    for _ in 0..10 {
        let events = (0..100)
            .map(|_| world.event(json!({"kind": "app.deploy", "title": "Deployed"})))
            .collect();
        let mut request = handle.submit(world.batch(events));
        poll_once(&mut request);
        requests.push(request);
    }
    let running = world.run(engine, handle.clone(), store.clone());
    for request in requests {
        assert!(timeout(PATIENCE, request).await.unwrap().is_ok());
    }
    // A batch stops draining once it holds 256 events (BATCH_EVENTS): three requests of 100.
    assert_eq!(store.events_per_commit(), vec![300, 300, 300, 100]);
    running.stop().await;
}

#[tokio::test]
async fn an_engine_that_cannot_record_first_activations_at_start_fails() {
    let world = World::new().await;
    world
        .rule(connector_rule(world.source, every_time(), json!([])))
        .await;
    let store = world.faulty();
    store.saturate_activations(true);
    let running = world.start_on(store);
    let ended = timeout(PATIENCE, running.task).await.unwrap().unwrap();
    assert!(
        matches!(ended, Err(EngineError::Failed(StoreError::Saturated))),
        "{ended:?}"
    );
}

#[tokio::test]
async fn an_activation_that_keeps_failing_stops_retrying_until_asked_again() {
    let world = World::new().await;
    let store = world.faulty();
    let body = connector_rule(world.source, every_time(), json!([]));
    let (rule, _) = world.rule(body.clone()).await;
    let running = world.start_on(store.clone());
    store.activation_attempts(1).await;
    let mut renamed: RuleBody = serde_json::from_value(body).unwrap();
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
    store.saturate_activations(true);
    let waiting = tokio::spawn({
        let (handle, tenant, revision) = (running.handle.clone(), world.tenant, saved.revision);
        async move { handle.activate(tenant, revision).await }
    });
    // 24 failed tries in a row, about ten minutes of backing off, then no more.
    for failures in 1..24 {
        store.activation_attempts(1 + failures).await;
        timeout(PATIENCE, world.clock.wait_for_sleepers(1))
            .await
            .unwrap();
        world.clock.advance(Duration::from_secs(30));
    }
    store.activation_attempts(25).await;
    assert!(matches!(
        timeout(PATIENCE, waiting).await.unwrap().unwrap(),
        Ok(Activation::Pending { .. })
    ));
    world.clock.advance(Duration::from_secs(3_600));
    world.flush(&running.handle).await;
    assert_eq!(store.attempts(), 25);
    assert_eq!(world.clock.pending_sleepers(), 0);

    // Asking again starts over.
    store.saturate_activations(false);
    running.activate(world.tenant, saved.revision).await;
    assert_eq!(store.attempts(), 26);
    running.stop().await;
}

#[tokio::test]
async fn an_activation_for_a_tenant_that_is_gone_is_not_retried() {
    let world = World::new().await;
    let store = world.faulty();
    let running = world.start_on(store.clone());
    running.activate(world.tenant, ConfigRevision::new(0)).await;
    let snapshots = store.calls("snapshot");
    let gone = TenantId::new(world.now());
    let waiting = tokio::spawn({
        let handle = running.handle.clone();
        async move { handle.activate(gone, ConfigRevision::new(1)).await }
    });
    // Its snapshot read is done before the clock moves: reads are timed on the same clock.
    store.called("snapshot", snapshots + 1).await;
    timeout(PATIENCE, world.clock.wait_for_sleepers(1))
        .await
        .unwrap();
    world.clock.advance(Duration::from_secs(2));
    assert_eq!(
        timeout(PATIENCE, waiting).await.unwrap().unwrap(),
        Ok(Activation::Pending { active: None })
    );
    world.flush(&running.handle).await;
    assert_eq!(world.clock.pending_sleepers(), 0);
    running.stop().await;
}

/// Holds every web read connection until the returned barrier is passed by one more waiter.
#[cfg(test)]
async fn hold_web_readers(world: &World) -> (Arc<Barrier>, Vec<JoinHandle<StoreResult<()>>>) {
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
    (release, readers)
}

/// A retraction takes the facts it keeps from the engine's own reader: with every web read
/// connection held, it still commits.
#[tokio::test]
async fn with_every_web_read_connection_busy_a_retraction_still_completes() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let alert = alert_id(world.tenant, rule, &leg.fact_key);
    running
        .handle
        .send(FactsItem::Fact(Box::new(leg.clone())))
        .await
        .unwrap();
    world.flush(&running.handle).await;

    let (release, readers) = hold_web_readers(&world).await;
    let mut high_water = world.store.writer().high_water();
    running
        .handle
        .send(FactsItem::Fact(Box::new(world.retraction(&leg.fact_key))))
        .await
        .unwrap();
    // Read on the writer: every web read connection is held.
    let retracted = "SELECT count(*) FROM alert_transitions WHERE kind = 'retracted'";
    let committed = timeout(PATIENCE, async {
        while world.count(retracted).await == 0 {
            high_water.changed().await.unwrap();
        }
    })
    .await;

    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    for reader in readers {
        reader.await.unwrap().unwrap();
    }
    assert!(
        committed.is_ok(),
        "the retraction waited for a web read connection"
    );
    let detail = world.detail(alert).await.unwrap();
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Retracted]
    );
    let facts = &detail.transitions.last().unwrap().transition.facts;
    assert_eq!(facts.get("retract_reason"), Some(&json!("reorg")));
    assert_eq!(facts.get("notional_usd"), Some(&json!("60000.000000")));
    running.stop().await;
}

/// Two corrections of one alert in one batch: the retraction keeps the facts of the revision
/// before it, not those of the firing.
#[tokio::test]
async fn a_retraction_after_a_revision_in_the_same_batch_keeps_the_revisions_facts() {
    let world = World::new().await;
    let running = world.start();
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    running.activate(world.tenant, revision).await;
    let leg = world.leg(1, 60_000, 0);
    let alert = alert_id(world.tenant, rule, &leg.fact_key);
    running
        .handle
        .send(FactsItem::Fact(Box::new(leg.clone())))
        .await
        .unwrap();
    world.flush(&running.handle).await;
    running.stop().await;

    // Both wait in the facts lane before the engine starts, so its first batch takes both.
    let (engine, handle) = Engine::new();
    let revised = world.leg(1, 70_000, 1);
    assert_eq!(revised.fact_key, leg.fact_key);
    handle
        .send(FactsItem::Fact(Box::new(revised)))
        .await
        .unwrap();
    handle
        .send(FactsItem::Fact(Box::new(world.retraction(&leg.fact_key))))
        .await
        .unwrap();
    let store = world.faulty();
    let running = world.run(engine, handle, store.clone());
    world.flush(&running.handle).await;
    assert_eq!(store.events_per_commit().first(), Some(&2));

    let detail = world.detail(alert).await.unwrap();
    assert_eq!(
        transitions(&detail),
        vec![
            TransitionKind::Fired,
            TransitionKind::Updated,
            TransitionKind::Retracted
        ]
    );
    let updated = &detail.transitions[1].transition.facts;
    assert_eq!(updated.get("notional_usd"), Some(&json!("70000.000000")));
    let retracted = &detail.transitions[2].transition.facts;
    assert_eq!(retracted.get("notional_usd"), Some(&json!("70000.000000")));
    assert_eq!(retracted.get("retract_reason"), Some(&json!("reorg")));
    running.stop().await;
}

/// The restart clear of an open detector alert keeps the facts read with the alert on the
/// engine's own reader: with every web read connection held while it runs, it still commits.
#[tokio::test]
async fn with_every_web_read_connection_busy_a_restart_still_clears_open_detector_alerts() {
    let world = World::new().await;
    let running = world.start();
    let token = TokenId::from_be_bytes([0x9e; 32]);
    let (rule, revision) = world.rule(price_move_rule(&token)).await;
    running.activate(world.tenant, revision).await;
    let crossed = edge(rule, &token, Edge::Crossed, 1, world.now());
    let alert = alert_id(world.tenant, rule, &crossed.fact_key());
    running.handle.try_send(crossed).unwrap();
    world.flush(&running.handle).await;
    running.stop().await;

    // The readers are taken after the restart's activation read the rules, as the clear starts.
    let store = world.faulty();
    let gate = store.hold_open_signals();
    let running = world.start_on(store.clone());
    store.called("open_signal_alerts", 1).await;
    let (release, readers) = hold_web_readers(&world).await;
    let mut high_water = world.store.writer().high_water();
    gate.notify_one();
    // Read on the writer: every web read connection is held.
    let cleared = "SELECT count(*) FROM alert_transitions WHERE kind = 'cleared'";
    let committed = timeout(PATIENCE, async {
        while world.count(cleared).await == 0 {
            high_water.changed().await.unwrap();
        }
    })
    .await;

    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    for reader in readers {
        reader.await.unwrap().unwrap();
    }
    assert!(
        committed.is_ok(),
        "the restart clear waited for a web read connection"
    );
    let detail = world.detail(alert).await.unwrap();
    assert_eq!(
        transitions(&detail),
        vec![TransitionKind::Fired, TransitionKind::Cleared]
    );
    let facts = &detail.transitions.last().unwrap().transition.facts;
    assert_eq!(facts.get("clear_reason"), Some(&json!("restart")));
    assert_eq!(facts.get("price"), Some(&json!("0.420000")));
    running.stop().await;
}

/// A Human destination and an every-time connector rule that routes only to it, activated.
#[cfg(test)]
async fn human_only(world: &World, running: &Running) -> (RuleId, DestinationId) {
    only_to(world, running, DestinationKind::DiscordWebhook).await
}

/// A destination of `kind` in its default class and an every-time connector rule that routes
/// only to it, activated.
#[cfg(test)]
async fn only_to(
    world: &World,
    running: &Running,
    kind: DestinationKind,
) -> (RuleId, DestinationId) {
    let destination = world.destination(kind, "only").await;
    let routes = json!([{"destination": destination.to_string()}]);
    let (rule, revision) = world
        .rule(connector_rule(world.source, every_time(), routes))
        .await;
    running.activate(world.tenant, revision).await;
    (rule, destination)
}

/// Saves `class` for `destination` without asking the engine to activate it.
#[cfg(test)]
async fn save_class(world: &World, destination: DestinationId, class: DestinationClass) {
    let patch = DestinationPatch {
        class: Some(class),
        ..DestinationPatch::default()
    };
    world
        .store
        .update_destination(
            world.tenant,
            destination,
            &patch,
            AuditActor::System,
            world.now(),
        )
        .await
        .unwrap();
}

/// Whether the Human row of the alert `rule` fired on connector event `id` went to a flood
/// digest; panics on any status but that or pending.
#[cfg(test)]
async fn flood_digested(world: &World, rule: RuleId, id: EventId) -> bool {
    let rows = world
        .rows(alert_id(world.tenant, rule, &FactKey::event(id)), 1)
        .await;
    let pending = matches!(rows.as_slice(), [(_, DeliveryStatus::Pending)]);
    let flood = matches!(
        rows.as_slice(),
        [(
            _,
            DeliveryStatus::Digested {
                cause: DigestCause::Flood,
                ..
            }
        )]
    );
    assert!(
        pending || flood,
        "one pending or flood-digested row, not {rows:?}"
    );
    flood
}

/// Submits `count` events and returns whether the last one went to a flood digest.
#[cfg(test)]
async fn last_flood_digested(world: &World, running: &Running, rule: RuleId, count: usize) -> bool {
    let ids = world.burst(running, count).await;
    flood_digested(world, rule, *ids.last().unwrap()).await
}

#[tokio::test]
async fn twenty_immediate_human_sends_then_a_restart_then_one_more_trips_the_flood_guard() {
    let world = World::new().await;
    let running = world.start();
    let (rule, _) = human_only(&world, &running).await;
    assert!(!last_flood_digested(&world, &running, rule, FLOOD_LIMIT).await);

    world.clock.advance(Duration::from_secs(30));
    running.stop().await;
    let running = world.start();
    assert!(last_flood_digested(&world, &running, rule, 1).await);
    running.stop().await;
}

#[tokio::test]
async fn restored_flood_entries_expire_one_by_one_after_a_minute() {
    let world = World::new().await;
    let running = world.start();
    let (rule, _) = human_only(&world, &running).await;
    let half = FLOOD_LIMIT / 2;
    assert!(!last_flood_digested(&world, &running, rule, half).await);
    world.clock.advance(Duration::from_secs(30));
    assert!(!last_flood_digested(&world, &running, rule, half).await);
    running.stop().await;

    // A minute and a second after the first half: only the second half still counts.
    world.clock.advance(Duration::from_secs(31));
    let running = world.start();
    assert!(!last_flood_digested(&world, &running, rule, half).await);
    assert!(last_flood_digested(&world, &running, rule, 1).await);
    running.stop().await;
}

#[tokio::test]
async fn a_flood_acknowledgement_after_a_restart_restores_nothing_again() {
    let world = World::new().await;
    let running = world.start();
    let (rule, _) = human_only(&world, &running).await;
    let half = FLOOD_LIMIT / 2;
    assert!(!last_flood_digested(&world, &running, rule, half).await);
    running.stop().await;

    let running = world.start();
    let unknown = alert_id(
        world.tenant,
        rule,
        &FactKey::event(EventId::new(world.now())),
    );
    timeout(
        PATIENCE,
        running.handle.acknowledge_flood(world.tenant, unknown),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!last_flood_digested(&world, &running, rule, half).await);
    assert!(last_flood_digested(&world, &running, rule, 1).await);
    running.stop().await;
}

#[tokio::test]
async fn a_flood_window_restores_sends_routed_as_human_though_saved_as_machine_at_commit() {
    let world = World::new().await;
    let running = world.start();
    let (rule, human) = human_only(&world, &running).await;
    // Saved, not activated: the engine still routes as Human and counts every send.
    save_class(&world, human, DestinationClass::Machine).await;
    assert!(!last_flood_digested(&world, &running, rule, FLOOD_LIMIT).await);
    save_class(&world, human, DestinationClass::Human).await;
    running.stop().await;

    let running = world.start();
    assert!(last_flood_digested(&world, &running, rule, 1).await);
    running.stop().await;
}

#[tokio::test]
async fn a_flood_window_leaves_out_sends_routed_as_machine_though_saved_as_human_at_commit() {
    let world = World::new().await;
    let running = world.start();
    let (rule, machine) = only_to(&world, &running, DestinationKind::Webhook).await;
    // Saved, not activated: the engine still routes as Machine, which the guard never counts.
    save_class(&world, machine, DestinationClass::Human).await;
    assert!(!last_flood_digested(&world, &running, rule, FLOOD_LIMIT).await);
    running.stop().await;

    // The restart activates the Human class; the Machine sends before it never counted.
    let running = world.start();
    assert!(!last_flood_digested(&world, &running, rule, 1).await);
    running.stop().await;
}

/// The tenant's `system.rule_route_dropped` events, oldest first.
#[cfg(test)]
async fn dropped_routes(world: &World) -> Vec<StoredEvent> {
    let limit = NonZeroU32::new(1_000).unwrap();
    let to = world.now().saturating_add(Duration::from_secs(3_600));
    world
        .store
        .events_between(world.tenant, UtcMillis::UNIX_EPOCH, to, limit)
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.kind == SystemKind::RuleRouteDropped.as_str())
        .collect()
}

/// Makes `ops` the tenant's ops destination, activates, and returns the built-in system rule.
#[cfg(test)]
async fn ops_destination(world: &World, running: &Running, ops: DestinationId) -> RuleId {
    ops_destination_in(world, running, world.tenant, ops).await
}

/// Makes `ops` the ops destination of `tenant`, activates it, and returns its built-in system
/// rule.
#[cfg(test)]
async fn ops_destination_in(
    world: &World,
    running: &Running,
    tenant: TenantId,
    ops: DestinationId,
) -> RuleId {
    let patch = TenantSettingsPatch {
        ops_destination: Some(Some(ops)),
        ..TenantSettingsPatch::default()
    };
    let revision = world
        .store
        .update_tenant_settings(tenant, &patch, world.now())
        .await
        .unwrap();
    running.activate(tenant, revision).await;
    world
        .store
        .ensure_system_rule(tenant, world.now())
        .await
        .unwrap()
}

/// A connector rule of `world`'s source routed to `destinations`.
fn routed_to(world: &World, destinations: &[DestinationId]) -> Value {
    let routes: Vec<Value> = destinations
        .iter()
        .map(|destination| json!({"destination": destination.to_string()}))
        .collect();
    connector_rule(world.source, every_time(), Value::Array(routes))
}

/// Deletes `destination` and activates the revision that deleted it.
#[cfg(test)]
async fn delete_and_activate(world: &World, running: &Running, destination: DestinationId) {
    let revision = world
        .store
        .delete_destination(world.tenant, destination, AuditActor::System, world.now())
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;
}

#[tokio::test]
async fn deleting_a_routed_destination_raises_one_rule_route_dropped_warning_to_the_ops_destination()
 {
    let world = World::new().await;
    let running = world.start();
    let ops = world.destination(DestinationKind::Webhook, "ops").await;
    let system_rule = ops_destination(&world, &running, ops).await;
    let doomed = world.destination(DestinationKind::Webhook, "doomed").await;
    let kept = world.destination(DestinationKind::Webhook, "kept").await;
    let (rule, revision) = world.rule(routed_to(&world, &[doomed, kept])).await;
    running.activate(world.tenant, revision).await;
    assert!(dropped_routes(&world).await.is_empty());

    delete_and_activate(&world, &running, doomed).await;

    let raised = dropped_routes(&world).await;
    assert_eq!(raised.len(), 1, "{raised:?}");
    let event = raised.first().unwrap();
    assert_eq!(event.severity, Severity::Warn);
    assert_eq!(
        event.payload["payload"]["kind"],
        json!("system.rule_route_dropped")
    );
    assert_eq!(event.payload["payload"]["severity"], json!("warn"));
    assert_eq!(
        event.payload["payload"]["details"],
        json!({
            "destination_id": doomed.to_string(),
            "reason": "destination_deleted",
            "rule_id": rule.to_string(),
            "rule_version": 1,
        })
    );
    let alert = world
        .detail(alert_id(world.tenant, system_rule, &event.fact_key))
        .await
        .unwrap();
    assert_eq!(alert.summary.severity, Severity::Warn);
    let deliveries: Vec<_> = alert
        .deliveries
        .iter()
        .map(|row| (row.destination, row.status))
        .collect();
    assert_eq!(deliveries, vec![(ops, DeliveryStatus::Pending)]);
    running.stop().await;
}

#[tokio::test]
async fn a_destination_that_no_longer_suits_a_route_raises_destination_unusable() {
    let world = World::new().await;
    let running = world.start();
    let digest = world
        .destination(DestinationKind::DiscordWebhook, "digest")
        .await;
    let routes = json!([{"destination": digest.to_string(), "delivery": {"mode": "digest"}}]);
    let (rule, revision) = world
        .rule(connector_rule(world.source, every_time(), routes))
        .await;
    running.activate(world.tenant, revision).await;

    // A Machine destination takes no digest route; U12 does not re-check the rule.
    let to_machine = DestinationPatch {
        class: Some(DestinationClass::Machine),
        ..DestinationPatch::default()
    };
    let (revision, _) = world
        .store
        .update_destination(
            world.tenant,
            digest,
            &to_machine,
            AuditActor::System,
            world.now(),
        )
        .await
        .unwrap();
    running.activate(world.tenant, revision).await;

    let raised = dropped_routes(&world).await;
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(
        raised.first().unwrap().payload["payload"]["details"],
        json!({
            "destination_id": digest.to_string(),
            "reason": "destination_unusable",
            "rule_id": rule.to_string(),
            "rule_version": 1,
        })
    );
    running.stop().await;
}

#[tokio::test]
async fn a_dropped_route_is_raised_once_across_later_activations_and_a_restart() {
    let world = World::new().await;
    let running = world.start();
    let ops = world.destination(DestinationKind::Webhook, "ops").await;
    ops_destination(&world, &running, ops).await;
    let doomed = world.destination(DestinationKind::Webhook, "doomed").await;
    let kept = world.destination(DestinationKind::Webhook, "kept").await;
    let (_, revision) = world.rule(routed_to(&world, &[doomed, kept])).await;
    running.activate(world.tenant, revision).await;
    delete_and_activate(&world, &running, doomed).await;
    assert_eq!(dropped_routes(&world).await.len(), 1);
    let alerts = world.alert_count().await;

    // Another save activates the same rule version again.
    let (_, revision) = world.rule(routed_to(&world, &[kept])).await;
    running.activate(world.tenant, revision).await;
    assert_eq!(dropped_routes(&world).await.len(), 1);

    running.stop().await;
    let running = world.start();
    world.flush(&running.handle).await;
    assert_eq!(dropped_routes(&world).await.len(), 1);
    assert_eq!(world.alert_count().await, alerts);
    running.stop().await;
}

#[tokio::test]
async fn a_dropped_route_is_raised_once_across_a_failed_activation_and_its_retry() {
    let world = World::new().await;
    let store = world.faulty();
    let doomed = world.destination(DestinationKind::Webhook, "doomed").await;
    world.rule(routed_to(&world, &[doomed])).await;
    let running = world.start_on(store.clone());
    running.activate(world.tenant, ConfigRevision::new(0)).await;
    world
        .store
        .delete_destination(world.tenant, doomed, AuditActor::System, world.now())
        .await
        .unwrap();
    // A new rule's first activation cannot be recorded, so the set without the route waits.
    let (_, revision) = world.rule(routed_to(&world, &[])).await;
    store.saturate_activations(true);
    let waiting = tokio::spawn({
        let (handle, tenant) = (running.handle.clone(), world.tenant);
        async move { handle.activate(tenant, revision).await }
    });
    // Startup recorded the first rule; the second attempt is the new set's, refused.
    store.activation_attempts(2).await;
    timeout(PATIENCE, world.clock.wait_for_sleepers(1))
        .await
        .unwrap();
    assert!(
        dropped_routes(&world).await.is_empty(),
        "a set that was not installed raises nothing"
    );

    store.saturate_activations(false);
    world.clock.advance(Duration::from_secs(1));
    let answer = timeout(PATIENCE, waiting).await.unwrap().unwrap();
    assert!(matches!(answer, Ok(Activation::Active(_))), "{answer:?}");
    assert_eq!(dropped_routes(&world).await.len(), 1);

    let (_, revision) = world.rule(routed_to(&world, &[])).await;
    running.activate(world.tenant, revision).await;
    assert_eq!(dropped_routes(&world).await.len(), 1);
    running.stop().await;
}

#[tokio::test]
async fn a_rule_whose_routes_are_all_valid_raises_no_rule_route_dropped() {
    let world = World::new().await;
    let running = world.start();
    let unused = world.destination(DestinationKind::Webhook, "unused").await;
    let kept = world.destination(DestinationKind::Webhook, "kept").await;
    let (_, revision) = world.rule(routed_to(&world, &[kept])).await;
    running.activate(world.tenant, revision).await;
    delete_and_activate(&world, &running, unused).await;
    assert!(dropped_routes(&world).await.is_empty());

    running.stop().await;
    let running = world.start();
    world.flush(&running.handle).await;
    assert!(dropped_routes(&world).await.is_empty());
    running.stop().await;
}

#[tokio::test]
async fn a_historical_version_that_lost_a_route_raises_no_rule_route_dropped() {
    let world = World::new().await;
    let doomed = world.destination(DestinationKind::Webhook, "doomed").await;
    let kept = world.destination(DestinationKind::Webhook, "kept").await;
    let (rule, _) = world.rule(routed_to(&world, &[doomed, kept])).await;
    let current: RuleBody = serde_json::from_value(routed_to(&world, &[kept])).unwrap();
    world
        .store
        .save_rule(
            world.tenant,
            rule,
            &current,
            &Limits::default(),
            world.now(),
        )
        .await
        .unwrap();
    world
        .store
        .delete_destination(world.tenant, doomed, AuditActor::System, world.now())
        .await
        .unwrap();

    // Startup describes version 1 too, which no longer compiles with its route to `doomed`.
    let running = world.start();
    world.flush(&running.handle).await;
    let versions = world.store.rule_versions(world.tenant, rule).await.unwrap();
    assert_eq!(versions.len(), 2);
    assert!(dropped_routes(&world).await.is_empty());
    running.stop().await;
}

#[tokio::test]
async fn a_dropped_route_raised_again_past_the_stored_check_is_a_duplicate_the_store_refuses() {
    let world = World::new().await;
    let store = world.faulty();
    let running = world.start_on(store.clone());
    let ops = world.destination(DestinationKind::Webhook, "ops").await;
    ops_destination(&world, &running, ops).await;
    let doomed = world.destination(DestinationKind::Webhook, "doomed").await;
    let (_, revision) = world.rule(routed_to(&world, &[doomed])).await;
    running.activate(world.tenant, revision).await;
    delete_and_activate(&world, &running, doomed).await;
    assert_eq!(dropped_routes(&world).await.len(), 1);
    let alerts = world.alert_count().await;

    // An activation whose check cannot see the stored warning raises it again: its stable fact
    // key makes the commit refuse it, and the engine leaves it out and carries on.
    store.hide_events(true);
    let (_, revision) = world.rule(routed_to(&world, &[])).await;
    running.activate(world.tenant, revision).await;
    store.hide_events(false);
    world.flush(&running.handle).await;
    assert_eq!(dropped_routes(&world).await.len(), 1);
    assert_eq!(world.alert_count().await, alerts);
    running.stop().await;
}

#[tokio::test]
async fn a_destination_deleted_while_the_engine_is_stopped_raises_one_warning_at_startup() {
    let world = World::new().await;
    let running = world.start();
    let ops = world.destination(DestinationKind::Webhook, "ops").await;
    let system_rule = ops_destination(&world, &running, ops).await;
    let doomed = world.destination(DestinationKind::Webhook, "doomed").await;
    let kept = world.destination(DestinationKind::Webhook, "kept").await;
    let (rule, revision) = world.rule(routed_to(&world, &[doomed, kept])).await;
    running.activate(world.tenant, revision).await;
    running.stop().await;

    world
        .store
        .delete_destination(world.tenant, doomed, AuditActor::System, world.now())
        .await
        .unwrap();
    // No activation is asked for: only startup sees the route gone.
    let running = world.start();
    world.flush(&running.handle).await;

    let raised = dropped_routes(&world).await;
    assert_eq!(raised.len(), 1, "{raised:?}");
    let event = raised.first().unwrap();
    assert_eq!(
        event.payload["payload"]["details"],
        json!({
            "destination_id": doomed.to_string(),
            "reason": "destination_deleted",
            "rule_id": rule.to_string(),
            "rule_version": 1,
        })
    );
    let alert = world
        .detail(alert_id(world.tenant, system_rule, &event.fact_key))
        .await
        .unwrap();
    let deliveries: Vec<_> = alert.deliveries.iter().map(|row| row.destination).collect();
    assert_eq!(deliveries, vec![ops]);
    running.stop().await;
}

#[tokio::test]
async fn a_shadow_version_that_loses_a_route_raises_one_warning() {
    let world = World::new().await;
    let running = world.start();
    let doomed = world.destination(DestinationKind::Webhook, "doomed").await;
    let (rule, revision) = world
        .rule_in(
            world.tenant,
            routed_to(&world, &[doomed]),
            RuleStatus::Shadow,
        )
        .await;
    running.activate(world.tenant, revision).await;

    delete_and_activate(&world, &running, doomed).await;

    let raised = dropped_routes(&world).await;
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(
        raised.first().unwrap().payload["payload"]["details"],
        json!({
            "destination_id": doomed.to_string(),
            "reason": "destination_deleted",
            "rule_id": rule.to_string(),
            "rule_version": 1,
        })
    );
    running.stop().await;
}

/// A chain fact's `occurred_at` is its block's time, in whole seconds on Polygon, while a rule
/// version's first activation is in milliseconds: a block stamped in the second the rule was
/// activated, before the activation's millisecond, is recorded and never delivered, also when a
/// sweep hands it again (A §3.3, §6.3). A block at or after the activation delivers.
#[tokio::test]
async fn a_leg_whose_block_time_is_before_the_activation_in_the_same_second_is_only_recorded() {
    let world = World::new().await;
    let running = world.start();
    world.clock.advance(Duration::from_millis(913));
    let activated = world.now();
    let (rule, revision) = world.rule(whale_rule(every_time())).await;
    running.activate(world.tenant, revision).await;
    let stored = world.store.rule(world.tenant, rule).await.unwrap().unwrap();
    assert_eq!(stored.current.activated_at, Some(activated));

    let at = |tx: u8, occurred_at: UtcMillis| {
        let mut leg = world.leg(tx, 60_000, 0);
        leg.occurred_at = occurred_at;
        leg
    };
    let whole_second = UtcMillis::from_millis(activated.as_millis() / 1_000 * 1_000);
    let before = at(1, whole_second);
    let exactly = at(2, activated);
    let next_second = at(3, whole_second.saturating_add(Duration::from_secs(1)));
    for leg in [&before, &exactly, &next_second] {
        running
            .handle
            .send(FactsItem::Fact(Box::new(leg.clone())))
            .await
            .unwrap();
    }
    world.flush(&running.handle).await;
    // A sweep finds the earlier block's log again, late.
    world.clock.advance(Duration::from_secs(10));
    let mut swept = before.clone();
    swept.id = EventId::new(world.now());
    swept.observed_at = world.now();
    swept.delayed = true;
    running
        .handle
        .send(FactsItem::Fact(Box::new(swept)))
        .await
        .unwrap();
    world.flush(&running.handle).await;

    let fired = |leg: &Envelope| world.detail(alert_id(world.tenant, rule, &leg.fact_key));
    assert!(fired(&before).await.is_none());
    for leg in [&exactly, &next_second] {
        let alert = fired(leg).await.unwrap();
        assert_eq!(transitions(&alert), vec![TransitionKind::Fired]);
    }
    let seen = world
        .store
        .lookup(std::slice::from_ref(&before.fact_key), world.now())
        .await
        .unwrap();
    assert_eq!(seen.len(), 1, "the earlier leg is recorded: {seen:?}");
    running.stop().await;
}
