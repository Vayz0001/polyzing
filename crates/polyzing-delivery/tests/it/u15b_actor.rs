//! U15b: delivery actors with a fake sender and ManualClock: retries, 429, leases, expiry,
//! destination changes and corrections waiting for their firing.

use std::collections::{HashMap, VecDeque};
use std::future::ready;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::kinds::{EventKind, SystemEvent, SystemKind};
use polyzing_core::ids::{
    AlertId, ConfigRevision, DeliveryId, DestinationId, EventId, RuleId, RuleVersion, TenantId,
};
use polyzing_core::render::format::{HumanAlert, RenderSpec};
use polyzing_core::render::text;
use polyzing_core::rules::ast::{FormatStyle, RouteFormat, RuleBody, RuleStatus};
use polyzing_core::rules::catalog::{TriggerKind, example_facts};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::seams::{
    Activation, EngineControl, EngineStopped, EngineUnavailable, FactSink, FactsItem, RuleTest,
    StopTrigger, stop_signal,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_delivery::actor::{ActorDeps, DeliveryFatal, LEASE, Wakes, run_actors};
use polyzing_delivery::kinds::KindRegistry;
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_store::alerts::{AlertOrigin, AlertStore, NewAlert, NewTransition};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::outbox::{
    ClaimToken, DeliveryContent, DeliveryError, DeliveryQueue, DeliveryRecord, DeliveryStatus,
    DigestClose, LeaseOutcome, NewDelivery, SkipReason,
};
use polyzing_store::rules::{
    AllowedMentions, DestinationPatch, DestinationStore, NewDestination, RuleStore, SealedConfig,
    StoredDestination,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Map, Value, json};
use tokio::sync::{Notify as Gate, watch};
use tokio::task::JoinHandle;

const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// How long a test waits, in real time, for the actors to do what it expects.
const PATIENCE: Duration = Duration::from_secs(10);

const RULE_NAME: &str = "Deploys";
const SOURCE: &str = "src_0190f0e4b9a87c3d8e2f1a2b3c4d0011";

/// `T0` plus `seconds`.
const fn at(seconds: i64) -> UtcMillis {
    UtcMillis::from_millis(T0.as_millis() + seconds * 1_000)
}

#[cfg(test)]
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The bytes a sender renders from a row's inputs alone: a Human row as plain text in the format
/// it was committed with, a Machine row as its spec and facts.
#[cfg(test)]
fn render(spec: &Value, transition: &AlertTransition) -> Vec<u8> {
    match serde_json::from_value::<RenderSpec>(spec.clone()) {
        Ok(RenderSpec::Human(format)) => {
            let alert = HumanAlert {
                transition,
                trigger: TriggerKind::Connector,
                rule_name: RULE_NAME,
            };
            text::alert(&alert, &format, None).unwrap().into_bytes()
        }
        _ => serde_json::to_vec(&json!({"spec": spec, "facts": transition.facts})).unwrap(),
    }
}

/// One request the fake receiver got.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Request {
    destination: DestinationId,
    delivery: DeliveryId,
    /// The actor's clock when it sent.
    at: UtcMillis,
    /// Requests sent for the row before this one.
    attempts_before: u32,
    body: Vec<u8>,
}

/// How the fake receiver answers one request.
enum Answer {
    Now(SendOutcome),
    /// Answers once the gate opens.
    Held(Arc<Gate>, SendOutcome),
    /// The sender panics, a bug, after the request went out.
    Panic,
}

/// A sender that records every request and answers from each row's script, accepting once the
/// script runs out.
struct FakeSender {
    script: Mutex<HashMap<DeliveryId, VecDeque<Answer>>>,
    log: watch::Sender<Vec<Request>>,
}

#[cfg(test)]
impl FakeSender {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(HashMap::new()),
            log: watch::Sender::new(Vec::new()),
        })
    }

    fn script(&self, delivery: DeliveryId, answers: impl IntoIterator<Item = Answer>) {
        lock(&self.script)
            .entry(delivery)
            .or_default()
            .extend(answers);
    }

    fn log(&self) -> Vec<Request> {
        self.log.borrow().clone()
    }

    /// Waits until at least `count` requests arrived and returns them all.
    async fn wait_for(&self, count: usize) -> Vec<Request> {
        let mut log = self.log.subscribe();
        let waited = tokio::time::timeout(PATIENCE, log.wait_for(|log| log.len() >= count)).await;
        let log = waited.expect("timed out waiting for requests").unwrap();
        log.clone()
    }
}

#[cfg(test)]
impl Sender for FakeSender {
    fn send<'a>(&'a self, request: SendRequest<'a>) -> BoxFuture<'a, SendOutcome> {
        Box::pin(async move {
            let body = match &request.delivery.content {
                DeliveryContent::Transition(transition) => {
                    render(&request.delivery.render_spec, transition)
                }
                DeliveryContent::Digest { members, .. } => {
                    let members: Vec<String> = members
                        .iter()
                        .map(|member| member.delivery.to_string())
                        .collect();
                    members.join(",").into_bytes()
                }
            };
            let sent = Request {
                destination: request.destination.id,
                delivery: request.delivery.id,
                at: request.now,
                attempts_before: request.delivery.attempts,
                body,
            };
            self.log.send_modify(|log| log.push(sent));
            let answer = lock(&self.script)
                .get_mut(&request.delivery.id)
                .and_then(VecDeque::pop_front);
            match answer {
                None => SendOutcome::Sent(None),
                Some(Answer::Now(outcome)) => outcome,
                Some(Answer::Held(gate, outcome)) => {
                    gate.notified().await;
                    outcome
                }
                Some(Answer::Panic) => std::iter::empty().next().expect("a sender bug"),
            }
        })
    }
}

/// The facts lane: records the system events delivery raises.
struct FakeFacts {
    raised: watch::Sender<Vec<Envelope>>,
}

impl FactSink for FakeFacts {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        let FactsItem::Fact(envelope) = item;
        self.raised.send_modify(|raised| raised.push(envelope));
        Box::pin(ready(Ok(())))
    }
}

#[cfg(test)]
impl FakeFacts {
    fn raised(&self) -> Vec<Envelope> {
        self.raised.borrow().clone()
    }

    async fn wait_for(&self, count: usize) -> Vec<Envelope> {
        let mut raised = self.raised.subscribe();
        let waited =
            tokio::time::timeout(PATIENCE, raised.wait_for(|raised| raised.len() >= count)).await;
        let raised = waited
            .expect("timed out waiting for system events")
            .unwrap();
        raised.clone()
    }
}

/// The system event in `envelope`, checked to be the tenant's own, from PolyZing itself.
#[cfg(test)]
fn system(envelope: &Envelope, tenant: TenantId) -> SystemEvent {
    assert_eq!(envelope.scope, Scope::Tenant(tenant));
    assert_eq!(envelope.source, SourceRef::System);
    assert_eq!(envelope.fact_key, FactKey::event(envelope.id));
    let event = match &envelope.kind {
        EventKind::System(event) => Some(event.clone()),
        _ => None,
    };
    event.expect("a system event")
}

/// The engine's control lane: records activations.
#[derive(Default)]
struct FakeEngine {
    activations: Mutex<Vec<(TenantId, ConfigRevision)>>,
}

impl EngineControl for FakeEngine {
    fn activate(
        &self,
        tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        lock(&self.activations).push((tenant, saved));
        Box::pin(ready(Ok(Activation::Active(saved))))
    }

    fn test_rule(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(ready(Ok(RuleTest::UnknownRule)))
    }

    fn acknowledge_flood(
        &self,
        _tenant: TenantId,
        _alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        Box::pin(ready(Ok(())))
    }
}

/// A destination as its rows are committed: id, kind and `config_generation`.
#[derive(Clone, Copy, Debug)]
struct Target {
    id: DestinationId,
    kind: DestinationKind,
    generation: u64,
}

/// A transition prepared for commit, with its alert and delivery row.
#[derive(Clone, Debug)]
struct Row {
    alert: AlertId,
    fact: FactKey,
    rule: RuleId,
    transition: AlertTransition,
    delivery: DeliveryId,
}

fn transition(
    tenant: TenantId,
    rule: RuleId,
    fact: &FactKey,
    n: u32,
    kind: TransitionKind,
    at: UtcMillis,
    facts: Map<String, Value>,
) -> AlertTransition {
    let alert = alert_id(tenant, rule, fact);
    let n = NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN);
    AlertTransition {
        alert_id: alert,
        id: transition_id(alert, n),
        n,
        kind,
        at,
        rule_id: rule,
        rule_version: RuleVersion::FIRST,
        severity: Severity::Warn,
        facts,
        corrects: None,
    }
}

/// Sent now, with a push notification.
const PUSH: RouteDecision = RouteDecision {
    outcome: RouteOutcome::Pending(Notify::Push),
    digest: None,
};

fn new_delivery(
    transition: &AlertTransition,
    to: Target,
    spec: Value,
    decision: RouteDecision,
    due: UtcMillis,
) -> NewDelivery {
    NewDelivery {
        id: delivery_id(transition.id, to.id),
        transition: transition.id,
        destination: to.id,
        destination_kind: to.kind,
        destination_generation: to.generation,
        decision,
        render_spec: spec,
        due_at: due,
    }
}

fn machine_spec() -> Value {
    json!({"class": "machine", "include_event": false})
}

fn facts(n: u32) -> Map<String, Value> {
    let mut facts = Map::new();
    facts.insert("n".to_owned(), n.into());
    facts
}

fn failed_with(status: u16) -> Answer {
    Answer::Now(SendOutcome::Retry {
        after: None,
        error: DeliveryError::Http(status),
    })
}

fn rate_limited(after: Duration) -> Answer {
    Answer::Now(SendOutcome::Retry {
        after: Some(after),
        error: DeliveryError::Http(429),
    })
}

fn is_retrying(record: &DeliveryRecord) -> bool {
    matches!(record.status, DeliveryStatus::Retrying(_))
}

/// A store on a temp dir with the default tenant, the fakes, and delivery once started.
struct Harness {
    store: SqliteStore,
    clock: ManualClock,
    tenant: TenantId,
    sender: Arc<FakeSender>,
    facts: Arc<FakeFacts>,
    engine: Arc<FakeEngine>,
    running: Option<(StopTrigger, JoinHandle<Result<(), DeliveryFatal>>)>,
    _dir: TempDir,
}

#[cfg(test)]
impl Harness {
    async fn open() -> Self {
        let dir = TempDir::new().unwrap();
        let clock = ManualClock::new(T0);
        let path = dir.path().join("polyzing.db");
        let store = SqliteStore::open(&path, Arc::new(clock.clone()))
            .await
            .unwrap();
        let tenant = store.ensure_default_tenant(T0).await.unwrap();
        Self {
            store,
            clock,
            tenant,
            sender: FakeSender::new(),
            facts: Arc::new(FakeFacts {
                raised: watch::Sender::new(Vec::new()),
            }),
            engine: Arc::new(FakeEngine::default()),
            running: None,
            _dir: dir,
        }
    }

    /// Starts delivery with the fake sender for webhooks and Discord webhooks.
    fn start(&mut self) {
        let kinds = [DestinationKind::Webhook, DestinationKind::DiscordWebhook];
        let sender: Arc<dyn Sender> = self.sender.clone();
        let senders =
            KindRegistry::from_contributions(kinds.map(|kind| (kind, Arc::clone(&sender))))
                .unwrap();
        let deps = ActorDeps {
            store: self.store.clone(),
            clock: Arc::new(self.clock.clone()),
            senders,
            facts: self.facts.clone(),
            engine: self.engine.clone(),
            wakes: Wakes {
                commits: self.store.writer().high_water(),
                queue: self.store.queue_changes().subscribe(),
            },
        };
        let (trigger, signal) = stop_signal();
        self.running = Some((trigger, tokio::spawn(run_actors(deps, signal))));
    }

    /// Stops delivery and returns how it ended.
    async fn stop(&mut self) -> Result<(), DeliveryFatal> {
        let (trigger, task) = self.running.take().unwrap();
        trigger.stop();
        tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap()
    }

    fn advance_to(&self, to: UtcMillis) {
        self.clock
            .advance(to.saturating_duration_since(self.clock.now()));
    }

    async fn destination(&self, kind: DestinationKind, name: &str) -> Target {
        let new = NewDestination {
            kind,
            class: kind.default_class(),
            name: name.parse().unwrap(),
            auto_route: false,
            config: SealedConfig {
                sealed: b"sealed".to_vec(),
                target: format!("https://{name}.example/"),
            },
            mentions: AllowedMentions::default(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        let (id, _) = self
            .store
            .create_destination(self.tenant, &new, &Limits::default(), self.clock.now())
            .await
            .unwrap();
        let stored = self.stored(id).await;
        Target {
            id,
            kind,
            generation: stored.config_generation,
        }
    }

    async fn stored(&self, id: DestinationId) -> StoredDestination {
        self.store
            .destination(self.tenant, id)
            .await
            .unwrap()
            .unwrap()
    }

    /// A new alert of `rule` whose firing goes to `to` now, rendered with `spec`, not yet
    /// committed.
    fn alert_with(
        &self,
        to: Target,
        rule: RuleId,
        facts: Map<String, Value>,
        spec: Value,
    ) -> (Row, BatchItem) {
        self.prepare(to, rule, facts, spec, PUSH)
    }

    /// A new alert whose firing is digested into `window` of `to`, not yet committed.
    fn digested(&self, to: Target, window: DigestWindow) -> (Row, BatchItem) {
        let decision = RouteDecision {
            outcome: RouteOutcome::Digested {
                digest: window.id,
                cause: DigestCause::Route,
            },
            digest: Some(window),
        };
        let rule = RuleId::new(self.clock.now());
        self.prepare(to, rule, facts(1), machine_spec(), decision)
    }

    fn prepare(
        &self,
        to: Target,
        rule: RuleId,
        facts: Map<String, Value>,
        spec: Value,
        decision: RouteDecision,
    ) -> (Row, BatchItem) {
        let now = self.clock.now();
        let fact = FactKey::event(EventId::new(now));
        let fired = transition(
            self.tenant,
            rule,
            &fact,
            1,
            TransitionKind::Fired,
            now,
            facts,
        );
        let row = new_delivery(&fired, to, spec, decision, now);
        let prepared = Row {
            alert: fired.alert_id,
            fact: fact.clone(),
            rule,
            transition: fired.clone(),
            delivery: row.id,
        };
        let item = BatchItem::Alert(NewAlert {
            tenant: self.tenant,
            content_hash: ContentHash::of_json(&json!({"fact": fact.as_str()})),
            fact_key: fact,
            fact_revision: 0,
            finality: Finality::NotApplicable,
            origin: AlertOrigin::Rule,
            fired,
            event: None,
            deliveries: vec![row],
        });
        (prepared, item)
    }

    fn alert(&self, to: Target) -> (Row, BatchItem) {
        self.alert_with(to, RuleId::new(self.clock.now()), facts(1), machine_spec())
    }

    /// Update number `n` of `row`'s alert going to `to` now, not yet committed.
    fn update(&self, row: &Row, n: u32, to: Target) -> (Row, BatchItem) {
        let now = self.clock.now();
        let next = transition(
            self.tenant,
            row.rule,
            &row.fact,
            n,
            TransitionKind::Updated,
            now,
            facts(n),
        );
        let delivery = new_delivery(&next, to, machine_spec(), PUSH, now);
        let prepared = Row {
            transition: next.clone(),
            delivery: delivery.id,
            ..row.clone()
        };
        let item = BatchItem::Transition(NewTransition {
            tenant: self.tenant,
            fact_revision: u16::try_from(n - 1).unwrap(),
            content_hash: ContentHash::of_json(&json!({"n": n})),
            finality: Finality::NotApplicable,
            transition: next,
            event: None,
            deliveries: vec![delivery],
        });
        (prepared, item)
    }

    async fn commit(&self, item: BatchItem) {
        let batch = Batch {
            items: vec![item],
            lane: BatchLane::Facts,
        };
        self.store.commit_batch(batch).await.unwrap();
    }

    /// Closes `window` of `to` with `member` in it, `next` taking later members, and returns
    /// the digest's delivery row.
    async fn close(
        &self,
        to: Target,
        window: DigestWindow,
        member: &Row,
        next: DigestWindow,
    ) -> DeliveryId {
        let decision = DigestClose {
            members: vec![member.delivery],
            next,
            excluded: Vec::new(),
            destination_kind: to.kind,
            destination_generation: to.generation,
            render_spec: machine_spec(),
            notify: Notify::Push,
        };
        let now = self.clock.now();
        let closed = self
            .store
            .close_digest(self.tenant, window.id, &decision, now);
        closed.await.unwrap().unwrap()
    }

    /// Waits until `to`'s next due row is a retry within 30 s, not a lease, and returns when.
    async fn retry_soon(&self, to: Target) -> UtcMillis {
        let soon = self.clock.now().saturating_add(Duration::from_secs(30));
        let waited = tokio::time::timeout(PATIENCE, async {
            loop {
                let due = self.store.next_due(self.tenant, to.id).await.unwrap();
                if let Some(due) = due.filter(|due| *due < soon) {
                    return due;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        waited.expect("timed out waiting for a retry")
    }

    async fn record(&self, row: &Row) -> DeliveryRecord {
        let detail = self
            .store
            .alert(self.tenant, row.alert)
            .await
            .unwrap()
            .unwrap();
        let found = detail
            .deliveries
            .into_iter()
            .find(|record| record.id == row.delivery);
        found.unwrap()
    }

    /// Waits until `row`'s delivery satisfies `done` and returns it.
    async fn settled(&self, row: &Row, done: impl Fn(&DeliveryRecord) -> bool) -> DeliveryRecord {
        let waited = tokio::time::timeout(PATIENCE, async {
            loop {
                let record = self.record(row).await;
                if done(&record) {
                    return record;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        waited.expect("timed out waiting for a delivery row")
    }
}

/// A webhook row that keeps failing is tried at once, then 5 s, 5 min, 30 min, 2 h, 5 h and 10 h
/// after each failure, each within 20%, and fails after its seventh try. Between tries it is
/// `retrying`, never leased. Seven failures in 17 h leave the destination active.
#[tokio::test]
async fn a_failing_webhook_row_retries_on_its_schedule_then_fails() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.sender
        .script(row.delivery, (0..7).map(|_| failed_with(503)));
    h.commit(item).await;
    h.start();

    let nominal = [5, 300, 1_800, 7_200, 18_000, 36_000];
    let mut last = T0;
    for (attempt, seconds) in (1_u32..).zip(nominal) {
        let sent = h.sender.wait_for(usize::try_from(attempt).unwrap()).await;
        assert_eq!(sent.last().map(|request| request.at), Some(last));
        let record = h
            .settled(&row, |record| {
                record.attempts == attempt && is_retrying(record)
            })
            .await;
        assert_eq!(
            record.status,
            DeliveryStatus::Retrying(Some(DeliveryError::Http(503)))
        );
        let next = record.next_attempt_at.unwrap();
        let wait = next.saturating_duration_since(last);
        let nominal = Duration::from_secs(seconds);
        assert!(
            nominal * 4 / 5 <= wait && wait <= nominal * 6 / 5,
            "attempt {attempt} waited {wait:?}, nominal {nominal:?}"
        );
        h.advance_to(next);
        last = next;
    }
    let sent = h.sender.wait_for(7).await;
    assert_eq!(sent.last().map(|request| request.at), Some(last));
    let record = h
        .settled(&row, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Failed(DeliveryError::Http(503)), 7)
    );
    assert_eq!(h.sender.log().len(), 7);
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert!(h.facts.raised().is_empty());
    h.stop().await.unwrap();
}

/// A Discord row gets five tries in its ten minutes, at fixed times.
#[tokio::test]
async fn a_failing_discord_row_gets_five_tries_at_fixed_times() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    h.sender
        .script(row.delivery, (0..5).map(|_| failed_with(502)));
    h.commit(item).await;
    h.start();
    for (attempt, next) in (1_u32..).zip([at(10), at(40), at(160), at(460)]) {
        h.settled(&row, |record| {
            record.attempts == attempt && is_retrying(record)
        })
        .await;
        assert_eq!(h.record(&row).await.next_attempt_at, Some(next));
        h.advance_to(next);
    }
    let record = h
        .settled(&row, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Failed(DeliveryError::Http(502)), 5)
    );
    let times: Vec<UtcMillis> = h.sender.log().iter().map(|request| request.at).collect();
    assert_eq!(times, [T0, at(10), at(40), at(160), at(460)]);
    h.stop().await.unwrap();
}

/// A 429 writes `retrying` at its `Retry-After` and releases the lease, so the idle actor holds
/// nothing; the row is sent again once, at that time, far past the lease.
#[tokio::test]
async fn a_429_releases_the_lease_and_resends_once_at_retry_after() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    let message = "1311".parse().unwrap();
    h.sender.script(
        row.delivery,
        [
            rate_limited(Duration::from_secs(300)),
            Answer::Now(SendOutcome::Sent(Some(message))),
        ],
    );
    h.commit(item).await;
    h.start();

    h.sender.wait_for(1).await;
    let record = h.settled(&row, is_retrying).await;
    assert_eq!(
        record.status,
        DeliveryStatus::Retrying(Some(DeliveryError::Http(429)))
    );
    assert_eq!(
        (record.next_attempt_at, record.attempts),
        (Some(at(300)), 1)
    );

    // Past the lease nothing is leased and nothing is sent.
    h.advance_to(at(61));
    assert!(is_retrying(&h.record(&row).await));
    assert_eq!(h.sender.log().len(), 1);

    h.advance_to(at(300));
    let sent = h.sender.wait_for(2).await;
    assert_eq!((sent[1].at, sent[1].attempts_before), (at(300), 1));
    let record = h
        .settled(&row, |record| record.status == DeliveryStatus::Sent)
        .await;
    assert_eq!(record.attempts, 2);
    assert_eq!(
        record.external_id.as_ref().map(|id| id.as_str()),
        Some("1311")
    );
    assert_eq!(h.sender.log().len(), 2);
    h.stop().await.unwrap();
}

/// A destination failure (Discord's 404) fails the row, disables the destination, re-activates
/// the tenant's rules and raises one `system.destination_disabled`; the next row is skipped
/// without a request.
#[tokio::test]
async fn a_permanent_destination_failure_disables_it_and_raises_a_system_event() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (first, a) = h.alert(discord);
    let (second, b) = h.alert(discord);
    h.sender.script(
        first.delivery,
        [Answer::Now(SendOutcome::Permanent {
            error: DeliveryError::Http(404),
            scope: FailureScope::Destination,
        })],
    );
    h.commit(a).await;
    h.commit(b).await;
    h.start();

    let record = h
        .settled(&first, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        record.status,
        DeliveryStatus::Failed(DeliveryError::Http(404))
    );
    let record = h
        .settled(&second, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Skipped(SkipReason::DestinationOff), 0)
    );
    assert_eq!(h.sender.log().len(), 1);

    let stored = h.stored(discord.id).await;
    assert_eq!(stored.status, DestinationStatus::Disabled);
    assert!(stored.status_reason.is_some());
    let raised = h.facts.wait_for(1).await;
    assert_eq!(raised.len(), 1);
    let event = system(&raised[0], h.tenant);
    assert_eq!(
        (event.kind, event.severity),
        (SystemKind::DestinationDisabled, Severity::Warn)
    );
    assert_eq!(event.details["destination_id"], discord.id.to_string());
    assert_eq!(event.details["status"], 404);
    let activations = lock(&h.engine.activations).clone();
    assert_eq!(activations.len(), 1);
    assert_eq!(activations[0].0, h.tenant);
    h.stop().await.unwrap();
}

/// A render bug fails only its own row: the destination stays active and the next row is sent.
#[tokio::test]
async fn a_row_failure_fails_only_that_row() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (first, a) = h.alert(discord);
    let (second, b) = h.alert(discord);
    h.sender.script(
        first.delivery,
        [Answer::Now(SendOutcome::Permanent {
            error: DeliveryError::Render,
            scope: FailureScope::Delivery,
        })],
    );
    h.commit(a).await;
    h.commit(b).await;
    h.start();
    let record = h
        .settled(&second, |record| record.status == DeliveryStatus::Sent)
        .await;
    assert_eq!(record.attempts, 1);
    let record = h.record(&first).await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Failed(DeliveryError::Render), 1)
    );
    assert_eq!(h.stored(discord.id).await.status, DestinationStatus::Active);
    assert!(h.facts.raised().is_empty());
    assert!(lock(&h.engine.activations).is_empty());
    h.stop().await.unwrap();
}

/// Rows that outlived `max_delivery_delay` while the process was down expire unsent with one
/// `system.deliveries_expired`; rows expiring later within the hour are counted into the next
/// one, raised an hour after the first.
#[tokio::test]
async fn rows_expired_by_an_outage_raise_one_system_event_per_hour() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let mut outage = Vec::new();
    for _ in 0..3 {
        let (row, item) = h.alert(discord);
        h.commit(item).await;
        outage.push(row);
    }
    h.advance_to(at(11 * 60));
    h.start();

    let raised = h.facts.wait_for(1).await;
    for row in &outage {
        let record = h
            .settled(row, |record| record.status == DeliveryStatus::Expired)
            .await;
        assert_eq!(record.attempts, 0);
    }
    assert!(h.sender.log().is_empty());
    let event = system(&raised[0], h.tenant);
    assert_eq!(
        (event.kind, event.severity),
        (SystemKind::DeliveriesExpired, Severity::Warn)
    );
    assert_eq!(event.details["destination_id"], discord.id.to_string());
    assert_eq!(event.details["expired"], 3);
    assert_eq!(raised[0].occurred_at, at(11 * 60));

    // Two more are rate limited past their ten minutes.
    let mut limited = Vec::new();
    for _ in 0..2 {
        let (row, item) = h.alert(discord);
        h.sender
            .script(row.delivery, [rate_limited(Duration::from_secs(15 * 60))]);
        h.commit(item).await;
        limited.push(row);
    }
    for row in &limited {
        h.settled(row, is_retrying).await;
    }
    h.advance_to(at(26 * 60));
    for row in &limited {
        h.settled(row, |record| record.status == DeliveryStatus::Expired)
            .await;
    }
    assert_eq!(h.facts.raised().len(), 1);

    h.advance_to(at(11 * 60 + 3_600));
    let raised = h.facts.wait_for(2).await;
    assert_eq!(raised.len(), 2);
    let event = system(&raised[1], h.tenant);
    assert_eq!(event.kind, SystemKind::DeliveriesExpired);
    assert_eq!(event.details["expired"], 2);
    assert_eq!(raised[1].occurred_at, at(11 * 60 + 3_600));
    h.stop().await.unwrap();
}

/// A destination whose receiver holds a request does not hold up another destination's rows.
#[tokio::test]
async fn one_slow_destination_does_not_delay_another() {
    let mut h = Harness::open().await;
    let slow = h.destination(DestinationKind::DiscordWebhook, "slow").await;
    let quick = h.destination(DestinationKind::Webhook, "quick").await;
    let gate = Arc::new(Gate::new());
    let (held, a) = h.alert(slow);
    h.sender.script(
        held.delivery,
        [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
    );
    h.commit(a).await;
    h.start();
    h.sender.wait_for(1).await;

    let (next, b) = h.alert(quick);
    h.commit(b).await;
    h.settled(&next, |record| record.status == DeliveryStatus::Sent)
        .await;
    assert_eq!(h.record(&held).await.status, DeliveryStatus::Leased);
    let destinations: Vec<DestinationId> = h
        .sender
        .log()
        .iter()
        .map(|request| request.destination)
        .collect();
    assert_eq!(destinations, [slow.id, quick.id]);

    gate.notify_one();
    h.settled(&held, |record| record.status == DeliveryStatus::Sent)
        .await;
    h.stop().await.unwrap();
}

/// A correction is not sent while its firing waits to be retried, though it is due and the
/// webhook has room; it follows once the firing is sent.
#[tokio::test]
async fn a_correction_waits_for_its_firing() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (firing, a) = h.alert(hook);
    let (correction, b) = h.update(&firing, 2, hook);
    h.sender.script(firing.delivery, [failed_with(503)]);
    h.commit(a).await;
    h.commit(b).await;
    h.start();

    let record = h.settled(&firing, is_retrying).await;
    assert_eq!(h.record(&correction).await.status, DeliveryStatus::Pending);
    assert_eq!(h.sender.log().len(), 1);

    h.advance_to(record.next_attempt_at.unwrap());
    h.settled(&correction, |record| record.status == DeliveryStatus::Sent)
        .await;
    let order: Vec<DeliveryId> = h
        .sender
        .log()
        .iter()
        .map(|request| request.delivery)
        .collect();
    assert_eq!(
        order,
        [firing.delivery, firing.delivery, correction.delivery]
    );
    h.stop().await.unwrap();
}

/// Digest rows of one destination go out strictly in order: a digest closed while an earlier
/// one waits for its retry follows it, though the webhook has room. A close wakes the actor
/// without a new commit.
#[tokio::test]
async fn digests_to_one_destination_go_out_in_order() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let windows = [60, 120, 180].map(|seconds| DigestWindow::closing(hook.id, at(seconds)));
    let (early, a) = h.digested(hook, windows[0]);
    h.commit(a).await;
    let (late, b) = h.digested(hook, windows[1]);
    h.commit(b).await;
    let first = h.close(hook, windows[0], &early, windows[1]).await;
    h.sender.script(first, [failed_with(503)]);
    h.start();

    h.sender.wait_for(1).await;
    let retry = h.retry_soon(hook).await;
    let second = h.close(hook, windows[1], &late, windows[2]).await;
    h.advance_to(retry);
    let sent = h.sender.wait_for(3).await;
    let order: Vec<DeliveryId> = sent.iter().map(|request| request.delivery).collect();
    assert_eq!(order, [first, first, second]);
    assert_eq!(sent[0].body, early.delivery.to_string().into_bytes());
    assert_eq!(sent[2].body, late.delivery.to_string().into_bytes());
    h.stop().await.unwrap();
}

/// A row leased by an actor that crashed is claimed again once the lease ends, and the crashed
/// holder can no longer finish it.
#[tokio::test]
async fn a_lease_left_by_a_crashed_actor_is_reclaimed_after_it_expires() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    h.commit(item).await;
    let crashed = ClaimToken::new(T0);
    let claimed = h
        .store
        .claim(h.tenant, discord.id, &crashed, T0, LEASE, NonZeroU32::MIN)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    h.start();

    h.advance_to(at(59));
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Leased);
    assert!(h.sender.log().is_empty());

    h.advance_to(at(60));
    let sent = h.sender.wait_for(1).await;
    assert_eq!((sent[0].at, sent[0].attempts_before), (at(60), 0));
    h.settled(&row, |record| record.status == DeliveryStatus::Sent)
        .await;
    let late = h
        .store
        .complete(h.tenant, row.delivery, &crashed, None, at(61))
        .await
        .unwrap();
    assert_eq!(late, LeaseOutcome::Lost);
    h.stop().await.unwrap();
}

/// A sender that panics after its request went out loses nothing: the actor keeps running and
/// the row, still leased, is claimed again once its lease ends.
#[tokio::test]
async fn a_row_whose_sender_panicked_is_claimed_again_after_its_lease() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    h.sender.script(row.delivery, [Answer::Panic]);
    h.commit(item).await;
    h.start();
    h.sender.wait_for(1).await;
    let record = h.record(&row).await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Leased, 1)
    );

    h.advance_to(T0.saturating_add(LEASE));
    let sent = h.sender.wait_for(2).await;
    assert_eq!((sent[1].at, sent[1].attempts_before), (at(60), 1));
    let record = h
        .settled(&row, |record| record.status == DeliveryStatus::Sent)
        .await;
    assert_eq!(record.attempts, 2);
    h.stop().await.unwrap();
}

/// A new URL skips the rows queued for the old one as `destination_changed` without a request;
/// rows committed for the new URL are sent, and a replay sends the skipped ones to it.
#[tokio::test]
async fn a_destination_url_edit_skips_its_queued_rows() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (stale, item) = h.alert(hook);
    h.commit(item).await;
    let patch = DestinationPatch {
        config: Some(SealedConfig {
            sealed: b"sealed".to_vec(),
            target: "https://moved.example/".to_owned(),
        }),
        ..DestinationPatch::default()
    };
    h.store
        .update_destination(h.tenant, hook.id, &patch, T0)
        .await
        .unwrap();
    let moved = Target {
        generation: h.stored(hook.id).await.config_generation,
        ..hook
    };
    assert_ne!(moved.generation, hook.generation);
    h.start();

    let record = h
        .settled(&stale, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        (record.status, record.attempts),
        (
            DeliveryStatus::Skipped(SkipReason::DestinationChanged {
                current: moved.generation
            }),
            0
        )
    );
    let (fresh, item) = h.alert(moved);
    h.commit(item).await;
    h.settled(&fresh, |record| record.status == DeliveryStatus::Sent)
        .await;
    assert_eq!(h.sender.log().len(), 1);

    let requeued = h
        .store
        .requeue_skipped(h.tenant, hook.id, h.clock.now())
        .await
        .unwrap();
    assert_eq!(requeued, 1);
    h.settled(&stale, |record| record.status == DeliveryStatus::Sent)
        .await;
    let order: Vec<DeliveryId> = h
        .sender
        .log()
        .iter()
        .map(|request| request.delivery)
        .collect();
    assert_eq!(order, [fresh.delivery, stale.delivery]);
    h.stop().await.unwrap();
}

/// Editing a rule's route format after its row failed changes nothing the retry sends: the row
/// renders from the format resolved at commit.
#[tokio::test]
async fn a_rule_format_edit_does_not_change_the_bytes_of_a_queued_retry() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let rule_body = |style: &str| -> RuleBody {
        serde_json::from_value(json!({
            "schema": "polyzing.rule/v1",
            "name": RULE_NAME,
            "trigger": {"kind": "connector", "sources": {"ids": [SOURCE]}},
            "routes": [{"destination": discord.id.to_string(), "format": {"style": style}}],
        }))
        .unwrap()
    };
    let saved = h
        .store
        .create_rule(
            h.tenant,
            &rule_body("compact"),
            RuleStatus::Active,
            &Limits::default(),
            T0,
        )
        .await
        .unwrap();
    let format = |style| RouteFormat {
        style: Some(style),
        fields: None,
        include_event: None,
    };
    let spec = |style| {
        let resolved = RenderSpec::resolve(
            TriggerKind::Connector,
            DestinationClass::Human,
            Some(&format(style)),
            None,
        );
        serde_json::to_value(resolved).unwrap()
    };
    let facts = example_facts(TriggerKind::Connector).unwrap();
    let (row, item) = h.alert_with(discord, saved.rule, facts, spec(FormatStyle::Compact));
    h.sender.script(row.delivery, [failed_with(500)]);
    h.commit(item).await;
    h.start();

    let record = h.settled(&row, is_retrying).await;
    h.store
        .save_rule(
            h.tenant,
            saved.rule,
            &rule_body("detailed"),
            &Limits::default(),
            T0,
        )
        .await
        .unwrap();
    h.advance_to(record.next_attempt_at.unwrap());
    let sent = h.sender.wait_for(2).await;
    assert_eq!(sent[1].body, sent[0].body);
    // The edited format renders other bytes, so the retry kept the committed one.
    let edited = render(&spec(FormatStyle::Detailed), &row.transition);
    assert_ne!(edited, sent[0].body);
    h.settled(&row, |record| record.status == DeliveryStatus::Sent)
        .await;
    h.stop().await.unwrap();
}

/// A webhook failing for 24 h with at least 20 consecutive failures is disabled with one
/// `system.destination_disabled`; expiries in between are not failures and end no streak.
#[tokio::test]
async fn a_webhook_failing_for_a_day_is_disabled() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let mut failing = Vec::new();
    for _ in 0..20 {
        let (row, item) = h.alert(hook);
        h.sender.script(row.delivery, [failed_with(503)]);
        h.commit(item).await;
        failing.push(row);
    }
    h.start();
    h.sender.wait_for(20).await;
    for row in &failing {
        h.settled(row, is_retrying).await;
    }
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert!(h.facts.raised().is_empty());

    h.advance_to(at(24 * 3_600 + 1));
    let raised = h.facts.wait_for(1).await;
    assert_eq!(system(&raised[0], h.tenant).details["expired"], 20);
    for row in &failing {
        h.settled(row, |record| record.status == DeliveryStatus::Expired)
            .await;
    }
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);

    let (last, item) = h.alert(hook);
    h.sender.script(last.delivery, [failed_with(503)]);
    h.commit(item).await;
    let raised = h.facts.wait_for(2).await;
    let event = system(&raised[1], h.tenant);
    assert_eq!(event.kind, SystemKind::DestinationDisabled);
    assert_eq!(event.details["destination_id"], hook.id.to_string());
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
    let record = h.settled(&last, is_retrying).await;
    h.advance_to(record.next_attempt_at.unwrap());
    let record = h
        .settled(&last, |record| {
            matches!(record.status, DeliveryStatus::Skipped(_))
        })
        .await;
    assert_eq!(
        record.status,
        DeliveryStatus::Skipped(SkipReason::DestinationOff)
    );
    assert_eq!(h.sender.log().len(), 21);
    h.stop().await.unwrap();
}

/// Stopping lets the request in flight finish and claims nothing more.
#[tokio::test]
async fn stopping_finishes_the_request_in_flight_and_claims_nothing_more() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let gate = Arc::new(Gate::new());
    let (held, a) = h.alert(discord);
    h.sender.script(
        held.delivery,
        [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
    );
    h.commit(a).await;
    h.start();
    h.sender.wait_for(1).await;
    let (queued, b) = h.alert(discord);
    h.commit(b).await;

    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    gate.notify_one();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    assert_eq!(h.record(&held).await.status, DeliveryStatus::Sent);
    assert_eq!(h.record(&queued).await.status, DeliveryStatus::Pending);
    assert_eq!(h.sender.log().len(), 1);
}
