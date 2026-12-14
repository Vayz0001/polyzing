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
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{
    AlertId, ConfigRevision, DeliveryId, DestinationId, DigestId, EventId, RuleId, RuleVersion,
    TenantId,
};
use polyzing_core::render::format::{HumanAlert, RenderSpec};
use polyzing_core::render::text;
use polyzing_core::rules::ast::{FormatStyle, RouteFormat, RuleBody, RuleStatus};
use polyzing_core::rules::catalog::{TriggerKind, example_facts};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::seams::{
    Activation, EngineControl, EngineUnavailable, RuleTest, StopTrigger, stop_signal,
};
use polyzing_core::severity::Severity;
use polyzing_delivery::actor::{ActorDeps, DeliveryFatal, LEASE, Wakes, run_actors};
use polyzing_delivery::kinds::KindRegistry;
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_store::alerts::{AlertOrigin, AlertStore, NewAlert, NewTransition};
use polyzing_store::auth::AuditActor;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::error::StoreResult;
use polyzing_store::outbox::{
    AttemptCommit, ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue,
    DeliveryRecord, DeliveryStatus, DigestClose, DigestMember, DisableCause, DueDigest, ExternalId,
    FailDisposition, LeaseOutcome, NewDelivery, NoticeKind, SkipReason, SystemNotice,
};
use polyzing_store::rules::{
    ActiveDestination, AllowedMentions, DestinationPatch, DestinationStatusChange,
    DestinationStore, NewDestination, RuleStore, SealedConfig, StoredDestination,
};
use polyzing_store::tenancy::{Tenant, TenantSlug, TenantStore};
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

/// The expiry reports among `notices`: when each is due and the rows it counts.
#[cfg(test)]
fn reports(notices: &[SystemNotice]) -> Vec<(UtcMillis, u64)> {
    notices
        .iter()
        .filter_map(|notice| match notice.kind {
            NoticeKind::DeliveriesExpired { expired, .. } => Some((notice.at, expired.get())),
            NoticeKind::DestinationDisabled(_) => None,
        })
        .collect()
}

/// The disables among `notices`: the destination and why.
#[cfg(test)]
fn disabled(notices: &[SystemNotice]) -> Vec<(DestinationId, DisableCause)> {
    notices
        .iter()
        .filter_map(|notice| match notice.kind {
            NoticeKind::DestinationDisabled(cause) => Some((notice.destination, cause)),
            NoticeKind::DeliveriesExpired { .. } => None,
        })
        .collect()
}

/// A disable after `failures` failed attempts in a row, the last answered `status`.
#[cfg(test)]
fn after_failures(status: u16, failures: u32) -> DisableCause {
    DisableCause {
        error: DeliveryError::Http(status),
        failures: NonZeroU32::new(failures),
    }
}

/// The engine's control lane: records activations.
#[derive(Default)]
pub(super) struct FakeEngine {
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

/// Where a test can hold one of the actors' store calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Point {
    Destination,
    NextDue,
    MarkSent,
    Fail,
    /// After `complete` has written: the outcome is recorded, its answer not yet back.
    Completed,
    /// After `retry_at` has written.
    RetriedAt,
}

/// A held store call: the test learns when it arrived and lets it through.
struct Hold {
    arrived: watch::Sender<bool>,
    release: Gate,
}

#[cfg(test)]
impl Hold {
    async fn arrived(&self) {
        let mut arrived = self.arrived.subscribe();
        let waited = tokio::time::timeout(PATIENCE, arrived.wait_for(|arrived| *arrived)).await;
        waited.expect("timed out waiting for a held call").unwrap();
    }

    fn release(&self) {
        self.release.notify_one();
    }
}

/// Calls made to one point, and the call number held there, if any.
#[derive(Default)]
struct Calls {
    made: u32,
    held: Option<(u32, Arc<Hold>)>,
}

/// The actors' store, whose calls at a [`Point`] the test can hold, as a writer or read pool
/// that answers late would.
#[derive(Clone)]
struct Gated {
    inner: SqliteStore,
    points: Arc<Mutex<HashMap<Point, Calls>>>,
}

#[cfg(test)]
impl Gated {
    /// Holds call number `call` (from 1) to `point` until the test releases it.
    fn hold(&self, point: Point, call: u32) -> Arc<Hold> {
        let hold = Arc::new(Hold {
            arrived: watch::Sender::new(false),
            release: Gate::new(),
        });
        lock(&self.points).entry(point).or_default().held = Some((call, Arc::clone(&hold)));
        hold
    }

    /// The calls made to `point` so far.
    fn calls(&self, point: Point) -> u32 {
        lock(&self.points).get(&point).map_or(0, |calls| calls.made)
    }

    async fn pass(&self, point: Point) {
        let held = {
            let mut points = lock(&self.points);
            let calls = points.entry(point).or_default();
            calls.made += 1;
            match &calls.held {
                Some((call, hold)) if *call == calls.made => Some(Arc::clone(hold)),
                _ => None,
            }
        };
        if let Some(hold) = held {
            hold.arrived.send_replace(true);
            hold.release.notified().await;
        }
    }
}

#[cfg(test)]
impl DeliveryQueue for Gated {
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
        self.pass(Point::MarkSent).await;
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
        let written = self
            .inner
            .complete(tenant, delivery, token, external, now)
            .await;
        self.pass(Point::Completed).await;
        written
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
        let written = self
            .inner
            .retry_at(tenant, delivery, token, at, error, now)
            .await;
        self.pass(Point::RetriedAt).await;
        written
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
        self.pass(Point::Fail).await;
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
        self.pass(Point::NextDue).await;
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

#[cfg(test)]
impl DestinationStore for Gated {
    async fn create_destination(
        &self,
        tenant: TenantId,
        destination: &NewDestination,
        limits: &Limits,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(DestinationId, ConfigRevision)> {
        self.inner
            .create_destination(tenant, destination, limits, actor, now)
            .await
    }

    async fn update_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(ConfigRevision, StoredDestination)> {
        self.inner
            .update_destination(tenant, id, patch, actor, now)
            .await
    }

    async fn rotate_destination_secret(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(ConfigRevision, StoredDestination)> {
        self.inner
            .rotate_destination_secret(tenant, id, patch, actor, now)
            .await
    }

    async fn set_destination_status(
        &self,
        tenant: TenantId,
        id: DestinationId,
        change: &DestinationStatusChange,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        self.inner
            .set_destination_status(tenant, id, change, actor, now)
            .await
    }

    async fn delete_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        self.inner.delete_destination(tenant, id, actor, now).await
    }

    async fn destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
    ) -> StoreResult<Option<StoredDestination>> {
        self.pass(Point::Destination).await;
        self.inner.destination(tenant, id).await
    }

    async fn destinations(&self, tenant: TenantId) -> StoreResult<Vec<StoredDestination>> {
        self.inner.destinations(tenant).await
    }

    async fn active_destinations(&self) -> StoreResult<Vec<ActiveDestination>> {
        self.inner.active_destinations().await
    }
}

#[cfg(test)]
impl TenantStore for Gated {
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

/// A store on a temp dir with the default tenant, the fakes, and delivery once started.
struct Harness {
    store: SqliteStore,
    clock: ManualClock,
    tenant: TenantId,
    sender: Arc<FakeSender>,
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
            engine: Arc::new(FakeEngine::default()),
            running: None,
            _dir: dir,
        }
    }

    /// Starts delivery with the fake sender for webhooks and Discord webhooks.
    fn start(&mut self) {
        self.start_with(self.store.clone());
    }

    /// The store with calls a test can hold, for [`Harness::start_with`].
    fn gated(&self) -> Gated {
        Gated {
            inner: self.store.clone(),
            points: Arc::default(),
        }
    }

    /// Starts delivery on `store`.
    fn start_with<S>(&mut self, store: S)
    where
        S: DeliveryQueue + DestinationStore + TenantStore + Clone + Send + Sync + 'static,
    {
        let kinds = [DestinationKind::Webhook, DestinationKind::DiscordWebhook];
        let sender: Arc<dyn Sender> = self.sender.clone();
        let senders =
            KindRegistry::from_contributions(kinds.map(|kind| (kind, Arc::clone(&sender))))
                .unwrap();
        let deps = ActorDeps {
            store,
            clock: Arc::new(self.clock.clone()),
            senders,
            engine: self.engine.clone(),
            wakes: Wakes {
                commits: self.store.writer().high_water(),
                queue: self.store.queue_changes().subscribe(),
            },
        };
        let (trigger, signal) = stop_signal();
        self.running = Some((trigger, tokio::spawn(run_actors(deps, signal))));
    }

    /// Stops delivery and returns how it ended. Delivery never raises a system event itself: the
    /// store commits its notices, which the engine raises (U08d).
    async fn stop(&mut self) -> Result<(), DeliveryFatal> {
        let (trigger, task) = self.running.take().unwrap();
        trigger.stop();
        tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap()
    }

    /// The tenant's system notices not raised yet, in due order: what delivery committed for the
    /// engine to raise (U08d).
    async fn notices(&self) -> Vec<SystemNotice> {
        let notices = self.store.unraised_system_notices(self.tenant);
        notices.await.unwrap()
    }

    /// Waits until the tenant's notices satisfy `done`, and returns them.
    async fn notices_until(&self, done: impl Fn(&[SystemNotice]) -> bool) -> Vec<SystemNotice> {
        let waited = tokio::time::timeout(PATIENCE, async {
            loop {
                let notices = self.notices().await;
                if done(&notices) {
                    return notices;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        waited.expect("timed out waiting for system notices")
    }

    /// Has the store hand the engine the reports due by `at`, as the engine does once they are
    /// due, which closes them to later expiries, and checks they are `expected`.
    async fn engine_reads(&self, at: UtcMillis, expected: &[(UtcMillis, u64)]) {
        let read = self
            .store
            .due_system_notices(self.tenant, at, NonZeroU32::new(100).unwrap())
            .await
            .unwrap();
        assert_eq!(reports(&read), expected);
    }

    /// Waits until the expiry reports count `rows` in all, and returns them.
    async fn expired(&self, rows: u64) -> Vec<(UtcMillis, u64)> {
        let counted = |notices: &[SystemNotice]| {
            reports(notices).iter().map(|(_, rows)| rows).sum::<u64>() >= rows
        };
        reports(&self.notices_until(counted).await)
    }

    /// Waits until `count` disables were enqueued, and returns them.
    async fn disables(&self, count: usize) -> Vec<(DestinationId, DisableCause)> {
        let enqueued = |notices: &[SystemNotice]| disabled(notices).len() >= count;
        disabled(&self.notices_until(enqueued).await)
    }

    fn advance_to(&self, to: UtcMillis) {
        self.clock
            .advance(to.saturating_duration_since(self.clock.now()));
    }

    async fn destination(&self, kind: DestinationKind, name: &str) -> Target {
        let new = NewDestination {
            id: DestinationId::new(self.clock.now()),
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
            .create_destination(
                self.tenant,
                &new,
                &Limits::default(),
                AuditActor::System,
                self.clock.now(),
            )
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

    /// Points `to` at a new URL, which bumps its `config_generation`, and returns it so.
    async fn move_to(&self, to: Target, url: &str) -> Target {
        let patch = DestinationPatch {
            config: Some(SealedConfig {
                sealed: b"sealed".to_vec(),
                target: url.to_owned(),
            }),
            ..DestinationPatch::default()
        };
        self.store
            .update_destination(
                self.tenant,
                to.id,
                &patch,
                AuditActor::System,
                self.clock.now(),
            )
            .await
            .unwrap();
        let moved = Target {
            generation: self.stored(to.id).await.config_generation,
            ..to
        };
        assert_ne!(moved.generation, to.generation);
        moved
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
    assert!(h.notices().await.is_empty());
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
/// the tenant's rules, and the store enqueued one `system.destination_disabled` for the engine;
/// the next row is skipped without a request.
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
    let refused = DisableCause {
        error: DeliveryError::Http(404),
        failures: None,
    };
    assert_eq!(h.disables(1).await, vec![(discord.id, refused)]);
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
    assert!(h.notices().await.is_empty());
    assert!(lock(&h.engine.activations).is_empty());
    h.stop().await.unwrap();
}

/// Rows that outlived `max_delivery_delay` while the process was down expire unsent into one
/// `system.deliveries_expired` report, due a minute after they expired; once the engine has read
/// it, rows expiring later within the hour are counted into the next one, due an hour after the
/// first.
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

    for row in &outage {
        let record = h
            .settled(row, |record| record.status == DeliveryStatus::Expired)
            .await;
        assert_eq!(record.attempts, 0);
    }
    assert!(h.sender.log().is_empty());
    assert_eq!(h.expired(3).await, vec![(at(12 * 60), 3)]);
    let notices = h.notices().await;
    assert_eq!(
        (notices[0].destination, notices[0].destination_kind),
        (discord.id, DestinationKind::DiscordWebhook)
    );
    // The report keeps the delay the actor applied: Discord's ten minutes.
    let ten_minutes = Duration::from_secs(10 * 60);
    assert!(
        matches!(notices[0].kind, NoticeKind::DeliveriesExpired { max_delivery_delay, .. }
            if max_delivery_delay == ten_minutes),
        "{notices:?}"
    );
    h.engine_reads(at(12 * 60), &[(at(12 * 60), 3)]).await;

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
        let record = h.settled(row, is_retrying).await;
        // 15 min lands past the row's ten minutes: it is due at its expiry instead.
        assert_eq!(record.next_attempt_at, Some(at(11 * 60 + 600)));
    }
    h.advance_to(at(11 * 60 + 600));
    for row in &limited {
        h.settled(row, |record| record.status == DeliveryStatus::Expired)
            .await;
    }
    assert_eq!(
        h.expired(5).await,
        vec![(at(12 * 60), 3), (at(12 * 60 + 3_600), 2)]
    );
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

/// A row whose request the writer lets start only 2 s before the claim's lease ends is never
/// sent beside itself: the actor gives it back or renews it before the request, and bounds the
/// request by the lease, so a claim after the old lease's end does not take the row again.
#[tokio::test]
async fn a_late_writer_answer_never_lets_a_row_be_sent_twice() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let gate = Arc::new(Gate::new());
    let (row, item) = h.alert(hook);
    h.sender.script(
        row.delivery,
        [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
    );
    h.commit(item).await;
    let store = h.gated();
    let late = store.hold(Point::MarkSent, 1);
    h.start_with(store);

    late.arrived().await;
    h.advance_to(at(58));
    late.release();
    h.sender.wait_for(1).await;

    // Past the claim's lease, a new row wakes the actor while the first request is in flight.
    h.advance_to(at(61));
    let (next, item) = h.alert(hook);
    h.commit(item).await;
    h.settled(&next, |record| record.status == DeliveryStatus::Sent)
        .await;
    let first = |log: &[Request]| {
        log.iter()
            .filter(|request| request.delivery == row.delivery)
            .count()
    };
    assert_eq!(first(&h.sender.log()), 1);
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Leased);

    gate.notify_one();
    h.settled(&row, |record| record.status == DeliveryStatus::Sent)
        .await;
    assert_eq!(first(&h.sender.log()), 1);
    h.stop().await.unwrap();
}

/// 429s use none of a row's tries and follow their `Retry-After`; the row still gets all five
/// tries for 5xx errors after them.
#[tokio::test]
async fn rate_limits_use_none_of_a_rows_tries() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    let limited = (0..3).map(|_| rate_limited(Duration::from_secs(30)));
    let failed = (0..4).map(|_| failed_with(503));
    h.sender.script(row.delivery, limited.chain(failed));
    h.commit(item).await;
    h.start();

    let times = [0, 30, 60, 90, 100, 130, 250, 550].map(at);
    for (attempt, next) in (1_u32..).zip(times.iter().skip(1)) {
        let record = h
            .settled(&row, |record| {
                record.attempts == attempt && is_retrying(record)
            })
            .await;
        assert_eq!(
            record.next_attempt_at,
            Some(*next),
            "after attempt {attempt}"
        );
        h.advance_to(*next);
    }
    let record = h
        .settled(&row, |record| !record.status.is_unfinished())
        .await;
    assert_eq!((record.status, record.attempts), (DeliveryStatus::Sent, 8));
    let sent: Vec<UtcMillis> = h.sender.log().iter().map(|request| request.at).collect();
    assert_eq!(sent, times);
    h.stop().await.unwrap();
}

/// A `Retry-After` past the row's ten minutes schedules the retry at its expiry instant, where
/// the row expires and is reported, so the correction queued behind it goes out then.
#[tokio::test]
async fn a_retry_past_expiry_expires_the_row_at_its_expiry() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (firing, item) = h.alert(discord);
    h.sender.script(
        firing.delivery,
        [rate_limited(Duration::from_secs(15 * 60))],
    );
    h.commit(item).await;
    h.start();

    let record = h.settled(&firing, is_retrying).await;
    assert_eq!(record.next_attempt_at, Some(at(600)));
    h.advance_to(at(300));
    let (correction, item) = h.update(&firing, 2, discord);
    h.commit(item).await;

    h.advance_to(at(600));
    h.settled(&correction, |record| record.status == DeliveryStatus::Sent)
        .await;
    let record = h.record(&firing).await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Expired, 1)
    );
    assert_eq!(h.expired(1).await, vec![(at(660), 1)]);
    h.stop().await.unwrap();
}

/// A stop requested while a backlog is being worked claims nothing more: the actor finishes what
/// it had started, and the rest stays queued.
#[tokio::test]
async fn a_stop_during_a_backlog_claims_nothing_more() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let mut backlog = Vec::new();
    for _ in 0..5 {
        let (row, item) = h.alert(discord);
        h.commit(item).await;
        backlog.push(row);
    }
    let store = h.gated();
    // The actor looks for its second row once the first is sent.
    let looking = store.hold(Point::NextDue, 2);
    h.start_with(store);

    looking.arrived().await;
    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    looking.release();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    assert_eq!(h.sender.log().len(), 1);
    assert_eq!(h.record(&backlog[0]).await.status, DeliveryStatus::Sent);
    for row in &backlog[1..] {
        let record = h.record(row).await;
        assert_eq!(
            (record.status, record.attempts),
            (DeliveryStatus::Pending, 0)
        );
    }
}

/// The actor checks the destination again right before each request: a URL edited after the
/// claim skips the row as `destination_changed`, without a request.
#[tokio::test]
async fn a_destination_edited_after_the_claim_skips_the_row() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let store = h.gated();
    // The first read checks the claimed batch; the second is the request's own.
    let checking = store.hold(Point::Destination, 2);
    h.start_with(store);

    checking.arrived().await;
    let moved = h.move_to(hook, "https://moved.example/").await;
    checking.release();
    let record = h
        .settled(&row, |record| !record.status.is_unfinished())
        .await;
    let changed = SkipReason::DestinationChanged {
        current: moved.generation,
    };
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Skipped(changed), 0)
    );
    assert!(h.sender.log().is_empty());
    h.stop().await.unwrap();
}

/// A final write that finds its lease taken changes nothing and is not acted on: a refusal whose
/// `fail` lost the lease to another holder disables nothing.
#[tokio::test]
async fn a_final_write_that_lost_its_lease_is_not_acted_on() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    let refused = SendOutcome::Permanent {
        error: DeliveryError::Http(404),
        scope: FailureScope::Destination,
    };
    h.sender.script(row.delivery, [Answer::Now(refused)]);
    h.commit(item).await;
    let store = h.gated();
    let failing = store.hold(Point::Fail, 1);
    h.start_with(store);

    failing.arrived().await;
    // Meanwhile the lease ends and another holder claims the row.
    h.advance_to(at(61));
    let other = ClaimToken::new(at(61));
    let taken = h
        .store
        .claim(h.tenant, discord.id, &other, at(61), LEASE, NonZeroU32::MIN)
        .await
        .unwrap();
    assert_eq!(taken.len(), 1);
    failing.release();

    // The next row goes out once the actor has settled the first.
    let (next, item) = h.alert(discord);
    h.commit(item).await;
    let record = h
        .settled(&next, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(record.status, DeliveryStatus::Sent);
    assert_eq!(h.stored(discord.id).await.status, DestinationStatus::Active);
    assert!(h.notices().await.is_empty());
    assert!(lock(&h.engine.activations).is_empty());
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Leased);
    h.stop().await.unwrap();
}

/// A refusal of the old URL does not disable a destination its owner pointed elsewhere while the
/// request was out.
#[tokio::test]
async fn a_refusal_of_an_old_url_does_not_disable_the_new_one() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let gate = Arc::new(Gate::new());
    let (row, item) = h.alert(discord);
    let refused = SendOutcome::Permanent {
        error: DeliveryError::Http(404),
        scope: FailureScope::Destination,
    };
    h.sender
        .script(row.delivery, [Answer::Held(Arc::clone(&gate), refused)]);
    h.commit(item).await;
    h.start();

    h.sender.wait_for(1).await;
    let moved = h.move_to(discord, "https://moved.example/").await;
    gate.notify_one();
    let record = h
        .settled(&row, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        record.status,
        DeliveryStatus::Failed(DeliveryError::Http(404))
    );

    let (next, item) = h.alert(moved);
    h.commit(item).await;
    let record = h
        .settled(&next, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(record.status, DeliveryStatus::Sent);
    assert_eq!(h.stored(discord.id).await.status, DestinationStatus::Active);
    h.stop().await.unwrap();
}

/// Rows queued for a destination that was disabled while delivery was down are finished as
/// `skipped(destination_off)` without a request once delivery starts, not left queued.
#[tokio::test]
async fn rows_of_a_destination_disabled_while_down_are_not_stranded() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    h.commit(item).await;
    let off = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: None,
    };
    h.store
        .set_destination_status(h.tenant, discord.id, &off, AuditActor::System, T0)
        .await
        .unwrap();
    h.start();

    let record = h
        .settled(&row, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Skipped(SkipReason::DestinationOff), 0)
    );
    assert!(h.sender.log().is_empty());
    h.stop().await.unwrap();
}

/// Stopping within the hour of an expiry report does not report the expiries since then early:
/// they wait, durably, in the next report, due an hour after the first, so a restart cannot report
/// twice in one hour or lose them.
#[tokio::test]
async fn stopping_within_the_hour_reports_no_expiries_early() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (old, item) = h.alert(discord);
    h.commit(item).await;
    h.advance_to(at(11 * 60));
    h.start();
    h.settled(&old, |record| record.status == DeliveryStatus::Expired)
        .await;
    h.engine_reads(at(12 * 60), &[(at(12 * 60), 1)]).await;

    let (limited, item) = h.alert(discord);
    h.sender.script(
        limited.delivery,
        [rate_limited(Duration::from_secs(15 * 60))],
    );
    h.commit(item).await;
    let record = h.settled(&limited, is_retrying).await;
    h.advance_to(record.next_attempt_at.unwrap());
    h.settled(&limited, |record| record.status == DeliveryStatus::Expired)
        .await;
    h.stop().await.unwrap();
    assert_eq!(
        h.expired(2).await,
        vec![(at(12 * 60), 1), (at(12 * 60 + 3_600), 1)]
    );
}

/// A stop requested while a started request is still checking its destination keeps the request
/// from going out: the row is given back unsent, and no attempt is counted.
#[tokio::test]
async fn a_stop_before_mark_sent_sends_nothing_and_counts_nothing() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let store = h.gated();
    // The first read checks the claimed batch; the second is the request's own.
    let reading = store.hold(Point::Destination, 2);
    h.start_with(store);

    reading.arrived().await;
    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    reading.release();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    assert!(h.sender.log().is_empty());
    let record = h.record(&row).await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Leased, 0)
    );
    // Given back: claimable again at once.
    let due = h.store.next_due(h.tenant, hook.id).await.unwrap();
    assert!(due.is_some_and(|due| due <= h.clock.now()), "{due:?}");
}

/// A stop requested while the writer records an attempt keeps the request from going out: the
/// row is given back unsent, its attempt counted.
#[tokio::test]
async fn a_stop_during_mark_sent_sends_nothing() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let store = h.gated();
    let recording = store.hold(Point::MarkSent, 1);
    h.start_with(store);

    recording.arrived().await;
    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    recording.release();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    assert!(h.sender.log().is_empty());
    let record = h.record(&row).await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Leased, 1)
    );
    let due = h.store.next_due(h.tenant, hook.id).await.unwrap();
    assert!(due.is_some_and(|due| due <= h.clock.now()), "{due:?}");
}

/// A stop requested while the actor checks a claimed batch admits none of it: no request starts
/// (none even reads the destination), the rows are given back, and the actor looks for no more.
#[tokio::test]
async fn a_stop_while_checking_a_claimed_batch_admits_none_of_it() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let mut rows = Vec::new();
    for _ in 0..3 {
        let (row, item) = h.alert(hook);
        h.commit(item).await;
        rows.push(row);
    }
    let store = h.gated();
    let checking = store.hold(Point::Destination, 1);
    h.start_with(store.clone());

    checking.arrived().await;
    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    checking.release();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    assert!(h.sender.log().is_empty());
    assert_eq!(
        store.calls(Point::Destination),
        1,
        "a request started after the stop"
    );
    assert_eq!(
        store.calls(Point::NextDue),
        1,
        "the actor looked for more after the stop"
    );
    for row in &rows {
        let record = h.record(row).await;
        assert_eq!(
            (record.status, record.attempts),
            (DeliveryStatus::Leased, 0)
        );
    }
    let due = h.store.next_due(h.tenant, hook.id).await.unwrap();
    assert!(due.is_some_and(|due| due <= h.clock.now()), "{due:?}");
}

/// A request is cut off before its lease ends, though the sender would have waited longer: the
/// writer recorded the attempt 20 s into the lease, so the request has until 55 s.
#[tokio::test]
async fn a_request_is_cut_off_before_its_lease_ends() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let gate = Arc::new(Gate::new());
    let (row, item) = h.alert(hook);
    h.sender.script(
        row.delivery,
        [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
    );
    h.commit(item).await;
    let store = h.gated();
    let late = store.hold(Point::MarkSent, 1);
    h.start_with(store);

    late.arrived().await;
    h.advance_to(at(20));
    late.release();
    let sent = h.sender.wait_for(1).await;
    assert_eq!(sent[0].at, at(20));
    h.advance_to(at(56));
    let record = h.settled(&row, is_retrying).await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Retrying(Some(DeliveryError::Timeout)), 1)
    );
    gate.notify_one();
    h.stop().await.unwrap();
}

/// A request that starts with less than a whole request of lease left renews the lease first:
/// started at 15 s, its lease runs to 75 s, and it is still out at 57 s.
#[tokio::test]
async fn a_short_lease_is_renewed_before_the_request() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let gate = Arc::new(Gate::new());
    let (row, item) = h.alert(hook);
    h.sender.script(
        row.delivery,
        [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
    );
    h.commit(item).await;
    let store = h.gated();
    // The request's own read of the destination answers 15 s after the claim.
    let slow = store.hold(Point::Destination, 2);
    h.start_with(store);

    slow.arrived().await;
    h.advance_to(at(15));
    slow.release();
    let sent = h.sender.wait_for(1).await;
    assert_eq!(sent[0].at, at(15));
    let lease_end = h.store.next_due(h.tenant, hook.id).await.unwrap();
    assert_eq!(lease_end, Some(at(75)));
    h.advance_to(at(57));
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Leased);
    gate.notify_one();
    h.settled(&row, |record| record.status == DeliveryStatus::Sent)
        .await;
    h.stop().await.unwrap();
}

/// Failures sent to an earlier URL do not count against a new one: twenty failures at the old
/// URL and one at the new URL a day later disable nothing.
#[tokio::test]
async fn failures_of_an_old_url_do_not_count_against_a_new_one() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let mut old = Vec::new();
    for _ in 0..20 {
        let (row, item) = h.alert(hook);
        h.sender.script(row.delivery, [failed_with(503)]);
        h.commit(item).await;
        old.push(row);
    }
    h.start();
    h.sender.wait_for(20).await;
    for row in &old {
        h.settled(row, is_retrying).await;
    }
    let moved = h.move_to(hook, "https://moved.example/").await;
    h.advance_to(at(24 * 3_600 + 1));
    for row in &old {
        h.settled(row, |record| {
            matches!(record.status, DeliveryStatus::Skipped(_))
        })
        .await;
    }

    // Three requests held keep one slot free, so the last row below is claimed only after the
    // failure before it was counted.
    let gate = Arc::new(Gate::new());
    for _ in 0..3 {
        let (row, item) = h.alert(moved);
        h.sender.script(
            row.delivery,
            [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
        );
        h.commit(item).await;
    }
    h.sender.wait_for(23).await;
    let (failing, item) = h.alert(moved);
    h.sender.script(failing.delivery, [failed_with(503)]);
    h.commit(item).await;
    h.settled(&failing, is_retrying).await;
    let (next, item) = h.alert(moved);
    h.commit(item).await;
    let record = h
        .settled(&next, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(record.status, DeliveryStatus::Sent);
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    for _ in 0..3 {
        gate.notify_one();
    }
    h.stop().await.unwrap();
}

/// A failure counts toward the disable rule at the time it happened, not when the actor got to
/// it: twenty failures at the start, the last of them counted only after a day has passed,
/// disable nothing.
#[tokio::test]
async fn a_failure_counts_at_the_time_it_happened() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let gate = Arc::new(Gate::new());
    let failed = || SendOutcome::Retry {
        after: None,
        error: DeliveryError::Http(503),
    };
    let mut rows = Vec::new();
    for n in 0..20 {
        let (row, item) = h.alert(hook);
        let answer = if n == 19 {
            Answer::Held(Arc::clone(&gate), failed())
        } else {
            Answer::Now(failed())
        };
        h.sender.script(row.delivery, [answer]);
        h.commit(item).await;
        rows.push(row);
    }
    let store = h.gated();
    h.start_with(store.clone());
    h.sender.wait_for(20).await;
    for row in &rows[..19] {
        h.settled(row, is_retrying).await;
    }

    // The actor is busy checking a new row's batch while the last failure comes back, and gets to
    // it only a day later.
    let busy = store.hold(Point::Destination, store.calls(Point::Destination) + 1);
    let (late, item) = h.alert(hook);
    h.commit(item).await;
    busy.arrived().await;
    gate.notify_one();
    h.settled(&rows[19], is_retrying).await;
    h.advance_to(at(24 * 3_600 + 1));
    busy.release();
    assert_eq!(h.expired(21).await, vec![(at(24 * 3_600 + 61), 21)]);
    h.settled(&late, |record| record.status == DeliveryStatus::Expired)
        .await;

    let (next, item) = h.alert(hook);
    h.commit(item).await;
    let record = h
        .settled(&next, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(record.status, DeliveryStatus::Sent);
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert_eq!(disabled(&h.notices().await), Vec::new());
    h.stop().await.unwrap();
}

/// A row that reaches its expiry while its request is still being prepared expires instead of
/// going out, and is reported.
#[tokio::test]
async fn a_row_that_expires_before_its_request_starts_is_not_sent() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (row, item) = h.alert(discord);
    h.commit(item).await;
    let store = h.gated();
    // The request's own read of the destination answers only once the row is ten minutes old.
    let slow = store.hold(Point::Destination, 2);
    h.start_with(store);

    slow.arrived().await;
    h.advance_to(at(600));
    slow.release();
    let record = h
        .settled(&row, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        (record.status, record.attempts),
        (DeliveryStatus::Expired, 0)
    );
    assert!(h.sender.log().is_empty());
    assert_eq!(h.expired(1).await, vec![(at(660), 1)]);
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
    assert_eq!(late, AttemptCommit::Lost);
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
    let moved = h.move_to(hook, "https://moved.example/").await;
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
/// `system.destination_disabled` notice; expiries in between are not failures and end no streak.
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
    assert!(h.notices().await.is_empty());

    h.advance_to(at(24 * 3_600 + 1));
    assert_eq!(h.expired(20).await, vec![(at(24 * 3_600 + 61), 20)]);
    for row in &failing {
        h.settled(row, |record| record.status == DeliveryStatus::Expired)
            .await;
    }
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);

    let (last, item) = h.alert(hook);
    h.sender.script(last.delivery, [failed_with(503)]);
    h.commit(item).await;
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(503, 21))]
    );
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

/// `max_delivery_delay` counts from a row's latest queueing: rows replayed after their
/// destination was edited are sent, although they were committed longer ago than the delay, and
/// a retry of one is held to the delay after the replay, where it expires.
#[tokio::test]
async fn a_replayed_row_older_than_its_delay_since_commit_is_sent_not_expired() {
    let mut h = Harness::open().await;
    let discord = h.destination(DestinationKind::DiscordWebhook, "chat").await;
    let (sent, a) = h.alert(discord);
    let (limited, b) = h.alert(discord);
    h.sender.script(
        limited.delivery,
        [rate_limited(Duration::from_secs(20 * 60))],
    );
    h.commit(a).await;
    h.commit(b).await;
    h.move_to(discord, "https://moved.example/").await;
    h.start();
    for row in [&sent, &limited] {
        h.settled(row, |record| {
            matches!(record.status, DeliveryStatus::Skipped(_))
        })
        .await;
    }
    assert!(h.sender.log().is_empty());

    // Discord rows may wait 10 min; these were committed 11 min before their replay.
    let replayed = at(11 * 60);
    h.advance_to(replayed);
    let requeued = h
        .store
        .requeue_skipped(h.tenant, discord.id, replayed)
        .await
        .unwrap();
    assert_eq!(requeued, 2);
    let record = h
        .settled(&sent, |record| !record.status.is_unfinished())
        .await;
    assert_eq!((record.status, record.attempts), (DeliveryStatus::Sent, 1));
    let record = h.settled(&limited, is_retrying).await;
    assert_eq!(
        (record.next_attempt_at, record.attempts),
        (Some(at(21 * 60)), 1)
    );
    let sent_at: Vec<UtcMillis> = h.sender.log().iter().map(|request| request.at).collect();
    assert_eq!(sent_at, [replayed, replayed]);
    assert!(h.notices().await.is_empty());

    h.advance_to(at(21 * 60));
    h.settled(&limited, |record| record.status == DeliveryStatus::Expired)
        .await;
    assert_eq!(h.expired(1).await, vec![(at(22 * 60), 1)]);
    assert_eq!(h.sender.log().len(), 2);
    h.stop().await.unwrap();
}

/// The failure streak outlives a restart: 18 failures before it and two after, a day later,
/// disable the webhook at the 20th, not before.
#[tokio::test]
async fn a_restart_mid_streak_still_disables_at_the_twentieth_failure_after_a_day() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let mut before = Vec::new();
    for _ in 0..18 {
        let (row, item) = h.alert(hook);
        h.sender.script(row.delivery, [failed_with(503)]);
        h.commit(item).await;
        before.push(row);
    }
    h.start();
    h.sender.wait_for(18).await;
    for row in &before {
        h.settled(row, is_retrying).await;
    }
    h.stop().await.unwrap();

    // A day later new actors start: the rows from before expire unsent, which counts nothing.
    h.advance_to(at(24 * 3_600 + 1));
    h.start();
    assert_eq!(h.expired(18).await, vec![(at(24 * 3_600 + 61), 18)]);

    let (nineteenth, item) = h.alert(hook);
    h.sender.script(nineteenth.delivery, [failed_with(503)]);
    h.commit(item).await;
    h.settled(&nineteenth, is_retrying).await;
    let (twentieth, item) = h.alert(hook);
    h.sender.script(twentieth.delivery, [failed_with(503)]);
    h.commit(item).await;
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(503, 20))]
    );
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
    h.settled(&twentieth, is_retrying).await;
    assert_eq!(h.sender.log().len(), 20);
    assert_eq!(h.notices().await.len(), 2);
    h.stop().await.unwrap();
}

/// A 429 is a failed attempt of the destination's streak, as the store records it: after 19
/// failures a day ago, a 429 disables the webhook.
#[tokio::test]
async fn a_429_counts_toward_the_webhook_failure_streak() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let mut before = Vec::new();
    for _ in 0..19 {
        let (row, item) = h.alert(hook);
        h.sender.script(row.delivery, [failed_with(503)]);
        h.commit(item).await;
        before.push(row);
    }
    h.start();
    h.sender.wait_for(19).await;
    for row in &before {
        h.settled(row, is_retrying).await;
    }
    h.advance_to(at(24 * 3_600 + 1));
    assert_eq!(h.expired(19).await, vec![(at(24 * 3_600 + 61), 19)]);
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);

    let (limited, item) = h.alert(hook);
    h.sender
        .script(limited.delivery, [rate_limited(Duration::from_secs(60))]);
    h.commit(item).await;
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(429, 20))]
    );
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
    h.stop().await.unwrap();
}

/// A row failure that fails it for good: one more failure of its destination, and no retry.
#[cfg(test)]
fn failed_for_good() -> Answer {
    Answer::Now(SendOutcome::Permanent {
        error: DeliveryError::Http(400),
        scope: FailureScope::Delivery,
    })
}

#[cfg(test)]
fn is_failed(record: &DeliveryRecord) -> bool {
    matches!(record.status, DeliveryStatus::Failed(_))
}

/// Commits `count` rows to `to` that fail for good at their first request.
#[cfg(test)]
async fn failing_for_good(h: &Harness, to: Target, count: usize) -> Vec<Row> {
    let mut rows = Vec::new();
    for _ in 0..count {
        let (row, item) = h.alert(to);
        h.sender.script(row.delivery, [failed_for_good()]);
        h.commit(item).await;
        rows.push(row);
    }
    rows
}

/// The streak counts outcomes in the order the store records them: a success recorded before a
/// failure sent after it resets the streak first, however late its answer settles in the actor,
/// so a webhook that has just accepted a row is not disabled.
#[tokio::test]
async fn a_success_settling_after_a_later_failure_still_resets_the_streak_first() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 19).await;
    let store = h.gated();
    h.start_with(store.clone());
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));

    // The success is recorded, but its answer has not settled in the actor, when the failure sent
    // after it is answered.
    let success = store.hold(Point::Completed, store.calls(Point::Completed) + 1);
    let (accepted, item) = h.alert(hook);
    h.commit(item).await;
    success.arrived().await;
    let (failing, item) = h.alert(hook);
    h.sender.script(failing.delivery, [failed_with(503)]);
    h.commit(item).await;
    h.sender.wait_for(21).await;
    // The store counted the success when it recorded it: the failure recorded after it starts a
    // new streak, with nothing for the actor to count in between.
    h.settled(&failing, is_retrying).await;
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    success.release();
    h.stop().await.unwrap();

    assert_eq!(h.record(&accepted).await.status, DeliveryStatus::Sent);
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert!(h.notices().await.is_empty());
}

/// The disable rule measures the streak from its start to the latest-sent failure it counts: a
/// failure sent after the day is up, counted before one sent just before the day was up, still
/// disables the webhook at the twentieth failure, once.
#[tokio::test]
async fn the_twentieth_failure_disables_when_one_sent_after_the_day_is_counted_first() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 18).await;
    let store = h.gated();
    h.start_with(store.clone());
    for row in &before {
        h.settled(row, is_failed).await;
    }
    let (just_before, just_after) = (at(24 * 3_600 - 10), at(24 * 3_600 + 10));
    h.advance_to(just_before);

    // The first request is held before it goes out (its own read of the destination, after the
    // claim's), the second goes out at once, and its answer comes back last.
    let late = store.hold(Point::Destination, store.calls(Point::Destination) + 2);
    let (sent_late, item) = h.alert(hook);
    h.sender.script(sent_late.delivery, [failed_with(503)]);
    h.commit(item).await;
    late.arrived().await;
    let gate = Arc::new(Gate::new());
    let (sent_early, item) = h.alert(hook);
    let failed = SendOutcome::Retry {
        after: None,
        error: DeliveryError::Http(503),
    };
    h.sender.script(
        sent_early.delivery,
        [Answer::Held(Arc::clone(&gate), failed)],
    );
    h.commit(item).await;
    let sent = h.sender.wait_for(19).await;
    assert_eq!(
        (sent[18].delivery, sent[18].at),
        (sent_early.delivery, just_before)
    );

    h.advance_to(just_after);
    late.release();
    let sent = h.sender.wait_for(20).await;
    assert_eq!(
        (sent[19].delivery, sent[19].at),
        (sent_late.delivery, just_after)
    );
    h.settled(&sent_late, is_retrying).await;
    assert!(h.notices().await.is_empty());
    gate.notify_one();
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(503, 20))]
    );
    h.settled(&sent_early, is_retrying).await;
    h.stop().await.unwrap();
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
    assert_eq!(h.notices().await.len(), 1);
}

/// Turning a disabled webhook back on starts its failure streak over: one more failure leaves
/// it on.
#[tokio::test]
async fn a_webhook_turned_back_on_counts_its_failures_afresh() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 19).await;
    h.start();
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));
    let (twentieth, item) = h.alert(hook);
    h.sender.script(twentieth.delivery, [failed_for_good()]);
    h.commit(item).await;
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(400, 20))]
    );
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);

    let on = DestinationStatusChange {
        status: DestinationStatus::Active,
        reason: None,
    };
    h.store
        .set_destination_status(h.tenant, hook.id, &on, AuditActor::System, h.clock.now())
        .await
        .unwrap();
    let (again, item) = h.alert(hook);
    h.sender.script(again.delivery, [failed_for_good()]);
    h.commit(item).await;
    h.settled(&again, is_failed).await;
    h.stop().await.unwrap();
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert_eq!(h.notices().await.len(), 1);
}

/// A claim made while a request is out does not take the store's streak again: the failure that
/// request already recorded counts once, when its answer settles.
#[tokio::test]
async fn a_claim_while_a_request_is_out_does_not_count_its_failure_twice() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 18).await;
    let store = h.gated();
    h.start_with(store.clone());
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));

    // The nineteenth failure is recorded, and its answer is still out when the next row is
    // claimed.
    let out = store.hold(Point::RetriedAt, store.calls(Point::RetriedAt) + 1);
    let (failing, item) = h.alert(hook);
    h.sender.script(failing.delivery, [failed_with(503)]);
    h.commit(item).await;
    out.arrived().await;
    let (next, item) = h.alert(hook);
    h.commit(item).await;
    h.sender.wait_for(20).await;
    out.release();
    h.settled(&next, |record| record.status == DeliveryStatus::Sent)
        .await;
    h.stop().await.unwrap();

    assert!(is_retrying(&h.record(&failing).await));
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert!(h.notices().await.is_empty());
}

/// A failed request with the given error, answered once `gate` opens.
#[cfg(test)]
fn held_failure(gate: &Arc<Gate>, status: u16) -> Answer {
    let failed = SendOutcome::Retry {
        after: None,
        error: DeliveryError::Http(status),
    };
    Answer::Held(Arc::clone(gate), failed)
}

/// The streak counts outcomes in the order the store records them: a success recorded while a
/// request started before it is still out resets the streak first, so that request's failure
/// is the first of a new streak and the webhook stays on.
#[tokio::test]
async fn a_success_recorded_before_an_earlier_started_failure_resets_the_streak_first() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 19).await;
    h.start();
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));

    let gate = Arc::new(Gate::new());
    let (started_first, item) = h.alert(hook);
    h.sender
        .script(started_first.delivery, [held_failure(&gate, 503)]);
    h.commit(item).await;
    h.sender.wait_for(20).await;
    let (accepted, item) = h.alert(hook);
    h.commit(item).await;
    h.settled(&accepted, |record| record.status == DeliveryStatus::Sent)
        .await;
    gate.notify_one();
    h.settled(&started_first, is_retrying).await;
    h.stop().await.unwrap();

    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert!(h.notices().await.is_empty());
}

/// A webhook disabled while a request is still out and turned back on counts afresh: a row
/// claimed while that request is out fails, then the request fails, and nothing is disabled
/// again.
#[tokio::test]
async fn a_webhook_turned_back_on_with_a_request_out_counts_afresh() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 19).await;
    h.start();
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));

    let gate = Arc::new(Gate::new());
    let (out, item) = h.alert(hook);
    h.sender.script(out.delivery, [held_failure(&gate, 503)]);
    h.commit(item).await;
    h.sender.wait_for(20).await;
    let (twentieth, item) = h.alert(hook);
    h.sender.script(twentieth.delivery, [failed_for_good()]);
    h.commit(item).await;
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(400, 20))]
    );

    let on = DestinationStatusChange {
        status: DestinationStatus::Active,
        reason: None,
    };
    h.store
        .set_destination_status(h.tenant, hook.id, &on, AuditActor::System, h.clock.now())
        .await
        .unwrap();
    let (again, item) = h.alert(hook);
    h.sender.script(again.delivery, [failed_with(503)]);
    h.commit(item).await;
    h.settled(&again, is_retrying).await;
    gate.notify_one();
    h.settled(&out, is_retrying).await;
    h.stop().await.unwrap();

    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert_eq!(h.notices().await.len(), 1);
}

/// A request whose task panicked records and counts nothing, and wedges nothing: the next
/// failure is the twentieth and disables the webhook.
#[tokio::test]
async fn a_panicked_request_counts_nothing_and_the_twentieth_failure_still_disables() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 19).await;
    h.start();
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));

    let (panicked, item) = h.alert(hook);
    h.sender.script(panicked.delivery, [Answer::Panic]);
    h.commit(item).await;
    h.sender.wait_for(20).await;
    let (twentieth, item) = h.alert(hook);
    h.sender.script(twentieth.delivery, [failed_with(503)]);
    h.commit(item).await;
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(503, 20))]
    );
    let sent: Vec<DeliveryId> = h
        .sender
        .log()
        .iter()
        .map(|request| request.delivery)
        .collect();
    assert_eq!(sent[19..], [panicked.delivery, twentieth.delivery]);
    h.settled(&twentieth, is_retrying).await;
    h.stop().await.unwrap();
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
    assert_eq!(h.notices().await.len(), 1);
}

/// The store disables a failing destination with the outcome that reaches the limit, once: with
/// four failing requests out together, the actor activates the revision that disable saved, and
/// the store enqueued one `system.destination_disabled`, however many of the four it records after
/// it.
#[tokio::test]
async fn a_store_disable_activates_its_revision_and_raises_one_event() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 19).await;
    h.start();
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));

    let gate = Arc::new(Gate::new());
    let mut out = Vec::new();
    for _ in 0..4 {
        let (row, item) = h.alert(hook);
        h.sender.script(row.delivery, [held_failure(&gate, 503)]);
        h.commit(item).await;
        out.push(row);
    }
    h.sender.wait_for(23).await;
    for _ in 0..4 {
        gate.notify_one();
    }
    for row in &out {
        h.settled(row, is_retrying).await;
    }
    h.disables(1).await;
    h.stop().await.unwrap();

    assert_eq!(
        disabled(&h.notices().await),
        vec![(hook.id, after_failures(503, 20))]
    );
    let saved = h.store.config_revision(h.tenant).await.unwrap();
    assert_eq!(*lock(&h.engine.activations), vec![(h.tenant, saved)]);
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
}

/// Answers completing in another order than their requests went out give what the store recorded:
/// a failure recorded before a success sent earlier is the twentieth of a day and disables the
/// webhook, once; the success recorded after it does not turn it back on.
#[tokio::test]
async fn a_failure_recorded_before_an_earlier_sent_success_disables_as_the_store_decided() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let before = failing_for_good(&h, hook, 19).await;
    h.start();
    for row in &before {
        h.settled(row, is_failed).await;
    }
    h.advance_to(at(24 * 3_600 + 1));

    let (success_gate, failure_gate) = (Arc::new(Gate::new()), Arc::new(Gate::new()));
    let (accepted, item) = h.alert(hook);
    h.sender.script(
        accepted.delivery,
        [Answer::Held(
            Arc::clone(&success_gate),
            SendOutcome::Sent(None),
        )],
    );
    h.commit(item).await;
    h.sender.wait_for(20).await;
    let (failing, item) = h.alert(hook);
    h.sender
        .script(failing.delivery, [held_failure(&failure_gate, 503)]);
    h.commit(item).await;
    h.sender.wait_for(21).await;

    failure_gate.notify_one();
    assert_eq!(
        h.disables(1).await,
        vec![(hook.id, after_failures(503, 20))]
    );
    success_gate.notify_one();
    h.settled(&accepted, |record| record.status == DeliveryStatus::Sent)
        .await;
    h.stop().await.unwrap();

    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
    assert_eq!(h.notices().await.len(), 1);
    assert_eq!(lock(&h.engine.activations).len(), 1);
}

/// A refusal of a request authorized before its destination was turned back on cannot disable it
/// again: the first refusal disables the webhook, its owner turns it back on and a new row is sent,
/// then the refusal of the request still out from before is recorded and changes nothing.
#[tokio::test]
async fn a_refusal_authorized_before_a_re_enable_does_not_disable_again() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let refused = || SendOutcome::Permanent {
        error: DeliveryError::Http(403),
        scope: FailureScope::Destination,
    };
    let (first_gate, second_gate) = (Arc::new(Gate::new()), Arc::new(Gate::new()));
    let (first, a) = h.alert(hook);
    let (second, b) = h.alert(hook);
    h.sender.script(
        first.delivery,
        [Answer::Held(Arc::clone(&first_gate), refused())],
    );
    h.sender.script(
        second.delivery,
        [Answer::Held(Arc::clone(&second_gate), refused())],
    );
    h.commit(a).await;
    h.commit(b).await;
    h.start();
    h.sender.wait_for(2).await;

    first_gate.notify_one();
    let refused = DisableCause {
        error: DeliveryError::Http(403),
        failures: None,
    };
    assert_eq!(h.disables(1).await, vec![(hook.id, refused)]);
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Disabled);
    let on = DestinationStatusChange {
        status: DestinationStatus::Active,
        reason: None,
    };
    h.store
        .set_destination_status(h.tenant, hook.id, &on, AuditActor::System, h.clock.now())
        .await
        .unwrap();
    let (after, item) = h.alert(hook);
    h.commit(item).await;
    h.settled(&after, |record| record.status == DeliveryStatus::Sent)
        .await;

    second_gate.notify_one();
    let record = h.settled(&second, is_failed).await;
    assert_eq!(
        record.status,
        DeliveryStatus::Failed(DeliveryError::Http(403))
    );
    h.stop().await.unwrap();
    assert_eq!(h.stored(hook.id).await.status, DestinationStatus::Active);
    assert_eq!(h.notices().await.len(), 1);
    assert_eq!(lock(&h.engine.activations).len(), 1);
}

/// The store calls a [`Faulty`] store can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Op {
    NextDue,
    Destination,
    Claim,
    /// `active_destinations`, of no one destination.
    ActiveDestinations,
    /// A tenant's `destinations`.
    Destinations,
    /// `tenants`.
    Tenants,
}

/// What a store call a [`Faulty`] store counts is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Of {
    Destination(DestinationId),
    Tenant(TenantId),
    /// The whole store, such as every active destination.
    Store,
}

/// How a [`Faulty`] store call fails.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Past the read pool's time limit, once the test releases the hold set with
    /// [`Faulty::hold`].
    Held,
    /// Past the read pool's time limit, at once.
    TimedOut,
    /// Past the read pool's time limit once the clock has moved on this much, as a read that
    /// waited long for a connection does.
    TimedOutAfter(Duration),
    /// A backend failure, such as a busy disk.
    Backend,
}

/// Which calls to a point, counted from 1 for each destination, a [`Faulty`] store fails.
#[derive(Clone, Copy, Debug)]
enum Failing {
    All,
    From(u32),
    First(u32),
    Even,
}

#[cfg(test)]
impl Failing {
    const fn fails(self, call: u32) -> bool {
        match self {
            Self::All => true,
            Self::From(first) => call >= first,
            Self::First(last) => call <= last,
            Self::Even => call.is_multiple_of(2),
        }
    }
}

/// A store call a [`Faulty`] store counts and may fail: the operation, and what it is about.
type Key = (Op, Of);

/// The calls of each destination at each point a [`Faulty`] store fails, and how.
type Rules = HashMap<Key, (Fault, Failing)>;

/// The calls a [`Faulty`] store holds for the test to release.
type Holds = HashMap<Key, Arc<Hold>>;

/// The actors' store, whose `next_due` and `destination` reads of a destination fail as told,
/// counting the faults.
#[derive(Clone)]
struct Faulty {
    inner: SqliteStore,
    clock: ManualClock,
    rules: Arc<Mutex<Rules>>,
    holds: Arc<Mutex<Holds>>,
    calls: Arc<Mutex<HashMap<Key, u32>>>,
    /// The task that made the last call of each kind.
    callers: Arc<Mutex<HashMap<Key, tokio::task::Id>>>,
    faults: Arc<watch::Sender<u32>>,
}

#[cfg(test)]
impl Faulty {
    fn new(h: &Harness) -> Self {
        Self {
            inner: h.store.clone(),
            clock: h.clock.clone(),
            rules: Arc::default(),
            holds: Arc::default(),
            calls: Arc::default(),
            callers: Arc::default(),
            faults: Arc::new(watch::Sender::new(0)),
        }
    }

    fn fail(&self, point: Op, destination: DestinationId, fault: Fault, failing: Failing) {
        lock(&self.rules).insert((point, Of::Destination(destination)), (fault, failing));
    }

    /// Holds the next call to `point` for `destination` until the test releases it, then
    /// fails it as a timeout.
    fn hold(&self, point: Op, destination: DestinationId) -> Arc<Hold> {
        let hold = Arc::new(Hold {
            arrived: watch::Sender::new(false),
            release: Gate::new(),
        });
        lock(&self.holds).insert((point, Of::Destination(destination)), Arc::clone(&hold));
        let first = self.calls(point, destination) + 1;
        self.fail(point, destination, Fault::Held, Failing::From(first));
        hold
    }

    /// Waits until at least `count` calls were made to `point` for `destination`.
    async fn wait_for_calls(&self, point: Op, destination: DestinationId, count: u32) {
        let waited = tokio::time::timeout(PATIENCE, async {
            while self.calls(point, destination) < count {
                tokio::task::yield_now().await;
            }
        })
        .await;
        waited.expect("timed out waiting for calls");
    }

    /// Fails the whole-store read `point`, such as `active_destinations`, as told.
    fn fail_store(&self, point: Op, fault: Fault, failing: Failing) {
        lock(&self.rules).insert((point, Of::Store), (fault, failing));
    }

    /// Fails reads of the destinations of `tenant` as told.
    fn fail_tenant(&self, tenant: TenantId, fault: Fault, failing: Failing) {
        lock(&self.rules).insert((Op::Destinations, Of::Tenant(tenant)), (fault, failing));
    }

    fn heal_store(&self, point: Op) {
        lock(&self.rules).remove(&(point, Of::Store));
    }

    /// The reads of the destinations of `tenant` so far.
    fn tenant_calls(&self, tenant: TenantId) -> u32 {
        lock(&self.calls)
            .get(&(Op::Destinations, Of::Tenant(tenant)))
            .copied()
            .unwrap_or(0)
    }

    fn heal(&self, point: Op, destination: DestinationId) {
        lock(&self.rules).remove(&(point, Of::Destination(destination)));
    }

    fn faults(&self) -> u32 {
        *self.faults.borrow()
    }

    fn calls(&self, point: Op, destination: DestinationId) -> u32 {
        lock(&self.calls)
            .get(&(point, Of::Destination(destination)))
            .copied()
            .unwrap_or(0)
    }

    /// The task that last called `point` for `destination`, such as its actor.
    fn caller(&self, point: Op, destination: DestinationId) -> tokio::task::Id {
        lock(&self.callers)
            .get(&(point, Of::Destination(destination)))
            .copied()
            .expect("no call was made")
    }

    /// Waits until at least `count` calls have failed.
    async fn wait_for_faults(&self, count: u32) {
        let mut faults = self.faults.subscribe();
        let waited = tokio::time::timeout(PATIENCE, faults.wait_for(|made| *made >= count)).await;
        waited.expect("timed out waiting for faults").unwrap();
    }

    /// Runs the read `call` until it answers other than with a timeout. A timeout this store did
    /// not inject comes from the test moving the clock past the read pool's limit while the read
    /// was under way, and would put whatever made the read into a backoff the test did not ask
    /// for.
    async fn read<T, F>(call: impl Fn() -> F) -> StoreResult<T>
    where
        F: std::future::Future<Output = StoreResult<T>>,
    {
        loop {
            match call().await {
                Err(polyzing_store::error::StoreError::TimedOut) => {}
                answered => return answered,
            }
        }
    }

    /// Counts a call to `point` for `destination`, and fails it when a rule says so.
    async fn check(&self, point: Op, of: Of) -> StoreResult<()> {
        if let Some(task) = tokio::task::try_id() {
            lock(&self.callers).insert((point, of), task);
        }
        let call = {
            let mut calls = lock(&self.calls);
            let call = calls.entry((point, of)).or_default();
            *call += 1;
            *call
        };
        let rule = lock(&self.rules).get(&(point, of)).copied();
        let Some((fault, _)) = rule.filter(|(_, failing)| failing.fails(call)) else {
            return Ok(());
        };
        let error = match fault {
            Fault::Held => {
                let hold = lock(&self.holds).remove(&(point, of));
                if let Some(hold) = hold {
                    hold.arrived.send_replace(true);
                    hold.release.notified().await;
                }
                polyzing_store::error::StoreError::TimedOut
            }
            Fault::TimedOut => polyzing_store::error::StoreError::TimedOut,
            Fault::TimedOutAfter(late) => {
                self.clock.advance(late);
                polyzing_store::error::StoreError::TimedOut
            }
            Fault::Backend => polyzing_store::error::StoreError::Backend("disk busy".into()),
        };
        self.faults.send_modify(|faults| *faults += 1);
        Err(error)
    }
}

#[cfg(test)]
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
        self.check(Op::Claim, Of::Destination(destination)).await?;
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
        self.check(Op::NextDue, Of::Destination(destination))
            .await?;
        Self::read(|| self.inner.next_due(tenant, destination)).await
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

#[cfg(test)]
impl DestinationStore for Faulty {
    async fn create_destination(
        &self,
        tenant: TenantId,
        destination: &NewDestination,
        limits: &Limits,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(DestinationId, ConfigRevision)> {
        self.inner
            .create_destination(tenant, destination, limits, actor, now)
            .await
    }

    async fn update_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(ConfigRevision, StoredDestination)> {
        self.inner
            .update_destination(tenant, id, patch, actor, now)
            .await
    }

    async fn rotate_destination_secret(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<(ConfigRevision, StoredDestination)> {
        self.inner
            .rotate_destination_secret(tenant, id, patch, actor, now)
            .await
    }

    async fn set_destination_status(
        &self,
        tenant: TenantId,
        id: DestinationId,
        change: &DestinationStatusChange,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        self.inner
            .set_destination_status(tenant, id, change, actor, now)
            .await
    }

    async fn delete_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        self.inner.delete_destination(tenant, id, actor, now).await
    }

    async fn destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
    ) -> StoreResult<Option<StoredDestination>> {
        self.check(Op::Destination, Of::Destination(id)).await?;
        Self::read(|| self.inner.destination(tenant, id)).await
    }

    async fn destinations(&self, tenant: TenantId) -> StoreResult<Vec<StoredDestination>> {
        self.check(Op::Destinations, Of::Tenant(tenant)).await?;
        Self::read(|| self.inner.destinations(tenant)).await
    }

    async fn active_destinations(&self) -> StoreResult<Vec<ActiveDestination>> {
        self.check(Op::ActiveDestinations, Of::Store).await?;
        Self::read(|| self.inner.active_destinations()).await
    }
}

#[cfg(test)]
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
        self.check(Op::Tenants, Of::Store).await?;
        Self::read(|| self.inner.tenants()).await
    }

    async fn config_revision(&self, tenant: TenantId) -> StoreResult<ConfigRevision> {
        self.inner.config_revision(tenant).await
    }
}

/// The longest wait after reads that keep timing out, with room for the clock's rounding.
const LONGEST_BACKOFF: Duration = Duration::from_secs(31);

/// A wait asked of a [`Watched`] clock: until when, and by which task.
#[derive(Clone, Copy, Debug)]
struct Wait {
    deadline: UtcMillis,
    task: Option<tokio::task::Id>,
}

/// The test clock as the actors see it, logging every wait they ask for, so a test knows when an
/// actor has parked, and until when, without sleeping in real time.
#[derive(Clone, Debug)]
struct Watched {
    inner: ManualClock,
    waits: Arc<watch::Sender<Vec<Wait>>>,
}

#[cfg(test)]
impl Watched {
    fn new(h: &Harness) -> Self {
        Self {
            inner: h.clock.clone(),
            waits: Arc::new(watch::Sender::new(Vec::new())),
        }
    }

    /// Where the waits asked for from now on start.
    fn mark(&self) -> usize {
        self.waits.borrow().len()
    }

    /// The waits asked for since `mark`.
    fn asked_since(&self, mark: usize) -> usize {
        self.waits.borrow().len().saturating_sub(mark)
    }

    /// Waits until a wait asked for since `mark` ends after now, `fits` how long it is, and
    /// returns that.
    async fn wait_since(&self, mark: usize, fits: impl Fn(Duration) -> bool) -> Duration {
        self.wait_by(mark, None, fits).await
    }

    /// Like [`Watched::wait_since`], but only for a wait asked by `task` when given.
    async fn wait_by(
        &self,
        mark: usize,
        task: Option<tokio::task::Id>,
        fits: impl Fn(Duration) -> bool,
    ) -> Duration {
        let now = self.inner.now();
        let found = |waits: &[Wait]| {
            waits
                .iter()
                .skip(mark)
                .filter(|wait| task.is_none_or(|task| wait.task == Some(task)))
                .filter(|wait| wait.deadline > now)
                .map(|wait| wait.deadline.saturating_duration_since(now))
                .find(|wait| fits(*wait))
        };
        let mut waits = self.waits.subscribe();
        let waited =
            tokio::time::timeout(PATIENCE, waits.wait_for(|waits| found(waits).is_some())).await;
        let waits = waited.expect("timed out waiting for a wait").unwrap();
        found(&waits).unwrap()
    }

    /// Waits until an actor has parked, since `mark`, for a backoff of at most the longest one,
    /// and returns how long.
    async fn backoff_since(&self, mark: usize) -> Duration {
        self.wait_since(mark, |wait| wait <= LONGEST_BACKOFF).await
    }
}

impl Clock for Watched {
    fn now(&self) -> UtcMillis {
        self.inner.now()
    }

    fn sleep_until(&self, deadline: UtcMillis) -> polyzing_core::clock::Sleep {
        let wait = Wait {
            deadline,
            task: tokio::task::try_id(),
        };
        self.waits.send_modify(|waits| waits.push(wait));
        self.inner.sleep_until(deadline)
    }

    fn interval(&self, period: Duration) -> polyzing_core::clock::Interval {
        polyzing_core::clock::Interval::new(Arc::new(self.clone()), period)
    }
}

/// Starts delivery on `store`, its actors on `clock`.
#[cfg(test)]
fn start_watched<S>(h: &mut Harness, store: S, clock: &Watched)
where
    S: DeliveryQueue + DestinationStore + TenantStore + Clone + Send + Sync + 'static,
{
    let kinds = [DestinationKind::Webhook, DestinationKind::DiscordWebhook];
    let sender: Arc<dyn Sender> = h.sender.clone();
    let senders =
        KindRegistry::from_contributions(kinds.map(|kind| (kind, Arc::clone(&sender)))).unwrap();
    let deps = ActorDeps {
        store,
        clock: Arc::new(clock.clone()),
        senders,
        engine: h.engine.clone(),
        wakes: Wakes {
            commits: h.store.writer().high_water(),
            queue: h.store.queue_changes().subscribe(),
        },
    };
    let (trigger, signal) = stop_signal();
    h.running = Some((trigger, tokio::spawn(run_actors(deps, signal))));
}

/// Asserts `wait` is a backoff after `timeouts` reads in a row timed out: at least 1 s, at most
/// the ceiling that doubles from 1 s with each timeout up to 30 s.
#[cfg(test)]
fn assert_backoff(wait: Duration, timeouts: u32) {
    let ceiling = Duration::from_secs(1 << (timeouts - 1).min(5)).min(Duration::from_secs(30));
    assert!(
        (Duration::from_secs(1)..=ceiling).contains(&wait),
        "after {timeouts} timeouts waited {wait:?}, not within 1 s..={ceiling:?}"
    );
}

#[cfg(test)]
fn is_sent(record: &DeliveryRecord) -> bool {
    record.status == DeliveryStatus::Sent
}

/// A destination whose queue read keeps running out of time is read again at once, as after a
/// clock jump, then after a backoff that grows from at most 2 s to at most 30 s, never sooner,
/// and a commit meanwhile does not cut it short. Once the read answers the rows are sent, and a
/// later streak of timeouts starts over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_queue_read_backs_off_instead_of_spinning() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (first, item) = h.alert(hook);
    h.commit(item).await;
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, hook.id, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    let mut wait = clock.backoff_since(0).await;
    assert_backoff(wait, 2);
    assert_eq!(store.faults(), 2);
    let mark = clock.mark();
    let (second, item) = h.alert(hook);
    h.commit(item).await;
    assert_eq!(clock.backoff_since(mark).await, wait);
    assert_eq!(store.faults(), 2);

    for timeouts in 3..=8 {
        let mark = clock.mark();
        h.clock.advance(wait);
        store.wait_for_faults(timeouts).await;
        wait = clock.backoff_since(mark).await;
        assert_backoff(wait, timeouts);
        assert_eq!(store.faults(), timeouts);
    }
    assert!(h.sender.log().is_empty());

    store.heal(Op::NextDue, hook.id);
    h.clock.advance(wait);
    h.settled(&first, is_sent).await;
    h.settled(&second, is_sent).await;

    store.fail(Op::NextDue, hook.id, Fault::TimedOut, Failing::All);
    let mark = clock.mark();
    let (third, item) = h.alert(hook);
    h.commit(item).await;
    store.wait_for_faults(10).await;
    let wait = clock.backoff_since(mark).await;
    assert_backoff(wait, 2);
    store.heal(Op::NextDue, hook.id);
    h.clock.advance(wait);
    h.settled(&third, is_sent).await;
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 10);
}

/// A destination whose queue read keeps timing out holds up no other destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destination_whose_reads_time_out_does_not_hold_up_another() {
    let mut h = Harness::open().await;
    let stuck = h.destination(DestinationKind::Webhook, "stuck").await;
    let quick = h
        .destination(DestinationKind::DiscordWebhook, "quick")
        .await;
    let (held, a) = h.alert(stuck);
    let (next, b) = h.alert(quick);
    h.commit(a).await;
    h.commit(b).await;
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, stuck.id, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    h.settled(&next, is_sent).await;
    store.wait_for_faults(2).await;
    assert_backoff(clock.backoff_since(0).await, 2);
    assert_eq!(store.faults(), 2);
    assert_eq!(h.record(&held).await.status, DeliveryStatus::Pending);
    h.stop().await.unwrap();
}

/// A stop during a backoff ends delivery at once: the clock never moves, so waiting for the
/// backoff to pass would never end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_a_store_backoff_ends_delivery_at_once() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, hook.id, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    clock.backoff_since(0).await;
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 2);
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Pending);
    assert!(h.sender.log().is_empty());
}

/// A stop while a request is out and the queue read is held after timeouts waits for the
/// request without spinning, though the hold passes meanwhile: the stopping actor parks until
/// its periodic look, then ends once the request is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_with_a_request_out_during_a_backoff_waits_without_spinning() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    let gate = Arc::new(Gate::new());
    h.sender.script(
        row.delivery,
        [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
    );
    h.commit(item).await;
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, hook.id, Fault::TimedOut, Failing::From(2));
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    h.sender.wait_for(1).await;
    store.wait_for_faults(2).await;
    let wait = clock.backoff_since(0).await;
    let mark = clock.mark();
    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    h.clock.advance(wait + Duration::from_secs(1));
    clock
        .wait_since(mark, |wait| wait > Duration::from_secs(60))
        .await;
    let asked = clock.asked_since(mark);

    gate.notify_one();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    let more = clock.asked_since(mark) - asked;
    assert!(more <= 2, "the stopping actor asked for {more} more waits");
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Sent);
    assert_eq!(store.faults(), 2);
}

/// Disables `to`, as its owner or a store disable would.
#[cfg(test)]
async fn turn_off(h: &Harness, to: Target) {
    let off = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: None,
    };
    h.store
        .set_destination_status(h.tenant, to.id, &off, AuditActor::System, h.clock.now())
        .await
        .unwrap();
}

/// A sweep of inactive destinations whose reads keep timing out is held on its own: a
/// destination made active meanwhile still gets its actor at once. Once the hold has passed the
/// sweep reads the destination again, and once it answers its rows are finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_sweep_does_not_hold_up_new_active_destinations() {
    let mut h = Harness::open().await;
    let off = h.destination(DestinationKind::Webhook, "off").await;
    let (stranded, item) = h.alert(off);
    h.commit(item).await;
    turn_off(&h, off).await;
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, off.id, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    let wait = clock.backoff_since(0).await;
    assert_backoff(wait, 2);
    let on = h.destination(DestinationKind::Webhook, "on").await;
    let (next, item) = h.alert(on);
    h.commit(item).await;
    h.settled(&next, is_sent).await;
    assert_eq!(store.faults(), 2);
    assert_eq!(h.record(&stranded).await.status, DeliveryStatus::Pending);

    let mark = clock.mark();
    h.clock.advance(wait);
    store.wait_for_faults(3).await;
    let wait = clock.backoff_since(mark).await;
    assert_backoff(wait, 3);
    store.heal(Op::NextDue, off.id);
    h.clock.advance(wait);
    let record = h
        .settled(&stranded, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        record.status,
        DeliveryStatus::Skipped(SkipReason::DestinationOff)
    );
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 3);
}

/// An inactive destination whose queue read keeps failing holds up no other in the sweep: the
/// rows of one swept after it are still finished unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_inactive_destination_does_not_strand_the_others() {
    let mut h = Harness::open().await;
    let stuck = h.destination(DestinationKind::Webhook, "stuck").await;
    let (held, item) = h.alert(stuck);
    h.commit(item).await;
    h.clock.advance(Duration::from_secs(1));
    let other = h.destination(DestinationKind::Webhook, "other").await;
    turn_off(&h, stuck).await;
    turn_off(&h, other).await;
    let order: Vec<DestinationId> = h
        .store
        .destinations(h.tenant)
        .await
        .unwrap()
        .iter()
        .map(|destination| destination.id)
        .collect();
    assert_eq!(order, [stuck.id, other.id]);
    for fault in [Fault::TimedOut, Fault::Backend] {
        let (row, item) = h.alert(other);
        h.commit(item).await;
        let store = Faulty::new(&h);
        store.fail(Op::NextDue, stuck.id, fault, Failing::All);
        h.start_with(store.clone());

        let record = h
            .settled(&row, |record| !record.status.is_unfinished())
            .await;
        assert_eq!(
            record.status,
            DeliveryStatus::Skipped(SkipReason::DestinationOff),
            "{fault:?}"
        );
        assert!(store.faults() >= 1, "{fault:?}");
        h.stop().await.unwrap();
        assert_eq!(h.record(&held).await.status, DeliveryStatus::Pending);
    }
}

/// A store failure other than a timeout keeps its wait short of a hold: a commit during it
/// makes the actor read its queue again at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_cuts_short_the_wait_after_a_backend_failure() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, hook.id, Fault::Backend, Failing::All);
    h.start_with(store.clone());

    store.wait_for_faults(1).await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    store.wait_for_faults(2).await;
    store.heal(Op::NextDue, hook.id);
    let (next, item) = h.alert(hook);
    h.commit(item).await;
    h.settled(&row, is_sent).await;
    h.settled(&next, is_sent).await;
    h.stop().await.unwrap();
}

/// Reads that each time out only after the clock moved past the longest backoff, as after a
/// long wait for a connection or a clock jump, are tried again at once, but never more than
/// twice in a row: a streak of them still waits after every third. Two in a row cover the two
/// clock jumps of `a_429_releases_the_lease_and_resends_once_at_retry_after`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_that_time_out_after_the_longest_wait_still_back_off() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let late = Fault::TimedOutAfter(Duration::from_secs(31));
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, hook.id, late, Failing::First(6));
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(3).await;
    let wait = clock.backoff_since(0).await;
    assert_backoff(wait, 3);
    assert_eq!(h.clock.now(), at(3 * 31));
    let mark = clock.mark();
    h.clock.advance(wait);
    store.wait_for_faults(6).await;
    let wait = clock.backoff_since(mark).await;
    assert_backoff(wait, 6);
    assert!(h.sender.log().is_empty());
    h.clock.advance(wait);
    h.settled(&row, is_sent).await;
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 6);
}

/// A destination read before a request that keeps timing out gives the row back and holds the
/// actor back like a queue read would, instead of claiming it again at once for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_destination_read_before_a_request_backs_off() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let store = Faulty::new(&h);
    // The actor reads the destination after each claim, then its request reads it again.
    store.fail(Op::Destination, hook.id, Fault::TimedOut, Failing::Even);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    let wait = clock.backoff_since(0).await;
    assert_backoff(wait, 2);
    assert_eq!(store.calls(Op::Destination, hook.id), 4);
    assert!(h.sender.log().is_empty());
    assert_eq!(h.record(&row).await.attempts, 0);

    store.heal(Op::Destination, hook.id);
    h.clock.advance(wait);
    h.settled(&row, is_sent).await;
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 2);
}

/// In a sweep, an inactive destination whose queue read keeps timing out is held while one
/// that fails otherwise is read again on every wake: with the clock frozen, commits make the
/// sweep read the failing one again and again, but the timing-out one no more than twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sweep_holds_a_timing_out_destination_apart_from_one_failing_otherwise() {
    for faults in [
        [Fault::TimedOut, Fault::Backend],
        [Fault::Backend, Fault::TimedOut],
    ] {
        let mut h = Harness::open().await;
        let busy = h.destination(DestinationKind::Webhook, "busy").await;
        h.clock.advance(Duration::from_secs(1));
        let first = h.destination(DestinationKind::Webhook, "first").await;
        h.clock.advance(Duration::from_secs(1));
        let second = h.destination(DestinationKind::Webhook, "second").await;
        for to in [first, second] {
            let (_, item) = h.alert(to);
            h.commit(item).await;
            turn_off(&h, to).await;
        }
        let store = Faulty::new(&h);
        let (mut timing_out, mut failing) = (first.id, second.id);
        if matches!(faults[0], Fault::Backend) {
            (timing_out, failing) = (failing, timing_out);
        }
        store.fail(Op::NextDue, first.id, faults[0], Failing::All);
        store.fail(Op::NextDue, second.id, faults[1], Failing::All);
        h.start_with(store.clone());

        store.wait_for_calls(Op::NextDue, timing_out, 2).await;
        store.wait_for_calls(Op::NextDue, failing, 1).await;
        for _ in 0..5 {
            let read = store.calls(Op::NextDue, failing);
            let (row, item) = h.alert(busy);
            h.commit(item).await;
            h.settled(&row, is_sent).await;
            store.wait_for_calls(Op::NextDue, failing, read + 1).await;
        }
        assert_eq!(store.calls(Op::NextDue, timing_out), 2, "{faults:?}");
        h.stop().await.unwrap();
    }
}

/// A stop during a sweep ends it at once: the supervisor neither waits for the read in flight
/// nor reads another destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_a_sweep_at_once() {
    let mut h = Harness::open().await;
    let mut swept = Vec::new();
    for name in ["one", "two", "three"] {
        let to = h.destination(DestinationKind::Webhook, name).await;
        let (_, item) = h.alert(to);
        h.commit(item).await;
        turn_off(&h, to).await;
        swept.push(to);
        h.clock.advance(Duration::from_secs(1));
    }
    let store = Faulty::new(&h);
    let reading = store.hold(Op::NextDue, swept[0].id);
    h.start_with(store.clone());

    reading.arrived().await;
    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    reading.release();
    for to in &swept[1..] {
        assert_eq!(store.calls(Op::NextDue, to.id), 0);
    }
}

/// A claim that keeps timing out backs off like the queue read before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_claim_backs_off() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let store = Faulty::new(&h);
    store.fail(Op::Claim, hook.id, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    let wait = clock.backoff_since(0).await;
    assert_backoff(wait, 2);
    let mark = clock.mark();
    let (next, item) = h.alert(hook);
    h.commit(item).await;
    assert_eq!(clock.backoff_since(mark).await, wait);
    assert_eq!(store.faults(), 2);
    store.heal(Op::Claim, hook.id);
    h.clock.advance(wait);
    h.settled(&row, is_sent).await;
    h.settled(&next, is_sent).await;
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 2);
}

/// A refresh of the active destinations that keeps timing out is held: the supervisor reads them
/// again only once each backoff has passed, a commit does not cut it short, and once they answer
/// the new destination gets its actor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_refresh_backs_off() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let store = Faulty::new(&h);
    store.fail_store(Op::ActiveDestinations, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    let mut wait = clock.backoff_since(0).await;
    assert_backoff(wait, 2);
    let mark = clock.mark();
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    assert_eq!(clock.backoff_since(mark).await, wait);
    assert_eq!(store.faults(), 2);

    for timeouts in 3..=6 {
        let mark = clock.mark();
        h.clock.advance(wait);
        store.wait_for_faults(timeouts).await;
        wait = clock.backoff_since(mark).await;
        assert_backoff(wait, timeouts);
        assert_eq!(store.faults(), timeouts);
    }
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Pending);
    store.heal_store(Op::ActiveDestinations);
    h.clock.advance(wait);
    h.settled(&row, is_sent).await;
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 6);
}

/// A destination read right after a claim that keeps timing out gives the claimed row back and
/// holds the actor back, a longer wait after each timeout, instead of leaving the row leased
/// until its lease expires. Once the read answers the row is sent, with no attempt counted
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_destination_read_after_a_claim_gives_the_row_back() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    h.commit(item).await;
    let store = Faulty::new(&h);
    store.fail(Op::Destination, hook.id, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    let mut wait = clock.backoff_since(0).await;
    assert_backoff(wait, 2);
    assert_eq!(store.calls(Op::Claim, hook.id), 2);
    for timeouts in 3..=5 {
        let mark = clock.mark();
        h.clock.advance(wait);
        store.wait_for_faults(timeouts).await;
        wait = clock.backoff_since(mark).await;
        assert_backoff(wait, timeouts);
        assert_eq!(store.calls(Op::Claim, hook.id), timeouts);
    }
    assert!(h.sender.log().is_empty());
    assert_eq!(h.record(&row).await.attempts, 0);

    store.heal(Op::Destination, hook.id);
    h.clock.advance(wait);
    h.settled(&row, is_sent).await;
    let sent = h.sender.log();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].attempts_before, 0);
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 5);
}

/// A tenant whose destinations read fails holds up no other tenant in the sweep: the rows of an
/// inactive destination of a tenant listed after it are still finished unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_destinations_read_fails_does_not_hold_up_the_others() {
    for fault in [Fault::TimedOut, Fault::Backend] {
        let mut h = Harness::open().await;
        let slug = TenantSlug::new("first").unwrap();
        let first = h.store.create_tenant(&slug, at(-1)).await.unwrap();
        let tenants: Vec<TenantId> = h
            .store
            .tenants()
            .await
            .unwrap()
            .iter()
            .map(|tenant| tenant.id)
            .collect();
        assert_eq!(tenants, [first, h.tenant]);
        let off = h.destination(DestinationKind::Webhook, "off").await;
        let (row, item) = h.alert(off);
        h.commit(item).await;
        turn_off(&h, off).await;
        let store = Faulty::new(&h);
        store.fail_tenant(first, fault, Failing::All);
        h.start_with(store.clone());

        let record = h
            .settled(&row, |record| !record.status.is_unfinished())
            .await;
        assert_eq!(
            record.status,
            DeliveryStatus::Skipped(SkipReason::DestinationOff),
            "{fault:?}"
        );
        assert!(store.faults() >= 1, "{fault:?}");
        h.stop().await.unwrap();
    }
}

/// A stopping actor waits only for its requests in flight: it does not ask to wake when a hold
/// it is under ends, since it claims nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopping_actor_does_not_wake_for_its_hold() {
    let mut h = Harness::open().await;
    let hook = h.destination(DestinationKind::Webhook, "hook").await;
    let (row, item) = h.alert(hook);
    let gate = Arc::new(Gate::new());
    h.sender.script(
        row.delivery,
        [Answer::Held(Arc::clone(&gate), SendOutcome::Sent(None))],
    );
    h.commit(item).await;
    let store = Faulty::new(&h);
    store.fail(Op::NextDue, hook.id, Fault::TimedOut, Failing::From(2));
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    h.sender.wait_for(1).await;
    store.wait_for_faults(2).await;
    clock.backoff_since(0).await;
    // Only the actor's own waits count: the supervisor may park late for its periodic look.
    let actor = store.caller(Op::NextDue, hook.id);
    let mark = clock.mark();
    let (trigger, task) = h.running.take().unwrap();
    trigger.stop();
    clock
        .wait_by(mark, Some(actor), |wait| wait > Duration::from_secs(60))
        .await;
    let now = h.clock.now();
    let waits: Vec<Duration> = clock.waits.borrow()[mark..]
        .iter()
        .filter(|wait| wait.task == Some(actor))
        .map(|wait| wait.deadline.saturating_duration_since(now))
        .collect();
    assert!(
        waits.iter().all(|wait| *wait > LONGEST_BACKOFF),
        "the stopping actor asked to wake after {waits:?}"
    );

    gate.notify_one();
    let ended = tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
    assert!(ended.is_ok());
    assert_eq!(h.record(&row).await.status, DeliveryStatus::Sent);
    assert_eq!(store.faults(), 2);
}

/// A tenants read that keeps timing out holds the sweep: a commit does not cut the hold short,
/// though the new active destination it brings still gets its actor, and once the hold has
/// passed the sweep reads the tenants again; once they answer, the rows of an inactive
/// destination are finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_tenants_read_holds_the_sweep() {
    let mut h = Harness::open().await;
    let off = h.destination(DestinationKind::Webhook, "off").await;
    let (stranded, item) = h.alert(off);
    h.commit(item).await;
    turn_off(&h, off).await;
    let store = Faulty::new(&h);
    store.fail_store(Op::Tenants, Fault::TimedOut, Failing::All);
    let clock = Watched::new(&h);
    start_watched(&mut h, store.clone(), &clock);

    store.wait_for_faults(2).await;
    let wait = clock.backoff_since(0).await;
    assert_backoff(wait, 2);
    let mark = clock.mark();
    let on = h.destination(DestinationKind::Webhook, "on").await;
    let (next, item) = h.alert(on);
    h.commit(item).await;
    h.settled(&next, is_sent).await;
    assert_eq!(clock.backoff_since(mark).await, wait);
    assert_eq!(store.faults(), 2);
    assert_eq!(h.record(&stranded).await.status, DeliveryStatus::Pending);

    let mark = clock.mark();
    h.clock.advance(wait);
    store.wait_for_faults(3).await;
    let wait = clock.backoff_since(mark).await;
    assert_backoff(wait, 3);
    store.heal_store(Op::Tenants);
    h.clock.advance(wait);
    let record = h
        .settled(&stranded, |record| !record.status.is_unfinished())
        .await;
    assert_eq!(
        record.status,
        DeliveryStatus::Skipped(SkipReason::DestinationOff)
    );
    h.stop().await.unwrap();
    assert_eq!(store.faults(), 3);
}

/// A tenant whose destinations read keeps timing out is held on its own in the sweep: with the
/// clock frozen, commits make the sweep read the destination of another tenant that fails
/// otherwise again and again, but the timing-out tenant's destinations no more than twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sweep_holds_a_timing_out_tenant_apart_from_the_others() {
    let mut h = Harness::open().await;
    let slug = TenantSlug::new("first").unwrap();
    let first = h.store.create_tenant(&slug, at(-1)).await.unwrap();
    let busy = h.destination(DestinationKind::Webhook, "busy").await;
    let failing = h.destination(DestinationKind::Webhook, "failing").await;
    let (_, item) = h.alert(failing);
    h.commit(item).await;
    turn_off(&h, failing).await;
    let store = Faulty::new(&h);
    store.fail_tenant(first, Fault::TimedOut, Failing::All);
    store.fail(Op::NextDue, failing.id, Fault::Backend, Failing::All);
    h.start_with(store.clone());

    let waited = tokio::time::timeout(PATIENCE, async {
        while store.tenant_calls(first) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    waited.expect("timed out waiting for the tenant's reads");
    store.wait_for_calls(Op::NextDue, failing.id, 1).await;
    for _ in 0..5 {
        let read = store.calls(Op::NextDue, failing.id);
        let (row, item) = h.alert(busy);
        h.commit(item).await;
        h.settled(&row, is_sent).await;
        store
            .wait_for_calls(Op::NextDue, failing.id, read + 1)
            .await;
    }
    assert_eq!(store.tenant_calls(first), 2);
    h.stop().await.unwrap();
}
