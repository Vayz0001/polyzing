//! U18: event and alert pull, transitions, deliveries and acknowledgement.
//!
//! Also the harness the U18 tests share: the real app (`server::app`) over a fresh SQLite store
//! on a `ManualClock`, with the real `CommittedReader` on the writer's high-water mark, and
//! fixtures that commit events and alerts through `commit_batch`.

use std::error::Error;
use std::future::ready;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock as _, UtcMillis};
use polyzing_core::crypto::{ApiKey, ApiKeyPepper};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::connector::DedupKey;
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{
    AlertId, ConfigRevision, DestinationId, EventId, MuteId, RuleId, RuleVersion, Seq, SourceId,
    TenantId,
};
use polyzing_core::rules::policy::{Notify, RouteDecision, RouteOutcome};
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertFilter, AlertOrigin, AlertStore, NewAlert, NewTransition};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, KeyGrant, NewApiKey, NewSource, SourceName,
    SourceStore,
};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{EventOrigin, NewEvent, StreamTopic};
use polyzing_store::outbox::NewDelivery;
use polyzing_store::rules::RuleStore;
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::api::reader::{CommittedReader, StreamCursor, StreamPage, StreamQuery};
use polyzing_web::ctx::{AppCtx, CommittedRead};
use polyzing_web::server;
use secrecy::SecretBox;
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tower::ServiceExt as _;

use crate::support;

pub(crate) const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// What a helper failed on, outside the assertions.
pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

// --- The harness ------------------------------------------------------------------------------

/// An engine that records flood acknowledgements, or refuses them once stopped.
#[derive(Debug, Default)]
pub(crate) struct RecordingEngine {
    acks: Mutex<Vec<(TenantId, AlertId)>>,
    stopped: AtomicBool,
}

impl RecordingEngine {
    pub(crate) fn acks(&self) -> Vec<(TenantId, AlertId)> {
        self.acks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EngineControl for RecordingEngine {
    fn activate(
        &self,
        _tenant: TenantId,
        _saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }

    fn test_rule(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }

    fn acknowledge_flood(
        &self,
        tenant: TenantId,
        alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        if self.stopped.load(Ordering::SeqCst) {
            return Box::pin(ready(Err(EngineUnavailable::Stopped)));
        }
        self.acks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, alert));
        Box::pin(ready(Ok(())))
    }
}

/// The app over a fresh database with the default tenant and a second one.
pub(crate) struct Harness {
    pub(crate) app: Router,
    pub(crate) store: Arc<SqliteStore>,
    pub(crate) clock: ManualClock,
    pub(crate) tenant: TenantId,
    pub(crate) other: TenantId,
    pub(crate) engine: Arc<RecordingEngine>,
    pub(crate) reader: Arc<dyn CommittedRead>,
    /// The reader the app uses, counting the reads in flight.
    tracked: Arc<Tracked>,
    pepper: Arc<SecretBox<[u8; 32]>>,
    _dir: TempDir,
}

/// Wraps the app's reader and counts the reads in flight, so a test can tell a stream that is
/// parked on the clock from one whose read is still running (a read must not see the clock jump
/// past its 2 s limit).
pub(crate) struct Tracked {
    inner: Arc<dyn CommittedRead>,
    in_flight: AtomicUsize,
}

/// Counts one read in flight until dropped, whether the read finished or was abandoned.
struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl CommittedRead for Tracked {
    fn commits(&self) -> watch::Receiver<Seq> {
        self.inner.commits()
    }

    fn read<'a>(
        &'a self,
        tenant: TenantId,
        query: &'a StreamQuery,
        after: &'a StreamCursor,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<StreamPage>> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let counted = InFlight(&self.in_flight);
        Box::pin(async move {
            let _counted = counted;
            self.inner.read(tenant, query, after, limit).await
        })
    }
}

/// An answer read whole.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}

impl Answer {
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A committed alert: its id, fact and rule, and its firing's `seq`.
#[derive(Clone, Debug)]
pub(crate) struct Fired {
    pub(crate) id: AlertId,
    pub(crate) fact: FactKey,
    pub(crate) rule: RuleId,
    pub(crate) seq: Seq,
}

impl Harness {
    pub(crate) async fn new() -> TestResult<Self> {
        Self::with_reader(|store, _| {
            let commits = store.writer().high_water();
            Arc::new(CommittedReader::new(store, commits))
        })
        .await
    }

    /// The harness with `wrap` around the real reader and store, such as a decorator counting
    /// reads on the clock.
    pub(crate) async fn with_reader(
        wrap: impl FnOnce(Arc<SqliteStore>, &ManualClock) -> Arc<dyn CommittedRead>,
    ) -> TestResult<Self> {
        let dir = TempDir::new()?;
        let clock = ManualClock::new(NOW);
        let store = Arc::new(
            SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
        );
        let tenant = store.ensure_default_tenant(NOW).await?;
        let other = store.create_tenant(&TenantSlug::new("other")?, NOW).await?;
        let tracked = Arc::new(Tracked {
            inner: wrap(Arc::clone(&store), &clock),
            in_flight: AtomicUsize::new(0),
        });
        let reader: Arc<dyn CommittedRead> = tracked.clone();
        let engine = Arc::new(RecordingEngine::default());
        let control: Arc<dyn EngineControl> = engine.clone();
        let pepper = Arc::new(SecretBox::new(Box::new([9; 32])));
        let base = support::app_ctx()?;
        let ctx = AppCtx {
            store: Arc::clone(&store),
            clock: Arc::new(clock.clone()),
            entitlements: base.entitlements,
            ingest: base.ingest,
            engine: control,
            committed: Arc::clone(&reader),
            storage: base.storage,
            enrich: base.enrich,
            discord_setup: base.discord_setup,
            health: base.health,
            market_search: base.market_search,
            wallet_status: base.wallet_status,
            public_replay: base.public_replay,
            destination_kinds: base.destination_kinds,
            api_key_pepper: Arc::clone(&pepper),
            settings: base.settings,
            metrics: base.metrics,
        };
        Ok(Self {
            app: server::app(ctx),
            store,
            clock,
            tenant,
            other,
            engine,
            reader,
            tracked,
            pepper,
            _dir: dir,
        })
    }

    /// Waits until every stream is parked on the clock: no read in flight and a sleeper waiting.
    /// Only then may a test move the clock by more than a read's 2 s limit.
    pub(crate) async fn parked(&self) {
        let parked = async {
            while self.tracked.in_flight.load(Ordering::SeqCst) > 0
                || self.clock.pending_sleepers() == 0
            {
                tokio::task::yield_now().await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(10), parked)
            .await
            .is_err()
        {
            unreachable!("no stream parked within 10 s");
        }
    }

    /// A new key of `tenant` with `scopes`, as the text a client sends.
    pub(crate) async fn key_of(&self, tenant: TenantId, scopes: &[ApiScope]) -> TestResult<String> {
        let key = ApiKey::generate()?;
        let scopes: ApiScopes = scopes.iter().copied().collect();
        let new = NewApiKey {
            id: key.id(),
            mac: key.mac(&ApiKeyPepper::from_bytes(&self.pepper)),
            grant: KeyGrant::new(scopes, None)?,
            expires_at: None,
        };
        self.store
            .create_api_key(tenant, &new, AuditActor::System, NOW)
            .await?;
        Ok(key.expose_secret().to_owned())
    }

    /// A new key of the default tenant.
    pub(crate) async fn key(&self, scopes: &[ApiScope]) -> TestResult<String> {
        self.key_of(self.tenant, scopes).await
    }

    /// A key that reads both topics.
    pub(crate) async fn reader_key(&self) -> TestResult<String> {
        self.key(&[ApiScope::EventsRead, ApiScope::AlertsRead])
            .await
    }

    pub(crate) async fn source(&self, name: &str) -> TestResult<SourceId> {
        let source = NewSource {
            name: SourceName::new(name)?,
        };
        Ok(self
            .store
            .create_source(
                self.tenant,
                &source,
                &Limits::default(),
                AuditActor::System,
                NOW,
            )
            .await?)
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        path: &str,
        key: Option<&str>,
    ) -> TestResult<Answer> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())?;
        if let Some(key) = key {
            request
                .headers_mut()
                .insert(AUTHORIZATION, format!("Bearer {key}").parse()?);
        }
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
        Ok(Answer {
            status,
            headers,
            body,
        })
    }

    pub(crate) async fn get(&self, path: &str, key: &str) -> TestResult<Answer> {
        self.request(Method::GET, path, Some(key)).await
    }

    /// Commits `items` in one batch and returns the highest `seq` it assigned.
    pub(crate) async fn commit(&self, items: Vec<BatchItem>, lane: BatchLane) -> TestResult<Seq> {
        let committed = self.store.commit_batch(Batch { items, lane }).await?;
        Ok(committed.last_seq.ok_or("the batch assigned no seq")?)
    }

    /// Commits an event of `tenant`: a connector event of `source`, or a system event.
    pub(crate) async fn event_of(
        &self,
        tenant: TenantId,
        kind: &str,
        severity: Severity,
        source: Option<SourceId>,
        lane: BatchLane,
    ) -> TestResult<Seq> {
        let event = self.new_event(tenant, kind, severity, source);
        self.commit(vec![BatchItem::Event(event)], lane).await
    }

    /// An event of `tenant` to commit: a connector event of `source`, or a system event.
    pub(crate) fn new_event(
        &self,
        tenant: TenantId,
        kind: &str,
        severity: Severity,
        source: Option<SourceId>,
    ) -> NewEvent {
        let now = self.clock.now();
        let id = EventId::new(now);
        let origin = match source {
            Some(source) => EventOrigin::Connector {
                tenant,
                source,
                dedup_key: DedupKey::assigned(id),
                severity,
            },
            None => EventOrigin::System { tenant, severity },
        };
        let payload = json!({
            "schema": "polyzing.event/v1",
            "id": id.to_string(),
            "type": kind,
            "severity": severity.as_str(),
        });
        NewEvent {
            id,
            origin,
            fact_key: FactKey::event(id),
            revision: 0,
            kind: kind.to_owned(),
            occurred_at: now,
            observed_at: now,
            content_hash: ContentHash::of_json(&payload),
            payload,
        }
    }

    /// Commits a system event of the default tenant.
    pub(crate) async fn event(&self, kind: &str, lane: BatchLane) -> TestResult<Seq> {
        self.event_of(self.tenant, kind, Severity::Warn, None, lane)
            .await
    }

    /// Commits a new alert of `tenant` and `rule`, with one pending, one filtered and one
    /// muted delivery row.
    pub(crate) async fn fire_of(
        &self,
        tenant: TenantId,
        rule: RuleId,
        severity: Severity,
        origin: AlertOrigin,
        lane: BatchLane,
    ) -> TestResult<Fired> {
        let (id, fact, alert) = self.new_alert(tenant, rule, severity, origin);
        let seq = self.commit(vec![BatchItem::Alert(alert)], lane).await?;
        Ok(Fired {
            id,
            fact,
            rule,
            seq,
        })
    }

    /// A new alert to commit, with its id and fact, as [`Harness::fire_of`] makes them.
    pub(crate) fn new_alert(
        &self,
        tenant: TenantId,
        rule: RuleId,
        severity: Severity,
        origin: AlertOrigin,
    ) -> (AlertId, FactKey, NewAlert) {
        let now = self.clock.now();
        let fact = FactKey::event(EventId::new(now));
        let id = alert_id(tenant, rule, &fact);
        let fired = transition(
            id,
            rule,
            NonZeroU32::MIN,
            TransitionKind::Fired,
            now,
            severity,
        );
        let mute = MuteId::new(now);
        let deliveries = [
            RouteOutcome::Pending(Notify::Push),
            RouteOutcome::Filtered,
            RouteOutcome::Muted(mute),
        ]
        .into_iter()
        .map(|outcome| {
            let destination = DestinationId::new(now);
            NewDelivery {
                id: delivery_id(fired.id, destination),
                transition: fired.id,
                destination,
                destination_kind: DestinationKind::Webhook,
                destination_generation: 1,
                decision: RouteDecision {
                    outcome,
                    digest: None,
                },
                render_spec: json!({}),
                due_at: now,
            }
        })
        .collect();
        let alert = NewAlert {
            tenant,
            fact_key: fact.clone(),
            fact_revision: 0,
            content_hash: ContentHash::of_json(&json!({"revision": 0})),
            finality: Finality::NotApplicable,
            origin,
            fired,
            event: None,
            deliveries,
        };
        (id, fact, alert)
    }

    /// Commits a new rule alert of the default tenant.
    pub(crate) async fn fire(&self, rule: RuleId, lane: BatchLane) -> TestResult<Fired> {
        self.fire_of(self.tenant, rule, Severity::Error, AlertOrigin::Rule, lane)
            .await
    }

    /// Commits transition `n` (`updated`) of the default tenant's alert `fired`.
    pub(crate) async fn update(&self, fired: &Fired, n: u32, lane: BatchLane) -> TestResult<Seq> {
        let n = NonZeroU32::new(n).ok_or("n is 0")?;
        let revision = u16::try_from(n.get())?;
        let update = NewTransition {
            tenant: self.tenant,
            fact_revision: revision,
            content_hash: ContentHash::of_json(&json!({ "revision": revision })),
            finality: Finality::NotApplicable,
            transition: transition(
                fired.id,
                fired.rule,
                n,
                TransitionKind::Updated,
                self.clock.now(),
                Severity::Critical,
            ),
            event: None,
            deliveries: Vec::new(),
        };
        self.commit(vec![BatchItem::Transition(update)], lane).await
    }

    /// Prunes `tenant`'s `topic` through `through` as the pruner would: deletes its events up
    /// to there and records the retention mark.
    pub(crate) async fn prune(
        &self,
        tenant: TenantId,
        topic: StreamTopic,
        through: Seq,
    ) -> TestResult {
        self.prune_keeping(tenant, topic, through, &[]).await
    }

    /// [`Harness::prune`], except that the events in `keep` survive, as rows an open alert or a
    /// pending delivery references do (A §10.4).
    pub(crate) async fn prune_keeping(
        &self,
        tenant: TenantId,
        topic: StreamTopic,
        through: Seq,
        keep: &[Seq],
    ) -> TestResult {
        let kept: Vec<String> = keep.iter().map(|seq| seq.get().to_string()).collect();
        let kept = kept.join(", ");
        let tenant: String = tenant
            .as_uuid()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let through = through.get();
        let delete = match topic {
            StreamTopic::Events => {
                format!(
                    "DELETE FROM events WHERE tenant_id = X'{tenant}' AND seq <= {through}
                     AND seq NOT IN ({kept});"
                )
            }
            StreamTopic::Alerts => String::new(),
        };
        let sql = format!(
            "{delete}
             INSERT INTO retention_marks (tenant_id, topic, pruned_through_seq)
             VALUES (X'{tenant}', '{topic}', {through})
             ON CONFLICT (tenant_id, topic)
             DO UPDATE SET pruned_through_seq = excluded.pruned_through_seq;",
            topic = topic.as_str(),
        );
        self.store
            .writer()
            .run(WriteLane::Control, move |tx, _| {
                tx.execute_batch(&sql)
                    .map_err(|error| StoreError::Backend(error.into()))
            })
            .await?;
        Ok(())
    }
}

fn transition(
    alert: AlertId,
    rule: RuleId,
    n: NonZeroU32,
    kind: TransitionKind,
    at: UtcMillis,
    severity: Severity,
) -> AlertTransition {
    let mut facts = Map::new();
    facts.insert("n".to_owned(), n.get().into());
    AlertTransition {
        alert_id: alert,
        id: transition_id(alert, n),
        n,
        kind,
        at,
        rule_id: rule,
        rule_version: RuleVersion::FIRST,
        severity,
        facts,
        corrects: None,
    }
}

/// The `seq` a cursor text names, for comparisons: `c1_` and 16 hex digits, or `c2_` and 48 whose
/// first 16 are the `seq`.
pub(crate) fn cursor_seq(cursor: &str) -> TestResult<i64> {
    let digits = match (cursor.strip_prefix("c1_"), cursor.strip_prefix("c2_")) {
        (Some(digits), _) if digits.len() == 16 => digits,
        (_, Some(digits)) if digits.len() == 48 => digits.get(..16).ok_or("short")?,
        _ => return Err(format!("not a cursor: {cursor}").into()),
    };
    Ok(i64::from_str_radix(digits, 16)?)
}

/// The cursor text after `seq`.
pub(crate) fn cursor(seq: Seq) -> String {
    format!("c1_{:016x}", seq.get())
}

// --- The tests --------------------------------------------------------------------------------

/// Pages `path` (which ends in `?` or `&`) from `after`, following `next` while `more` is set,
/// and returns the items under `key` and the last `next`.
async fn pages(
    h: &Harness,
    path: &str,
    key: &str,
    items: &str,
    after: Option<String>,
) -> TestResult<(Vec<Value>, String)> {
    let mut all = Vec::new();
    let mut after = after;
    for _ in 0..100 {
        let url = match &after {
            Some(cursor) => format!("{path}after={cursor}"),
            None => path.to_owned(),
        };
        let answer = h.get(&url, key).await?;
        assert_eq!(answer.status, StatusCode::OK, "{url}: {}", answer.text());
        let body = answer.json();
        all.extend(body[items].as_array().ok_or("no items")?.iter().cloned());
        let next = body["next"].as_str().ok_or("no next")?.to_owned();
        after = Some(next.clone());
        if body["more"] == false {
            return Ok((all, next));
        }
    }
    Err("more than 100 pages".into())
}

#[tokio::test]
async fn events_pull_in_commit_order_page_by_page_and_filter() {
    let h = Harness::new().await.unwrap();
    let key = h.key(&[ApiScope::EventsRead]).await.unwrap();
    let empty = h.get("/v1/events", &key).await.unwrap();
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(
        empty.json(),
        json!({"events": [], "next": "c1_0000000000000000", "more": false, "gap": false})
    );
    let deploys = h.source("deploys").await.unwrap();
    let ci = h.source("ci").await.unwrap();
    let mut expected = Vec::new();
    for (index, (kind, source)) in [
        ("deploy.started", Some(deploys)),
        ("ci.failed", Some(ci)),
        ("system.flood", None),
        ("deploy.finished", Some(deploys)),
        ("ci.passed", Some(ci)),
    ]
    .into_iter()
    .enumerate()
    {
        let lane = if index % 2 == 0 {
            BatchLane::Control
        } else {
            BatchLane::Facts
        };
        let seq = h
            .event_of(h.tenant, kind, Severity::Info, source, lane)
            .await
            .unwrap();
        expected.push((kind, seq));
        // Another tenant's events are never listed.
        h.event_of(h.other, kind, Severity::Info, None, lane)
            .await
            .unwrap();
    }
    let (events, next) = pages(&h, "/v1/events?limit=2&", &key, "events", None)
        .await
        .unwrap();
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    assert_eq!(
        kinds,
        expected.iter().map(|(kind, _)| *kind).collect::<Vec<_>>()
    );
    assert!(cursor_seq(&next).unwrap() >= expected.last().unwrap().1.get());

    let page = h.get("/v1/events?limit=2", &key).await.unwrap().json();
    assert_eq!(page["events"].as_array().unwrap().len(), 2);
    assert_eq!(page["more"], true);
    assert_eq!(page["next"], cursor(expected[1].1));

    let (deploy_events, _) = pages(&h, "/v1/events?kinds=deploy.*&", &key, "events", None)
        .await
        .unwrap();
    let kinds: Vec<&str> = deploy_events
        .iter()
        .filter_map(|e| e["type"].as_str())
        .collect();
    assert_eq!(kinds, ["deploy.started", "deploy.finished"]);
    let path = format!("/v1/events?sources={ci}&");
    let (ci_events, _) = pages(&h, &path, &key, "events", None).await.unwrap();
    let kinds: Vec<&str> = ci_events
        .iter()
        .filter_map(|e| e["type"].as_str())
        .collect();
    assert_eq!(kinds, ["ci.failed", "ci.passed"]);

    // Resuming after the third event returns the last two only, and the tail is empty.
    let (rest, _) = pages(
        &h,
        "/v1/events?",
        &key,
        "events",
        Some(cursor(expected[2].1)),
    )
    .await
    .unwrap();
    assert_eq!(rest.len(), 2);
    let (none, tail) = pages(&h, "/v1/events?", &key, "events", Some(next.clone()))
        .await
        .unwrap();
    assert!(none.is_empty());
    assert_eq!(tail, next);
}

#[tokio::test]
async fn pull_parameters_are_validated() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    for (path, pointer) in [
        ("/v1/events?limit=0", "/limit"),
        ("/v1/events?limit=1001", "/limit"),
        ("/v1/events?limit=-1", "/limit"),
        ("/v1/events?limit=ten", "/limit"),
        ("/v1/events?after=12", "/after"),
        ("/v1/events?after=c1_00000000000000zz", "/after"),
        ("/v1/events?after=c1_000000000000000A", "/after"),
        ("/v1/events?kinds=Deploy", "/kinds"),
        ("/v1/events?kinds=a,,b", "/kinds"),
        (
            "/v1/events?sources=evt_00000000000000000000000000000000",
            "/sources",
        ),
        ("/v1/events?limit=1&limit=2", "/limit"),
        ("/v1/events?rule=x", "/rule"),
        ("/v1/alerts?rule=nope", "/rule"),
        ("/v1/alerts?kinds=a", "/kinds"),
        ("/v1/alerts/alr_00000000000000000000000000000000?x=1", "/x"),
    ] {
        let answer = h.get(path, &key).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        let body = answer.json();
        assert_eq!(body["type"], "/validation", "{path}");
        assert_eq!(body["errors"][0]["pointer"], pointer, "{path}: {body}");
    }
    let many = vec!["a"; 101].join(",");
    let answer = h
        .get(&format!("/v1/events?kinds={many}"), &key)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    for path in [
        "/v1/events?limit=1",
        "/v1/events?limit=1000",
        "/v1/events?kinds=&sources=&after=",
        "/v1/events?after=c1_0000000000000000",
        "/v1/events?after=c1_7fffffffffffffff",
    ] {
        let answer = h.get(path, &key).await.unwrap();
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text());
    }
}

#[tokio::test]
async fn a_pull_below_the_retention_mark_answers_a_gap_but_a_first_pull_does_not() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let mut seqs = Vec::new();
    for _ in 0..4 {
        seqs.push(h.event("app.deploy", BatchLane::Facts).await.unwrap());
    }
    h.prune(h.tenant, StreamTopic::Events, seqs[1])
        .await
        .unwrap();
    let gap = h
        .get("/v1/events?after=c1_0000000000000000", &key)
        .await
        .unwrap()
        .json();
    assert_eq!(gap["gap"], true);
    assert_eq!(gap["more"], false);
    assert_eq!(
        gap["events"].as_array().unwrap().len(),
        2,
        "the rows after the mark"
    );
    assert_eq!(gap["next"], cursor(seqs[3]));
    let first = h.get("/v1/events", &key).await.unwrap().json();
    assert_eq!(first["gap"], false);
    assert_eq!(first["events"].as_array().unwrap().len(), 2);
    assert_eq!(first["next"], cursor(seqs[3]));
    // The alerts topic has no mark: no gap there.
    let alerts = h
        .get("/v1/alerts?after=c1_0000000000000000", &key)
        .await
        .unwrap()
        .json();
    assert_eq!(alerts["gap"], false);
}

#[tokio::test]
async fn alerts_pull_as_alert_payloads_with_detail_transitions_and_deliveries() {
    let h = Harness::new().await.unwrap();
    let key = h.key(&[ApiScope::AlertsRead]).await.unwrap();
    let rule = RuleId::new(NOW);
    let other_rule = RuleId::new(NOW);
    let first = h.fire(rule, BatchLane::Facts).await.unwrap();
    let second = h.fire(other_rule, BatchLane::Control).await.unwrap();
    let updated = h.update(&first, 2, BatchLane::Control).await.unwrap();
    let foreign = h
        .fire_of(
            h.other,
            rule,
            Severity::Info,
            AlertOrigin::Rule,
            BatchLane::Facts,
        )
        .await
        .unwrap();

    let (alerts, _) = pages(&h, "/v1/alerts?limit=1&", &key, "alerts", None)
        .await
        .unwrap();
    let seen: Vec<(String, String)> = alerts
        .iter()
        .map(|a| {
            (
                a["alert_id"].as_str().unwrap().to_owned(),
                a["type"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (first.id.to_string(), "alert.fired".to_owned()),
            (second.id.to_string(), "alert.fired".to_owned()),
            (first.id.to_string(), "alert.updated".to_owned()),
        ]
    );
    assert_eq!(alerts[0]["schema"], "polyzing.alert/v1");
    assert_eq!(
        alerts[0]["rule"],
        json!({"id": rule.to_string(), "version": 1})
    );
    assert_eq!(alerts[2]["severity"], "critical");
    assert_eq!(alerts[2]["transition"]["n"], 2);

    let path = format!("/v1/alerts?rule={rule}&");
    let (of_rule, next) = pages(&h, &path, &key, "alerts", None).await.unwrap();
    let of_rule: Vec<&str> = of_rule.iter().filter_map(|a| a["type"].as_str()).collect();
    assert_eq!(of_rule, ["alert.fired", "alert.updated"]);
    // The cursor moves past the rows the filter skipped, up to the high-water mark.
    assert_eq!(next, cursor(foreign.seq));
    assert!(first.seq < second.seq && second.seq < updated && updated < foreign.seq);

    let detail = h
        .get(&format!("/v1/alerts/{}", first.id), &key)
        .await
        .unwrap();
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text());
    assert_eq!(
        detail.json(),
        json!({
            "id": first.id.to_string(),
            "rule": {"id": rule.to_string(), "version": 1},
            "fact_key": first.fact.as_str(),
            "severity": "critical",
            "state": "open",
            "finality": "not_applicable",
            "origin": "rule",
            "flood": null,
            "created_at": "2025-11-24T16:00:00.000Z",
            "acknowledged_at": null,
            "last_transition": {"n": 2, "type": "alert.updated", "at": "2025-11-24T16:00:00.000Z"},
        })
    );

    let transitions = h
        .get(&format!("/v1/alerts/{}/transitions", first.id), &key)
        .await
        .unwrap()
        .json();
    let types: Vec<&str> = transitions["transitions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["type"].as_str())
        .collect();
    assert_eq!(types, ["alert.fired", "alert.updated"]);

    let deliveries = h
        .get(&format!("/v1/alerts/{}/deliveries", first.id), &key)
        .await
        .unwrap()
        .json();
    let rows = deliveries["deliveries"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let mut statuses: Vec<(&str, Value)> = rows
        .iter()
        .map(|row| (row["status"].as_str().unwrap(), row["reason"].clone()))
        .collect();
    statuses.sort_by_key(|(status, _)| *status);
    assert_eq!(statuses[0], ("filtered", Value::Null));
    assert_eq!(statuses[1].0, "muted");
    assert!(statuses[1].1.as_str().unwrap().starts_with("mut_"));
    assert_eq!(statuses[2], ("pending", Value::Null));
    for row in rows {
        assert_eq!(row["attempts"], 0);
        assert_eq!(row["transition_id"].as_str().unwrap().len(), 36);
        assert_eq!(row["created_at"], "2025-11-24T16:00:00.000Z");
        assert_eq!(row["external_id"], Value::Null);
    }

    // Another tenant's alert, an unknown id and a malformed id are all 404.
    for path in [
        format!("/v1/alerts/{}", foreign.id),
        format!("/v1/alerts/{}/transitions", foreign.id),
        format!("/v1/alerts/{}/deliveries", foreign.id),
        format!("/v1/alerts/{}", AlertId::from_uuid(uuid_of(7))),
        "/v1/alerts/nope".to_owned(),
        format!("/v1/alerts/{}", rule),
    ] {
        let answer = h.get(&path, &key).await.unwrap();
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
}

fn uuid_of(byte: u8) -> uuid::Uuid {
    uuid::Uuid::from_bytes([byte; 16])
}

#[tokio::test]
async fn acknowledging_clears_the_banner_state_and_lifts_flood_holds() {
    let h = Harness::new().await.unwrap();
    let key = h.key(&[ApiScope::AlertsRead]).await.unwrap();
    let system = h.store.ensure_system_rule(h.tenant, NOW).await.unwrap();
    let warning = h
        .fire_of(
            h.tenant,
            system,
            Severity::Warn,
            AlertOrigin::Rule,
            BatchLane::Facts,
        )
        .await
        .unwrap();
    let destination = DestinationId::new(NOW);
    let flood = h
        .fire_of(
            h.tenant,
            system,
            Severity::Warn,
            AlertOrigin::FloodTrip {
                destination,
                until_acknowledged: true,
            },
            BatchLane::Facts,
        )
        .await
        .unwrap();
    let ordinary = h.fire(RuleId::new(NOW), BatchLane::Facts).await.unwrap();
    let banner = |h: &Harness| {
        let filter = AlertFilter {
            rules: vec![system],
            acknowledged: Some(false),
            ..AlertFilter::default()
        };
        let store = Arc::clone(&h.store);
        let tenant = h.tenant;
        async move {
            let limit = NonZeroU32::new(10).unwrap();
            let alerts = store
                .recent_alerts(tenant, None, &filter, limit)
                .await
                .unwrap();
            let mut ids: Vec<AlertId> = alerts.into_iter().map(|alert| alert.id).collect();
            ids.sort_unstable();
            ids
        }
    };
    let mut both = vec![warning.id, flood.id];
    both.sort_unstable();
    assert_eq!(banner(&h).await, both);

    h.clock.advance(std::time::Duration::from_secs(60));
    let answer = h
        .request(
            Method::POST,
            &format!("/v1/alerts/{}/ack", warning.id),
            Some(&key),
        )
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text());
    assert_eq!(banner(&h).await, [flood.id]);
    assert!(
        h.engine.acks().is_empty(),
        "a plain system alert holds nothing"
    );
    let detail = h
        .get(&format!("/v1/alerts/{}", warning.id), &key)
        .await
        .unwrap()
        .json();
    assert_eq!(detail["acknowledged_at"], "2025-11-24T16:01:00.000Z");

    // Twice keeps the first time.
    h.clock.advance(std::time::Duration::from_secs(60));
    let again = h
        .request(
            Method::POST,
            &format!("/v1/alerts/{}/ack", warning.id),
            Some(&key),
        )
        .await
        .unwrap();
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    let detail = h
        .get(&format!("/v1/alerts/{}", warning.id), &key)
        .await
        .unwrap()
        .json();
    assert_eq!(detail["acknowledged_at"], "2025-11-24T16:01:00.000Z");

    // A flood trip whose engine is stopping: recorded, 503, and a retry reaches the engine.
    h.engine.stopped.store(true, Ordering::SeqCst);
    let refused = h
        .request(
            Method::POST,
            &format!("/v1/alerts/{}/ack", flood.id),
            Some(&key),
        )
        .await
        .unwrap();
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.headers.contains_key("retry-after"));
    assert!(banner(&h).await.is_empty());
    h.engine.stopped.store(false, Ordering::SeqCst);
    let retried = h
        .request(
            Method::POST,
            &format!("/v1/alerts/{}/ack", flood.id),
            Some(&key),
        )
        .await
        .unwrap();
    assert_eq!(retried.status, StatusCode::NO_CONTENT);
    assert_eq!(h.engine.acks(), [(h.tenant, flood.id)]);
    let detail = h
        .get(&format!("/v1/alerts/{}", flood.id), &key)
        .await
        .unwrap()
        .json();
    assert_eq!(detail["origin"], "flood_trip");
    assert_eq!(
        detail["flood"],
        json!({"destination_id": destination.to_string(), "until_acknowledged": true})
    );

    // An ordinary rule alert is not acknowledged; nor is another tenant's or an unknown one.
    let conflict = h
        .request(
            Method::POST,
            &format!("/v1/alerts/{}/ack", ordinary.id),
            Some(&key),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(conflict.json()["type"], "/conflict");
    let other_system = h.store.ensure_system_rule(h.other, NOW).await.unwrap();
    let foreign = h
        .fire_of(
            h.other,
            other_system,
            Severity::Warn,
            AlertOrigin::Rule,
            BatchLane::Facts,
        )
        .await
        .unwrap();
    for id in [foreign.id.to_string(), "nope".to_owned()] {
        let answer = h
            .request(Method::POST, &format!("/v1/alerts/{id}/ack"), Some(&key))
            .await
            .unwrap();
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{id}");
    }
    let other_detail = h.store.alert(h.other, foreign.id).await.unwrap().unwrap();
    assert_eq!(other_detail.summary.acknowledged_at, None);
}

#[tokio::test]
async fn pull_and_acknowledge_need_their_scopes() {
    let h = Harness::new().await.unwrap();
    let system = h.store.ensure_system_rule(h.tenant, NOW).await.unwrap();
    let alert = h
        .fire_of(
            h.tenant,
            system,
            Severity::Warn,
            AlertOrigin::Rule,
            BatchLane::Facts,
        )
        .await
        .unwrap();
    let events_only = h.key(&[ApiScope::EventsRead]).await.unwrap();
    let alerts_only = h.key(&[ApiScope::AlertsRead]).await.unwrap();
    let writer = h
        .key(&[
            ApiScope::RulesRead,
            ApiScope::RulesWrite,
            ApiScope::DestinationsManage,
        ])
        .await
        .unwrap();
    let alert_paths = [
        (Method::GET, "/v1/alerts".to_owned()),
        (Method::GET, format!("/v1/alerts/{}", alert.id)),
        (Method::GET, format!("/v1/alerts/{}/transitions", alert.id)),
        (Method::GET, format!("/v1/alerts/{}/deliveries", alert.id)),
        (Method::POST, format!("/v1/alerts/{}/ack", alert.id)),
    ];
    for (method, path) in &alert_paths {
        for key in [&events_only, &writer] {
            let answer = h.request(method.clone(), path, Some(key)).await.unwrap();
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{method} {path}");
            assert_eq!(answer.json()["type"], "/forbidden-scope");
        }
        // A request without a key is a session request; a POST fails its CSRF checks first.
        let anonymous = h.request(method.clone(), path, None).await.unwrap();
        let refused = if *method == Method::POST {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::UNAUTHORIZED
        };
        assert_eq!(anonymous.status, refused, "{method} {path}");
    }
    for key in [&alerts_only, &writer] {
        let answer = h.get("/v1/events", key).await.unwrap();
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        h.get("/v1/events", &events_only).await.unwrap().status,
        StatusCode::OK
    );
    assert_eq!(
        h.get("/v1/alerts", &alerts_only).await.unwrap().status,
        StatusCode::OK
    );
    // A key of another tenant sees nothing of this one.
    let foreign = h.key_of(h.other, &[ApiScope::AlertsRead]).await.unwrap();
    let answer = h
        .get(&format!("/v1/alerts/{}", alert.id), &foreign)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    let page = h.get("/v1/alerts", &foreign).await.unwrap().json();
    assert_eq!(page["alerts"], json!([]));
}

#[tokio::test]
async fn a_key_in_the_query_string_is_rejected() {
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let shouted = key.replacen("pzk_", "PZK_", 1);
    for path in [
        format!("/v1/events?api_key={key}"),
        format!("/v1/events?access_token={key}"),
        format!("/v1/events?kinds={key}"),
        format!("/v1/alerts?{key}"),
        format!("/v1/alerts?token={shouted}"),
        format!("/v1/alerts/alr_00000000000000000000000000000000?key={key}"),
        format!("/v1/stream?api_key={key}"),
        format!("/v1/stream?after={}", key.replace('_', "%5F")),
    ] {
        // Without a header, the key in the URL is never taken as a credential.
        let anonymous = h.request(Method::GET, &path, None).await.unwrap();
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{path}");
        // With a valid header, the request is still refused, and the key is not echoed.
        let answer = h.get(&path, &key).await.unwrap();
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        let text = answer.text();
        assert!(text.contains("never in a URL"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("pzk_"), "{text}");
    }
}

#[tokio::test]
async fn a_first_pull_returns_rows_protected_below_the_retention_mark_once_and_no_gap() {
    // Review round 1, item 4: rows an open alert or pending delivery references survive the
    // pruner (A §10.4), so retained rows can sit below a later retention mark.
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    let mut seqs = Vec::new();
    for _ in 0..4 {
        seqs.push(h.event("app.deploy", BatchLane::Facts).await.unwrap());
    }
    h.prune_keeping(h.tenant, StreamTopic::Events, seqs[2], &[seqs[1]])
        .await
        .unwrap();
    let mut seen = Vec::new();
    let mut gaps = Vec::new();
    let mut path = "/v1/events?limit=1".to_owned();
    for _ in 0..10 {
        let page = h.get(&path, &key).await.unwrap().json();
        for event in page["events"].as_array().unwrap() {
            seen.push(event["id"].as_str().unwrap().to_owned());
        }
        gaps.push(page["gap"].clone());
        if page["more"] == false {
            break;
        }
        path = format!(
            "/v1/events?limit=1&after={}",
            page["next"].as_str().unwrap()
        );
    }
    let survivors = h
        .get("/v1/events?limit=10&after=c1_0000000000000000", &key)
        .await
        .unwrap()
        .json();
    let expected: Vec<String> = survivors["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        expected.len(),
        2,
        "the protected row and the one after the mark"
    );
    assert_eq!(seen, expected, "each retained row once, oldest first");
    assert!(gaps.iter().all(|gap| *gap == false), "{gaps:?}");
    // A cursor from before the prune is told of the gap, once, and still gets the survivor.
    assert_eq!(survivors["gap"], true);
    let first = h
        .get("/v1/events?limit=1&after=c1_0000000000000000", &key)
        .await
        .unwrap()
        .json();
    assert_eq!(first["gap"], true);
    assert_eq!(first["events"][0]["id"], expected[0].as_str());
    let path = format!(
        "/v1/events?limit=1&after={}",
        first["next"].as_str().unwrap()
    );
    let second = h.get(&path, &key).await.unwrap().json();
    assert_eq!(second["gap"], false);
    assert_eq!(second["events"][0]["id"], expected[1].as_str());
}

#[tokio::test]
async fn only_a_value_shaped_like_a_key_is_refused_in_the_query() {
    // Review round 1, item 6: a kind filter that merely contains `pzk_` is a filter.
    let h = Harness::new().await.unwrap();
    let key = h.reader_key().await.unwrap();
    for path in [
        "/v1/events?kinds=app.pzk_status",
        "/v1/events?kinds=pzk_x,pzk_,pzk_*",
    ] {
        let answer = h.get(path, &key).await.unwrap();
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text());
    }
    // The shape of a key with one character short or long is no key.
    let short = &key[..key.len() - 1];
    let answer = h
        .get(&format!("/v1/events?kinds={short}"), &key)
        .await
        .unwrap();
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        answer.json()["errors"][0]["pointer"],
        "/kinds",
        "a bad kind, not a key"
    );
}
