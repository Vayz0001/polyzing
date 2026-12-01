//! U14: ingest statuses by body shape, auth before body, 422, 429, 503, sources, keys and test
//! events, with a fake `IngestSink`.
//!
//! Requests go through the production app (`server::app`, every layer included) over the real
//! SQLite store. The engine's intake is [`FakeSink`], which keeps every batch it gets and decides
//! duplicates and conflicts by source, dedup key and content hash as the engine does.

use std::convert::Infallible;
use std::error::Error;
use std::future::ready;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN, RETRY_AFTER,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use futures_util::stream;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKey, ApiKeyPepper, PasswordHash};
use polyzing_core::entitlements::{ApiRate, Cap, ConfigEntitlements, Limits};
use polyzing_core::event::connector::{DedupKey, ItemOutcome};
use polyzing_core::event::fact::ContentHash;
use polyzing_core::ids::{ApiKeyId, EventId, SourceId, TenantId};
use polyzing_core::seams::{EngineUnavailable, IngestBatch, IngestSink, Lane, SubmitOutcome};
use polyzing_core::severity::Severity;
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, AuditAction, AuditActor, AuditLog, AuditTarget, KeyGrant, NewApiKey,
    NewSource, SessionStore, SourceName, SourcePatch, SourceStatus, SourceStore, UserStore,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::AppCtx;
use polyzing_web::{csrf, server, session};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::support::{self, TestStore};

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
/// The Host every request is sent to, and the Origin of the Owner's browser.
const HOST_NAME: &str = "localhost:18080";
const SITE: &str = "http://localhost:18080";
/// The id the doc examples use; the conflict golden names it.
const EXAMPLE_ID: &str = "evt_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f";
const MINIMAL: &str = r#"{"kind":"app.deploy","title":"Deployed"}"#;

/// What a helper failed on, outside the assertions.
type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

// --- The engine's intake ------------------------------------------------------------------------

/// How the fake engine answers.
#[derive(Clone, Copy, Debug)]
enum Mode {
    /// As the engine: duplicates and conflicts by source, dedup key and content hash.
    Engine,
    /// Every batch refused, nothing kept.
    Refuse(EngineUnavailable),
    /// Every event answered with this outcome.
    Answer(ItemOutcome),
}

/// The engine's intake, faked: every batch it takes, and the keyed events it retains.
struct FakeSink {
    state: Mutex<SinkState>,
}

struct SinkState {
    mode: Mode,
    batches: Vec<IngestBatch>,
    retained: Vec<(SourceId, String, ContentHash, EventId)>,
}

impl FakeSink {
    fn new() -> Self {
        Self {
            state: Mutex::new(SinkState {
                mode: Mode::Engine,
                batches: Vec::new(),
                retained: Vec::new(),
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, SinkState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, mode: Mode) {
        self.state().mode = mode;
    }

    /// Every batch taken, oldest first.
    fn batches(&self) -> Vec<IngestBatch> {
        self.state().batches.clone()
    }
}

impl IngestSink for FakeSink {
    fn submit(
        &self,
        batch: IngestBatch,
    ) -> BoxFuture<'_, Result<SubmitOutcome, EngineUnavailable>> {
        let mut state = self.state();
        let items = match state.mode {
            Mode::Refuse(refusal) => return Box::pin(ready(Err(refusal))),
            Mode::Answer(outcome) => vec![outcome; batch.events().len()],
            Mode::Engine => {
                let mut items = Vec::new();
                for event in batch.events() {
                    let hash = event.event.content_hash();
                    let outcome = match event.event.dedup_key().client() {
                        None => ItemOutcome::Created(event.id),
                        Some(key) => {
                            let found = state.retained.iter().find(|(source, retained, ..)| {
                                *source == batch.source() && retained == key
                            });
                            match found {
                                Some((.., kept, id)) if *kept == hash => {
                                    ItemOutcome::Duplicate(*id)
                                }
                                Some((.., id)) => ItemOutcome::Conflict(*id),
                                None => {
                                    let row = (batch.source(), key.to_owned(), hash, event.id);
                                    state.retained.push(row);
                                    ItemOutcome::Created(event.id)
                                }
                            }
                        }
                    };
                    items.push(outcome);
                }
                items
            }
        };
        state.batches.push(batch);
        Box::pin(ready(Ok(SubmitOutcome { items })))
    }
}

// --- The app ------------------------------------------------------------------------------------

/// The production app over a fresh database with the default tenant, and what tests reach into.
struct Harness {
    app: Router,
    store: Arc<TestStore>,
    clock: ManualClock,
    tenant: TenantId,
    sink: Arc<FakeSink>,
    /// The pepper of the app's `api_key_pepper`, for keys stored directly.
    pepper: ApiKeyPepper,
    _dir: TempDir,
}

async fn harness() -> TestResult<Harness> {
    harness_with(Limits::default()).await
}

async fn harness_with(limits: Limits) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let store = Arc::new(TestStore::open(dir.path(), Arc::new(clock.clone())).await?);
    let tenant = store.ensure_default_tenant(NOW).await?;
    let sink = Arc::new(FakeSink::new());
    let base = support::app_ctx()?;
    let pepper = ApiKeyPepper::from_bytes(&base.api_key_pepper);
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock.clone()),
        entitlements: Arc::new(ConfigEntitlements::new(limits)),
        ingest: Arc::clone(&sink) as Arc<dyn IngestSink>,
        engine: base.engine,
        committed: base.committed,
        storage: base.storage,
        enrich: base.enrich,
        discord_setup: base.discord_setup,
        health: base.health,
        market_search: base.market_search,
        wallet_status: base.wallet_status,
        public_replay: base.public_replay,
        destination_kinds: base.destination_kinds,
        api_key_pepper: base.api_key_pepper,
        settings: base.settings,
        metrics: base.metrics,
    };
    Ok(Harness {
        app: server::app(ctx),
        store,
        clock,
        tenant,
        sink,
        pepper,
        _dir: dir,
    })
}

/// The Owner's browser: its session cookie and CSRF token.
struct Browser {
    cookie: String,
    csrf: String,
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> TestResult<Answer> {
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1024 * 1024).await?;
        Ok(Answer {
            status,
            headers,
            body,
        })
    }

    /// Creates a source named `name`.
    async fn source(&self, name: &str) -> TestResult<SourceId> {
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

    /// Stores a new key with `scopes` and `source`.
    async fn key(&self, scopes: &[ApiScope], source: Option<SourceId>) -> TestResult<ApiKey> {
        let key = ApiKey::generate()?;
        let new = NewApiKey {
            id: key.id(),
            mac: key.mac(&self.pepper),
            grant: KeyGrant::new(scopes.iter().copied().collect(), source)?,
            expires_at: None,
        };
        self.store
            .create_api_key(self.tenant, &new, AuditActor::System, NOW)
            .await?;
        Ok(key)
    }

    /// A new source named `name` and an `events:write` key for it.
    async fn writer(&self, name: &str) -> TestResult<(SourceId, ApiKey)> {
        let source = self.source(name).await?;
        Ok((
            source,
            self.key(&[ApiScope::EventsWrite], Some(source)).await?,
        ))
    }

    /// Creates the Owner and signs a browser in, as login would.
    async fn browser(&self) -> TestResult<Browser> {
        let password = PasswordHash::hash(&"correct horse battery staple".to_owned().into())?;
        let user = self
            .store
            .create_owner(self.tenant, &password, AuditActor::System, NOW)
            .await?;
        let revision = self
            .store
            .owner_credentials(self.tenant)
            .await?
            .ok_or("no owner")?
            .revision;
        let (token, new) = session::new_session(user, revision, NOW)?;
        self.store
            .create_session(self.tenant, &new, AuditActor::System)
            .await?;
        Ok(Browser {
            cookie: format!("{}={}", session::SESSION_COOKIE, token.expose_secret()),
            csrf: csrf::encode(&new.csrf),
        })
    }

    /// The tenant's audit actions, oldest first, without the entries of the harness's own
    /// store writes, which act as `AuditActor::System`.
    async fn audit(&self) -> TestResult<Vec<AuditAction>> {
        let limit = NonZeroU32::new(100).ok_or("zero")?;
        let mut entries = self.store.audit_entries(self.tenant, limit).await?;
        entries.reverse();
        Ok(entries
            .into_iter()
            .filter(|entry| entry.actor != AuditActor::System)
            .map(|entry| entry.action)
            .collect())
    }
}

/// An answer, read whole.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Answer {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or_default()
    }

    fn json(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    fn header(&self, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// The body of a problem of `problem_type` with `status`.
    fn problem(&self, status: StatusCode, problem_type: &str) -> TestResult<Value> {
        assert_eq!(self.status, status, "{}", self.text());
        assert_eq!(self.header(CONTENT_TYPE), Some("application/problem+json"));
        let body = self.json()?;
        assert_eq!(body["type"], problem_type, "{body}");
        assert_eq!(body["status"], status.as_u16());
        Ok(body)
    }

    /// The pointers of a `/validation` problem, in order.
    fn pointers(&self) -> TestResult<Vec<String>> {
        let body = self.problem(StatusCode::UNPROCESSABLE_ENTITY, "/validation")?;
        let errors = body["errors"].as_array().ok_or("no errors")?;
        Ok(errors
            .iter()
            .map(|error| error["pointer"].as_str().unwrap_or("?").to_owned())
            .collect())
    }
}

/// A request to `path` as a non-browser client sends it.
fn request(method: Method, path: &str, body: impl Into<Body>) -> TestResult<Request<Body>> {
    Ok(Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, HOST_NAME)
        .header(CONTENT_TYPE, "application/json")
        .body(body.into())?)
}

/// `request` with `Authorization: Bearer <key>`.
fn with_key(mut request: Request<Body>, key: &ApiKey) -> TestResult<Request<Body>> {
    let value = format!("Bearer {}", key.expose_secret());
    request.headers_mut().insert(AUTHORIZATION, value.parse()?);
    Ok(request)
}

/// `POST /v1/events` with `body` and `key`.
fn ingest(key: &ApiKey, body: impl Into<Body>) -> TestResult<Request<Body>> {
    with_key(request(Method::POST, "/v1/events", body)?, key)
}

/// `request` from the Owner's browser: its cookie, its CSRF token and this site's Origin.
fn as_owner(mut request: Request<Body>, browser: &Browser) -> TestResult<Request<Body>> {
    let headers = request.headers_mut();
    headers.insert(COOKIE, browser.cookie.parse()?);
    headers.insert(csrf::CSRF_HEADER, browser.csrf.parse()?);
    headers.insert(ORIGIN, SITE.parse()?);
    Ok(request)
}

/// A body that records whether it was read: 300 KiB of spaces, over the API's cap.
fn watched_oversized_body() -> (Body, Arc<AtomicBool>) {
    let read = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&read);
    let chunk = stream::once(async move {
        flag.store(true, Ordering::SeqCst);
        Ok::<_, Infallible>(Bytes::from(vec![b' '; 300 * 1024]))
    });
    (Body::from_stream(chunk), read)
}

fn rate(per_second: u32, burst: u32) -> TestResult<ApiRate> {
    Ok(ApiRate {
        per_second: NonZeroU32::new(per_second).ok_or("zero")?,
        burst: NonZeroU32::new(burst).ok_or("zero")?,
    })
}

/// Compares `value`, pretty-printed, with the example file `name` byte for byte;
/// `UPDATE_GOLDENS=1` writes it first.
fn golden(name: &str, value: &Value) -> TestResult {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/openapi/examples")
        .join(format!("{name}.json"));
    let rendered = serde_json::to_string_pretty(value)? + "\n";
    if std::env::var_os("UPDATE_GOLDENS").is_some() {
        std::fs::write(&path, &rendered)?;
    }
    let expected = std::fs::read_to_string(&path)?;
    assert_eq!(rendered, expected, "{name}");
    Ok(())
}

// --- Ingest -------------------------------------------------------------------------------------

#[tokio::test]
async fn the_two_field_body_is_accepted_with_defaults() -> TestResult {
    let h = harness().await?;
    let (source, key) = h.writer("app").await?;
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    let body = answer.json()?;
    assert_eq!(body["status"], "created");
    assert_eq!(body["dedup_key"], Value::Null);

    let batches = h.sink.batches();
    assert_eq!(batches.len(), 1);
    let batch = &batches[0];
    assert_eq!(batch.tenant(), h.tenant);
    assert_eq!(batch.source(), source);
    assert_eq!(batch.received_at(), NOW);
    let [event] = batch.events() else {
        return Err("one event".into());
    };
    assert_eq!(body["id"], event.id.to_string());
    assert_eq!(event.event.kind().as_str(), "app.deploy");
    assert_eq!(event.event.title(), "Deployed");
    assert_eq!(event.event.severity(), Severity::Info);
    assert_eq!(event.event.occurred_at(), NOW);
    // The server-assigned dedup key is the id the event is stored under.
    assert_eq!(event.event.dedup_key(), &DedupKey::assigned(event.id));
    Ok(())
}

#[tokio::test]
async fn a_batch_answers_per_event_and_a_bare_event_by_its_status() -> TestResult {
    let h = harness().await?;
    let (_, key) = h.writer("app").await?;
    let first = json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k1"});
    let answer = h
        .send(ingest(&key, json!({ "events": [first] }).to_string())?)
        .await?;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    let body = answer.json()?;
    let results = body["results"].as_array().ok_or("no results")?;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["dedup_key"], "k1");
    assert_eq!(results[0]["status"], "created");
    let id = results[0]["id"].as_str().ok_or("no id")?.to_owned();

    let again = h.send(ingest(&key, first.to_string())?).await?;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    let again = again.json()?;
    assert_eq!(
        (&again["status"], &again["id"]),
        (&json!("duplicate"), &json!(id))
    );

    let changed = json!({"kind": "app.deploy", "title": "Redeployed", "dedup_key": "k1"});
    let conflict = h.send(ingest(&key, changed.to_string())?).await?;
    let problem = conflict.problem(StatusCode::CONFLICT, "/conflict")?;
    assert!(
        problem["detail"].as_str().unwrap_or_default().contains(&id),
        "{problem}"
    );

    let new = json!({"kind": "app.deploy", "title": "Deployed", "dedup_key": "k2"});
    let created = h.send(ingest(&key, new.to_string())?).await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());

    let mixed =
        json!({"events": [new, {"kind": "app.deploy", "title": "x", "dedup_key": "k3"}, changed]});
    let answer = h.send(ingest(&key, mixed.to_string())?).await?;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    let statuses: Vec<Value> = answer.json()?["results"]
        .as_array()
        .ok_or("no results")?
        .iter()
        .map(|result| result["status"].clone())
        .collect();
    assert_eq!(
        statuses,
        [json!("duplicate"), json!("created"), json!("conflict")]
    );
    Ok(())
}

#[tokio::test]
async fn a_minimal_keyed_request_retried_later_is_a_duplicate() -> TestResult {
    let h = harness().await?;
    let (_, key) = h.writer("app").await?;
    let body = r#"{"kind":"app.deploy","title":"Deployed","dedup_key":"deploy-1"}"#;
    let first = h.send(ingest(&key, body)?).await?;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    h.clock.advance(Duration::from_secs(3600));
    let retry = h.send(ingest(&key, body)?).await?;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.text());
    assert_eq!(retry.json()?["status"], "duplicate");
    assert_eq!(retry.json()?["id"], first.json()?["id"]);
    // Received an hour apart, so the receive-time default differs; the hash does not.
    let batches = h.sink.batches();
    let times: Vec<UtcMillis> = batches
        .iter()
        .map(|batch| batch.events()[0].event.occurred_at())
        .collect();
    assert_eq!(times, [NOW, NOW.saturating_add(Duration::from_secs(3600))]);
    Ok(())
}

#[tokio::test]
async fn an_invalid_event_fails_the_whole_batch_and_nothing_is_submitted() -> TestResult {
    let h = harness().await?;
    let (_, key) = h.writer("app").await?;
    let event = json!({"kind": "app.deploy", "title": "Deployed"});
    let too_many: Vec<Value> = (0..=100).map(|_| event.clone()).collect();
    let in_data = |levels: usize| {
        format!(
            r#"{{"kind":"a.b","title":"t","data":{}1{}}}"#,
            r#"{"a":"#.repeat(levels),
            "}".repeat(levels)
        )
    };
    let cases: Vec<(String, Vec<&str>)> = vec![
        (
            json!({"events": [event, {"kind": "App Deploy", "title": "Deployed", "colour": "red"}]})
                .to_string(),
            vec!["/events/1/colour", "/events/1/kind"],
        ),
        (json!({"events": []}).to_string(), vec!["/events"]),
        (json!({ "events": too_many }).to_string(), vec!["/events"]),
        (json!({"events": {}}).to_string(), vec!["/events"]),
        (json!({"events": [1]}).to_string(), vec!["/events/0"]),
        (json!({"events": [event], "source": "x"}).to_string(), vec!["/source"]),
        (
            r#"{"events":[{"kind":"a.b","title":"t","data":{"x":1,"x":2}}]}"#.to_owned(),
            vec!["/events/0"],
        ),
        (r#"{"kind":"a.b","title":"t","data":{"x":1,"x":2}}"#.to_owned(), vec![""]),
        (r#"{"kind":"a.b","kind":"c.d","title":"t"}"#.to_owned(), vec![""]),
        (
            r#"{"kind":"app.deploy","title":"Deployed","source":"src_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f"}"#
                .to_owned(),
            vec!["/source"],
        ),
        ("{}".to_owned(), vec!["/kind", "/title"]),
        ("[]".to_owned(), vec![""]),
        ("null".to_owned(), vec![""]),
        ("not json".to_owned(), vec![""]),
        (String::new(), vec![""]),
        (in_data(32), vec![""]),
    ];
    for (body, expected) in cases {
        let answer = h.send(ingest(&key, body.clone())?).await?;
        assert_eq!(answer.pointers()?, expected, "{body}");
    }
    assert!(h.sink.batches().is_empty(), "nothing is submitted");

    // The limits themselves pass: 32 levels deep, and 100 events.
    let deepest = h.send(ingest(&key, in_data(31))?).await?;
    assert_eq!(deepest.status, StatusCode::CREATED, "{}", deepest.text());
    let hundred: Vec<Value> = (0..100).map(|_| event.clone()).collect();
    let full = h
        .send(ingest(&key, json!({ "events": hundred }).to_string())?)
        .await?;
    assert_eq!(full.status, StatusCode::OK, "{}", full.text());
    assert_eq!(full.json()?["results"].as_array().map(Vec::len), Some(100));
    Ok(())
}

#[tokio::test]
async fn the_source_comes_from_the_key() -> TestResult {
    let h = harness().await?;
    let (one, one_key) = h.writer("one").await?;
    let (two, two_key) = h.writer("two").await?;
    for key in [&two_key, &one_key] {
        let answer = h.send(ingest(key, MINIMAL)?).await?;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    }
    let sources: Vec<SourceId> = h.sink.batches().iter().map(IngestBatch::source).collect();
    assert_eq!(sources, [two, one]);
    Ok(())
}

#[tokio::test]
async fn an_oversized_body_with_a_bad_key_is_401_unread() -> TestResult {
    let h = harness().await?;
    let (_, key) = h.writer("app").await?;
    let unknown = ApiKey::generate()?;
    let credentials = [
        format!("Bearer {}", unknown.expose_secret()),
        "Bearer nonsense".to_owned(),
    ];
    for credential in credentials {
        let (body, read) = watched_oversized_body();
        let mut request = request(Method::POST, "/v1/events", body)?;
        request
            .headers_mut()
            .insert(AUTHORIZATION, credential.parse()?);
        let answer = h.send(request).await?;
        answer.problem(StatusCode::UNAUTHORIZED, "/unauthenticated")?;
        assert!(
            !read.load(Ordering::SeqCst),
            "{credential}: the body was read"
        );
    }
    // Without a key the request is a session request, which the CSRF checks refuse first.
    let (body, read) = watched_oversized_body();
    let answer = h.send(request(Method::POST, "/v1/events", body)?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.text());
    assert!(
        !read.load(Ordering::SeqCst),
        "without a key: the body was read"
    );

    let (body, read) = watched_oversized_body();
    let answer = h.send(ingest(&key, body)?).await?;
    answer.problem(StatusCode::PAYLOAD_TOO_LARGE, "/payload-too-large")?;
    assert!(read.load(Ordering::SeqCst));
    assert!(h.sink.batches().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_key_over_its_rate_gets_429_with_retry_after() -> TestResult {
    let limits = Limits {
        api_rate: rate(1, 2)?,
        ..Limits::default()
    };
    let h = harness_with(limits).await?;
    let (_, key) = h.writer("app").await?;
    let (_, other) = h.writer("other").await?;
    for _ in 0..2 {
        let answer = h.send(ingest(&key, MINIMAL)?).await?;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    }
    let limited = h.send(ingest(&key, MINIMAL)?).await?;
    limited.problem(StatusCode::TOO_MANY_REQUESTS, "/rate-limited")?;
    assert_eq!(limited.header(RETRY_AFTER), Some("1"));
    assert_eq!(h.sink.batches().len(), 2);

    let answer = h.send(ingest(&other, MINIMAL)?).await?;
    assert_eq!(
        answer.status,
        StatusCode::CREATED,
        "another key has its own bucket"
    );

    h.clock.advance(Duration::from_secs(1));
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    Ok(())
}

#[tokio::test]
async fn a_full_lane_answers_503_and_nothing_is_kept() -> TestResult {
    let h = harness().await?;
    let (_, key) = h.writer("app").await?;
    let cases = [
        (EngineUnavailable::Saturated(Lane::Control), Some("1")),
        (EngineUnavailable::Failed, Some("1")),
        (EngineUnavailable::Stopped, None),
    ];
    for (refusal, retry_after) in cases {
        h.sink.set(Mode::Refuse(refusal));
        let answer = h.send(ingest(&key, MINIMAL)?).await?;
        answer.problem(StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?;
        assert_eq!(answer.header(RETRY_AFTER), retry_after, "{refusal:?}");
    }
    assert!(h.sink.batches().is_empty());
    Ok(())
}

#[tokio::test]
async fn only_an_events_write_key_of_an_active_source_ingests() -> TestResult {
    let h = harness().await?;
    let (source, key) = h.writer("app").await?;
    let reader = h
        .key(&[ApiScope::AlertsRead, ApiScope::EventsRead], None)
        .await?;
    let answer = h.send(ingest(&reader, MINIMAL)?).await?;
    answer.problem(StatusCode::FORBIDDEN, "/forbidden-scope")?;

    let browser = h.browser().await?;
    let answer = h
        .send(as_owner(
            request(Method::POST, "/v1/events", MINIMAL)?,
            &browser,
        )?)
        .await?;
    answer.problem(StatusCode::FORBIDDEN, "/forbidden-scope")?;

    let pause = SourcePatch {
        status: Some(SourceStatus::Paused),
        ..SourcePatch::default()
    };
    h.store
        .update_source(h.tenant, source, &pause, AuditActor::System, NOW)
        .await?;
    let paused = h.send(ingest(&key, MINIMAL)?).await?;
    let problem = paused.problem(StatusCode::FORBIDDEN, "/forbidden-scope")?;
    assert_eq!(problem["detail"], "The key's source is paused.");
    let resume = SourcePatch {
        status: Some(SourceStatus::Active),
        ..SourcePatch::default()
    };
    h.store
        .update_source(h.tenant, source, &resume, AuditActor::System, NOW)
        .await?;
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());

    h.store.suspended.store(true, Ordering::SeqCst);
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    answer.problem(StatusCode::FORBIDDEN, "/tenant-suspended")?;
    h.store.suspended.store(false, Ordering::SeqCst);

    h.store
        .revoke_api_key(h.tenant, key.id(), AuditActor::System, NOW)
        .await?;
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    answer.problem(StatusCode::UNAUTHORIZED, "/unauthenticated")?;

    let (other, other_key) = h.writer("other").await?;
    h.store
        .delete_source(h.tenant, other, AuditActor::System, NOW)
        .await?;
    let answer = h.send(ingest(&other_key, MINIMAL)?).await?;
    answer.problem(StatusCode::UNAUTHORIZED, "/unauthenticated")?;
    assert_eq!(h.sink.batches().len(), 1);
    Ok(())
}

// --- Sources ------------------------------------------------------------------------------------

#[tokio::test]
async fn sources_are_created_listed_changed_and_deleted_by_the_owner() -> TestResult {
    let h = harness().await?;
    let browser = h.browser().await?;
    let owner = |method: Method, path: &str, body: &str| {
        as_owner(request(method, path, body.to_owned())?, &browser)
    };

    let created = h
        .send(owner(Method::POST, "/v1/sources", r#"{"name":"My app"}"#)?)
        .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let source = created.json()?;
    let id = source["id"].as_str().ok_or("no id")?.to_owned();
    assert!(id.starts_with("src_"), "{id}");
    assert_eq!(source["name"], "My app");
    assert_eq!(source["status"], "active");
    assert_eq!(source["created_at"], "2025-11-24T16:00:00.000Z");
    assert_eq!(source["updated_at"], source["created_at"]);

    let path = format!("/v1/sources/{id}");
    let shown = h.send(owner(Method::GET, &path, "")?).await?;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.text());
    assert_eq!(shown.json()?, source);
    let listed = h.send(owner(Method::GET, "/v1/sources", "")?).await?;
    assert_eq!(listed.json()?, json!({ "sources": [source] }));

    h.clock.advance(Duration::from_secs(60));
    let paused = h
        .send(owner(
            Method::PATCH,
            &path,
            r#"{"status":"paused","name":null}"#,
        )?)
        .await?;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.text());
    let paused = paused.json()?;
    assert_eq!(
        (&paused["name"], &paused["status"]),
        (&json!("My app"), &json!("paused"))
    );
    assert_eq!(paused["updated_at"], "2025-11-24T16:01:00.000Z");
    let renamed = h
        .send(owner(Method::PATCH, &path, r#"{"name":"Renamed"}"#)?)
        .await?;
    assert_eq!(renamed.json()?["name"], "Renamed");
    assert_eq!(renamed.json()?["status"], "paused");

    let taken = h
        .send(owner(Method::POST, "/v1/sources", r#"{"name":"Renamed"}"#)?)
        .await?;
    taken.problem(StatusCode::CONFLICT, "/conflict")?;
    h.send(owner(Method::POST, "/v1/sources", r#"{"name":"Second"}"#)?)
        .await?;
    let clash = h
        .send(owner(Method::PATCH, &path, r#"{"name":"Second"}"#)?)
        .await?;
    clash.problem(StatusCode::CONFLICT, "/conflict")?;

    let invalid = [
        (Method::POST, "/v1/sources", "{}", vec!["/name"]),
        (Method::POST, "/v1/sources", r#"{"name":""}"#, vec!["/name"]),
        (
            Method::POST,
            "/v1/sources",
            r#"{"name":" padded"}"#,
            vec!["/name"],
        ),
        (
            Method::POST,
            "/v1/sources",
            r#"{"name":7,"colour":"red"}"#,
            vec!["/name", "/colour"],
        ),
        (Method::POST, "/v1/sources", "[]", vec![""]),
        (
            Method::PATCH,
            &path,
            r#"{"status":"stopped"}"#,
            vec!["/status"],
        ),
        (Method::PATCH, &path, r#"{"id":"src_x"}"#, vec!["/id"]),
    ];
    for (method, at, body, expected) in invalid {
        let answer = h.send(owner(method.clone(), at, body)?).await?;
        assert_eq!(answer.pointers()?, expected, "{method} {at} {body}");
    }

    let unknown = "/v1/sources/src_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f";
    for (method, at) in [
        (Method::GET, unknown),
        (Method::GET, "/v1/sources/nope"),
        (Method::PATCH, unknown),
        (Method::DELETE, unknown),
        (Method::DELETE, "/v1/sources/nope"),
    ] {
        let answer = h
            .send(owner(method.clone(), at, r#"{"name":"x"}"#)?)
            .await?;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method} {at}");
    }

    let deleted = h.send(owner(Method::DELETE, &path, "")?).await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    let gone = h.send(owner(Method::GET, &path, "")?).await?;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);

    assert_eq!(
        h.audit().await?,
        [
            AuditAction::SourceCreated,
            AuditAction::SourceUpdated,
            AuditAction::SourceUpdated,
            AuditAction::SourceCreated,
            AuditAction::SourceDeleted,
        ]
    );
    Ok(())
}

#[tokio::test]
async fn sources_and_keys_refuse_api_keys() -> TestResult {
    let h = harness().await?;
    let (source, _) = h.writer("app").await?;
    let scopes = [
        ApiScope::EventsRead,
        ApiScope::AlertsRead,
        ApiScope::RulesRead,
        ApiScope::RulesWrite,
        ApiScope::DestinationsManage,
    ];
    let key = h.key(&scopes, None).await?;
    let one = format!("/v1/sources/{source}");
    let test_event = format!("/v1/sources/{source}/test-event");
    let key_path = format!("/v1/keys/{}", key.id());
    let endpoints = [
        (Method::GET, "/v1/sources"),
        (Method::POST, "/v1/sources"),
        (Method::GET, one.as_str()),
        (Method::PATCH, one.as_str()),
        (Method::DELETE, one.as_str()),
        (Method::POST, test_event.as_str()),
        (Method::GET, "/v1/keys"),
        (Method::POST, "/v1/keys"),
        (Method::DELETE, key_path.as_str()),
    ];
    for (method, path) in endpoints {
        let answer = h
            .send(with_key(
                request(method.clone(), path, r#"{"name":"x"}"#)?,
                &key,
            )?)
            .await?;
        answer.problem(StatusCode::FORBIDDEN, "/forbidden-scope")?;
    }
    assert!(h.audit().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_source_limit_is_checked_on_create() -> TestResult {
    let limits = Limits {
        sources: Cap::AtMost(1),
        ..Limits::default()
    };
    let h = harness_with(limits).await?;
    let browser = h.browser().await?;
    let create = |name: &str| {
        let body = json!({ "name": name }).to_string();
        as_owner(request(Method::POST, "/v1/sources", body)?, &browser)
    };
    let first = h.send(create("one")?).await?;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let second = h.send(create("two")?).await?;
    let problem = second.problem(StatusCode::FORBIDDEN, "/limit-exceeded")?;
    assert_eq!(
        (&problem["kind"], &problem["max"]),
        (&json!("sources"), &json!(1))
    );
    Ok(())
}

#[tokio::test]
async fn a_test_event_is_ingested_as_source_test_and_its_id_returned() -> TestResult {
    let h = harness().await?;
    let browser = h.browser().await?;
    let source = h.source("My app").await?;
    let path = format!("/v1/sources/{source}/test-event");
    let send = || as_owner(request(Method::POST, &path, Body::empty())?, &browser);

    let answer = h.send(send()?).await?;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    let body = answer.json()?;
    assert_eq!(
        (&body["status"], &body["dedup_key"]),
        (&json!("created"), &Value::Null)
    );
    let batches = h.sink.batches();
    let [batch] = batches.as_slice() else {
        return Err("one batch".into());
    };
    assert_eq!((batch.tenant(), batch.source()), (h.tenant, source));
    let [event] = batch.events() else {
        return Err("one event".into());
    };
    assert_eq!(body["id"], event.id.to_string());
    assert_eq!(event.event.kind().as_str(), format!("{source}.test"));
    assert_eq!(event.event.title(), "Test event from My app");
    assert_eq!(event.event.severity(), Severity::Info);

    let again = h.send(send()?).await?;
    assert_eq!(again.status, StatusCode::CREATED, "every test event is new");
    assert_ne!(again.json()?["id"], body["id"]);

    h.sink
        .set(Mode::Refuse(EngineUnavailable::Saturated(Lane::Control)));
    let full = h.send(send()?).await?;
    full.problem(StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?;

    let pause = SourcePatch {
        status: Some(SourceStatus::Paused),
        ..SourcePatch::default()
    };
    h.store
        .update_source(h.tenant, source, &pause, AuditActor::System, NOW)
        .await?;
    let paused = h.send(send()?).await?;
    paused.problem(StatusCode::CONFLICT, "/conflict")?;

    let unknown = "/v1/sources/src_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f/test-event";
    let answer = h
        .send(as_owner(
            request(Method::POST, unknown, Body::empty())?,
            &browser,
        )?)
        .await?;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    Ok(())
}

// --- Keys ---------------------------------------------------------------------------------------

#[tokio::test]
async fn a_key_is_shown_once_works_for_ingest_and_stops_when_revoked() -> TestResult {
    let h = harness().await?;
    let browser = h.browser().await?;
    let source = h.source("app").await?;
    let owner =
        |method: Method, path: &str, body: String| as_owner(request(method, path, body)?, &browser);

    let body = json!({"scopes": ["events:write", "alerts:read"], "source": source.to_string()});
    let created = h
        .send(owner(Method::POST, "/v1/keys", body.to_string())?)
        .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.header(CACHE_CONTROL), Some("no-store"));
    let shown = created.json()?;
    let secret = shown["key"].as_str().ok_or("no key")?.to_owned();
    let key = ApiKey::parse(&secret)?;
    assert_eq!(shown["id"], key.id().to_string());
    assert_eq!(shown["scopes"], json!(["events:write", "alerts:read"]));
    assert_eq!(shown["source"], source.to_string());
    assert_eq!(shown["created_at"], "2025-11-24T16:00:00.000Z");
    for unset in ["expires_at", "revoked_at", "last_used_at"] {
        assert_eq!(shown[unset], Value::Null, "{unset}");
    }

    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    assert_eq!(h.sink.batches()[0].source(), source);

    let reader = json!({"scopes": ["alerts:read"]});
    let reader = h
        .send(owner(Method::POST, "/v1/keys", reader.to_string())?)
        .await?;
    assert_eq!(reader.status, StatusCode::CREATED, "{}", reader.text());
    assert_eq!(reader.json()?["source"], Value::Null);

    let listed = h
        .send(owner(Method::GET, "/v1/keys", String::new())?)
        .await?;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    assert!(
        !listed.text().contains(&secret[20..]),
        "a listing never shows a secret"
    );
    let keys = listed.json()?["keys"].as_array().ok_or("no keys")?.clone();
    assert_eq!(keys.len(), 2);
    let mut summary = shown.clone();
    summary
        .as_object_mut()
        .ok_or("not an object")?
        .remove("key");
    assert!(keys.contains(&summary), "{keys:?}");
    assert!(keys.iter().all(|key| key.get("key").is_none()));

    h.clock.advance(Duration::from_secs(60));
    let path = format!("/v1/keys/{}", key.id());
    let revoked = h.send(owner(Method::DELETE, &path, String::new())?).await?;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.text());
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    answer.problem(StatusCode::UNAUTHORIZED, "/unauthenticated")?;
    let again = h.send(owner(Method::DELETE, &path, String::new())?).await?;
    assert_eq!(
        again.status,
        StatusCode::NO_CONTENT,
        "revoking again changes nothing"
    );
    let listed = h
        .send(owner(Method::GET, "/v1/keys", String::new())?)
        .await?;
    let keys = listed.json()?["keys"].clone();
    let revoked = keys
        .as_array()
        .ok_or("no keys")?
        .iter()
        .find(|listed| listed["id"] == shown["id"])
        .ok_or("the revoked key is listed")?
        .clone();
    assert_eq!(revoked["revoked_at"], "2025-11-24T16:01:00.000Z");

    for missing in ["/v1/keys/aaaaaaaaaaaaaaaa", "/v1/keys/nope"] {
        let answer = h
            .send(owner(Method::DELETE, missing, String::new())?)
            .await?;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{missing}");
    }
    assert_eq!(
        h.audit().await?,
        [
            AuditAction::ApiKeyCreated,
            AuditAction::ApiKeyCreated,
            AuditAction::ApiKeyRevoked,
            AuditAction::ApiKeyRevoked,
        ]
    );
    Ok(())
}

#[tokio::test]
async fn key_bodies_are_checked_with_a_pointer_per_error_and_nothing_is_stored() -> TestResult {
    let h = harness().await?;
    let browser = h.browser().await?;
    let source = h.source("app").await?.to_string();
    let unknown = "src_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f";
    let cases = [
        (json!({"scopes": ["events:write"]}), vec!["/source"]),
        (
            json!({"scopes": ["alerts:read"], "source": source}),
            vec!["/source"],
        ),
        (
            json!({"scopes": ["events:write"], "source": unknown}),
            vec!["/source"],
        ),
        (
            json!({"scopes": ["alerts:read"], "source": "nope"}),
            vec!["/source"],
        ),
        (json!({"scopes": []}), vec!["/scopes"]),
        (json!({"scopes": "alerts:read"}), vec!["/scopes"]),
        (
            json!({"scopes": ["events:write", "nope"], "source": source}),
            vec!["/scopes/1"],
        ),
        (
            json!({"scopes": ["alerts:read", "alerts:read"]}),
            vec!["/scopes/1"],
        ),
        (json!({}), vec!["/scopes"]),
        (
            json!({"scopes": ["alerts:read"], "extra": 1}),
            vec!["/extra"],
        ),
        (
            json!({"scopes": ["alerts:read"], "expires_at": "tomorrow"}),
            vec!["/expires_at"],
        ),
        (
            json!({"scopes": ["alerts:read"], "expires_at": "2025-11-24T16:00:00Z"}),
            vec!["/expires_at"],
        ),
        (
            json!({"scopes": [7], "source": 7, "expires_at": 7}),
            vec!["/scopes/0", "/source", "/expires_at"],
        ),
    ];
    for (body, expected) in cases {
        let request = as_owner(
            request(Method::POST, "/v1/keys", body.to_string())?,
            &browser,
        )?;
        let answer = h.send(request).await?;
        assert_eq!(answer.pointers()?, expected, "{body}");
    }
    assert!(h.store.api_keys(h.tenant).await?.is_empty());

    let expiring = json!({"scopes": ["events:write"], "source": source, "expires_at": "2025-11-24T18:00:00+01:00"});
    let request = as_owner(
        request(Method::POST, "/v1/keys", expiring.to_string())?,
        &browser,
    )?;
    let created = h.send(request).await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.json()?["expires_at"], "2025-11-24T17:00:00.000Z");
    let key = ApiKey::parse(created.json()?["key"].as_str().ok_or("no key")?)?;
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
    h.clock.advance(Duration::from_secs(3600));
    let expired = h.send(ingest(&key, MINIMAL)?).await?;
    expired.problem(StatusCode::UNAUTHORIZED, "/unauthenticated")?;
    Ok(())
}

// --- Problem examples ---------------------------------------------------------------------------

#[tokio::test]
async fn problem_examples_equal_the_handler_output() -> TestResult {
    let h = harness().await?;
    let (_, key) = h.writer("app").await?;

    let unknown = ApiKey::generate()?;
    let answer = h.send(ingest(&unknown, MINIMAL)?).await?;
    golden(
        "problem_unauthenticated",
        &answer.problem(StatusCode::UNAUTHORIZED, "/unauthenticated")?,
    )?;

    let reader = h.key(&[ApiScope::AlertsRead], None).await?;
    let answer = h.send(ingest(&reader, MINIMAL)?).await?;
    golden(
        "problem_forbidden_scope",
        &answer.problem(StatusCode::FORBIDDEN, "/forbidden-scope")?,
    )?;

    let invalid = json!({"events": [
        {"kind": "app.deploy", "title": "Deployed"},
        {"kind": "App Deploy", "title": "Deployed", "colour": "red"},
    ]});
    let answer = h.send(ingest(&key, invalid.to_string())?).await?;
    golden(
        "problem_validation",
        &answer.problem(StatusCode::UNPROCESSABLE_ENTITY, "/validation")?,
    )?;

    let (body, _) = watched_oversized_body();
    let answer = h.send(ingest(&key, body)?).await?;
    golden(
        "problem_payload_too_large",
        &answer.problem(StatusCode::PAYLOAD_TOO_LARGE, "/payload-too-large")?,
    )?;

    h.sink
        .set(Mode::Answer(ItemOutcome::Conflict(EXAMPLE_ID.parse()?)));
    let keyed = r#"{"kind":"app.deploy","title":"Deployed","dedup_key":"deploy-1"}"#;
    let answer = h.send(ingest(&key, keyed)?).await?;
    golden(
        "problem_conflict",
        &answer.problem(StatusCode::CONFLICT, "/conflict")?,
    )?;

    h.sink
        .set(Mode::Refuse(EngineUnavailable::Saturated(Lane::Control)));
    let answer = h.send(ingest(&key, MINIMAL)?).await?;
    golden(
        "problem_unavailable",
        &answer.problem(StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?,
    )?;

    // The default rate: 100 at once, then one every 20 ms.
    let mut limited = None;
    for _ in 0..=100 {
        let answer = h.send(ingest(&key, MINIMAL)?).await?;
        if answer.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(answer);
            break;
        }
    }
    let limited = limited.ok_or("never limited")?;
    golden(
        "problem_rate_limited",
        &limited.problem(StatusCode::TOO_MANY_REQUESTS, "/rate-limited")?,
    )?;

    h.store.suspended.store(true, Ordering::SeqCst);
    let answer = h.send(ingest(&reader, MINIMAL)?).await?;
    golden(
        "problem_tenant_suspended",
        &answer.problem(StatusCode::FORBIDDEN, "/tenant-suspended")?,
    )?;
    h.store.suspended.store(false, Ordering::SeqCst);

    let limits = Limits {
        sources: Cap::AtMost(1),
        ..Limits::default()
    };
    let capped = harness_with(limits).await?;
    capped.source("existing").await?;
    let browser = capped.browser().await?;
    let create = request(Method::POST, "/v1/sources", r#"{"name":"another"}"#)?;
    let answer = capped.send(as_owner(create, &browser)?).await?;
    golden(
        "problem_limit_exceeded",
        &answer.problem(StatusCode::FORBIDDEN, "/limit-exceeded")?,
    )?;
    Ok(())
}

#[tokio::test]
async fn source_and_key_changes_are_audited_once_as_the_owner() -> TestResult {
    let h = harness().await?;
    let browser = h.browser().await?;
    let owner_user = h
        .store
        .owner_credentials(h.tenant)
        .await?
        .ok_or("no owner")?
        .user;
    let owner = |method: Method, path: &str, body: &str| {
        as_owner(request(method, path, body.to_owned())?, &browser)
    };
    let created = h
        .send(owner(Method::POST, "/v1/sources", r#"{"name":"My app"}"#)?)
        .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let id = created.json()?["id"].as_str().ok_or("no id")?.to_owned();
    let source: SourceId = id.parse()?;
    let path = format!("/v1/sources/{id}");
    let paused = h
        .send(owner(Method::PATCH, &path, r#"{"status":"paused"}"#)?)
        .await?;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.text());
    let body = format!(r#"{{"scopes":["events:write"],"source":"{id}"}}"#);
    let key = h.send(owner(Method::POST, "/v1/keys", &body)?).await?;
    assert_eq!(key.status, StatusCode::CREATED, "{}", key.text());
    let key_id: ApiKeyId = key.json()?["id"].as_str().ok_or("no key id")?.parse()?;
    let revoked = h
        .send(owner(Method::DELETE, &format!("/v1/keys/{key_id}"), "")?)
        .await?;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.text());
    let deleted = h.send(owner(Method::DELETE, &path, "")?).await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());

    let limit = NonZeroU32::new(100).ok_or("zero")?;
    let mut entries = h.store.audit_entries(h.tenant, limit).await?;
    entries.reverse();
    let found: Vec<_> = entries
        .into_iter()
        .filter(|entry| entry.actor != AuditActor::System)
        .map(|entry| (entry.actor, entry.action, entry.target))
        .collect();
    let by_owner = AuditActor::User(owner_user);
    assert_eq!(
        found,
        [
            (
                by_owner,
                AuditAction::SourceCreated,
                Some(AuditTarget::Source(source))
            ),
            (
                by_owner,
                AuditAction::SourceUpdated,
                Some(AuditTarget::Source(source))
            ),
            (
                by_owner,
                AuditAction::ApiKeyCreated,
                Some(AuditTarget::ApiKey(key_id))
            ),
            (
                by_owner,
                AuditAction::ApiKeyRevoked,
                Some(AuditTarget::ApiKey(key_id))
            ),
            (
                by_owner,
                AuditAction::SourceDeleted,
                Some(AuditTarget::Source(source))
            ),
        ]
    );
    Ok(())
}
