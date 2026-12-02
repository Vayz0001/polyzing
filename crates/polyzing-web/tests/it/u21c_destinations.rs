//! U21c: `/v1/destinations` and `/v1/tenant` through the real router and layers, over a real
//! SQLite store, with API keys and an Owner session for credentials.
//!
//! The webhook kind here is a fake that checks a small config (`url`, `rotate_secret`), seals it
//! as JSON bound to its tenant and destination, and records what it is asked; the real kind is
//! tested in polyzing-delivery. No other kind is built, so Discord kinds answer 501.

use std::error::Error;
use std::future::ready;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::{ApiKey, MasterKey, PasswordHash};
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::entitlements::{ConfigEntitlements, Limits};
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{
    AlertId, ConfigRevision, DeliveryId, DestinationId, EventId, RuleId, RuleVersion, TenantId,
};
use polyzing_core::rules::policy::{Notify, RouteDecision, RouteOutcome};
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest};
use polyzing_core::severity::Severity;
use polyzing_delivery::kinds::{
    ConfigProblem, ConfigUnreadable, DestinationKindOps, KindRegistry, PrepareError,
    PreparedConfig, VerifyOutcome,
};
use polyzing_store::alerts::{AlertOrigin, AlertStore, NewAlert};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, KeyGrant, NewApiKey, SessionStore, UserStore,
};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::outbox::{
    ClaimToken, DeliveryQueue, DeliveryStatus, LeaseOutcome, NewDelivery, SkipReason,
};
use polyzing_store::rules::{
    AllowedMentions, DestinationStatusChange, DestinationStore, NewDestination, SealedConfig,
    StoredDestination, TenantSettingsStore,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::AppCtx;
use polyzing_web::{csrf, server, session};
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use tokio::sync::{Notify as Gate, watch};
use tower::ServiceExt as _;

use crate::support;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const URL_A: &str = "https://hooks.example.com/a";
const URL_B: &str = "https://hooks.example.com/b";
const SITE: &str = "http://localhost:18080";

/// How long a test waits, in real time, for what it expects.
const PATIENCE: Duration = Duration::from_secs(10);

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

// --- The webhook kind --------------------------------------------------------------------------

/// One `prepare` call: tenant, destination id, the config sent, and the stored sealed config.
type Call = (TenantId, DestinationId, Value, Option<Vec<u8>>);

/// What the fake kind seals: its config bound to a tenant and destination.
#[derive(serde::Serialize, serde::Deserialize)]
struct Sealed {
    tenant: TenantId,
    id: DestinationId,
    url: String,
    secret: String,
}

impl Sealed {
    fn open(tenant: TenantId, destination: &StoredDestination) -> Option<Self> {
        let sealed: Self = serde_json::from_slice(&destination.config_enc).ok()?;
        (sealed.tenant == tenant && sealed.id == destination.id).then_some(sealed)
    }
}

/// A webhook kind that records every call; a test can hold the next `prepare`, refuse
/// rotations as one in progress, and choose what `verify` reports.
struct FakeKind {
    calls: watch::Sender<Vec<Call>>,
    hold: Mutex<Option<Arc<Gate>>>,
    rotating: Mutex<Option<&'static str>>,
    verify: Mutex<VerifyOutcome>,
    verified: Mutex<Vec<(TenantId, DestinationId)>>,
}

impl FakeKind {
    fn new() -> Self {
        Self {
            calls: watch::Sender::new(Vec::new()),
            hold: Mutex::new(None),
            rotating: Mutex::new(None),
            verify: Mutex::new(VerifyOutcome::Verified),
            verified: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
    }

    async fn wait_for_calls(&self, count: usize) {
        let mut calls = self.calls.subscribe();
        drop(calls.wait_for(|calls| calls.len() >= count).await);
    }

    fn hold_next(&self) -> Arc<Gate> {
        let gate = Arc::new(Gate::new());
        *lock(&self.hold) = Some(Arc::clone(&gate));
        gate
    }

    fn verified(&self) -> Vec<(TenantId, DestinationId)> {
        lock(&self.verified).clone()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn problem(pointer: &str, detail: &str) -> PrepareError {
    PrepareError::Invalid(vec![ConfigProblem {
        pointer: pointer.to_owned(),
        detail: detail.to_owned(),
    }])
}

/// The secret the fake kind's `n`th call makes.
fn secret(n: usize) -> String {
    format!("whsec_fake-secret-{n}")
}

impl FakeKind {
    /// The fake's config check: `url` (https) and `rotate_secret` (true, for a change only).
    fn check(
        &self,
        tenant: TenantId,
        id: DestinationId,
        config: &Value,
        current: Option<&StoredDestination>,
        n: usize,
    ) -> Result<PreparedConfig, PrepareError> {
        if current.is_some_and(|current| current.id != id) {
            return Err(problem("", "the stored destination is another one"));
        }
        let Some(fields) = config.as_object() else {
            return Err(problem("", "expected an object"));
        };
        if let Some(unknown) = fields
            .keys()
            .find(|key| *key != "url" && *key != "rotate_secret")
        {
            return Err(problem(&format!("/{unknown}"), "unknown field"));
        }
        let url = match fields.get("url") {
            None => None,
            Some(Value::String(url)) if url.starts_with("https://") => Some(url.clone()),
            Some(_) => return Err(problem("/url", "must be an https URL")),
        };
        let rotate = match fields.get("rotate_secret") {
            None => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return Err(problem("/rotate_secret", "must be true")),
        };
        let (url, secret) = match current {
            None if rotate => return Err(problem("/rotate_secret", "only for a change")),
            None => (url.ok_or_else(|| problem("/url", "required"))?, secret(n)),
            Some(current) => {
                let stored = Sealed::open(tenant, current)
                    .ok_or_else(|| PrepareError::Unavailable("unreadable".to_owned()))?;
                if let (true, Some(until)) = (rotate, *lock(&self.rotating)) {
                    return Err(problem(
                        "/rotate_secret",
                        &format!("A rotation is in progress until {until}."),
                    ));
                }
                let secret = if rotate {
                    secret(n)
                } else {
                    stored.secret.clone()
                };
                (url.unwrap_or(stored.url), secret)
            }
        };
        let reveal = (current.is_none() || rotate).then(|| SecretString::from(secret.clone()));
        let sealed = Sealed {
            tenant,
            id,
            url: url.clone(),
            secret,
        };
        Ok(PreparedConfig {
            sealed: serde_json::to_vec(&sealed).map_err(|_| problem("", "unsealable"))?,
            target: url.clone().into(),
            public: json!({ "url": url, "secret": "whsec_********" }),
            reveal,
        })
    }
}

impl DestinationKindOps for FakeKind {
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        id: DestinationId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        let mut n = 0;
        self.calls.send_modify(|calls| {
            calls.push((
                tenant,
                id,
                config.clone(),
                current.map(|current| current.config_enc.clone()),
            ));
            n = calls.len();
        });
        let hold = lock(&self.hold).take();
        Box::pin(async move {
            if let Some(gate) = hold {
                gate.notified().await;
            }
            self.check(tenant, id, config, current, n)
        })
    }

    fn public_config(
        &self,
        tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        let sealed = Sealed::open(tenant, destination).ok_or(ConfigUnreadable)?;
        Ok(json!({ "url": sealed.url, "secret": "whsec_********" }))
    }

    fn verify<'a>(
        &'a self,
        tenant: TenantId,
        destination: &'a StoredDestination,
    ) -> BoxFuture<'a, VerifyOutcome> {
        lock(&self.verified).push((tenant, destination.id));
        Box::pin(ready(lock(&self.verify).clone()))
    }
}

/// An engine that activates every saved revision at once and records it. When given a store
/// with [`Engine::wipe_next`], its next activation first deletes every destination of the
/// tenant, as a concurrent delete between a change's write and its reply would.
#[derive(Default)]
struct Engine {
    activations: Mutex<Vec<(TenantId, ConfigRevision)>>,
    wipe: Mutex<Option<Arc<SqliteStore>>>,
}

impl Engine {
    fn activations(&self) -> Vec<(TenantId, ConfigRevision)> {
        lock(&self.activations).clone()
    }

    fn wipe_next(&self, store: &Arc<SqliteStore>) {
        *lock(&self.wipe) = Some(Arc::clone(store));
    }
}

impl EngineControl for Engine {
    fn activate(
        &self,
        tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        lock(&self.activations).push((tenant, saved));
        let wipe = lock(&self.wipe).take();
        Box::pin(async move {
            if let Some(store) = wipe {
                let all = store
                    .destinations(tenant)
                    .await
                    .map_err(|_| EngineUnavailable::Failed)?;
                for destination in all {
                    store
                        .delete_destination(tenant, destination.id, AuditActor::System, NOW)
                        .await
                        .map_err(|_| EngineUnavailable::Failed)?;
                }
            }
            Ok(Activation::Active(saved))
        })
    }

    fn test_rule(
        &self,
        _: TenantId,
        _: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }

    fn acknowledge_flood(
        &self,
        _: TenantId,
        _: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }
}

// --- The harness -------------------------------------------------------------------------------

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    kind: Arc<FakeKind>,
    engine: Arc<Engine>,
    clock: ManualClock,
    tenant: TenantId,
    other: TenantId,
    master: MasterKey,
    /// A key of `tenant` with `destinations:manage`.
    key: String,
    _dir: TempDir,
}

/// How a request authenticates.
#[derive(Clone, Copy)]
enum Auth<'a> {
    None,
    Key(&'a str),
    Session(&'a Browser),
}

/// The Owner's browser: its session cookie and CSRF token.
struct Browser {
    cookie: String,
    csrf: String,
}

/// An answer: status, `Cache-Control`, body as text and as JSON (`Null` when empty).
#[derive(Debug)]
struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    text: String,
    json: Value,
}

async fn harness() -> TestResult<Harness> {
    harness_with(Limits::default()).await
}

async fn harness_with(limits: Limits) -> TestResult<Harness> {
    harness_at(limits, NOW).await
}

/// The harness with its clock at `now`; the tenants, keys and sessions are made at `NOW`.
async fn harness_at(limits: Limits, now: UtcMillis) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(now);
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
    );
    let tenant = store.ensure_default_tenant(NOW).await?;
    let other = store.create_tenant(&TenantSlug::new("other")?, NOW).await?;
    let kind = Arc::new(FakeKind::new());
    let engine = Arc::new(Engine::default());
    let kinds: Vec<(DestinationKind, Arc<dyn DestinationKindOps>)> = vec![(
        DestinationKind::Webhook,
        Arc::clone(&kind) as Arc<dyn DestinationKindOps>,
    )];
    let master = MasterKey::generate()?;
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock.clone()),
        entitlements: Arc::new(ConfigEntitlements::new(limits)),
        ingest: base.ingest,
        engine: Arc::clone(&engine) as Arc<dyn EngineControl>,
        committed: base.committed,
        storage: base.storage,
        enrich: base.enrich,
        discord_setup: base.discord_setup,
        health: base.health,
        market_search: base.market_search,
        wallet_status: base.wallet_status,
        public_replay: base.public_replay,
        destination_kinds: Arc::new(KindRegistry::from_contributions(kinds)?),
        api_key_pepper: Arc::new(master.api_key_pepper_subkey()?),
        settings: base.settings,
        metrics: base.metrics,
    };
    let mut harness = Harness {
        app: server::app(ctx),
        store,
        kind,
        engine,
        clock,
        tenant,
        other,
        master,
        key: String::new(),
        _dir: dir,
    };
    harness.key = harness
        .key_for(tenant, &[ApiScope::DestinationsManage])
        .await?;
    Ok(harness)
}

impl Harness {
    /// A new key of `tenant` with `scopes`, as its text.
    async fn key_for(&self, tenant: TenantId, scopes: &[ApiScope]) -> TestResult<String> {
        let key = ApiKey::generate()?;
        let scopes: ApiScopes = scopes.iter().copied().collect();
        let new = NewApiKey {
            id: key.id(),
            mac: key.mac(&self.master.api_key_pepper()?),
            grant: KeyGrant::new(scopes, None)?,
            expires_at: None,
        };
        self.store
            .create_api_key(tenant, &new, AuditActor::System, NOW)
            .await?;
        Ok(key.expose_secret().to_owned())
    }

    /// Creates the Owner of the default tenant and signs a browser in, as login would.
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

    /// A destination of `tenant` of `kind`, stored directly with the fake kind's sealed config.
    async fn stored_destination(
        &self,
        tenant: TenantId,
        kind: DestinationKind,
    ) -> TestResult<StoredDestination> {
        let id = DestinationId::new(self.clock.now());
        let sealed = Sealed {
            tenant,
            id,
            url: URL_A.to_owned(),
            secret: "whsec_stored".to_owned(),
        };
        let new = NewDestination {
            id,
            kind,
            class: kind.default_class(),
            name: "Stored".parse()?,
            auto_route: false,
            config: SealedConfig {
                sealed: serde_json::to_vec(&sealed)?,
                target: URL_A.to_owned(),
            },
            mentions: AllowedMentions::default(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        self.store
            .create_destination(tenant, &new, &Limits::default(), AuditActor::System, NOW)
            .await?;
        Ok(self
            .store
            .destination(tenant, id)
            .await?
            .ok_or("not stored")?)
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        auth: Auth<'_>,
    ) -> TestResult<Reply> {
        send_to(self.app.clone(), method, path.to_owned(), body, auth).await
    }

    /// A request with the harness's `destinations:manage` key.
    async fn api(&self, method: Method, path: &str, body: Option<Value>) -> TestResult<Reply> {
        self.send(method, path, body, Auth::Key(&self.key)).await
    }

    /// `POST /v1/destinations` of a webhook named `name` at `URL_A`, which must succeed.
    async fn create(&self, name: &str) -> TestResult<Reply> {
        let body = json!({ "kind": "webhook", "name": name, "config": { "url": URL_A } });
        let reply = self
            .api(Method::POST, "/v1/destinations", Some(body))
            .await?;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        Ok(reply)
    }

    async fn stored(&self, id: DestinationId) -> TestResult<StoredDestination> {
        Ok(self
            .store
            .destination(self.tenant, id)
            .await?
            .ok_or("gone")?)
    }

    /// Commits a firing whose delivery row goes to `destination` at `generation`.
    async fn commit_row(
        &self,
        destination: DestinationId,
        generation: u64,
    ) -> TestResult<(AlertId, DeliveryId)> {
        let now = self.clock.now();
        let rule = RuleId::new(now);
        let fact = FactKey::event(EventId::new(now));
        let alert = alert_id(self.tenant, rule, &fact);
        let fired = AlertTransition {
            alert_id: alert,
            id: transition_id(alert, NonZeroU32::MIN),
            n: NonZeroU32::MIN,
            kind: TransitionKind::Fired,
            at: now,
            rule_id: rule,
            rule_version: RuleVersion::FIRST,
            severity: Severity::Warn,
            facts: Map::new(),
            corrects: None,
        };
        let delivery = NewDelivery {
            id: delivery_id(fired.id, destination),
            transition: fired.id,
            destination,
            destination_kind: DestinationKind::Webhook,
            destination_generation: generation,
            decision: RouteDecision {
                outcome: RouteOutcome::Pending(Notify::Push),
                digest: None,
            },
            render_spec: json!({"class": "machine", "include_event": false}),
            due_at: now,
        };
        let id = delivery.id;
        let item = BatchItem::Alert(NewAlert {
            tenant: self.tenant,
            content_hash: ContentHash::of_json(&json!({"fact": fact.as_str()})),
            fact_key: fact,
            fact_revision: 0,
            finality: Finality::NotApplicable,
            origin: AlertOrigin::Rule,
            fired,
            event: None,
            deliveries: vec![delivery],
        });
        let batch = Batch {
            items: vec![item],
            lane: BatchLane::Facts,
        };
        self.store.commit_batch(batch).await?;
        Ok((alert, id))
    }

    /// Does what an actor does with `destination`'s due rows after its config moved to
    /// `current`: claims them and skips each as `destination_changed`.
    async fn skip_changed(&self, destination: DestinationId, current: u64) -> TestResult<usize> {
        let now = self.clock.now();
        let token = ClaimToken::new(now);
        let max = NonZeroU32::new(10).ok_or("zero")?;
        let claimed = self
            .store
            .claim(
                self.tenant,
                destination,
                &token,
                now,
                Duration::from_secs(60),
                max,
            )
            .await?;
        for row in &claimed {
            let reason = SkipReason::DestinationChanged { current };
            let outcome = self
                .store
                .skip(self.tenant, row.id, &token, &reason, now)
                .await?;
            assert_eq!(outcome, LeaseOutcome::Applied);
        }
        Ok(claimed.len())
    }

    async fn delivery_status(&self, alert: AlertId, id: DeliveryId) -> TestResult<DeliveryStatus> {
        let detail = self
            .store
            .alert(self.tenant, alert)
            .await?
            .ok_or("no alert")?;
        let record = detail
            .deliveries
            .into_iter()
            .find(|record| record.id == id)
            .ok_or("no row")?;
        Ok(record.status)
    }
}

/// A request to `app`, owning what it needs so a test can spawn it.
async fn send_to(
    app: Router,
    method: Method,
    path: String,
    body: Option<Value>,
    auth: Auth<'_>,
) -> TestResult<Reply> {
    let mut request = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(HOST, "localhost:18080");
    match auth {
        Auth::None => {}
        Auth::Key(key) => request = request.header(AUTHORIZATION, format!("Bearer {key}")),
        Auth::Session(browser) => {
            request = request.header(COOKIE, &browser.cookie).header(ORIGIN, SITE);
            if method != Method::GET {
                request = request.header(csrf::CSRF_HEADER, &browser.csrf);
            }
        }
    }
    let body = match body {
        Some(json) => {
            request = request.header(CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&json)?)
        }
        None => Body::empty(),
    };
    let response = app.oneshot(request.body(body)?).await?;
    let status = response.status();
    let cache_control = response
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
    let text = String::from_utf8(bytes.to_vec())?;
    let json = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text)?
    };
    Ok(Reply {
        status,
        cache_control,
        text,
        json,
    })
}

/// The id in a destination answer.
fn id_of(reply: &Reply) -> TestResult<DestinationId> {
    Ok(reply.json["id"].as_str().ok_or("no id")?.parse()?)
}

/// The pointers of a `/validation` answer.
fn pointers(reply: &Reply) -> Vec<String> {
    reply.json["errors"]
        .as_array()
        .map(|errors| {
            errors
                .iter()
                .filter_map(|error| error["pointer"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn path(id: DestinationId) -> String {
    format!("/v1/destinations/{id}")
}

// --- Create, show, list ------------------------------------------------------------------------

#[tokio::test]
async fn a_new_webhook_shows_its_secret_once_and_never_again() -> TestResult {
    let h = harness().await?;
    let reply = h.create("Hooks").await?;
    assert_eq!(reply.cache_control.as_deref(), Some("no-store"));
    assert_eq!(reply.json["secret"], secret(1));
    assert_eq!(reply.json["kind"], "webhook");
    assert_eq!(reply.json["class"], "machine", "a webhook's default class");
    assert_eq!(reply.json["status"], "active");
    assert_eq!(reply.json["auto_route"], false);
    assert_eq!(reply.json["config_generation"], 1);
    assert_eq!(
        reply.json["config"],
        json!({"url": URL_A, "secret": "whsec_********"})
    );
    assert_eq!(reply.json["config_error"], Value::Null);
    assert_eq!(reply.json["mentions"], json!({"roles": [], "users": []}));
    assert_eq!(reply.json["digest_every"], Value::Null);
    assert_eq!(reply.json["activation"], "active");
    let id = id_of(&reply)?;

    // The kind sealed the config for the id the server minted, with no stored destination.
    let calls = h.kind.calls();
    assert_eq!(calls, [(h.tenant, id, json!({"url": URL_A}), None)]);
    let stored = h.stored(id).await?;
    assert_eq!(
        Sealed::open(h.tenant, &stored).map(|s| s.secret),
        Some(secret(1))
    );
    let saved = h.store.config_revision(h.tenant).await?;
    assert_eq!(reply.json["saved_revision"], json!(saved));
    assert_eq!(h.engine.activations(), [(h.tenant, saved)]);

    for reply in [
        h.api(Method::GET, &path(id), None).await?,
        h.api(Method::GET, "/v1/destinations", None).await?,
    ] {
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        assert!(
            !reply.text.contains("whsec_fake"),
            "a read showed the secret: {}",
            reply.text
        );
        assert!(!reply.text.contains("config_enc"));
    }
    let listed = h.api(Method::GET, "/v1/destinations", None).await?;
    assert_eq!(listed.json["destinations"][0]["id"], id.to_string());
    assert_eq!(listed.json["destinations"][0]["config"]["url"], URL_A);
    Ok(())
}

#[tokio::test]
async fn a_kind_without_operations_is_501_naming_its_unit() -> TestResult {
    let h = harness().await?;
    for (kind, unit) in [("discord_webhook", "U17"), ("discord_bot_channel", "U17b")] {
        let body = json!({ "kind": kind, "name": "Chat", "config": {} });
        let reply = h.api(Method::POST, "/v1/destinations", Some(body)).await?;
        assert_eq!(
            reply.status,
            StatusCode::NOT_IMPLEMENTED,
            "{kind}: {}",
            reply.text
        );
        assert_eq!(reply.json["unit"], unit);
    }
    assert!(h.store.destinations(h.tenant).await?.is_empty());

    // A stored destination of such a kind is still listed and deleted, without its config.
    let discord = h
        .stored_destination(h.tenant, DestinationKind::DiscordWebhook)
        .await?;
    let shown = h.api(Method::GET, &path(discord.id), None).await?;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.text);
    assert_eq!(shown.json["config"], Value::Null);
    assert_eq!(shown.json["config_error"], "kind_unavailable");
    let verify = h
        .api(Method::POST, &format!("{}/verify", path(discord.id)), None)
        .await?;
    assert_eq!(verify.status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(verify.json["unit"], "U17");
    let change = json!({ "config": { "url": URL_B } });
    let patched = h
        .api(Method::PATCH, &path(discord.id), Some(change))
        .await?;
    assert_eq!(patched.status, StatusCode::NOT_IMPLEMENTED);
    let renamed = h
        .api(
            Method::PATCH,
            &path(discord.id),
            Some(json!({"name": "Renamed"})),
        )
        .await?;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text);
    let deleted = h.api(Method::DELETE, &path(discord.id), None).await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
async fn invalid_creates_name_every_problem_and_store_nothing() -> TestResult {
    let h = harness().await?;
    let cases = [
        (json!({}), vec!["/kind", "/name", "/config"]),
        (json!([]), vec![""]),
        (
            json!({"kind": "carrier_pigeon", "name": "", "config": {"url": URL_A}, "extra": 1}),
            vec!["/kind", "/name", "/extra"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": URL_A}, "class": "human"}),
            vec!["/class"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": URL_A},
                   "digest_every": "4m", "digest_max_items": 0, "auto_route": "yes"}),
            vec!["/auto_route", "/digest_every", "/digest_max_items"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": URL_A},
                   "quiet_schedule": "sch_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f"}),
            vec!["/quiet_schedule"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": URL_A},
                   "default_format": {"style": "compact"}}),
            vec!["/default_format"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": URL_A}, "name_x": null}),
            vec!["/name_x"],
        ),
        (
            json!({"kind": "webhook", "name": null, "config": {"url": URL_A}}),
            vec!["/name"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": "http://plain"}}),
            vec!["/config/url"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": URL_A, "rotate_secret": true}}),
            vec!["/config/rotate_secret"],
        ),
        (
            json!({"kind": "webhook", "name": "Hooks", "config": {"url": URL_A},
                   "mentions": {"roles": (1..=26).map(|n| (1_000 + n).to_string()).collect::<Vec<_>>()}}),
            vec!["/mentions"],
        ),
    ];
    for (body, expected) in cases {
        let reply = h
            .api(Method::POST, "/v1/destinations", Some(body.clone()))
            .await?;
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {}",
            reply.text
        );
        assert_eq!(reply.json["type"], "/validation");
        let mut found = pointers(&reply);
        found.sort();
        let mut expected: Vec<String> = expected.into_iter().map(str::to_owned).collect();
        expected.sort();
        assert_eq!(found, expected, "{body}");
    }
    let not_json = h
        .send(Method::POST, "/v1/destinations", None, Auth::Key(&h.key))
        .await?;
    assert_eq!(not_json.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(h.store.destinations(h.tenant).await?.is_empty());
    assert!(h.engine.activations().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_create_over_the_plan_is_limit_exceeded() -> TestResult {
    let limits = Limits {
        destinations: polyzing_core::entitlements::Cap::AtMost(1),
        ..Limits::default()
    };
    let h = harness_with(limits).await?;
    h.create("First").await?;
    let body = json!({ "kind": "webhook", "name": "Second", "config": { "url": URL_B } });
    let reply = h.api(Method::POST, "/v1/destinations", Some(body)).await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text);
    assert_eq!(reply.json["type"], "/limit-exceeded");
    assert_eq!(reply.json["kind"], "destinations");
    assert!(
        !reply.text.contains("whsec_fake"),
        "a refused create showed a secret"
    );
    assert_eq!(h.store.destinations(h.tenant).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn every_setting_is_created_and_shown() -> TestResult {
    let h = harness().await?;
    let body = json!({
        "kind": "webhook",
        "name": "Ops hook",
        "class": "machine",
        "auto_route": true,
        "config": { "url": URL_A },
        "mentions": { "roles": ["22", "11", "22"] },
        "digest_every": "30m",
        "digest_max_items": 10,
        "default_format": { "include_event": true },
    });
    let reply = h.api(Method::POST, "/v1/destinations", Some(body)).await?;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    assert_eq!(reply.json["name"], "Ops hook");
    assert_eq!(reply.json["auto_route"], true);
    assert_eq!(
        reply.json["mentions"],
        json!({"roles": ["11", "22"], "users": []})
    );
    assert_eq!(reply.json["digest_every"], "30m");
    assert_eq!(reply.json["digest_max_items"], 10);
    assert_eq!(reply.json["default_format"], json!({"include_event": true}));
    assert_eq!(reply.json["quiet_schedule"], Value::Null);
    let stored = h.stored(id_of(&reply)?).await?;
    assert_eq!(stored.digest_every, Some(Duration::from_secs(1_800)));
    assert!(stored.auto_route);
    Ok(())
}

// --- Change --------------------------------------------------------------------------------------

#[tokio::test]
async fn a_patch_changes_what_it_names_and_null_resets() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let before = h.stored(id).await?;
    let change = json!({
        "name": "Renamed",
        "auto_route": true,
        "digest_every": "2h",
        "digest_max_items": 50,
        "default_format": { "include_event": true },
        "mentions": { "users": ["42"] },
    });
    let reply = h.api(Method::PATCH, &path(id), Some(change)).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.cache_control, None, "nothing secret in it");
    assert!(reply.json.get("secret").is_none());
    assert_eq!(reply.json["name"], "Renamed");
    assert_eq!(reply.json["auto_route"], true);
    assert_eq!(reply.json["digest_every"], "2h");
    assert_eq!(reply.json["digest_max_items"], 50);
    assert_eq!(
        reply.json["mentions"],
        json!({"roles": [], "users": ["42"]})
    );
    assert_eq!(reply.json["activation"], "active");
    // No config was sent: the kind was not asked, and the target and generation are unchanged.
    assert_eq!(h.kind.calls().len(), 1);
    let after = h.stored(id).await?;
    assert_eq!(after.config_enc, before.config_enc);
    assert_eq!(after.config_generation, 1);

    let reset = json!({ "digest_every": null, "digest_max_items": null, "default_format": null,
                        "quiet_schedule": null });
    let reply = h.api(Method::PATCH, &path(id), Some(reset)).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["digest_every"], Value::Null);
    assert_eq!(reply.json["digest_max_items"], Value::Null);
    assert_eq!(reply.json["default_format"], Value::Null);
    assert_eq!(reply.json["name"], "Renamed", "left out, so kept");
    assert_eq!(h.engine.activations().len(), 3);
    Ok(())
}

#[tokio::test]
async fn invalid_patches_change_nothing() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let before = h.stored(id).await?;
    let saved = h.store.config_revision(h.tenant).await?;
    let cases = [
        (json!({}), vec![""]),
        (json!({"name": null}), vec![""]),
        (json!({"kind": "webhook"}), vec!["/kind"]),
        (json!({"class": "human"}), vec!["/class"]),
        (json!({"status": "suspended"}), vec!["/status"]),
        (
            json!({"status": "disabled", "name": "Both"}),
            vec!["/status"],
        ),
        (json!({"digest_every": "25h"}), vec!["/digest_every"]),
        (json!({"digest_max_items": 101}), vec!["/digest_max_items"]),
        (
            json!({"default_format": {"fields": ["trade.side"]}}),
            vec!["/default_format"],
        ),
        (
            json!({"quiet_schedule": "sch_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f"}),
            vec!["/quiet_schedule"],
        ),
        (
            json!({"config": {"url": "ftp://nope"}}),
            vec!["/config/url"],
        ),
        (
            json!({"config": {"secret": "mine"}}),
            vec!["/config/secret"],
        ),
    ];
    for (body, expected) in cases {
        let reply = h.api(Method::PATCH, &path(id), Some(body.clone())).await?;
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {}",
            reply.text
        );
        assert_eq!(pointers(&reply), expected, "{body}");
    }
    let after = h.stored(id).await?;
    assert_eq!(after, before);
    assert_eq!(h.store.config_revision(h.tenant).await?, saved);
    Ok(())
}

#[tokio::test]
async fn a_new_url_bumps_the_generation_and_replay_requeues_the_skipped_rows() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let (alert, row) = h.commit_row(id, 1).await?;

    // A rename keeps the target, so queued rows stay sendable.
    let renamed = h
        .api(Method::PATCH, &path(id), Some(json!({"name": "Moved"})))
        .await?;
    assert_eq!(renamed.json["config_generation"], 1);

    let moved = h
        .api(
            Method::PATCH,
            &path(id),
            Some(json!({"config": {"url": URL_B}})),
        )
        .await?;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text);
    assert_eq!(moved.json["config_generation"], 2);
    assert_eq!(moved.json["config"]["url"], URL_B);
    assert!(
        moved.json.get("secret").is_none(),
        "the secret was kept, not made"
    );
    let calls = h.kind.calls();
    let stored_before = calls.last().and_then(|call| call.3.clone());
    assert!(stored_before.is_some(), "the kind saw the stored config");
    let stored = h.stored(id).await?;
    assert_eq!(
        Sealed::open(h.tenant, &stored).map(|s| s.secret),
        Some(secret(1))
    );

    // The actor skips the row queued for the old URL; a replay queues it for the new one.
    assert_eq!(h.skip_changed(id, 2).await?, 1);
    assert_eq!(
        h.delivery_status(alert, row).await?,
        DeliveryStatus::Skipped(SkipReason::DestinationChanged { current: 2 })
    );
    let replay = format!("{}/replay", path(id));
    let reply = h.api(Method::POST, &replay, None).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json, json!({"requeued": 1}));
    assert_eq!(
        h.delivery_status(alert, row).await?,
        DeliveryStatus::Pending
    );
    let again = h.api(Method::POST, &replay, None).await?;
    assert_eq!(again.json, json!({"requeued": 0}));
    Ok(())
}

#[tokio::test]
async fn a_patch_can_rotate_the_secret_and_shows_the_new_one_once() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let change = json!({"config": {"rotate_secret": true}});
    let reply = h
        .api(Method::PATCH, &path(id), Some(change.clone()))
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.cache_control.as_deref(), Some("no-store"));
    assert_eq!(reply.json["secret"], secret(2));
    assert_eq!(reply.json["config_generation"], 1, "same URL, same target");
    assert_eq!(reply.json["config"]["url"], URL_A);

    // While a rotation's overlap lasts, another is a conflict that names its end.
    *lock(&h.kind.rotating) = Some("2025-11-25T16:00:00.000Z");
    let stored = h.stored(id).await?;
    let refused = h.api(Method::PATCH, &path(id), Some(change)).await?;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    assert!(refused.text.contains("2025-11-25T16:00:00.000Z"));
    assert!(!refused.text.contains("whsec_fake"));
    assert_eq!(h.stored(id).await?, stored);
    Ok(())
}

#[tokio::test]
async fn a_config_change_and_a_rotation_take_turns() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let gate = h.kind.hold_next();
    let change = Some(json!({"config": {"url": URL_B}}));
    let key = h.key.clone();
    let first = tokio::spawn({
        let app = h.app.clone();
        let key = key.clone();
        async move { send_to(app, Method::PATCH, path(id), change, Auth::Key(&key)).await }
    });
    tokio::time::timeout(PATIENCE, h.kind.wait_for_calls(2)).await?;
    let second = tokio::spawn({
        let app = h.app.clone();
        async move {
            let rotate = format!("/v1/destinations/{id}/rotate-secret");
            send_to(app, Method::POST, rotate, None, Auth::Key(&key)).await
        }
    });
    let overlapped =
        tokio::time::timeout(Duration::from_millis(300), h.kind.wait_for_calls(3)).await;
    assert!(
        overlapped.is_err(),
        "the rotation read the config while the change held it"
    );
    gate.notify_one();
    let first = tokio::time::timeout(PATIENCE, first).await???;
    let second = tokio::time::timeout(PATIENCE, second).await???;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    assert_eq!(second.status, StatusCode::OK, "{}", second.text);
    // The rotation sealed from what the change wrote, so the new URL stands.
    let stored = h.stored(id).await?;
    assert_eq!(
        Sealed::open(h.tenant, &stored).map(|s| s.url),
        Some(URL_B.to_owned())
    );
    let calls = h.kind.calls();
    let written: Sealed = serde_json::from_slice(calls[2].3.as_deref().ok_or("no current")?)?;
    assert_eq!(written.url, URL_B);
    Ok(())
}

#[tokio::test]
async fn status_turns_a_destination_off_and_on_and_replay_waits_for_on() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let off = h
        .api(
            Method::PATCH,
            &path(id),
            Some(json!({"status": "disabled"})),
        )
        .await?;
    assert_eq!(off.status, StatusCode::OK, "{}", off.text);
    assert_eq!(off.json["status"], "disabled");
    assert_eq!(off.json["activation"], "active");
    let replay = format!("{}/replay", path(id));
    let refused = h.api(Method::POST, &replay, None).await?;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    let on = h
        .api(Method::PATCH, &path(id), Some(json!({"status": "active"})))
        .await?;
    assert_eq!(on.json["status"], "active");
    assert_eq!(on.json["status_reason"], Value::Null);
    let replayed = h.api(Method::POST, &replay, None).await?;
    assert_eq!(replayed.status, StatusCode::OK);

    // The plan's suspension is not the owner's to lift.
    let change = DestinationStatusChange {
        status: DestinationStatus::Suspended,
        reason: Some("over the plan".parse()?),
    };
    h.store
        .set_destination_status(h.tenant, id, &change, AuditActor::System, NOW)
        .await?;
    let lift = h
        .api(Method::PATCH, &path(id), Some(json!({"status": "active"})))
        .await?;
    assert_eq!(lift.status, StatusCode::CONFLICT, "{}", lift.text);
    assert_eq!(h.stored(id).await?.status, DestinationStatus::Suspended);
    Ok(())
}

// --- Verify, delete ------------------------------------------------------------------------------

#[tokio::test]
async fn verify_reports_what_the_kind_saw() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let verify = format!("{}/verify", path(id));
    let reply = h.api(Method::POST, &verify, None).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json, json!({"verified": true, "detail": null}));
    *lock(&h.kind.verify) = VerifyOutcome::Failed {
        detail: "The endpoint answered HTTP 500.".to_owned(),
    };
    let reply = h.api(Method::POST, &verify, None).await?;
    assert_eq!(
        reply.json,
        json!({"verified": false, "detail": "The endpoint answered HTTP 500."})
    );
    assert_eq!(h.kind.verified(), [(h.tenant, id), (h.tenant, id)]);
    Ok(())
}

#[tokio::test]
async fn a_deleted_destination_is_gone() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let reply = h.api(Method::DELETE, &path(id), None).await?;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text);
    let saved = h.store.config_revision(h.tenant).await?;
    assert_eq!(h.engine.activations().last(), Some(&(h.tenant, saved)));
    for (method, target) in [
        (Method::GET, path(id)),
        (Method::DELETE, path(id)),
        (Method::POST, format!("{}/verify", path(id))),
        (Method::POST, format!("{}/replay", path(id))),
    ] {
        let reply = h.api(method.clone(), &target, None).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {target}");
    }
    let patch = h
        .api(Method::PATCH, &path(id), Some(json!({"name": "Back"})))
        .await?;
    assert_eq!(patch.status, StatusCode::NOT_FOUND);
    Ok(())
}

// --- Credentials and tenants ---------------------------------------------------------------------

#[tokio::test]
async fn only_destinations_manage_reaches_the_destinations() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let rules = h
        .key_for(
            h.tenant,
            &[
                ApiScope::RulesRead,
                ApiScope::RulesWrite,
                ApiScope::AlertsRead,
            ],
        )
        .await?;
    let requests = [
        (Method::GET, "/v1/destinations".to_owned(), None),
        (
            Method::POST,
            "/v1/destinations".to_owned(),
            Some(json!({"kind": "webhook", "name": "X", "config": {"url": URL_B}})),
        ),
        (Method::GET, path(id), None),
        (Method::PATCH, path(id), Some(json!({"name": "X"}))),
        (Method::DELETE, path(id), None),
        (Method::POST, format!("{}/verify", path(id)), None),
        (Method::POST, format!("{}/replay", path(id)), None),
    ];
    for (method, target, body) in requests {
        let reply = h
            .send(method.clone(), &target, body.clone(), Auth::Key(&rules))
            .await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {target}");
        assert_eq!(reply.json["type"], "/forbidden-scope");
        let anonymous = h.send(method.clone(), &target, body, Auth::None).await?;
        assert!(
            [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&anonymous.status),
            "{method} {target}: {}",
            anonymous.status
        );
    }
    assert_eq!(
        h.kind.calls().len(),
        1,
        "only the harness's create reached the kind"
    );
    assert!(h.kind.verified().is_empty());
    assert_eq!(h.stored(id).await?.name.as_str(), "Hooks");
    Ok(())
}

#[tokio::test]
async fn another_tenants_destination_is_not_found() -> TestResult {
    let h = harness().await?;
    let theirs = h
        .stored_destination(h.other, DestinationKind::Webhook)
        .await?;
    for (method, target, body) in [
        (Method::GET, path(theirs.id), None),
        (
            Method::PATCH,
            path(theirs.id),
            Some(json!({"name": "Mine"})),
        ),
        (
            Method::PATCH,
            path(theirs.id),
            Some(json!({"config": {"rotate_secret": true}})),
        ),
        (Method::DELETE, path(theirs.id), None),
        (Method::POST, format!("{}/verify", path(theirs.id)), None),
        (Method::POST, format!("{}/replay", path(theirs.id)), None),
        (Method::GET, "/v1/destinations/dst_nothex".to_owned(), None),
        (
            Method::GET,
            "/v1/destinations/rul_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f".to_owned(),
            None,
        ),
    ] {
        let reply = h.api(method.clone(), &target, body).await?;
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "{method} {target}: {}",
            reply.text
        );
    }
    let listed = h.api(Method::GET, "/v1/destinations", None).await?;
    assert_eq!(listed.json, json!({"destinations": []}));
    assert!(h.kind.calls().is_empty());
    assert!(h.kind.verified().is_empty());
    assert_eq!(h.store.destination(h.other, theirs.id).await?, Some(theirs));
    Ok(())
}

#[tokio::test]
async fn a_config_sealed_for_another_destination_is_shown_as_unreadable() -> TestResult {
    let h = harness().await?;
    let mine = h
        .stored_destination(h.tenant, DestinationKind::Webhook)
        .await?;
    let theirs = h
        .stored_destination(h.other, DestinationKind::Webhook)
        .await?;
    // A blob copied from another tenant's row does not open for this one.
    let patch = polyzing_store::rules::DestinationPatch {
        config: Some(SealedConfig {
            sealed: theirs.config_enc.clone(),
            target: URL_A.to_owned(),
        }),
        ..polyzing_store::rules::DestinationPatch::default()
    };
    h.store
        .update_destination(h.tenant, mine.id, &patch, AuditActor::System, NOW)
        .await?;
    let reply = h.api(Method::GET, &path(mine.id), None).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["config"], Value::Null);
    assert_eq!(reply.json["config_error"], "unreadable");
    assert!(!reply.text.contains("whsec_stored"));
    Ok(())
}

// --- Tenant settings -----------------------------------------------------------------------------

#[tokio::test]
async fn tenant_settings_round_trip_through_the_owner_session() -> TestResult {
    let h = harness().await?;
    let browser = h.browser().await?;
    let id = id_of(&h.create("Ops").await?)?;
    let shown = h
        .send(Method::GET, "/v1/tenant", None, Auth::Session(&browser))
        .await?;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.text);
    assert_eq!(
        shown.json,
        json!({"ops_destination": null, "default_quiet_schedule": null})
    );

    let set = json!({"ops_destination": id.to_string()});
    let reply = h
        .send(
            Method::PATCH,
            "/v1/tenant",
            Some(set),
            Auth::Session(&browser),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["ops_destination"], id.to_string());
    assert_eq!(reply.json["activation"], "active");
    let saved = h.store.config_revision(h.tenant).await?;
    assert_eq!(reply.json["saved_revision"], json!(saved));
    assert_eq!(
        h.store.tenant_settings(h.tenant).await?.ops_destination,
        Some(id)
    );
    let shown = h
        .send(Method::GET, "/v1/tenant", None, Auth::Session(&browser))
        .await?;
    assert_eq!(shown.json["ops_destination"], id.to_string());

    let clear = json!({"ops_destination": null, "default_quiet_schedule": null});
    let reply = h
        .send(
            Method::PATCH,
            "/v1/tenant",
            Some(clear),
            Auth::Session(&browser),
        )
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["ops_destination"], Value::Null);
    assert_eq!(
        h.store.tenant_settings(h.tenant).await?.ops_destination,
        None
    );

    // Deleting the ops destination clears the setting.
    let set = json!({"ops_destination": id.to_string()});
    h.send(
        Method::PATCH,
        "/v1/tenant",
        Some(set),
        Auth::Session(&browser),
    )
    .await?;
    h.api(Method::DELETE, &path(id), None).await?;
    let shown = h
        .send(Method::GET, "/v1/tenant", None, Auth::Session(&browser))
        .await?;
    assert_eq!(shown.json["ops_destination"], Value::Null);
    Ok(())
}

#[tokio::test]
async fn tenant_settings_refuse_other_tenants_bad_ids_and_keys() -> TestResult {
    let h = harness().await?;
    let browser = h.browser().await?;
    let theirs = h
        .stored_destination(h.other, DestinationKind::Webhook)
        .await?;
    let saved = h.store.config_revision(h.tenant).await?;
    let cases = [
        (
            json!({"ops_destination": theirs.id.to_string()}),
            "/ops_destination",
        ),
        (
            json!({"ops_destination": DestinationId::new(NOW).to_string()}),
            "/ops_destination",
        ),
        (json!({"ops_destination": "dst_nothex"}), "/ops_destination"),
        (json!({"ops_destination": 7}), "/ops_destination"),
        (
            json!({"default_quiet_schedule": "sch_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f"}),
            "/default_quiet_schedule",
        ),
        (json!({"name": "Acme"}), "/name"),
        (json!({}), ""),
        (json!("ops"), ""),
    ];
    for (body, pointer) in cases {
        let reply = h
            .send(
                Method::PATCH,
                "/v1/tenant",
                Some(body.clone()),
                Auth::Session(&browser),
            )
            .await?;
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {}",
            reply.text
        );
        assert_eq!(pointers(&reply), [pointer], "{body}");
    }
    assert_eq!(
        h.store.tenant_settings(h.tenant).await?.ops_destination,
        None
    );
    assert_eq!(
        h.store.tenant_settings(h.other).await?.ops_destination,
        None
    );
    assert_eq!(h.store.config_revision(h.tenant).await?, saved);

    // A key never reaches tenant settings, whatever its scopes.
    for method in [Method::GET, Method::PATCH] {
        let body = (method == Method::PATCH).then(|| json!({"ops_destination": null}));
        let reply = h.api(method.clone(), "/v1/tenant", body).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method}");
        assert_eq!(reply.json["type"], "/forbidden-scope");
    }
    // Nor does a session request without its CSRF token.
    let forged = Browser {
        cookie: browser.cookie.clone(),
        csrf: "forged".to_owned(),
    };
    let body = Some(json!({"ops_destination": null}));
    let reply = h
        .send(Method::PATCH, "/v1/tenant", body, Auth::Session(&forged))
        .await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    Ok(())
}

// --- The router ----------------------------------------------------------------------------------

#[tokio::test]
async fn the_router_builds_and_serves_every_path_of_this_unit() -> TestResult {
    // Building the router panics on two registrations of one method and path.
    let app = support::router()?;
    for (method, target) in [
        (Method::GET, "/v1/destinations"),
        (Method::POST, "/v1/destinations"),
        (Method::GET, "/v1/destinations/dst_x"),
        (Method::PATCH, "/v1/destinations/dst_x"),
        (Method::DELETE, "/v1/destinations/dst_x"),
        (Method::POST, "/v1/destinations/dst_x/verify"),
        (Method::POST, "/v1/destinations/dst_x/replay"),
        (Method::POST, "/v1/destinations/dst_x/rotate-secret"),
        (Method::GET, "/v1/tenant"),
        (Method::PATCH, "/v1/tenant"),
    ] {
        let reply = send_to(
            app.clone(),
            method.clone(),
            target.to_owned(),
            None,
            Auth::None,
        )
        .await?;
        assert!(
            ![
                StatusCode::NOT_FOUND,
                StatusCode::METHOD_NOT_ALLOWED,
                StatusCode::NOT_IMPLEMENTED
            ]
            .contains(&reply.status),
            "{method} {target}: {}",
            reply.status
        );
    }
    Ok(())
}

// --- Review round 1 --------------------------------------------------------------------------------

#[tokio::test]
async fn a_new_secret_is_shown_even_when_the_destination_is_gone_by_the_reply() -> TestResult {
    let h = harness().await?;
    h.engine.wipe_next(&h.store);
    let body = json!({ "kind": "webhook", "name": "Hooks", "config": { "url": URL_A } });
    let reply = h.api(Method::POST, "/v1/destinations", Some(body)).await?;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    assert_eq!(reply.json["secret"], secret(1));
    assert_eq!(reply.cache_control.as_deref(), Some("no-store"));
    assert_eq!(reply.json["name"], "Hooks");
    assert_eq!(reply.json["config_generation"], 1);
    assert_eq!(reply.json["config"]["url"], URL_A);
    assert!(
        h.store.destinations(h.tenant).await?.is_empty(),
        "deleted before the reply"
    );
    Ok(())
}

#[tokio::test]
async fn a_rotated_secret_is_shown_even_when_the_destination_is_gone_by_the_reply() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    h.engine.wipe_next(&h.store);
    let change = json!({"name": "Rotated", "config": {"rotate_secret": true}});
    let reply = h.api(Method::PATCH, &path(id), Some(change)).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["secret"], secret(2));
    assert_eq!(reply.cache_control.as_deref(), Some("no-store"));
    assert_eq!(reply.json["name"], "Rotated");
    assert_eq!(reply.json["config"]["url"], URL_A);
    // The answer comes from the write itself, so the generation is known.
    assert_eq!(reply.json["config_generation"], 1);
    assert_eq!(reply.json["activation"], "active");

    // A new URL is a new target: the write says so too.
    let id = id_of(&h.create("Moving").await?)?;
    h.engine.wipe_next(&h.store);
    let change = json!({"config": {"url": URL_B}});
    let reply = h.api(Method::PATCH, &path(id), Some(change)).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["config_generation"], 2);
    assert_eq!(reply.json["config"]["url"], URL_B);

    // A change without a new config knows its generation without reading the row back.
    let id = id_of(&h.create("Again").await?)?;
    h.engine.wipe_next(&h.store);
    let reply = h
        .api(Method::PATCH, &path(id), Some(json!({"name": "Renamed"})))
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["name"], "Renamed");
    assert_eq!(reply.json["config_generation"], 1);
    Ok(())
}

#[tokio::test]
async fn a_malformed_rotate_secret_is_invalid_and_only_the_overlap_conflicts() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let stored = h.stored(id).await?;
    for value in [json!("yes"), json!(1), json!({})] {
        let change = json!({"config": {"rotate_secret": value}});
        let reply = h.api(Method::PATCH, &path(id), Some(change)).await?;
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{value}: {}",
            reply.text
        );
        assert_eq!(pointers(&reply), ["/config/rotate_secret"], "{value}");
    }
    assert_eq!(
        h.kind.calls().len(),
        1,
        "a malformed member never reaches the kind"
    );

    // During an overlap, a rotate_secret the kind refuses for its value is still invalid.
    *lock(&h.kind.rotating) = Some("2025-11-25T16:00:00.000Z");
    let change = json!({"config": {"rotate_secret": false}});
    let reply = h.api(Method::PATCH, &path(id), Some(change)).await?;
    assert_eq!(
        reply.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        reply.text
    );
    assert_eq!(pointers(&reply), ["/config/rotate_secret"]);
    let change = json!({"config": {"rotate_secret": true}});
    let reply = h.api(Method::PATCH, &path(id), Some(change)).await?;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text);
    assert_eq!(h.stored(id).await?, stored);
    Ok(())
}

#[tokio::test]
async fn a_replay_pins_the_generation_current_at_the_replay() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let (alert, row) = h.commit_row(id, 1).await?;
    let moved = h
        .api(
            Method::PATCH,
            &path(id),
            Some(json!({"config": {"url": URL_B}})),
        )
        .await?;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text);
    assert_eq!(h.skip_changed(id, 2).await?, 1);
    // Edited again between the skip and the replay.
    let url_c = "https://hooks.example.com/c";
    let again = h
        .api(
            Method::PATCH,
            &path(id),
            Some(json!({"config": {"url": url_c}})),
        )
        .await?;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    let current = h.stored(id).await?.config_generation;
    assert_eq!(current, 3);

    let reply = h
        .api(Method::POST, &format!("{}/replay", path(id)), None)
        .await?;
    assert_eq!(reply.json, json!({"requeued": 1}), "{}", reply.text);
    assert_eq!(
        h.delivery_status(alert, row).await?,
        DeliveryStatus::Pending
    );
    let now = h.clock.now();
    let token = ClaimToken::new(now);
    let max = NonZeroU32::new(10).ok_or("zero")?;
    let claimed = h
        .store
        .claim(h.tenant, id, &token, now, Duration::from_secs(60), max)
        .await?;
    let pinned: Vec<(DeliveryId, u64)> = claimed
        .iter()
        .map(|claimed| (claimed.id, claimed.destination_generation))
        .collect();
    assert_eq!(pinned, [(row, current)]);
    Ok(())
}

// --- Review round 2 --------------------------------------------------------------------------------

/// 10000-01-01T00:00:00Z: a time RFC 3339 cannot write.
const YEAR_10000: UtcMillis = UtcMillis::from_millis(253_402_300_800_000);

#[tokio::test]
async fn a_disable_during_a_change_is_answered_as_stored() -> TestResult {
    let h = harness().await?;
    let id = id_of(&h.create("Hooks").await?)?;
    let gate = h.kind.hold_next();
    let change = Some(json!({"name": "Renamed", "config": {"url": URL_B}}));
    let key = h.key.clone();
    let patch = tokio::spawn({
        let app = h.app.clone();
        async move { send_to(app, Method::PATCH, path(id), change, Auth::Key(&key)).await }
    });
    tokio::time::timeout(PATIENCE, h.kind.wait_for_calls(2)).await?;
    // An actor disables the destination while the kind prepares the change.
    let disable = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: Some("HTTP 410".parse()?),
    };
    h.store
        .set_destination_status(h.tenant, id, &disable, AuditActor::System, NOW)
        .await?;
    gate.notify_one();
    let reply = tokio::time::timeout(PATIENCE, patch).await???;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["status"], "disabled");
    assert_eq!(reply.json["status_reason"], "HTTP 410");
    assert_eq!(reply.json["name"], "Renamed");
    assert_eq!(reply.json["config_generation"], 2);
    let stored = h.stored(id).await?;
    assert_eq!(
        (stored.status, stored.config_generation),
        (DestinationStatus::Disabled, 2)
    );
    Ok(())
}

#[tokio::test]
async fn a_create_whose_time_cannot_be_written_stores_nothing() -> TestResult {
    let h = harness_at(Limits::default(), YEAR_10000).await?;
    let body = json!({ "kind": "webhook", "name": "Hooks", "config": { "url": URL_A } });
    let reply = h.api(Method::POST, "/v1/destinations", Some(body)).await?;
    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text
    );
    assert!(!reply.text.contains("whsec_fake"));
    // Nothing was committed whose secret the answer could not show.
    assert!(h.store.destinations(h.tenant).await?.is_empty());
    assert!(h.engine.activations().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_change_whose_answer_cannot_be_written_changes_nothing() -> TestResult {
    let h = harness().await?;
    let id = DestinationId::new(NOW);
    let sealed = Sealed {
        tenant: h.tenant,
        id,
        url: URL_A.to_owned(),
        secret: "whsec_stored".to_owned(),
    };
    let new = NewDestination {
        id,
        kind: DestinationKind::Webhook,
        class: DestinationKind::Webhook.default_class(),
        name: "Far".parse()?,
        auto_route: false,
        config: SealedConfig {
            sealed: serde_json::to_vec(&sealed)?,
            target: URL_A.to_owned(),
        },
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    };
    h.store
        .create_destination(
            h.tenant,
            &new,
            &Limits::default(),
            AuditActor::System,
            YEAR_10000,
        )
        .await?;
    let before = h.stored(id).await?;
    let saved = h.store.config_revision(h.tenant).await?;
    let change = json!({"config": {"rotate_secret": true}});
    let reply = h.api(Method::PATCH, &path(id), Some(change)).await?;
    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.text
    );
    assert!(!reply.text.contains("whsec_fake"));
    assert_eq!(h.stored(id).await?, before, "no secret was stored unshown");
    assert_eq!(h.store.config_revision(h.tenant).await?, saved);
    Ok(())
}

// --- Review round 2, from U17 ------------------------------------------------------------------------

#[tokio::test]
async fn a_discord_webhook_is_never_machine_class() -> TestResult {
    let h = harness().await?;
    let body = json!({"kind": "discord_webhook", "name": "Chat", "class": "machine", "config": {}});
    let reply = h.api(Method::POST, "/v1/destinations", Some(body)).await?;
    assert_eq!(
        reply.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        reply.text
    );
    assert_eq!(pointers(&reply), ["/class"]);
    assert!(h.store.destinations(h.tenant).await?.is_empty());

    let discord = h
        .stored_destination(h.tenant, DestinationKind::DiscordWebhook)
        .await?;
    let saved = h.store.config_revision(h.tenant).await?;
    let change = json!({"class": "machine"});
    let reply = h
        .api(Method::PATCH, &path(discord.id), Some(change))
        .await?;
    assert_eq!(
        reply.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        reply.text
    );
    assert_eq!(pointers(&reply), ["/class"]);
    assert_eq!(h.stored(discord.id).await?, discord);
    assert_eq!(h.store.config_revision(h.tenant).await?, saved);

    // Its own class is still accepted.
    let change = json!({"class": "human"});
    let reply = h
        .api(Method::PATCH, &path(discord.id), Some(change))
        .await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json["class"], "human");
    Ok(())
}
