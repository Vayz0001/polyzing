//! F5: the destination endpoints audit every change as the principal who made it, through the
//! real router and layers over a real SQLite store, with an API key for credentials. A secret
//! rotation is audited as one, through `rotate-secret` and through a PATCH that asks for it, and a
//! PATCH that rotates and changes other members is audited as both.
//!
//! The webhook kind here is a fake: it seals `{url, secret}` as JSON and makes a new secret for a
//! new destination or when `rotate_secret` asks.

use std::error::Error;
use std::future::ready;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKey, MasterKey};
use polyzing_core::destination::DestinationKind;
use polyzing_core::ids::{AlertId, ConfigRevision, DestinationId, RuleId, TenantId};
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest};
use polyzing_delivery::kinds::{
    ConfigProblem, ConfigUnreadable, DestinationKindOps, KindRegistry, PrepareError,
    PreparedConfig, VerifyOutcome,
};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditAction, AuditActor, AuditLog, AuditTarget, KeyGrant,
    NewApiKey,
};
use polyzing_store::rules::StoredDestination;
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::AppCtx;
use polyzing_web::server;
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::support;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const URL: &str = "https://hooks.example.com/f5";
const MOVED: &str = "https://hooks.example.com/f5-moved";

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// What the fake kind seals.
#[derive(serde::Serialize, serde::Deserialize)]
struct Sealed {
    url: String,
    secret: String,
}

/// A webhook kind that makes the secret `whsec_f5-<n>` for its `n`th new one.
#[derive(Default)]
struct FakeKind {
    made: AtomicUsize,
}

fn problem(pointer: &str) -> PrepareError {
    PrepareError::Invalid(vec![ConfigProblem {
        pointer: pointer.to_owned(),
        detail: "refused by the fake kind".to_owned(),
    }])
}

impl FakeKind {
    fn check(
        &self,
        config: &Value,
        current: Option<&StoredDestination>,
    ) -> Result<PreparedConfig, PrepareError> {
        let url = config["url"].as_str().map(str::to_owned);
        let rotate = config["rotate_secret"] == Value::Bool(true);
        let stored = match current {
            Some(current) => Some(
                serde_json::from_slice::<Sealed>(&current.config_enc).map_err(|_| problem(""))?,
            ),
            None => None,
        };
        let (url, kept) = match stored {
            Some(stored) => (
                url.unwrap_or(stored.url),
                (!rotate).then_some(stored.secret),
            ),
            None => (url.ok_or_else(|| problem("/url"))?, None),
        };
        let reveal = kept.is_none();
        let secret = kept.unwrap_or_else(|| {
            let n = self.made.fetch_add(1, Ordering::SeqCst) + 1;
            format!("whsec_f5-{n}")
        });
        let sealed = Sealed {
            url: url.clone(),
            secret: secret.clone(),
        };
        Ok(PreparedConfig {
            sealed: serde_json::to_vec(&sealed).map_err(|_| problem(""))?,
            target: url.clone().into(),
            public: json!({ "url": url, "secret": "whsec_********" }),
            reveal: reveal.then(|| SecretString::from(secret)),
        })
    }
}

impl DestinationKindOps for FakeKind {
    fn prepare<'a>(
        &'a self,
        _: TenantId,
        _: DestinationId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        Box::pin(ready(self.check(config, current)))
    }

    fn public_config(
        &self,
        _: TenantId,
        destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        let sealed: Sealed =
            serde_json::from_slice(&destination.config_enc).map_err(|_| ConfigUnreadable)?;
        Ok(json!({ "url": sealed.url, "secret": "whsec_********" }))
    }

    fn verify<'a>(&'a self, _: TenantId, _: &'a StoredDestination) -> BoxFuture<'a, VerifyOutcome> {
        Box::pin(ready(VerifyOutcome::Verified))
    }
}

/// An engine that activates every saved revision at once.
struct Engine;

impl EngineControl for Engine {
    fn activate(
        &self,
        _: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        Box::pin(ready(Ok(Activation::Active(saved))))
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

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    tenant: TenantId,
    /// A key of `tenant` with `destinations:manage`, and its id.
    key: String,
    key_id: AuditActor,
    _dir: TempDir,
}

async fn harness() -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
    );
    let tenant = store.ensure_default_tenant(NOW).await?;
    let kinds: Vec<(DestinationKind, Arc<dyn DestinationKindOps>)> = vec![(
        DestinationKind::Webhook,
        Arc::new(FakeKind::default()) as Arc<dyn DestinationKindOps>,
    )];
    let master = MasterKey::generate()?;
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock),
        entitlements: base.entitlements,
        ingest: base.ingest,
        engine: Arc::new(Engine) as Arc<dyn EngineControl>,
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
    let key = ApiKey::generate()?;
    let new = NewApiKey {
        id: key.id(),
        mac: key.mac(&master.api_key_pepper()?),
        grant: KeyGrant::new(ApiScopes::empty().with(ApiScope::DestinationsManage), None)?,
        expires_at: None,
    };
    store
        .create_api_key(tenant, &new, AuditActor::System, NOW)
        .await?;
    Ok(Harness {
        app: server::app(ctx),
        store,
        tenant,
        key: key.expose_secret().to_owned(),
        key_id: AuditActor::ApiKey(key.id()),
        _dir: dir,
    })
}

impl Harness {
    /// A request with the harness's key: the status and the JSON answer (`Null` when empty).
    async fn api(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> TestResult<(StatusCode, Value)> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "localhost:18080")
            .header(AUTHORIZATION, format!("Bearer {}", self.key));
        let body = match body {
            Some(json) => {
                request = request.header(CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&json)?)
            }
            None => Body::empty(),
        };
        let response = self.app.clone().oneshot(request.body(body)?).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok((status, json))
    }

    /// The actions of the tenant's audit entries about `id`, oldest first, each with its actor.
    async fn audited(&self, id: DestinationId) -> TestResult<Vec<(AuditActor, AuditAction)>> {
        let mut entries = self
            .store
            .audit_entries(self.tenant, NonZeroU32::MAX)
            .await?;
        entries.reverse();
        Ok(entries
            .into_iter()
            .filter(|entry| entry.target == Some(AuditTarget::Destination(id)))
            .map(|entry| (entry.actor, entry.action))
            .collect())
    }
}

#[tokio::test]
async fn every_destination_change_is_audited_as_the_principals() -> TestResult {
    let h = harness().await?;
    let path = |id: DestinationId| format!("/v1/destinations/{id}");
    let created = json!({ "kind": "webhook", "name": "Hooks", "config": { "url": URL } });
    let (status, reply) = h
        .api(Method::POST, "/v1/destinations", Some(created))
        .await?;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    let id: DestinationId = reply["id"].as_str().ok_or("no id")?.parse()?;
    let mut secrets = vec![reply["secret"].as_str().ok_or("no secret")?.to_owned()];

    let steps = [
        (Method::PATCH, path(id), Some(json!({ "name": "Renamed" }))),
        (
            Method::PATCH,
            path(id),
            Some(json!({ "config": { "url": MOVED } })),
        ),
        (
            Method::PATCH,
            path(id),
            Some(json!({ "config": { "rotate_secret": true } })),
        ),
        (
            Method::PATCH,
            path(id),
            Some(json!({ "name": "Both", "config": { "rotate_secret": true } })),
        ),
        (Method::POST, format!("{}/rotate-secret", path(id)), None),
        (
            Method::PATCH,
            path(id),
            Some(json!({ "status": "disabled" })),
        ),
        (Method::DELETE, path(id), None),
    ];
    for (method, uri, body) in steps {
        let (status, reply) = h.api(method.clone(), &uri, body).await?;
        assert!(status.is_success(), "{method} {uri}: {status} {reply}");
        if let Some(secret) = reply["secret"].as_str() {
            secrets.push(secret.to_owned());
        }
    }
    assert_eq!(
        secrets.len(),
        4,
        "made at the create and each of 3 rotations"
    );

    let key = h.key_id;
    assert_eq!(
        h.audited(id).await?,
        [
            (key, AuditAction::DestinationCreated),
            (key, AuditAction::DestinationChanged),
            (key, AuditAction::DestinationChanged),
            (key, AuditAction::DestinationSecretRotated),
            (key, AuditAction::DestinationSecretRotated),
            (key, AuditAction::DestinationChanged),
            (key, AuditAction::DestinationSecretRotated),
            (key, AuditAction::DestinationStatusChanged),
            (key, AuditAction::DestinationDeleted),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_change_is_not_audited() -> TestResult {
    let h = harness().await?;
    let created = json!({ "kind": "webhook", "name": "Hooks", "config": { "url": URL } });
    let (_, reply) = h
        .api(Method::POST, "/v1/destinations", Some(created))
        .await?;
    let id: DestinationId = reply["id"].as_str().ok_or("no id")?.parse()?;
    let missing = DestinationId::new(NOW);
    let refused = [
        (
            Method::POST,
            "/v1/destinations".to_owned(),
            Some(json!({ "kind": "webhook", "name": "No URL", "config": {} })),
        ),
        (
            Method::PATCH,
            format!("/v1/destinations/{id}"),
            Some(json!({ "name": "" })),
        ),
        (
            Method::PATCH,
            format!("/v1/destinations/{missing}"),
            Some(json!({ "name": "Gone" })),
        ),
        (
            Method::POST,
            format!("/v1/destinations/{missing}/rotate-secret"),
            None,
        ),
        (Method::DELETE, format!("/v1/destinations/{missing}"), None),
    ];
    for (method, uri, body) in refused {
        let (status, reply) = h.api(method.clone(), &uri, body).await?;
        assert!(status.is_client_error(), "{method} {uri}: {status} {reply}");
    }
    assert_eq!(
        h.audited(id).await?,
        [(h.key_id, AuditAction::DestinationCreated)]
    );
    assert!(h.audited(missing).await?.is_empty());
    Ok(())
}
