//! U16: `POST /v1/destinations/{id}/rotate-secret` through the real router and layers, over a
//! real SQLite store, with API keys for credentials.
//!
//! The webhook kind here records what the endpoint asks of it and answers with a fixed rotated
//! config: the rotation itself (both secrets signing for 24 h) is the kind's, tested with the real
//! kind against a fake receiver in polyzing-delivery's `u16_webhook`.

use std::error::Error;
use std::future::ready;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKey, MasterKey};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{AlertId, ConfigRevision, DestinationId, RuleId, TenantId};
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest};
use polyzing_delivery::kinds::{
    ConfigUnreadable, DestinationKindOps, KindRegistry, PrepareError, PreparedConfig, VerifyOutcome,
};
use polyzing_store::auth::{ApiKeyStore, ApiScope, ApiScopes, KeyGrant, NewApiKey};
use polyzing_store::rules::{
    AllowedMentions, DestinationStore, NewDestination, SealedConfig, StoredDestination,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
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

const TARGET: &str = "https://hooks.example.com/polyzing";

const NEW_SECRET: &str = "whsec_dGhlIG5ldyBzZWNyZXQgb2YgMzIgYnl0ZXMgLi4uLg==";

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

// --- The webhook kind --------------------------------------------------------------------------

/// How the fake kind answers `prepare`.
#[derive(Clone, Copy, Debug)]
enum Answer {
    /// A rotated config with the same target and a new secret.
    Rotated,
    /// The stored config does not open.
    Unavailable,
}

/// One `prepare` call: tenant, config, and the id and sealed config of `current`.
type Call = (TenantId, Value, Option<(DestinationId, Vec<u8>)>);

/// A webhook kind that records every `prepare` call.
struct FakeKind {
    answer: Mutex<Answer>,
    calls: Mutex<Vec<Call>>,
}

impl FakeKind {
    fn calls(&self) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn answer_with(&self, answer: Answer) {
        *self.answer.lock().unwrap_or_else(PoisonError::into_inner) = answer;
    }
}

/// The config the fake kind's rotation answers with.
fn rotated_public() -> Value {
    json!({
        "url": TARGET,
        "secret": "whsec_********",
        "previous_secret_expires_at": "2025-11-25T16:00:00.000Z",
    })
}

impl DestinationKindOps for FakeKind {
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        let current_seen = current.map(|current| (current.id, current.config_enc.clone()));
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, config.clone(), current_seen));
        let answer = *self.answer.lock().unwrap_or_else(PoisonError::into_inner);
        let prepared = match answer {
            Answer::Rotated => Ok(PreparedConfig {
                sealed: b"rotated".to_vec(),
                target: TARGET.to_owned(),
                public: rotated_public(),
                reveal: Some(SecretString::from(NEW_SECRET)),
            }),
            Answer::Unavailable => Err(PrepareError::Unavailable(
                "the stored webhook config cannot be opened".to_owned(),
            )),
        };
        Box::pin(ready(prepared))
    }

    fn public_config(&self, _: &StoredDestination) -> Result<Value, ConfigUnreadable> {
        Err(ConfigUnreadable)
    }

    fn verify<'a>(&'a self, _: TenantId, _: &'a StoredDestination) -> BoxFuture<'a, VerifyOutcome> {
        Box::pin(ready(VerifyOutcome::Verified))
    }
}

/// An engine that activates every saved revision at once and records it.
#[derive(Default)]
struct Engine {
    activations: Mutex<Vec<(TenantId, ConfigRevision)>>,
}

impl EngineControl for Engine {
    fn activate(
        &self,
        tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        self.activations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, saved));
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

// --- The harness -------------------------------------------------------------------------------

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    kind: Arc<FakeKind>,
    engine: Arc<Engine>,
    tenant: TenantId,
    master: MasterKey,
    /// A key with `destinations:manage`.
    key: String,
    _dir: TempDir,
}

/// A reply: status, `Cache-Control` and body as JSON (`Null` when empty).
#[derive(Debug)]
struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    json: Value,
}

/// The app over a fresh database with the default tenant; `with_webhooks` says whether this
/// process builds the webhook kind.
async fn harness(with_webhooks: bool) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
    );
    let tenant = store.ensure_default_tenant(NOW).await?;
    let kind = Arc::new(FakeKind {
        answer: Mutex::new(Answer::Rotated),
        calls: Mutex::new(Vec::new()),
    });
    let engine = Arc::new(Engine::default());
    let kinds: Vec<(DestinationKind, Arc<dyn DestinationKindOps>)> = if with_webhooks {
        vec![(
            DestinationKind::Webhook,
            Arc::clone(&kind) as Arc<dyn DestinationKindOps>,
        )]
    } else {
        Vec::new()
    };
    let master = MasterKey::generate()?;
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock),
        entitlements: base.entitlements,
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
        tenant,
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
        self.store.create_api_key(tenant, &new, NOW).await?;
        Ok(key.expose_secret().to_owned())
    }

    /// A destination of `tenant` of `kind`, stored directly with an opaque config.
    async fn destination(
        &self,
        tenant: TenantId,
        kind: DestinationKind,
    ) -> TestResult<StoredDestination> {
        let new = NewDestination {
            kind,
            class: kind.default_class(),
            name: "Hooks".parse()?,
            auto_route: false,
            config: SealedConfig {
                sealed: b"sealed".to_vec(),
                target: TARGET.to_owned(),
            },
            mentions: AllowedMentions::default(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        let (id, _) = self
            .store
            .create_destination(tenant, &new, &Limits::default(), NOW)
            .await?;
        Ok(self
            .store
            .destination(tenant, id)
            .await?
            .ok_or("not stored")?)
    }

    /// `POST /v1/destinations/<id>/rotate-secret` with `key`.
    async fn rotate_as(&self, key: Option<&str>, id: &str) -> TestResult<Reply> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/destinations/{id}/rotate-secret"));
        if let Some(key) = key {
            request = request.header(AUTHORIZATION, format!("Bearer {key}"));
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::empty())?)
            .await?;
        let status = response.status();
        let cache_control = response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok(Reply {
            status,
            cache_control,
            json,
        })
    }

    async fn rotate(&self, id: DestinationId) -> TestResult<Reply> {
        self.rotate_as(Some(&self.key), &id.to_string()).await
    }
}

// --- Tests -------------------------------------------------------------------------------------

#[tokio::test]
async fn a_rotation_stores_the_new_config_and_shows_the_secret_once() -> TestResult {
    let h = harness(true).await?;
    let before = h.destination(h.tenant, DestinationKind::Webhook).await?;
    let saved_before = h.store.config_revision(h.tenant).await?;

    let reply = h.rotate(before.id).await?;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json);
    assert_eq!(
        reply.cache_control.as_deref(),
        Some("no-store"),
        "a secret is never cached"
    );
    assert_eq!(reply.json["id"], before.id.to_string());
    assert_eq!(reply.json["secret"], NEW_SECRET);
    assert_eq!(reply.json["config"], rotated_public());
    assert_eq!(reply.json["activation"], "active");

    // The kind was asked to rotate the stored config of this destination, for this tenant.
    let calls = h.kind.calls();
    assert_eq!(
        calls,
        [(
            h.tenant,
            json!({"rotate_secret": true}),
            Some((before.id, b"sealed".to_vec()))
        )]
    );
    // Its sealed config is stored; the target is the same, so queued rows stay sendable.
    let after = h
        .store
        .destination(h.tenant, before.id)
        .await?
        .ok_or("gone")?;
    assert_eq!(after.config_enc, b"rotated");
    assert_eq!(after.config_generation, before.config_generation);
    let saved = h.store.config_revision(h.tenant).await?;
    assert!(saved > saved_before);
    assert_eq!(reply.json["saved_revision"], json!(saved));
    let activations = h
        .engine
        .activations
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(activations, [(h.tenant, saved)]);
    Ok(())
}

#[tokio::test]
async fn only_a_key_with_destinations_manage_may_rotate() -> TestResult {
    let h = harness(true).await?;
    let destination = h.destination(h.tenant, DestinationKind::Webhook).await?;
    let id = destination.id.to_string();
    let rules_only = h
        .key_for(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite])
        .await?;

    // Without any credential the request is a session request, and the CSRF check refuses it.
    let anonymous = h.rotate_as(None, &id).await?;
    assert_eq!(anonymous.status, StatusCode::FORBIDDEN);
    let unknown_key = ApiKey::generate()?;
    let unknown = h.rotate_as(Some(unknown_key.expose_secret()), &id).await?;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.json["type"], "/unauthenticated");
    let forbidden = h.rotate_as(Some(&rules_only), &id).await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(forbidden.json["type"], "/forbidden-scope");
    assert!(h.kind.calls().is_empty(), "nothing was rotated");
    let unchanged = h.store.destination(h.tenant, destination.id).await?;
    assert_eq!(unchanged.map(|d| d.config_enc), Some(b"sealed".to_vec()));
    Ok(())
}

#[tokio::test]
async fn a_destination_the_tenant_does_not_have_is_404() -> TestResult {
    let h = harness(true).await?;
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, NOW)
        .await?;
    let theirs = h.destination(other, DestinationKind::Webhook).await?;
    for id in [
        theirs.id.to_string(),
        DestinationId::new(NOW).to_string(),
        "dst_nothex".to_owned(),
        "rul_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f".to_owned(),
    ] {
        let reply = h.rotate_as(Some(&h.key), &id).await?;
        assert_eq!(
            reply.status,
            StatusCode::NOT_FOUND,
            "{id}: {:?}",
            reply.json
        );
    }
    assert!(h.kind.calls().is_empty());
    let untouched = h.store.destination(other, theirs.id).await?;
    assert_eq!(untouched.map(|d| d.config_enc), Some(b"sealed".to_vec()));
    Ok(())
}

#[tokio::test]
async fn only_a_webhook_has_a_secret_to_rotate() -> TestResult {
    let h = harness(true).await?;
    let discord = h
        .destination(h.tenant, DestinationKind::DiscordWebhook)
        .await?;
    let reply = h.rotate(discord.id).await?;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.json);
    assert_eq!(reply.json["type"], "/conflict");
    assert!(h.kind.calls().is_empty());
    Ok(())
}

#[tokio::test]
async fn without_the_webhook_kind_or_its_config_a_rotation_is_unavailable() -> TestResult {
    let without = harness(false).await?;
    let destination = without
        .destination(without.tenant, DestinationKind::Webhook)
        .await?;
    let reply = without.rotate(destination.id).await?;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        reply.json
    );
    assert_eq!(reply.json["type"], "/unavailable");

    let h = harness(true).await?;
    let destination = h.destination(h.tenant, DestinationKind::Webhook).await?;
    h.kind.answer_with(Answer::Unavailable);
    let reply = h.rotate(destination.id).await?;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        reply.json
    );
    let unchanged = h.store.destination(h.tenant, destination.id).await?;
    assert_eq!(unchanged.map(|d| d.config_enc), Some(b"sealed".to_vec()));
    Ok(())
}
