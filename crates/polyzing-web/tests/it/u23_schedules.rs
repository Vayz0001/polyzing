//! U23: `/v1/schedules`, destinations and the tenant naming a schedule, and rules inheriting
//! its behaviour, through the real router over a real SQLite store with API keys.

#![cfg(test)]

use std::error::Error;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKey, MasterKey};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::{ConfigEntitlements, Limits};
use polyzing_core::ids::{AlertId, ConfigRevision, DestinationId, RuleId, SourceId, TenantId};
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, KeyGrant, NewApiKey, NewSource, SourceName,
    SourceStore,
};
use polyzing_store::rules::{
    AllowedMentions, DestinationStore, NewDestination, SealedConfig, TenantSettingsPatch,
    TenantSettingsStore,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::AppCtx;
use polyzing_web::server;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::support;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// Activates every saved revision at once.
struct Engine;

impl EngineControl for Engine {
    fn activate(
        &self,
        _tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        Box::pin(async move { Ok(Activation::Active(saved)) })
    }

    fn test_rule(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(async { Err(EngineUnavailable::Stopped) })
    }

    fn acknowledge_flood(
        &self,
        _tenant: TenantId,
        _alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        Box::pin(async { Err(EngineUnavailable::Stopped) })
    }
}

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    tenant: TenantId,
    master: MasterKey,
    /// Every rules scope and destinations:manage.
    key: String,
    _dir: TempDir,
}

struct Answer {
    status: StatusCode,
    json: Value,
}

impl Answer {
    fn pointers(&self) -> Vec<String> {
        self.json["errors"]
            .as_array()
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(|error| error["pointer"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }
}

async fn harness() -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
    );
    let tenant = store.ensure_default_tenant(NOW).await?;
    let master = MasterKey::generate()?;
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock),
        entitlements: Arc::new(ConfigEntitlements::new(Limits::default())),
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
        destination_kinds: base.destination_kinds,
        api_key_pepper: Arc::new(master.api_key_pepper_subkey()?),
        settings: base.settings,
        metrics: base.metrics,
    };
    let mut harness = Harness {
        app: server::app(ctx),
        store,
        tenant,
        master,
        key: String::new(),
        _dir: dir,
    };
    harness.key = harness
        .key_for(&[
            ApiScope::RulesRead,
            ApiScope::RulesWrite,
            ApiScope::DestinationsManage,
        ])
        .await?;
    Ok(harness)
}

impl Harness {
    async fn key_for(&self, scopes: &[ApiScope]) -> TestResult<String> {
        let key = ApiKey::generate()?;
        let scopes: ApiScopes = scopes.iter().copied().collect();
        let new = NewApiKey {
            id: key.id(),
            mac: key.mac(&self.master.api_key_pepper()?),
            grant: KeyGrant::new(scopes, None)?,
            expires_at: None,
        };
        self.store
            .create_api_key(self.tenant, &new, AuditActor::System, NOW)
            .await?;
        Ok(key.expose_secret().to_owned())
    }

    async fn call_as(
        &self,
        key: &str,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> TestResult<Answer> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {key}"));
        let request = match body {
            Some(body) => request
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(body)?))?,
            None => request.body(Body::empty())?,
        };
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok(Answer { status, json })
    }

    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> TestResult<Answer> {
        self.call_as(&self.key, method, path, body).await
    }

    /// Creates a schedule and returns its id, asserting 201.
    async fn schedule(&self, body: &Value) -> TestResult<String> {
        let created = self.call(Method::POST, "/v1/schedules", Some(body)).await?;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.json);
        Ok(created.json["id"].as_str().ok_or("no id")?.to_owned())
    }

    /// A Discord webhook (Human) destination, or a webhook (Machine) one, stored directly.
    async fn destination(&self, kind: DestinationKind) -> TestResult<DestinationId> {
        let id = DestinationId::new(NOW);
        let destination = NewDestination {
            id,
            kind,
            class: kind.default_class(),
            name: "Main".parse()?,
            auto_route: false,
            config: SealedConfig {
                sealed: b"opaque".to_vec(),
                target: format!("target {id}"),
            },
            mentions: AllowedMentions::default(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        let limits = Limits::default();
        self.store
            .create_destination(self.tenant, &destination, &limits, AuditActor::System, NOW)
            .await?;
        Ok(id)
    }

    async fn source(&self) -> TestResult<SourceId> {
        let source = NewSource {
            name: SourceName::new("app")?,
        };
        let limits = Limits::default();
        Ok(self
            .store
            .create_source(self.tenant, &source, &limits, AuditActor::System, NOW)
            .await?)
    }
}

fn nights(behaviour: &str) -> Value {
    json!({
        "name": "Nights",
        "tz": "Europe/Lisbon",
        "days": [
            {"day": "mon", "ranges": [{"start": "22:00", "end": "07:00"}]},
            {"day": "sat", "ranges": [{"start": "23:00", "end": "09:00"}, {"start": "13:00", "end": "15:00"}]},
        ],
        "behaviour": behaviour,
    })
}

#[tokio::test]
async fn schedules_are_created_read_replaced_and_deleted() -> TestResult {
    let h = harness().await?;
    let created = h
        .call(Method::POST, "/v1/schedules", Some(&nights("digest")))
        .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.json);
    let id = created.json["id"].as_str().ok_or("no id")?.to_owned();
    assert!(id.starts_with("sch_"), "{id}");
    assert_eq!(created.json["bypass_at"], "critical", "the default bypass");
    assert_eq!(created.json["tz"], "Europe/Lisbon");
    assert_eq!(created.json["days"], nights("digest")["days"]);
    assert_eq!(created.json["activation"], "active");
    let path = format!("/v1/schedules/{id}");
    let shown = h.call(Method::GET, &path, None).await?;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(shown.json["name"], "Nights");
    assert_eq!(shown.json["behaviour"], "digest");
    let listed = h.call(Method::GET, "/v1/schedules", None).await?;
    assert_eq!(listed.json["schedules"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed.json["schedules"][0], shown.json);

    let mut silent = nights("silent");
    silent["bypass_at"] = json!("error");
    silent["name"] = json!("Weekends");
    let replaced = h.call(Method::PUT, &path, Some(&silent)).await?;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.json);
    assert_eq!(replaced.json["behaviour"], "silent");
    assert_eq!(replaced.json["bypass_at"], "error");
    assert_eq!(replaced.json["name"], "Weekends");
    assert_eq!(replaced.json["created_at"], shown.json["created_at"]);

    let deleted = h.call(Method::DELETE, &path, None).await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(
        h.call(Method::GET, &path, None).await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.call(Method::DELETE, &path, None).await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.call(Method::PUT, &path, Some(&silent)).await?.status,
        StatusCode::NOT_FOUND
    );
    let bad = h.call(Method::GET, "/v1/schedules/nope", None).await?;
    assert_eq!(bad.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn invalid_schedules_answer_with_pointers() -> TestResult {
    let h = harness().await?;
    let with = |change: &dyn Fn(&mut Value)| {
        let mut body = nights("skip");
        change(&mut body);
        body
    };
    let cases: Vec<(Value, &str)> = vec![
        (with(&|body| body["tz"] = json!("Mars/Olympus")), "/tz"),
        (
            with(&|body| body["days"][1]["day"] = json!("mon")),
            "/days/1/day",
        ),
        (
            with(&|body| body["days"][0]["ranges"] = json!([])),
            "/days/0/ranges",
        ),
        (
            with(&|body| body["days"][0]["ranges"][0]["start"] = json!("24:00")),
            "/days/0/ranges/0/start",
        ),
        (
            with(&|body| body["days"][0]["day"] = json!("monday")),
            "/days/0/day",
        ),
        (
            with(&|body| body["behaviour"] = json!("mute")),
            "/behaviour",
        ),
        (
            with(&|body| body["bypass_at"] = json!("loud")),
            "/bypass_at",
        ),
        (with(&|body| body["extra"] = json!(1)), "/extra"),
        (with(&|body| body["name"] = json!("")), "/name"),
    ];
    for (body, pointer) in cases {
        let refused = h.call(Method::POST, "/v1/schedules", Some(&body)).await?;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.pointers(), [pointer], "{}", refused.json);
    }
    let listed = h.call(Method::GET, "/v1/schedules", None).await?;
    assert_eq!(listed.json["schedules"], json!([]), "nothing was stored");
    Ok(())
}

#[tokio::test]
async fn reading_needs_rules_read_and_changing_rules_write() -> TestResult {
    let h = harness().await?;
    let id = h.schedule(&nights("skip")).await?;
    let reader = h.key_for(&[ApiScope::RulesRead]).await?;
    let read = h
        .call_as(&reader, Method::GET, "/v1/schedules", None)
        .await?;
    assert_eq!(read.status, StatusCode::OK);
    let body = nights("skip");
    let write = h
        .call_as(&reader, Method::POST, "/v1/schedules", Some(&body))
        .await?;
    assert_eq!(write.status, StatusCode::FORBIDDEN);
    let path = format!("/v1/schedules/{id}");
    let remove = h.call_as(&reader, Method::DELETE, &path, None).await?;
    assert_eq!(remove.status, StatusCode::FORBIDDEN);
    let writer = h.key_for(&[ApiScope::AlertsRead]).await?;
    let none = h
        .call_as(&writer, Method::GET, "/v1/schedules", None)
        .await?;
    assert_eq!(none.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn destinations_and_the_tenant_name_a_schedule_which_is_then_in_use() -> TestResult {
    let h = harness().await?;
    let id = h.schedule(&nights("digest")).await?;
    let chat = h.destination(DestinationKind::DiscordWebhook).await?;
    let path = format!("/v1/destinations/{chat}");
    let unknown = json!({"quiet_schedule": "sch_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f"});
    let refused = h.call(Method::PATCH, &path, Some(&unknown)).await?;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.pointers(), ["/quiet_schedule"]);
    let follow = json!({"quiet_schedule": id});
    let changed = h.call(Method::PATCH, &path, Some(&follow)).await?;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.json);
    assert_eq!(changed.json["quiet_schedule"], json!(id));
    let schedule_path = format!("/v1/schedules/{id}");
    let in_use = h.call(Method::DELETE, &schedule_path, None).await?;
    assert_eq!(in_use.status, StatusCode::CONFLICT);
    let clear = json!({"quiet_schedule": null});
    let cleared = h.call(Method::PATCH, &path, Some(&clear)).await?;
    assert_eq!(cleared.json["quiet_schedule"], Value::Null);
    // The tenant default holds it too, until it is cleared.
    let settings = TenantSettingsPatch {
        default_quiet_schedule: Some(Some(id.parse()?)),
        ..TenantSettingsPatch::default()
    };
    h.store
        .update_tenant_settings(h.tenant, &settings, NOW)
        .await?;
    assert_eq!(
        h.call(Method::DELETE, &schedule_path, None).await?.status,
        StatusCode::CONFLICT
    );
    let settings = TenantSettingsPatch {
        default_quiet_schedule: Some(None),
        ..TenantSettingsPatch::default()
    };
    h.store
        .update_tenant_settings(h.tenant, &settings, NOW)
        .await?;
    assert_eq!(
        h.call(Method::DELETE, &schedule_path, None).await?.status,
        StatusCode::NO_CONTENT
    );
    Ok(())
}

#[tokio::test]
async fn a_machine_route_cannot_inherit_a_digest_schedule() -> TestResult {
    let h = harness().await?;
    let source = h.source().await?;
    let hook = h.destination(DestinationKind::Webhook).await?;
    let digest = h.schedule(&nights("digest")).await?;
    let skip = h.schedule(&nights("skip")).await?;
    let path = format!("/v1/destinations/{hook}");
    let follow = json!({"quiet_schedule": digest});
    let changed = h.call(Method::PATCH, &path, Some(&follow)).await?;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.json);
    let rule = |quiet: &str| {
        json!({
            "schema": "polyzing.rule/v1",
            "name": "Deploys",
            "trigger": {"kind": "connector", "sources": {"ids": [source.to_string()]}},
            "severity": "from_event",
            "routes": [{"destination": hook.to_string(), "quiet": quiet}],
        })
    };
    // The API's compile reads the inherited behaviour, as the save's does, and refuses it with
    // a pointer at the route's quiet setting.
    let refused = h
        .call(Method::POST, "/v1/rules", Some(&rule("inherit")))
        .await?;
    assert_eq!(
        refused.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        refused.json
    );
    assert_eq!(refused.pointers(), ["/routes/0/quiet"], "{}", refused.json);
    let rules = h.call(Method::GET, "/v1/rules", None).await?;
    assert_eq!(rules.json["rules"], json!([]), "{}", rules.json);
    // Ignoring quiet hours is fine, and so is inheriting a schedule that does not digest.
    let ignored = h
        .call(Method::POST, "/v1/rules", Some(&rule("ignore")))
        .await?;
    assert_eq!(ignored.status, StatusCode::CREATED, "{}", ignored.json);
    let follow = json!({"quiet_schedule": skip});
    h.call(Method::PATCH, &path, Some(&follow)).await?;
    let inherited = h
        .call(Method::POST, "/v1/rules", Some(&rule("inherit")))
        .await?;
    assert_eq!(inherited.status, StatusCode::CREATED, "{}", inherited.json);
    Ok(())
}
