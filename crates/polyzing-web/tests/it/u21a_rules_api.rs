//! U21a: the rules, lists and mutes API through the real router and layers, over a real SQLite
//! store, with API keys for credentials and a fake engine that records activations and tests.

use std::collections::HashSet;
use std::error::Error;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKey, MasterKey};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::{Cap, ConfigEntitlements, Limits};
use polyzing_core::ids::{AlertId, ConfigRevision, DestinationId, RuleId, SourceId, TenantId};
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest};
use polyzing_store::auth::{ApiKeyStore, AuditActor, SourceName};
use polyzing_store::auth::{ApiScope, ApiScopes, KeyGrant, NewApiKey, NewSource, SourceStore};
use polyzing_store::rules::{
    AllowedMentions, DestinationPatch, DestinationStore, NewDestination, RuleStore, SealedConfig,
    TenantSettingsPatch, TenantSettingsStore,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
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

// --- The fake engine ---------------------------------------------------------------------------

/// How the fake engine answers activations.
#[derive(Clone, Copy, Debug)]
enum Mode {
    /// The saved revision is active at once.
    Activate,
    /// Two seconds pass first; this revision is active.
    Pending(Option<ConfigRevision>),
    /// The engine has stopped.
    Stopped,
}

/// Records every activation and rule test; a test of a rule the store does not hold for the
/// tenant is `UnknownRule`, as the engine answers.
struct FakeEngine {
    store: Arc<SqliteStore>,
    mode: Mutex<Mode>,
    activations: Mutex<Vec<(TenantId, ConfigRevision)>>,
    tests: Mutex<Vec<(TenantId, RuleId)>>,
}

impl FakeEngine {
    fn set_mode(&self, mode: Mode) {
        *self.mode.lock().unwrap_or_else(PoisonError::into_inner) = mode;
    }

    fn activations(&self) -> Vec<(TenantId, ConfigRevision)> {
        self.activations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn tests(&self) -> Vec<(TenantId, RuleId)> {
        self.tests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn mode(&self) -> Mode {
        *self.mode.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EngineControl for FakeEngine {
    fn activate(
        &self,
        tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        self.activations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, saved));
        let answer = match self.mode() {
            Mode::Activate => Ok(Activation::Active(saved)),
            Mode::Pending(active) => Ok(Activation::Pending { active }),
            Mode::Stopped => Err(EngineUnavailable::Stopped),
        };
        Box::pin(async move { answer })
    }

    fn test_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(async move {
            if matches!(self.mode(), Mode::Stopped) {
                return Err(EngineUnavailable::Stopped);
            }
            self.tests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((tenant, rule));
            match self.store.rule(tenant, rule).await {
                Ok(Some(_)) => Ok(RuleTest::Fired(AlertId::from_uuid(uuid::Uuid::from_u128(
                    7,
                )))),
                Ok(None) => Ok(RuleTest::UnknownRule),
                Err(_) => Err(EngineUnavailable::Failed),
            }
        })
    }

    fn acknowledge_flood(
        &self,
        _tenant: TenantId,
        _alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        Box::pin(async { Err(EngineUnavailable::Stopped) })
    }
}

// --- The harness -------------------------------------------------------------------------------

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    clock: ManualClock,
    engine: Arc<FakeEngine>,
    tenant: TenantId,
    master: MasterKey,
    /// A key with every rules scope, for the default tenant.
    key: String,
    _dir: TempDir,
}

/// A reply, its body read as JSON (`Null` when empty).
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    content_type: String,
    json: Value,
}

impl Answer {
    /// The pointers of a `/validation` problem.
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
    harness_with(Limits::default()).await
}

/// The production app over a fresh database with the default tenant, `limits` for every tenant
/// and the fake engine.
async fn harness_with(limits: Limits) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
    );
    let tenant = store.ensure_default_tenant(NOW).await?;
    let engine = Arc::new(FakeEngine {
        store: Arc::clone(&store),
        mode: Mutex::new(Mode::Activate),
        activations: Mutex::new(Vec::new()),
        tests: Mutex::new(Vec::new()),
    });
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
        destination_kinds: base.destination_kinds,
        api_key_pepper: Arc::new(master.api_key_pepper_subkey()?),
        settings: base.settings,
        metrics: base.metrics,
    };
    let mut harness = Harness {
        app: server::app(ctx),
        store,
        clock,
        engine,
        tenant,
        master,
        key: String::new(),
        _dir: dir,
    };
    harness.key = harness
        .key_for(tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite])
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

    /// Sends `method path` with `key` and, when given, `body` as JSON.
    async fn call_as(
        &self,
        key: Option<&str>,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> TestResult<Answer> {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(key) = key {
            request = request.header(AUTHORIZATION, format!("Bearer {key}"));
        }
        let request = match body {
            Some(body) => request
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(body)?))?,
            None => request.body(Body::empty())?,
        };
        self.send(request).await
    }

    async fn send(&self, request: Request<Body>) -> TestResult<Answer> {
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok(Answer {
            status,
            content_type,
            json,
        })
    }

    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> TestResult<Answer> {
        self.call_as(Some(&self.key), method, path, body).await
    }

    async fn get(&self, path: &str) -> TestResult<Answer> {
        self.call(Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: &Value) -> TestResult<Answer> {
        self.call(Method::POST, path, Some(body)).await
    }

    async fn delete(&self, path: &str) -> TestResult<Answer> {
        self.call(Method::DELETE, path, None).await
    }

    /// Creates `rule` and returns its id, asserting 201.
    async fn create_rule(&self, rule: &Value) -> TestResult<String> {
        let created = self.post("/v1/rules", rule).await?;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
        Ok(created.json["id"].as_str().ok_or("no id")?.to_owned())
    }

    /// A destination of the tenant, stored directly: `auto_route` as given, a Discord webhook
    /// (Human) unless `machine`.
    async fn destination(
        &self,
        tenant: TenantId,
        auto_route: bool,
        machine: bool,
    ) -> TestResult<DestinationId> {
        let kind = if machine {
            DestinationKind::Webhook
        } else {
            DestinationKind::DiscordWebhook
        };
        let destination = NewDestination {
            id: DestinationId::new(NOW),
            kind,
            class: kind.default_class(),
            name: "Main".parse()?,
            auto_route,
            config: SealedConfig {
                sealed: b"opaque".to_vec(),
                target: format!("target {}", DestinationId::new(NOW)),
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
                NOW,
            )
            .await?;
        Ok(id)
    }

    /// A connector source of the tenant.
    async fn source(&self, tenant: TenantId) -> TestResult<SourceId> {
        let source = NewSource {
            name: SourceName::new(&format!("app {}", SourceId::new(NOW)))?,
        };
        Ok(self
            .store
            .create_source(tenant, &source, &Limits::default(), AuditActor::System, NOW)
            .await?)
    }
}

/// A connector rule on `source` with `routes` (absent when `None`).
fn connector_rule(name: &str, source: SourceId, routes: Option<Value>) -> Value {
    let mut rule = json!({
        "schema": "polyzing.rule/v1",
        "name": name,
        "trigger": {"kind": "connector", "sources": {"ids": [source.to_string()]}},
        "severity": "from_event",
    });
    if let (Some(routes), Some(object)) = (routes, rule.as_object_mut()) {
        object.insert("routes".to_owned(), routes);
    }
    rule
}

/// A trade rule over $50k in one market, inbox only.
fn trade_rule(name: &str, floor: &str) -> Value {
    json!({
        "schema": "polyzing.rule/v1",
        "name": name,
        "trigger": {"kind": "trade", "markets": {"ids": [format!("0x{}", "c".repeat(64))]}},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": floor},
        "routes": [],
    })
}

fn wallet(byte: char) -> String {
    format!("0x{}", byte.to_string().repeat(40))
}

// --- Rules -------------------------------------------------------------------------------------

#[tokio::test]
async fn rules_need_a_credential_and_the_rules_scopes() -> TestResult {
    let h = harness().await?;
    let rule = trade_rule("Big", "50000");
    let anonymous = h.call_as(None, Method::GET, "/v1/rules", None).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let reader = h.key_for(h.tenant, &[ApiScope::RulesRead]).await?;
    let refused = h
        .call_as(Some(&reader), Method::POST, "/v1/rules", Some(&rule))
        .await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.json["type"], "/forbidden-scope");
    for path in ["/v1/lists", "/v1/mutes"] {
        let refused = h
            .call_as(Some(&reader), Method::POST, path, Some(&json!({})))
            .await?;
        assert_eq!(refused.json["type"], "/forbidden-scope", "{path}");
    }
    let listed = h
        .call_as(Some(&reader), Method::GET, "/v1/rules", None)
        .await?;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json, json!({"rules": []}));
    let alerts_only = h.key_for(h.tenant, &[ApiScope::AlertsRead]).await?;
    for path in ["/v1/rules", "/v1/lists", "/v1/mutes"] {
        let refused = h
            .call_as(Some(&alerts_only), Method::GET, path, None)
            .await?;
        assert_eq!(refused.json["type"], "/forbidden-scope", "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn invalid_rule_bodies_answer_with_pointers_and_store_nothing() -> TestResult {
    let h = harness().await?;
    let mut unknown_field = trade_rule("Big", "50000");
    unknown_field["trigger"]["colour"] = json!("red");
    let mut bad_value = trade_rule("Big", "50000");
    bad_value["where"]["value"] = json!("fifty");
    let ghost = DestinationId::new(NOW);
    let ghost_source = SourceId::new(NOW);
    let cases = [
        (unknown_field, "/trigger/colour"),
        (json!([1, 2]), ""),
        (bad_value, "/where/value"),
        (
            connector_rule("x", ghost_source, Some(json!([]))),
            "/trigger/sources/ids/0",
        ),
    ];
    for (body, pointer) in cases {
        for path in ["/v1/rules", "/v1/rules/validate"] {
            let refused = h.post(path, &body).await?;
            assert_eq!(
                refused.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{path} {body}"
            );
            assert_eq!(refused.content_type, "application/problem+json");
            assert_eq!(refused.json["type"], "/validation");
            assert!(
                refused.pointers().contains(&pointer.to_owned()),
                "{pointer}: {:?}",
                refused.json
            );
        }
    }
    let source = h.source(h.tenant).await?;
    let two_errors = connector_rule(
        "x",
        source,
        Some(json!([{"destination": ghost.to_string()}, {"destination": ghost.to_string()}])),
    );
    let refused = h.post("/v1/rules", &two_errors).await?;
    assert_eq!(
        refused.pointers(),
        vec!["/routes/0/destination", "/routes/1/destination"]
    );
    let not_json = Request::post("/v1/rules")
        .header(AUTHORIZATION, format!("Bearer {}", h.key))
        .body(Body::from("{\"schema\":"))?;
    let refused = h.send(not_json).await?;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.pointers(), vec![""]);
    let empty = h.call(Method::POST, "/v1/rules", None).await?;
    assert_eq!(empty.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(h.get("/v1/rules").await?.json, json!({"rules": []}));
    assert!(h.engine.activations().is_empty());
    Ok(())
}

#[tokio::test]
async fn validate_answers_the_summary_and_the_routes_a_rule_would_get() -> TestResult {
    let h = harness().await?;
    let auto = h.destination(h.tenant, true, false).await?;
    let _manual = h.destination(h.tenant, false, false).await?;
    let source = h.source(h.tenant).await?;
    let valid = h
        .post("/v1/rules/validate", &connector_rule("App", source, None))
        .await?;
    assert_eq!(valid.status, StatusCode::OK, "{:?}", valid.json);
    assert_eq!(valid.json["routes"], json!([auto.to_string()]));
    assert!(
        valid.json["summary"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert_eq!(h.get("/v1/rules").await?.json, json!({"rules": []}));
    Ok(())
}

#[tokio::test]
async fn a_rule_without_routes_gets_the_auto_route_destinations_and_an_empty_list_none()
-> TestResult {
    let h = harness().await?;
    let first = h.destination(h.tenant, true, false).await?;
    let _manual = h.destination(h.tenant, false, false).await?;
    let second = h.destination(h.tenant, true, true).await?;
    let source = h.source(h.tenant).await?;
    let auto = h.create_rule(&connector_rule("Auto", source, None)).await?;
    let none = h
        .create_rule(&connector_rule("Inbox", source, Some(json!([]))))
        .await?;
    let auto = h.get(&format!("/v1/rules/{auto}")).await?;
    assert_eq!(auto.status, StatusCode::OK);
    // Both were created in one millisecond, so their order is the ids' random bits.
    let mut routes = auto.json["rule"]["routes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    routes.sort_by_key(|route| route["destination"].as_str().map(str::to_owned));
    let mut expected = vec![
        json!({"destination": first.to_string()}),
        json!({"destination": second.to_string()}),
    ];
    expected.sort_by_key(|route| route["destination"].as_str().map(str::to_owned));
    assert_eq!(routes, expected);
    let none = h.get(&format!("/v1/rules/{none}")).await?;
    assert_eq!(none.json["rule"]["routes"], json!([]));
    let listed = h.get("/v1/rules").await?;
    assert_eq!(listed.json["rules"].as_array().map(Vec::len), Some(2));
    Ok(())
}

#[tokio::test]
async fn saves_return_after_activation_or_with_both_revisions() -> TestResult {
    let h = harness().await?;
    let created = h.post("/v1/rules", &trade_rule("Big", "50000")).await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let saved = created.json["saved_revision"]
        .as_u64()
        .ok_or("no revision")?;
    assert_eq!(created.json["activation"], "active");
    assert_eq!(created.json["active_revision"], json!(saved));
    assert_eq!(created.json["version"], 1);
    assert_eq!(created.json["status"], "active");
    assert_eq!(
        h.engine.activations(),
        vec![(h.tenant, ConfigRevision::new(saved))]
    );

    h.engine
        .set_mode(Mode::Pending(Some(ConfigRevision::new(saved))));
    let pending = h.post("/v1/rules", &trade_rule("Bigger", "60000")).await?;
    assert_eq!(pending.status, StatusCode::CREATED);
    assert_eq!(pending.json["activation"], "pending");
    assert_eq!(pending.json["active_revision"], json!(saved));
    assert!(pending.json["saved_revision"].as_u64() > Some(saved));

    h.engine.set_mode(Mode::Pending(None));
    let never = h.post("/v1/rules", &trade_rule("Huge", "70000")).await?;
    assert_eq!(never.json["activation"], "pending");
    assert_eq!(never.json["active_revision"], Value::Null);

    h.engine.set_mode(Mode::Stopped);
    let stopped = h.post("/v1/rules", &trade_rule("Giant", "80000")).await?;
    assert_eq!(stopped.status, StatusCode::CREATED, "the save stands");
    assert_eq!(stopped.json["activation"], "unavailable");
    assert_eq!(stopped.json["active_revision"], Value::Null);
    assert_eq!(
        h.get("/v1/rules").await?.json["rules"]
            .as_array()
            .map(Vec::len),
        Some(4)
    );
    Ok(())
}

#[tokio::test]
async fn a_disabled_rule_is_saved_paused() -> TestResult {
    let h = harness().await?;
    let mut rule = trade_rule("Off", "50000");
    rule["enabled"] = json!(false);
    let id = h.create_rule(&rule).await?;
    assert_eq!(
        h.get(&format!("/v1/rules/{id}")).await?.json["status"],
        "paused"
    );
    Ok(())
}

#[tokio::test]
async fn edits_keep_or_reset_rule_state_by_what_changed() -> TestResult {
    let h = harness().await?;
    let id = h.create_rule(&trade_rule("Big", "50000")).await?;
    let path = format!("/v1/rules/{id}");
    let renamed = h
        .call(Method::PUT, &path, Some(&trade_rule("Renamed", "50000")))
        .await?;
    assert_eq!(renamed.status, StatusCode::OK, "{:?}", renamed.json);
    assert_eq!(renamed.json["version"], 2);
    assert_eq!(renamed.json["state_generation"], 1, "a rename keeps state");
    let narrowed = h
        .call(Method::PUT, &path, Some(&trade_rule("Renamed", "90000")))
        .await?;
    assert_eq!(narrowed.json["version"], 3);
    assert_eq!(
        narrowed.json["state_generation"], 2,
        "a new where resets state"
    );
    assert_eq!(narrowed.json["rule"]["where"]["value"], "90000");

    let versions = h.get(&format!("{path}/versions")).await?;
    assert_eq!(versions.status, StatusCode::OK);
    let versions = versions.json["versions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let numbers: Vec<_> = versions.iter().map(|v| v["version"].clone()).collect();
    assert_eq!(numbers, vec![json!(1), json!(2), json!(3)]);
    assert_eq!(versions[0]["rule"]["name"], "Big");

    let current = h.get(&path).await?;
    assert_eq!(current.json["version"], 3);
    assert_eq!(current.json["rule"]["name"], "Renamed");

    let mut invalid = trade_rule("Renamed", "90000");
    invalid["trigger"]["kind"] = json!("telepathy");
    let refused = h.call(Method::PUT, &path, Some(&invalid)).await?;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.pointers(), vec!["/trigger/kind"]);
    assert_eq!(h.get(&path).await?.json["version"], 3);
    Ok(())
}

#[tokio::test]
async fn status_changes_include_shadow_and_promote_keeps_the_version() -> TestResult {
    let h = harness().await?;
    let id = h.create_rule(&trade_rule("Big", "50000")).await?;
    let status = format!("/v1/rules/{id}/status");
    let shadow = h.post(&status, &json!({"status": "shadow"})).await?;
    assert_eq!(shadow.status, StatusCode::OK, "{:?}", shadow.json);
    assert_eq!(shadow.json["status"], "shadow");
    assert_eq!(shadow.json["version"], 1);
    assert_eq!(shadow.json["activation"], "active");
    let promoted = h.post(&status, &json!({"status": "active"})).await?;
    assert_eq!(promoted.json["status"], "active");
    assert_eq!(
        promoted.json["version"], 1,
        "promote activates the same version"
    );
    let paused = h
        .post(&status, &json!({"status": "paused", "reason": "noisy"}))
        .await?;
    assert_eq!(paused.json["status"], "paused");
    assert_eq!(paused.json["status_reason"], "noisy");
    for (body, pointer) in [
        (json!({"status": "suspended"}), "/status"),
        (json!({"status": "asleep"}), "/status"),
        (json!({"status": "active", "until": "later"}), "/until"),
        (json!({}), ""),
    ] {
        let refused = h.post(&status, &body).await?;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.pointers(), vec![pointer], "{body}");
    }
    let ghost = h
        .post(
            &format!("/v1/rules/{}/status", RuleId::new(NOW)),
            &json!({"status": "active"}),
        )
        .await?;
    assert_eq!(ghost.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn plan_limits_answer_limit_exceeded() -> TestResult {
    let limits = Limits {
        rules: Cap::AtMost(1),
        wallets: Cap::AtMost(1),
        ..Limits::default()
    };
    let h = harness_with(limits).await?;
    h.create_rule(&trade_rule("One", "50000")).await?;
    let refused = h.post("/v1/rules", &trade_rule("Two", "50000")).await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.json["type"], "/limit-exceeded");
    assert_eq!(refused.json["kind"], "rules");
    assert_eq!(refused.json["max"], 1);

    let list = h
        .post("/v1/lists", &json!({"name": "Whales", "kind": "wallets"}))
        .await?;
    let members = format!(
        "/v1/lists/{}/members",
        list.json["id"].as_str().ok_or("no id")?
    );
    let two =
        json!({"members": [{"item": {"wallet": wallet('a')}}, {"item": {"wallet": wallet('b')}}]});
    let refused = h.post(&members, &two).await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.json["kind"], "wallets");
    Ok(())
}

#[tokio::test]
async fn the_system_rule_cannot_be_deleted_or_edited() -> TestResult {
    let h = harness().await?;
    let system = h.store.ensure_system_rule(h.tenant, NOW).await?;
    let path = format!("/v1/rules/{system}");
    let refused = h.delete(&path).await?;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.json["type"], "/conflict");
    let refused = h
        .call(Method::PUT, &path, Some(&trade_rule("Mine now", "50000")))
        .await?;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    let shown = h.get(&path).await?;
    assert_eq!(shown.json["built_in"], true);
    assert_eq!(shown.json["rule"]["trigger"]["kind"], "system");

    let id = h.create_rule(&trade_rule("Big", "50000")).await?;
    let deleted = h.delete(&format!("/v1/rules/{id}")).await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(
        h.get(&format!("/v1/rules/{id}")).await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.delete(&format!("/v1/rules/{id}")).await?.status,
        StatusCode::NOT_FOUND
    );
    for bad in ["nope", "rul_zz", "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0001"] {
        assert_eq!(
            h.get(&format!("/v1/rules/{bad}")).await?.status,
            StatusCode::NOT_FOUND,
            "{bad}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_test_alert_is_fired_by_the_engine_through_the_rules_routes() -> TestResult {
    let h = harness().await?;
    let id = h.create_rule(&trade_rule("Big", "50000")).await?;
    let fired = h.post(&format!("/v1/rules/{id}/test"), &json!({})).await?;
    assert_eq!(fired.status, StatusCode::CREATED, "{:?}", fired.json);
    assert_eq!(fired.json["test"], true);
    assert_eq!(fired.json["rule"], id.as_str());
    assert!(
        fired.json["alert"]
            .as_str()
            .is_some_and(|alert| alert.starts_with("alr_"))
    );
    let rule: RuleId = id.parse()?;
    assert_eq!(h.engine.tests(), vec![(h.tenant, rule)]);

    let ghost = RuleId::new(NOW);
    let unknown = h
        .post(&format!("/v1/rules/{ghost}/test"), &json!({}))
        .await?;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    h.engine.set_mode(Mode::Stopped);
    let stopped = h.post(&format!("/v1/rules/{id}/test"), &json!({})).await?;
    assert_eq!(stopped.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stopped.json["type"], "/unavailable");
    Ok(())
}

#[tokio::test]
async fn tenants_never_see_or_use_each_others_rules_lists_and_destinations() -> TestResult {
    let h = harness().await?;
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, NOW)
        .await?;
    let other_key = h
        .key_for(other, &[ApiScope::RulesRead, ApiScope::RulesWrite])
        .await?;
    let theirs = h.destination(other, false, false).await?;
    let their_source = h.source(other).await?;
    let id = h.create_rule(&trade_rule("Mine", "50000")).await?;
    let path = format!("/v1/rules/{id}");
    for (method, body) in [
        (Method::GET, None),
        (Method::PUT, Some(trade_rule("Theirs", "50000"))),
        (Method::DELETE, None),
    ] {
        let answer = h
            .call_as(Some(&other_key), method.clone(), &path, body.as_ref())
            .await?;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method}");
    }
    let listed = h
        .call_as(Some(&other_key), Method::GET, "/v1/rules", None)
        .await?;
    assert_eq!(listed.json, json!({"rules": []}));
    let source = h.source(h.tenant).await?;
    let borrowed = connector_rule(
        "x",
        source,
        Some(json!([{"destination": theirs.to_string()}])),
    );
    assert_eq!(
        h.post("/v1/rules", &borrowed).await?.pointers(),
        vec!["/routes/0/destination"]
    );
    let borrowed = connector_rule("x", their_source, Some(json!([])));
    assert_eq!(
        h.post("/v1/rules", &borrowed).await?.pointers(),
        vec!["/trigger/sources/ids/0"]
    );
    let mute =
        json!({"subject": {"wallet": wallet('a')}, "target": {"destination": theirs.to_string()}});
    assert_eq!(
        h.post("/v1/mutes", &mute).await?.pointers(),
        vec!["/target/destination"]
    );
    Ok(())
}

#[tokio::test]
async fn an_oversized_body_is_payload_too_large() -> TestResult {
    let h = harness().await?;
    let mut rule = trade_rule("Big", "50000");
    rule["padding"] = json!("x".repeat(300 * 1024));
    let refused = h.post("/v1/rules", &rule).await?;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(refused.json["type"], "/payload-too-large");
    Ok(())
}

// --- Lists -------------------------------------------------------------------------------------

#[tokio::test]
async fn lists_follow_and_unfollow_members_of_their_kind() -> TestResult {
    let h = harness().await?;
    let created = h
        .post("/v1/lists", &json!({"name": "Whales", "kind": "wallets"}))
        .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["members"], json!([]));
    assert_eq!(created.json["activation"], "active");
    let id = created.json["id"].as_str().ok_or("no id")?.to_owned();
    let path = format!("/v1/lists/{id}");

    let added = h
        .post(
            &format!("{path}/members"),
            &json!({"members": [
                {"item": {"wallet": wallet('a')}, "label": "Whale A"},
                {"item": {"wallet": wallet('b')}},
            ]}),
        )
        .await?;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.json);
    assert_eq!(
        added.json["members"],
        json!([
            {"item": {"wallet": wallet('a')}, "label": "Whale A"},
            {"item": {"wallet": wallet('b')}},
        ])
    );
    let relabelled = h
        .post(
            &format!("{path}/members"),
            &json!({"members": [{"item": {"wallet": wallet('a')}, "label": "Big A"}]}),
        )
        .await?;
    assert_eq!(relabelled.json["members"][0]["label"], "Big A");
    assert_eq!(relabelled.json["members"].as_array().map(Vec::len), Some(2));

    for (body, pointer) in [
        (json!({"members": []}), "/members"),
        (
            json!({"members": [{"item": {"wallet": wallet('c')}}, {"item": {"tag": "politics"}}]}),
            "/members/1/item",
        ),
        (
            json!({"members": [{"item": {"wallet": "0x12"}}]}),
            "/members/0/item/wallet",
        ),
        (
            json!({"members": [{"item": {"wallet": wallet('c')}}], "extra": 1}),
            "/extra",
        ),
    ] {
        let refused = h.post(&format!("{path}/members"), &body).await?;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.pointers(), vec![pointer], "{body}");
    }
    let too_many: Vec<Value> = (0..501)
        .map(|n| json!({"item": {"wallet": format!("0x{n:040x}")}}))
        .collect();
    let refused = h
        .post(&format!("{path}/members"), &json!({"members": too_many}))
        .await?;
    assert_eq!(refused.pointers(), vec!["/members"]);

    let renamed = h
        .call(
            Method::PATCH,
            &path,
            Some(&json!({"name": "Sharks", "kind": "wallets"})),
        )
        .await?;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.json["name"], "Sharks");
    let rekinded = h
        .call(
            Method::PATCH,
            &path,
            Some(&json!({"name": "Sharks", "kind": "tags"})),
        )
        .await?;
    assert_eq!(rekinded.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(rekinded.pointers(), vec!["/kind"]);

    let removed = h.delete(&format!("{path}/members/{}", wallet('a'))).await?;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let again = h.delete(&format!("{path}/members/{}", wallet('a'))).await?;
    assert_eq!(again.status, StatusCode::NO_CONTENT, "not a member is fine");
    let garbage = h.delete(&format!("{path}/members/politics")).await?;
    assert_eq!(garbage.status, StatusCode::UNPROCESSABLE_ENTITY);
    let shown = h.get(&path).await?;
    assert_eq!(
        shown.json["members"],
        json!([{"item": {"wallet": wallet('b')}}])
    );
    let all = h.get("/v1/lists").await?;
    assert_eq!(all.json["lists"].as_array().map(Vec::len), Some(1));

    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "Whale trades",
        "trigger": {"kind": "trade", "wallets": {"list": id}},
        "routes": [],
    });
    let rule = h.create_rule(&rule).await?;
    let refused = h.delete(&path).await?;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        h.delete(&format!("/v1/rules/{rule}")).await?.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(h.delete(&path).await?.status, StatusCode::NO_CONTENT);
    assert_eq!(h.get(&path).await?.status, StatusCode::NOT_FOUND);
    assert_eq!(
        h.delete(&format!("{path}/members/{}", wallet('b')))
            .await?
            .status,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn invalid_list_bodies_answer_with_pointers() -> TestResult {
    let h = harness().await?;
    for (body, pointer) in [
        (json!({"name": "", "kind": "wallets"}), "/name"),
        (json!({"name": "x", "kind": "people"}), "/kind"),
        (json!({"name": "x"}), ""),
        (json!(["x", "wallets"]), ""),
    ] {
        let refused = h.post("/v1/lists", &body).await?;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.pointers(), vec![pointer], "{body}");
    }
    assert_eq!(h.get("/v1/lists").await?.json, json!({"lists": []}));
    Ok(())
}

// --- Mutes -------------------------------------------------------------------------------------

#[tokio::test]
async fn human_and_destination_mutes_with_spare_at_round_trip() -> TestResult {
    let h = harness().await?;
    let destination = h.destination(h.tenant, false, true).await?;
    let human = json!({"subject": {"label": "noisy"}, "target": "human", "spare_at": "error"});
    let first = h.post("/v1/mutes", &human).await?;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.json);
    assert_eq!(first.json["subject"], json!({"label": "noisy"}));
    assert_eq!(first.json["target"], "human");
    assert_eq!(first.json["spare_at"], "error");
    assert_eq!(first.json["activation"], "active");
    let one = json!({
        "subject": {"below_usd": "1000"},
        "target": {"destination": destination.to_string()},
        "spare_at": "warn",
        "expires_at": "2025-11-25T00:00:00Z",
    });
    let second = h.post("/v1/mutes", &one).await?;
    assert_eq!(second.status, StatusCode::CREATED, "{:?}", second.json);
    assert_eq!(
        second.json["target"],
        json!({"destination": destination.to_string()})
    );
    assert_eq!(second.json["expires_at"], "2025-11-25T00:00:00.000Z");
    let defaulted = h
        .post(
            "/v1/mutes",
            &json!({"subject": {"wallet": wallet('a')}, "target": "human"}),
        )
        .await?;
    assert_eq!(defaulted.json["spare_at"], "critical");

    // What is listed is what was created, without the activation fields.
    let stored = |answer: &Answer| {
        let mut mute = answer.json.clone();
        if let Some(fields) = mute.as_object_mut() {
            for key in ["saved_revision", "active_revision", "activation"] {
                fields.remove(key);
            }
        }
        mute
    };
    let mut expected = vec![stored(&first), stored(&second), stored(&defaulted)];
    let listed = h.get("/v1/mutes").await?;
    let mut mutes = listed.json["mutes"].as_array().cloned().unwrap_or_default();
    let by_id = |mute: &Value| mute["id"].as_str().map(str::to_owned);
    expected.sort_by_key(by_id);
    mutes.sort_by_key(by_id);
    assert_eq!(mutes, expected);
    Ok(())
}

#[tokio::test]
async fn a_rule_snooze_is_a_rule_mute_on_human_until_it_expires() -> TestResult {
    let h = harness().await?;
    let rule = h.create_rule(&trade_rule("Big", "50000")).await?;
    let snooze = json!({
        "subject": {"rule": rule},
        "target": "human",
        "expires_at": "2025-11-24T17:00:00Z",
    });
    let created = h.post("/v1/mutes", &snooze).await?;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["subject"], json!({"rule": rule}));
    assert_eq!(
        h.get("/v1/mutes").await?.json["mutes"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    h.clock.advance(Duration::from_secs(3 * 3600));
    assert_eq!(
        h.get("/v1/mutes").await?.json,
        json!({"mutes": []}),
        "expired"
    );
    Ok(())
}

#[tokio::test]
async fn invalid_mutes_answer_with_pointers() -> TestResult {
    let h = harness().await?;
    let ghost_rule = RuleId::new(NOW);
    let ghost_destination = DestinationId::new(NOW);
    let ghost_source = SourceId::new(NOW);
    for (body, pointer) in [
        (
            json!({"subject": {"wallet": wallet('a')}, "target": "everywhere"}),
            "/target",
        ),
        (
            json!({"subject": {"person": "bob"}, "target": "human"}),
            "/subject/person",
        ),
        (json!({"subject": {"wallet": wallet('a')}}), ""),
        (
            json!({"subject": {"wallet": wallet('a')}, "target": "human", "spare_at": "loud"}),
            "/spare_at",
        ),
        (
            json!({"subject": {"wallet": wallet('a')}, "target": "human", "spare_at": null}),
            "/spare_at",
        ),
        (
            json!({"subject": {"wallet": wallet('a')}, "target": "human", "expires_at": "2025-11-24T15:00:00Z"}),
            "/expires_at",
        ),
        (
            json!({"subject": {"rule": ghost_rule.to_string()}, "target": "human"}),
            "/subject/rule",
        ),
        (
            json!({"subject": {"source": ghost_source.to_string()}, "target": "human"}),
            "/subject/source",
        ),
        (
            json!({"subject": {"wallet": wallet('a')}, "target": {"destination": ghost_destination.to_string()}}),
            "/target/destination",
        ),
        (json!("mute"), ""),
    ] {
        let refused = h.post("/v1/mutes", &body).await?;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.pointers(), vec![pointer], "{body}");
    }
    assert_eq!(h.get("/v1/mutes").await?.json, json!({"mutes": []}));
    Ok(())
}

#[tokio::test]
async fn deleting_a_mute_ends_it() -> TestResult {
    let h = harness().await?;
    let created = h
        .post(
            "/v1/mutes",
            &json!({"subject": {"tag": "sports"}, "target": "human"}),
        )
        .await?;
    let path = format!("/v1/mutes/{}", created.json["id"].as_str().ok_or("no id")?);
    assert_eq!(h.delete(&path).await?.status, StatusCode::NO_CONTENT);
    assert_eq!(h.delete(&path).await?.status, StatusCode::NOT_FOUND);
    assert_eq!(
        h.delete("/v1/mutes/nonsense").await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(h.get("/v1/mutes").await?.json, json!({"mutes": []}));
    let activations: HashSet<_> = h.engine.activations().into_iter().map(|(t, _)| t).collect();
    assert_eq!(activations, HashSet::from([h.tenant]));
    Ok(())
}

// --- Quiet hours and mute defaults (F1) ---------------------------------------------------------

impl Harness {
    /// A quiet schedule of the tenant, made through the API: Mondays 22:00 to 07:00 UTC with
    /// `behaviour` and `bypass_at`.
    async fn schedule(&self, behaviour: &str, bypass_at: &str) -> TestResult<String> {
        let schedule = json!({
            "name": format!("{behaviour} at {bypass_at}"),
            "tz": "UTC",
            "days": [{"day": "mon", "ranges": [{"start": "22:00", "end": "07:00"}]}],
            "behaviour": behaviour,
            "bypass_at": bypass_at,
        });
        let created = self.post("/v1/schedules", &schedule).await?;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
        Ok(created.json["id"].as_str().ok_or("no id")?.to_owned())
    }

    /// Makes `schedule` the tenant's default, or clears the default.
    async fn default_schedule(&self, schedule: Option<&str>) -> TestResult {
        let patch = TenantSettingsPatch {
            default_quiet_schedule: Some(schedule.map(str::parse).transpose()?),
            ..TenantSettingsPatch::default()
        };
        self.store
            .update_tenant_settings(self.tenant, &patch, NOW)
            .await?;
        Ok(())
    }
}

#[tokio::test]
async fn a_machine_route_inheriting_a_digest_schedule_is_refused_at_its_quiet_pointer() -> TestResult
{
    let h = harness().await?;
    let source = h.source(h.tenant).await?;
    let hook = h.destination(h.tenant, false, true).await?;
    let digest = h.schedule("digest", "critical").await?;
    h.default_schedule(Some(&digest)).await?;
    let routes = |quiet: Option<&str>| {
        let mut route = json!({"destination": hook.to_string()});
        if let Some(quiet) = quiet {
            route["quiet"] = json!(quiet);
        }
        Some(json!([{"destination": hook.to_string(), "quiet": "ignore"}, route]))
    };

    // The webhook inherits the tenant's default digest schedule.
    let inherit = connector_rule("Deploys", source, routes(Some("inherit")));
    for path in ["/v1/rules", "/v1/rules/validate"] {
        let refused = h.post(path, &inherit).await?;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{path}: {:?}",
            refused.json
        );
        assert_eq!(refused.json["type"], "/validation", "{path}");
        assert_eq!(refused.pointers(), ["/routes/1/quiet"], "{path}");
    }
    assert_eq!(h.get("/v1/rules").await?.json["rules"], json!([]));

    // A Machine route ignores quiet hours unless it says otherwise.
    let id = h
        .create_rule(&connector_rule("Deploys", source, routes(None)))
        .await?;
    // Saving a version that inherits is refused the same way, and keeps the stored version.
    let saved = h
        .call(Method::PUT, &format!("/v1/rules/{id}"), Some(&inherit))
        .await?;
    assert_eq!(
        saved.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        saved.json
    );
    assert_eq!(saved.pointers(), ["/routes/1/quiet"]);
    let versions = h.get(&format!("/v1/rules/{id}/versions")).await?;
    assert_eq!(versions.json["versions"].as_array().map(Vec::len), Some(1));

    // The destination's own schedule comes before the tenant's: one that skips is fine.
    let skip = h.schedule("skip", "critical").await?;
    let own = DestinationPatch {
        quiet_schedule: Some(Some(skip.parse()?)),
        ..DestinationPatch::default()
    };
    h.store
        .update_destination(h.tenant, hook, &own, AuditActor::System, NOW)
        .await?;
    let accepted = h
        .call(Method::PUT, &format!("/v1/rules/{id}"), Some(&inherit))
        .await?;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.json);

    // With no schedule anywhere there is nothing to inherit.
    let none = DestinationPatch {
        quiet_schedule: Some(None),
        ..DestinationPatch::default()
    };
    h.store
        .update_destination(h.tenant, hook, &none, AuditActor::System, NOW)
        .await?;
    h.default_schedule(None).await?;
    let created = h.post("/v1/rules", &inherit).await?;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    Ok(())
}

#[tokio::test]
async fn a_mute_without_spare_at_spares_the_default_schedules_bypass_at() -> TestResult {
    let h = harness().await?;
    let hook = h.destination(h.tenant, false, true).await?;
    let mute = |spare_at: Option<&str>| {
        let mut mute = json!({"subject": {"wallet": wallet('a')}, "target": "human"});
        if let Some(spare_at) = spare_at {
            mute["spare_at"] = json!(spare_at);
        }
        mute
    };
    let spare_at = |answer: &Answer| answer.json["spare_at"].clone();

    // A schedule a destination names is not the tenant's default: still critical.
    let own = h.schedule("skip", "warn").await?;
    let patch = DestinationPatch {
        quiet_schedule: Some(Some(own.parse()?)),
        ..DestinationPatch::default()
    };
    h.store
        .update_destination(h.tenant, hook, &patch, AuditActor::System, NOW)
        .await?;
    assert_eq!(
        spare_at(&h.post("/v1/mutes", &mute(None)).await?),
        "critical"
    );

    let default = h.schedule("digest", "error").await?;
    h.default_schedule(Some(&default)).await?;
    let defaulted = h.post("/v1/mutes", &mute(None)).await?;
    assert_eq!(
        defaulted.status,
        StatusCode::CREATED,
        "{:?}",
        defaulted.json
    );
    assert_eq!(spare_at(&defaulted), "error");
    // A mute that says keeps what it says, below or above the default.
    assert_eq!(
        spare_at(&h.post("/v1/mutes", &mute(Some("info"))).await?),
        "info"
    );
    assert_eq!(
        spare_at(&h.post("/v1/mutes", &mute(Some("critical"))).await?),
        "critical"
    );
    // Listed as stored (made in the same millisecond, so in no particular order).
    let listed = h.get("/v1/mutes").await?;
    let mut stored: Vec<&str> = listed.json["mutes"]
        .as_array()
        .map(|mutes| {
            mutes
                .iter()
                .filter_map(|mute| mute["spare_at"].as_str())
                .collect()
        })
        .unwrap_or_default();
    stored.sort_unstable();
    assert_eq!(stored, ["critical", "critical", "error", "info"]);

    // Back to critical once the tenant has no default.
    h.default_schedule(None).await?;
    assert_eq!(
        spare_at(&h.post("/v1/mutes", &mute(None)).await?),
        "critical"
    );
    Ok(())
}

#[tokio::test]
async fn a_deleted_rule_has_no_versions_and_no_test_alert() -> TestResult {
    let h = harness().await?;
    let id = h.create_rule(&trade_rule("Big", "50000")).await?;
    let versions = format!("/v1/rules/{id}/versions");
    assert_eq!(h.get(&versions).await?.status, StatusCode::OK);

    assert_eq!(
        h.delete(&format!("/v1/rules/{id}")).await?.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        h.get(&format!("/v1/rules/{id}")).await?.status,
        StatusCode::NOT_FOUND
    );
    let gone = h.get(&versions).await?;
    assert_eq!(gone.status, StatusCode::NOT_FOUND, "{:?}", gone.json);
    let test = h.post(&format!("/v1/rules/{id}/test"), &json!({})).await?;
    assert_eq!(test.status, StatusCode::NOT_FOUND);
    assert!(h.engine.tests().is_empty());
    Ok(())
}
