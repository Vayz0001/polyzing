//! U21b: the rules and lists pages and the presets, through the real router and layers over the
//! real SQLite store, with a browser session and its CSRF token as the credential.

use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::{Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::PasswordHash;
use polyzing_core::entitlements::{Cap, ConfigEntitlements, Limits};
use polyzing_core::ids::{AlertId, ConditionId, ConfigRevision, RuleId, SourceId, TenantId};
use polyzing_core::seams::{
    Activation, EngineControl, EngineUnavailable, HealthView, MarketHit, MarketQuery, MarketSearch,
    MarketSearchError, MarketSlug, PartHealth, PartState, RuleTest, SourceHealth, SourcePart,
};
use polyzing_store::auth::{AuditActor, NewSource, SourceName, SourceStore, UserStore};
use polyzing_store::rules::{
    NewSchedule, RuleStore, ScheduleStore as _, TenantSettingsPatch, TenantSettingsStore as _,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::AppCtx;
use polyzing_web::pages::presets::{self, Preset};
use polyzing_web::server;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::support;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const PASSWORD: &str = "correct horse battery staple";
const SITE: &str = "http://localhost:18080";
const WALLET_A: &str = "0x1111111111111111111111111111111111111111";
const WALLET_B: &str = "0x2222222222222222222222222222222222222222";

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// How the fake engine answers activations.
#[derive(Clone, Copy, Debug, Default)]
enum Mode {
    /// The saved revision is active at once.
    #[default]
    Active,
    /// The engine is still compiling: nothing newer is active.
    Pending,
    /// The engine has stopped.
    Stopped,
}

/// Records activations and answers as its mode says.
#[derive(Default)]
struct FakeEngine {
    activations: Mutex<Vec<ConfigRevision>>,
    mode: Mutex<Mode>,
}

impl FakeEngine {
    fn set_mode(&self, mode: Mode) {
        *self.mode.lock().unwrap_or_else(PoisonError::into_inner) = mode;
    }

    fn count(&self) -> usize {
        self.activations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl EngineControl for FakeEngine {
    fn activate(
        &self,
        _tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        self.activations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(saved);
        let mode = *self.mode.lock().unwrap_or_else(PoisonError::into_inner);
        Box::pin(async move {
            match mode {
                Mode::Active => Ok(Activation::Active(saved)),
                Mode::Pending => Ok(Activation::Pending { active: None }),
                Mode::Stopped => Err(EngineUnavailable::Stopped),
            }
        })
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

/// A source health that reports the parts it was given.
struct FakeHealth(SourceHealth);

impl HealthView for FakeHealth {
    fn source_health(&self) -> SourceHealth {
        self.0.clone()
    }
}

/// A catalogue with one market, slug `will-it-rain`.
struct FakeCatalogue;

fn condition() -> ConditionId {
    ConditionId::from_bytes([0xab; 32])
}

impl MarketSearch for FakeCatalogue {
    fn search<'a>(
        &'a self,
        _query: &'a MarketQuery,
        _limit: std::num::NonZeroU32,
    ) -> BoxFuture<'a, Result<Vec<MarketHit>, MarketSearchError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn by_slug<'a>(
        &'a self,
        slug: &'a MarketSlug,
    ) -> BoxFuture<'a, Result<Option<MarketHit>, MarketSearchError>> {
        Box::pin(async move {
            Ok((slug.as_str() == "will-it-rain").then(|| MarketHit {
                condition_id: condition(),
                question: "Will it rain?".to_owned(),
                slug: Some(slug.clone()),
                outcomes: Vec::new(),
                tags: Vec::new(),
                closed: false,
                end_date: None,
            }))
        })
    }
}

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    engine: Arc<FakeEngine>,
    clock: ManualClock,
    tenant: TenantId,
    session: String,
    csrf: String,
    _dir: TempDir,
}

struct Page {
    status: StatusCode,
    html: String,
    location: Option<String>,
    hx_redirect: Option<String>,
}

fn part(part: SourcePart, state: PartState) -> PartHealth {
    PartHealth {
        part,
        state,
        since: NOW,
        lag: None,
        last_error: None,
        measurements: Vec::new(),
    }
}

async fn harness() -> TestResult<Harness> {
    harness_with(Arc::new(FakeHealth(SourceHealth::NotConfigured)), true).await
}

async fn harness_with(health: Arc<dyn HealthView>, catalogue: bool) -> TestResult<Harness> {
    let catalogue: Option<Arc<dyn MarketSearch>> = catalogue.then(|| Arc::new(FakeCatalogue) as _);
    harness_full(health, catalogue, Limits::default()).await
}

async fn harness_full(
    health: Arc<dyn HealthView>,
    catalogue: Option<Arc<dyn MarketSearch>>,
    limits: Limits,
) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
    );
    let tenant = store.ensure_default_tenant(NOW).await?;
    let hash = PasswordHash::hash(&PASSWORD.to_owned().into())?;
    store
        .create_owner(tenant, &hash, AuditActor::System, NOW)
        .await?;
    let engine = Arc::new(FakeEngine::default());
    let base = support::app_ctx()?;
    let market_search = catalogue.unwrap_or(base.market_search);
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
        health,
        market_search,
        wallet_status: base.wallet_status,
        public_replay: base.public_replay,
        destination_kinds: base.destination_kinds,
        api_key_pepper: base.api_key_pepper,
        settings: base.settings,
        metrics: base.metrics,
    };
    let mut harness = Harness {
        app: server::app(ctx),
        store,
        engine,
        clock,
        tenant,
        session: String::new(),
        csrf: String::new(),
        _dir: dir,
    };
    let login = Request::post("/login")
        .header(HOST, "localhost:18080")
        .header(ORIGIN, SITE)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "password={}",
            PASSWORD.replace(' ', "+")
        )))?;
    let response = harness.app.clone().oneshot(login).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    harness.session = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| value.strip_prefix("__Host-pz_session="))
        .and_then(|rest| rest.split(';').next())
        .ok_or("no session cookie")?
        .to_owned();
    let page = harness.get("/rules").await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    harness.csrf = csrf_in(&page.html)?;
    Ok(harness)
}

/// The CSRF token a page hands to htmx.
fn csrf_in(html: &str) -> TestResult<String> {
    let marker = "hx-headers='{\"X-CSRF-Token\": \"";
    let start = html.find(marker).ok_or("no hx-headers")? + marker.len();
    let end = html[start..].find('"').ok_or("unterminated token")?;
    Ok(html[start..start + end].to_owned())
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> TestResult<Page> {
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let location = header(LOCATION.as_str());
        let hx_redirect = header("hx-redirect");
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
        Ok(Page {
            status,
            html: String::from_utf8_lossy(&bytes).into_owned(),
            location,
            hx_redirect,
        })
    }

    async fn get(&self, path: &str) -> TestResult<Page> {
        let request = Request::get(path)
            .header(HOST, "localhost:18080")
            .header(COOKIE, format!("__Host-pz_session={}", self.session))
            .body(Body::empty())?;
        self.send(request).await
    }

    /// A form post the way htmx sends it, with the CSRF header unless `csrf` is `None`.
    async fn post_as(
        &self,
        path: &str,
        fields: &[(&str, &str)],
        csrf: Option<&str>,
    ) -> TestResult<Page> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let mut request = Request::post(path)
            .header(HOST, "localhost:18080")
            .header(ORIGIN, SITE)
            .header(COOKIE, format!("__Host-pz_session={}", self.session))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(csrf) = csrf {
            request = request.header("x-csrf-token", csrf);
        }
        self.send(request.body(Body::from(body))?).await
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> TestResult<Page> {
        self.post_as(path, fields, Some(&self.csrf)).await
    }

    /// The tenant's mutes as the API lists them.
    async fn mutes(&self) -> TestResult<Vec<Value>> {
        let page = self.get("/v1/mutes").await?;
        assert_eq!(page.status, StatusCode::OK, "{}", page.html);
        let json: Value = serde_json::from_str(&page.html)?;
        Ok(json["mutes"].as_array().cloned().unwrap_or_default())
    }

    async fn source(&self, name: &str) -> TestResult<SourceId> {
        let new = NewSource {
            name: SourceName::new(name)?,
        };
        Ok(self
            .store
            .create_source(
                self.tenant,
                &new,
                &Limits::default(),
                AuditActor::System,
                NOW,
            )
            .await?)
    }

    /// A rule through the same store call the API makes; returns its id.
    async fn rule(&self, name: &str) -> TestResult<String> {
        let source = self.source(&format!("app for {name}")).await?;
        let body = json!({
            "schema": "polyzing.rule/v1",
            "name": name,
            "trigger": {"kind": "connector", "sources": {"ids": [source.to_string()]}},
            "severity": "from_event",
            "routes": [],
        });
        let body = polyzing_core::rules::compile::parse_json(&body)?;
        let saved = self
            .store
            .create_rule(
                self.tenant,
                &body,
                polyzing_core::rules::ast::RuleStatus::Active,
                &Limits::default(),
                NOW,
            )
            .await?;
        Ok(saved.rule.to_string())
    }
}

// --- Presets -----------------------------------------------------------------------------------

#[test]
fn the_preset_rules_are_golden() -> TestResult {
    let source: SourceId = "src_00000000000000000000"
        .parse()
        .or_else(|_| Ok::<_, Box<dyn Error + Send + Sync>>(SourceId::new(NOW)))?;
    let id = source.to_string();
    assert_eq!(
        Preset::AppWarnings.rule_json(Some(source))?,
        json!({
            "schema": "polyzing.rule/v1",
            "name": "App warnings",
            "trigger": {"kind": "connector", "sources": {"ids": [id]}},
            "where": {"field": "event.severity", "op": "gte", "value": "warn"},
            "severity": "from_event",
            "frequency": {"mode": "cooldown", "window": "10m", "group_by": ["event.kind"]},
        })
    );
    assert_eq!(
        Preset::EverySourceEvent.rule_json(Some(source))?,
        json!({
            "schema": "polyzing.rule/v1",
            "name": "Every event from a source",
            "trigger": {"kind": "connector", "sources": {"ids": [id]}},
            "severity": "from_event",
        })
    );
    assert_eq!(
        Preset::WhaleTrades.rule_json(None)?,
        json!({
            "schema": "polyzing.rule/v1",
            "name": "Whale trades",
            "trigger": {"kind": "trade", "markets": "any"},
            "where": {"field": "trade.notional_usd", "op": "gt", "value": "100000"},
            "severity": "warn",
            "frequency": {"mode": "cooldown", "window": "5m", "group_by": ["wallet"]},
        })
    );
    Ok(())
}

#[tokio::test]
async fn every_preset_passes_the_rule_validator() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    for preset in Preset::ALL {
        let rule = preset.rule_json(Some(source))?;
        let request = Request::post("/v1/rules/validate")
            .header(HOST, "localhost:18080")
            .header(ORIGIN, SITE)
            .header(COOKIE, format!("__Host-pz_session={}", h.session))
            .header("x-csrf-token", &h.csrf)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&rule)?))?;
        let answer = h.send(request).await?;
        assert_eq!(answer.status, StatusCode::OK, "{preset:?}: {}", answer.html);
    }
    Ok(())
}

#[tokio::test]
async fn with_m1_wiring_only_the_connector_presets_are_listed() -> TestResult {
    let h = harness().await?;
    let source = h.source("billing app").await?;
    let page = h.get("/rules").await?;
    assert!(page.html.contains("App warnings"), "{}", page.html);
    assert!(page.html.contains("Every event from a source"));
    assert!(!page.html.contains("Whale trades"));
    assert!(
        page.html.contains(&format!(
            "/rules/new?preset=app_warnings&amp;source={source}"
        )),
        "{}",
        page.html
    );
    assert!(page.html.contains("billing app"));
    Ok(())
}

#[tokio::test]
async fn a_running_trade_part_lists_the_trade_preset() -> TestResult {
    let health = SourceHealth::Running(vec![part(SourcePart::ChainTrades, PartState::Healthy)]);
    let h = harness_with(Arc::new(FakeHealth(health.clone())), true).await?;
    let page = h.get("/rules").await?;
    assert!(page.html.contains("Whale trades"), "{}", page.html);
    assert!(page.html.contains("/rules/new?preset=whale_trades"));
    assert_eq!(presets::available(&health).len(), 3);
    Ok(())
}

// --- Rules page --------------------------------------------------------------------------------

#[tokio::test]
async fn the_rules_page_needs_a_session() -> TestResult {
    let h = harness().await?;
    let request = Request::get("/rules")
        .header(HOST, "localhost:18080")
        .body(Body::empty())?;
    let page = h.send(request).await?;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location.as_deref(), Some("/login"));
    Ok(())
}

#[tokio::test]
async fn the_rules_page_shows_status_summary_and_counters() -> TestResult {
    let h = harness().await?;
    h.rule("Checkout errors <b>").await?;
    let page = h.get("/rules").await?;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.html.contains("active"), "{}", page.html);
    assert!(
        page.html.contains("Checkout errors &#60;b&#62;"),
        "escaped: {}",
        page.html
    );
    assert!(!page.html.contains("Checkout errors <b>"));
    assert!(
        page.html.contains("<td>0</td><td>0</td><td>0</td>"),
        "{}",
        page.html
    );
    Ok(())
}

#[tokio::test]
async fn snooze_creates_a_human_mute_with_an_expiry() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let before = h.engine.count();
    let page = h
        .post(&format!("/rules/{id}/snooze"), &[("duration", "1h")])
        .await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    assert!(
        page.html.contains("Snoozed until 2025-11-24T17:00:00"),
        "{}",
        page.html
    );
    let mutes = h.mutes().await?;
    assert_eq!(mutes.len(), 1, "{mutes:?}");
    assert_eq!(mutes[0]["subject"], json!({"rule": id}));
    assert_eq!(mutes[0]["target"], "human");
    assert_eq!(mutes[0]["spare_at"], "critical");
    assert_eq!(mutes[0]["expires_at"], "2025-11-24T17:00:00.000Z");
    assert_eq!(h.engine.count(), before + 1);
    Ok(())
}

#[tokio::test]
async fn a_snooze_spares_the_bypass_at_of_the_tenants_default_schedule() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let schedule = json!({
        "tz": "UTC",
        "days": [{"day": "mon", "ranges": [{"start": "22:00", "end": "07:00"}]}],
        "behaviour": "skip",
        "bypass_at": "error",
    });
    let new = NewSchedule {
        name: "Nights".parse()?,
        schedule: serde_json::from_value(schedule)?,
    };
    let (schedule, _) = h.store.create_schedule(h.tenant, &new, NOW).await?;
    let patch = TenantSettingsPatch {
        default_quiet_schedule: Some(Some(schedule)),
        ..TenantSettingsPatch::default()
    };
    h.store
        .update_tenant_settings(h.tenant, &patch, NOW)
        .await?;
    let page = h
        .post(&format!("/rules/{id}/snooze"), &[("duration", "1h")])
        .await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    let mutes = h.mutes().await?;
    assert_eq!(mutes.len(), 1, "{mutes:?}");
    assert_eq!(mutes[0]["subject"], json!({"rule": id}));
    assert_eq!(mutes[0]["spare_at"], "error");
    Ok(())
}

#[tokio::test]
async fn a_new_snooze_replaces_the_old_one_and_forever_has_no_expiry() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let path = format!("/rules/{id}/snooze");
    h.post(&path, &[("duration", "1h")]).await?;
    // Snoozes made in one millisecond have no order; real ones are further apart.
    h.clock.advance(std::time::Duration::from_secs(1));
    let page = h.post(&path, &[("duration", "forever")]).await?;
    assert!(page.html.contains("Snoozed forever"), "{}", page.html);
    let mutes = h.mutes().await?;
    assert_eq!(mutes.len(), 1, "{mutes:?}");
    assert!(mutes[0].get("expires_at").is_none(), "{mutes:?}");
    Ok(())
}

#[tokio::test]
async fn unsnooze_deletes_the_rules_snoozes_and_nothing_else() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let other = h.rule("Other").await?;
    h.post(&format!("/rules/{id}/snooze"), &[("duration", "4h")])
        .await?;
    h.post(&format!("/rules/{other}/snooze"), &[("duration", "7d")])
        .await?;
    let page = h.post(&format!("/rules/{id}/unsnooze"), &[]).await?;
    assert!(page.html.contains("no longer snoozed"), "{}", page.html);
    let mutes = h.mutes().await?;
    assert_eq!(mutes.len(), 1);
    assert_eq!(mutes[0]["subject"], json!({"rule": other}));
    let again = h.post(&format!("/rules/{id}/unsnooze"), &[]).await?;
    assert!(again.html.contains("was not snoozed"));
    Ok(())
}

#[tokio::test]
async fn snooze_refuses_a_bad_duration_unknown_rule_and_other_ids() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let page = h
        .post(&format!("/rules/{id}/snooze"), &[("duration", "5y")])
        .await?;
    assert!(page.html.contains("role=\"alert\""), "{}", page.html);
    assert!(h.mutes().await?.is_empty());
    let missing = RuleId::new(NOW);
    let page = h
        .post(&format!("/rules/{missing}/snooze"), &[("duration", "1h")])
        .await?;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    let page = h.post("/rules/nope/snooze", &[("duration", "1h")]).await?;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn every_write_form_needs_the_csrf_header() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let list = h
        .post("/lists", &[("name", "L"), ("kind", "wallets")])
        .await?;
    let list_id = list.hx_redirect.ok_or("no redirect")?;
    let list_id = list_id.trim_start_matches("/lists/").to_owned();
    let writes = [
        format!("/rules/{id}/snooze"),
        format!("/rules/{id}/unsnooze"),
        "/lists".to_owned(),
        format!("/lists/{list_id}/members"),
        format!("/lists/{list_id}/members/remove"),
        format!("/lists/{list_id}/delete"),
    ];
    for path in &writes {
        let fields = [
            ("duration", "1h"),
            ("name", "x"),
            ("kind", "wallets"),
            ("paste", WALLET_A),
            ("member", WALLET_A),
        ];
        for csrf in [None, Some("wrong")] {
            let page = h.post_as(path, &fields, csrf).await?;
            assert_eq!(page.status, StatusCode::FORBIDDEN, "{path} {csrf:?}");
        }
    }
    assert!(h.mutes().await?.is_empty());
    Ok(())
}

// --- Lists -------------------------------------------------------------------------------------

#[tokio::test]
async fn a_list_is_made_from_pasted_wallets_with_labels() -> TestResult {
    let h = harness().await?;
    let before = h.engine.count();
    let text = format!("{WALLET_A} Whale A\n\n{WALLET_B}\n{WALLET_A} again");
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", &text)],
        )
        .await?;
    assert_eq!(created.status, StatusCode::OK, "{}", created.html);
    let to = created.hx_redirect.ok_or("no hx-redirect")?;
    assert!(to.starts_with("/lists/"), "{to}");
    assert_eq!(h.engine.count(), before + 1);
    let page = h.get(&to).await?;
    assert!(page.html.contains("Whales"));
    assert!(page.html.contains("Whale A"));
    assert!(page.html.contains(&format!("/wallets/{WALLET_B}")));
    assert_eq!(
        page.html.matches(&format!("/wallets/{WALLET_A}")).count(),
        1,
        "deduplicated"
    );
    let index = h.get("/lists").await?;
    assert!(index.html.contains("Whales"), "{}", index.html);
    Ok(())
}

#[tokio::test]
async fn a_bad_paste_gives_a_pointer_per_line_and_saves_nothing() -> TestResult {
    let h = harness().await?;
    let text = format!("{WALLET_A}\nnot-a-wallet\n0x12");
    let page = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", &text)],
        )
        .await?;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.hx_redirect.is_none());
    assert!(page.html.contains("<code>/paste/1</code>"), "{}", page.html);
    assert!(page.html.contains("<code>/paste/2</code>"));
    assert!(!page.html.contains("<code>/paste/0</code>"));
    assert!(page.html.contains("not-a-wallet"), "the paste is kept");
    let index = h.get("/lists").await?;
    assert!(index.html.contains("No lists yet"), "{}", index.html);
    Ok(())
}

#[tokio::test]
async fn name_and_kind_errors_have_pointers() -> TestResult {
    let h = harness().await?;
    let page = h
        .post("/lists", &[("name", "  "), ("kind", "pets"), ("paste", "")])
        .await?;
    assert!(page.html.contains("<code>/name</code>"), "{}", page.html);
    assert!(page.html.contains("<code>/kind</code>"));
    Ok(())
}

#[tokio::test]
async fn market_urls_resolve_through_the_catalogue() -> TestResult {
    let h = harness().await?;
    let text = format!(
        "https://polymarket.com/event/will-it-rain Rain\n{}",
        condition()
    );
    let created = h
        .post(
            "/lists",
            &[("name", "Markets"), ("kind", "markets"), ("paste", &text)],
        )
        .await?;
    let to = created.hx_redirect.ok_or_else(|| created.html.clone())?;
    let page = h.get(&to).await?;
    assert_eq!(
        page.html
            .matches(&format!("name=\"member\" value=\"{}\"", condition()))
            .count(),
        1,
        "the URL and the id are one market"
    );
    assert!(page.html.contains("Rain"));

    let unknown = h
        .post(
            "/lists",
            &[
                ("name", "M"),
                ("kind", "markets"),
                ("paste", "https://polymarket.com/event/no-such-market"),
            ],
        )
        .await?;
    assert!(
        unknown.html.contains("<code>/paste/0</code>"),
        "{}",
        unknown.html
    );
    assert!(unknown.html.contains("no market has the slug"));
    Ok(())
}

#[tokio::test]
async fn market_urls_without_a_catalogue_say_so() -> TestResult {
    let h = harness_with(Arc::new(FakeHealth(SourceHealth::NotConfigured)), false).await?;
    let page = h
        .post(
            "/lists",
            &[
                ("name", "M"),
                ("kind", "markets"),
                ("paste", "https://polymarket.com/event/will-it-rain"),
            ],
        )
        .await?;
    assert!(page.html.contains("<code>/paste/0</code>"), "{}", page.html);
    assert!(page.html.contains("catalogue"));
    Ok(())
}

#[tokio::test]
async fn members_are_added_and_removed_on_the_list_page() -> TestResult {
    let h = harness().await?;
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    let to = created.hx_redirect.ok_or("no redirect")?;
    let id = to.trim_start_matches("/lists/");

    let bad = h
        .post(&format!("/lists/{id}/members"), &[("paste", "nope")])
        .await?;
    assert!(bad.html.contains("<code>/paste/0</code>"), "{}", bad.html);

    let empty = h
        .post(&format!("/lists/{id}/members"), &[("paste", "  ")])
        .await?;
    assert!(empty.html.contains("Paste at least one member"));

    let added = h
        .post(
            &format!("/lists/{id}/members"),
            &[("paste", &format!("{WALLET_B} Whale B"))],
        )
        .await?;
    assert!(added.html.contains("Added 1 new member"), "{}", added.html);
    assert!(added.html.contains("Whale B"));

    let removed = h
        .post(
            &format!("/lists/{id}/members/remove"),
            &[("member", WALLET_A)],
        )
        .await?;
    assert!(removed.html.contains("Removed."), "{}", removed.html);
    assert!(!removed.html.contains(&format!("/wallets/{WALLET_A}")));
    assert!(removed.html.contains(&format!("/wallets/{WALLET_B}")));

    let wrong_kind = h
        .post(
            &format!("/lists/{id}/members/remove"),
            &[("member", "junk")],
        )
        .await?;
    assert_eq!(wrong_kind.status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn names_and_labels_are_escaped() -> TestResult {
    let h = harness().await?;
    let created = h
        .post(
            "/lists",
            &[
                ("name", "<script>alert(1)</script>"),
                ("kind", "wallets"),
                ("paste", &format!("{WALLET_A} <img src=x>")),
            ],
        )
        .await?;
    let to = created.hx_redirect.ok_or("no redirect")?;
    for path in [to.as_str(), "/lists"] {
        let page = h.get(path).await?;
        assert!(
            !page.html.contains("<script>alert"),
            "{path}: {}",
            page.html
        );
        assert!(!page.html.contains("<img src=x>"), "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn a_list_a_rule_uses_cannot_be_deleted_and_an_unused_one_can() -> TestResult {
    let h = harness().await?;
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    let to = created.hx_redirect.ok_or("no redirect")?;
    let id = to.trim_start_matches("/lists/").to_owned();
    let rule = polyzing_core::rules::compile::parse_json(&json!({
        "schema": "polyzing.rule/v1",
        "name": "Uses the list",
        "trigger": {"kind": "trade", "wallets": {"list": id}},
        "routes": [],
    }))?;
    h.store
        .create_rule(
            h.tenant,
            &rule,
            polyzing_core::rules::ast::RuleStatus::Active,
            &Limits::default(),
            NOW,
        )
        .await?;
    let refused = h.post(&format!("/lists/{id}/delete"), &[]).await?;
    assert_eq!(refused.status, StatusCode::OK);
    assert!(
        refused.html.contains("A rule references this list"),
        "{}",
        refused.html
    );

    let free = h
        .post(
            "/lists",
            &[("name", "Spare"), ("kind", "tags"), ("paste", "sports")],
        )
        .await?;
    let free_id = free.hx_redirect.ok_or("no redirect")?;
    let free_id = free_id.trim_start_matches("/lists/");
    let gone = h.post(&format!("/lists/{free_id}/delete"), &[]).await?;
    assert_eq!(gone.hx_redirect.as_deref(), Some("/lists"));
    assert_eq!(
        h.get(&format!("/lists/{free_id}")).await?.status,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn another_tenants_list_is_not_found() -> TestResult {
    let h = harness().await?;
    let other = h
        .store
        .create_tenant(&polyzing_store::tenancy::TenantSlug::new("other")?, NOW)
        .await?;
    let (id, _) = polyzing_store::rules::ListStore::create_list(
        &*h.store,
        other,
        &polyzing_core::rules::ast::ListBody {
            name: "Theirs".parse()?,
            kind: polyzing_core::rules::ast::ListKind::Wallets,
        },
        NOW,
    )
    .await?;
    assert_eq!(
        h.get(&format!("/lists/{id}")).await?.status,
        StatusCode::NOT_FOUND
    );
    let page = h.post(&format!("/lists/{id}/delete"), &[]).await?;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    Ok(())
}

// --- Review round 1 ----------------------------------------------------------------------------

/// The opening tags of every `<form` in `html`.
fn form_tags(html: &str) -> Vec<&str> {
    html.split("<form")
        .skip(1)
        .filter_map(|rest| rest.split_once('>').map(|(tag, _)| tag))
        .collect()
}

#[tokio::test]
async fn every_form_swaps_the_page_and_falls_back_to_a_post() -> TestResult {
    let h = harness().await?;
    let rule = h.rule("Checkout errors").await?;
    // A snoozed rule shows the unsnooze form too.
    h.post(&format!("/rules/{rule}/snooze"), &[("duration", "1h")])
        .await?;
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    let to = created.hx_redirect.ok_or("no redirect")?;
    let pages = [
        h.get("/rules").await?,
        h.get("/lists").await?,
        h.get(&to).await?,
    ];
    let mut total = 0;
    for page in &pages {
        for tag in form_tags(&page.html) {
            total += 1;
            let target = r##"hx-target="#main" hx-select="#main" hx-swap="outerHTML""##;
            assert!(tag.contains(target), "no swap: {tag}");
            assert!(tag.contains(r#" method="post""#), "no method: {tag}");
            let posted = tag
                .split(r#"hx-post=""#)
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .ok_or("no hx-post")?;
            assert!(
                tag.contains(&format!(r#" action="{posted}""#)),
                "action differs from hx-post: {tag}"
            );
        }
    }
    assert!(total >= 6, "{total} forms seen");
    Ok(())
}

#[tokio::test]
async fn a_refused_delete_answers_the_page_shape_the_swap_selects() -> TestResult {
    let h = harness().await?;
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    let to = created.hx_redirect.ok_or("no redirect")?;
    let id = to.trim_start_matches("/lists/").to_owned();
    let rule = polyzing_core::rules::compile::parse_json(&json!({
        "schema": "polyzing.rule/v1",
        "name": "Uses the list",
        "trigger": {"kind": "trade", "wallets": {"list": id}},
        "routes": [],
    }))?;
    h.store
        .create_rule(
            h.tenant,
            &rule,
            polyzing_core::rules::ast::RuleStatus::Active,
            &Limits::default(),
            NOW,
        )
        .await?;
    let refused = h.post(&format!("/lists/{id}/delete"), &[]).await?;
    assert_eq!(refused.html.matches("<main id=\"main\">").count(), 1);
    assert!(refused.html.contains("A rule references this list"));
    Ok(())
}

#[tokio::test]
async fn counters_cover_today_and_the_six_days_before_it_only() -> TestResult {
    use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
    use polyzing_store::rules::RuleCountersIncrement;
    const DAY: i64 = 86_400_000;
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let rule: RuleId = id.parse()?;
    // NOW is 16:00 UTC; today began 16 hours earlier.
    let midnight = NOW.as_millis() - 16 * 3_600_000;
    let seeds = [
        (NOW.as_millis(), 1, 2, 3),
        (midnight - 6 * DAY + 3_600_000, 10, 20, 30),
        (midnight - 7 * DAY + 3_600_000, 100, 200, 300),
    ];
    let items = seeds
        .into_iter()
        .map(|(at, matches, fires, suppressions)| {
            BatchItem::RuleCounters(RuleCountersIncrement {
                tenant: h.tenant,
                rule,
                at: UtcMillis::from_millis(at),
                matches,
                fires,
                suppressions,
            })
        })
        .collect();
    h.store
        .commit_batch(Batch {
            items,
            lane: BatchLane::Facts,
        })
        .await?;
    let page = h.get("/rules").await?;
    assert!(
        page.html.contains("<td>11</td><td>22</td><td>33</td>"),
        "{}",
        page.html
    );
    Ok(())
}

#[tokio::test]
async fn a_pending_activation_is_not_reported_as_a_snooze_being_set_or_lifted() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    h.engine.set_mode(Mode::Pending);
    let set = h
        .post(&format!("/rules/{id}/snooze"), &[("duration", "1h")])
        .await?;
    assert!(set.html.contains("not active yet"), "{}", set.html);
    assert!(
        !set.html.contains("Snoozed Checkout errors"),
        "{}",
        set.html
    );
    assert!(set.html.contains("role=\"status\""));
    let lifted = h.post(&format!("/rules/{id}/unsnooze"), &[]).await?;
    assert!(lifted.html.contains("not active yet"), "{}", lifted.html);
    assert!(
        !lifted.html.contains("no longer snoozed"),
        "{}",
        lifted.html
    );
    Ok(())
}

#[tokio::test]
async fn a_stopped_engine_is_reported_for_snooze_unsnooze_and_member_changes() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    let list = created.hx_redirect.ok_or("no redirect")?;
    h.engine.set_mode(Mode::Stopped);
    let set = h
        .post(&format!("/rules/{id}/snooze"), &[("duration", "1h")])
        .await?;
    assert!(set.html.contains("did not take"), "{}", set.html);
    assert!(set.html.contains("role=\"alert\""));
    assert!(!set.html.contains("Snoozed Checkout errors"));
    let lifted = h.post(&format!("/rules/{id}/unsnooze"), &[]).await?;
    assert!(lifted.html.contains("did not take"), "{}", lifted.html);
    assert!(!lifted.html.contains("no longer snoozed"));
    let added = h
        .post(&format!("{list}/members"), &[("paste", WALLET_B)])
        .await?;
    assert!(added.html.contains("did not take"), "{}", added.html);
    assert!(!added.html.contains("Added 1 new member"));
    let removed = h
        .post(&format!("{list}/members/remove"), &[("member", WALLET_B)])
        .await?;
    assert!(removed.html.contains("did not take"), "{}", removed.html);
    assert!(!removed.html.contains("Removed."));
    Ok(())
}

#[tokio::test]
async fn unknown_form_fields_are_refused() -> TestResult {
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    let list = created.hx_redirect.ok_or("no redirect")?;
    h.post(&format!("/rules/{id}/snooze"), &[("duration", "1h")])
        .await?;
    let cases: [(String, Vec<(&str, &str)>); 6] = [
        (format!("/rules/{id}/unsnooze"), vec![("extra", "1")]),
        (format!("{list}/delete"), vec![("extra", "1")]),
        (
            format!("/rules/{id}/snooze"),
            vec![("duration", "1h"), ("extra", "1")],
        ),
        (
            "/lists".to_owned(),
            vec![("name", "N"), ("kind", "wallets"), ("extra", "1")],
        ),
        (
            format!("{list}/members"),
            vec![("paste", WALLET_B), ("extra", "1")],
        ),
        (
            format!("{list}/members/remove"),
            vec![("member", WALLET_A), ("extra", "1")],
        ),
    ];
    for (path, fields) in &cases {
        let page = h.post(path, fields).await?;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{path}");
    }
    assert_eq!(h.mutes().await?.len(), 1, "the snooze survives");
    let page = h.get(&list).await?;
    assert!(page.html.contains(WALLET_A) && !page.html.contains(WALLET_B));
    Ok(())
}

#[tokio::test]
async fn a_paste_over_the_plan_limit_leaves_no_list_behind() -> TestResult {
    let limits = Limits {
        wallets: Cap::AtMost(1),
        ..Limits::default()
    };
    let h = harness_full(
        Arc::new(FakeHealth(SourceHealth::NotConfigured)),
        None,
        limits,
    )
    .await?;
    let text = format!("{WALLET_A}\n{WALLET_B}");
    let page = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", &text)],
        )
        .await?;
    assert!(page.hx_redirect.is_none());
    assert!(page.html.contains("<code>/paste</code>"), "{}", page.html);
    let lists = polyzing_store::rules::ListStore::lists(&*h.store, h.tenant).await?;
    assert!(lists.is_empty(), "{lists:?}");
    Ok(())
}

/// A catalogue that counts lookups in flight at once.
#[derive(Default)]
struct CountingCatalogue {
    now: AtomicUsize,
    peak: AtomicUsize,
}

impl MarketSearch for CountingCatalogue {
    fn search<'a>(
        &'a self,
        _query: &'a MarketQuery,
        _limit: std::num::NonZeroU32,
    ) -> BoxFuture<'a, Result<Vec<MarketHit>, MarketSearchError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn by_slug<'a>(
        &'a self,
        _slug: &'a MarketSlug,
    ) -> BoxFuture<'a, Result<Option<MarketHit>, MarketSearchError>> {
        Box::pin(async move {
            let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            self.now.fetch_sub(1, Ordering::SeqCst);
            Ok(None)
        })
    }
}

#[tokio::test]
async fn market_url_lookups_run_at_most_eight_at_a_time() -> TestResult {
    let catalogue = Arc::new(CountingCatalogue::default());
    let h = harness_full(
        Arc::new(FakeHealth(SourceHealth::NotConfigured)),
        Some(Arc::clone(&catalogue) as Arc<dyn MarketSearch>),
        Limits::default(),
    )
    .await?;
    let text: String = (0..40)
        .map(|n| format!("https://polymarket.com/event/market-{n}\n"))
        .collect();
    let page = h
        .post(
            "/lists",
            &[("name", "Markets"), ("kind", "markets"), ("paste", &text)],
        )
        .await?;
    assert!(
        page.html.contains("<code>/paste/39</code>"),
        "all were looked up"
    );
    let peak = catalogue.peak.load(Ordering::SeqCst);
    assert!((2..=8).contains(&peak), "peak {peak}");
    Ok(())
}

#[tokio::test]
async fn the_later_snooze_wins_whichever_request_ran_last() -> TestResult {
    use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
    use polyzing_core::severity::Severity;
    use polyzing_store::rules::MuteStore;
    let h = harness().await?;
    let id = h.rule("Checkout errors").await?;
    // A snooze another request stored after this one read the rule's mutes: it was created
    // later, so it is the one that must remain.
    let later = MuteBody {
        subject: MuteSubject::Rule(id.parse()?),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: Some(UtcMillis::from_millis(NOW.as_millis() + 3_600_000)),
    };
    h.store
        .create_mute(
            h.tenant,
            &later,
            UtcMillis::from_millis(NOW.as_millis() + 10_000),
        )
        .await?;
    let page = h
        .post(&format!("/rules/{id}/snooze"), &[("duration", "forever")])
        .await?;
    let mutes = h.mutes().await?;
    assert_eq!(mutes.len(), 1, "{mutes:?}");
    assert_eq!(mutes[0]["expires_at"], "2025-11-24T17:00:00.000Z");
    assert!(page.html.contains("replaced"), "{}", page.html);
    assert!(!page.html.contains("forever."), "{}", page.html);
    Ok(())
}

#[tokio::test]
async fn creating_and_deleting_a_list_report_activation_instead_of_redirecting() -> TestResult {
    let h = harness().await?;
    h.engine.set_mode(Mode::Pending);
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    assert!(created.hx_redirect.is_none());
    assert!(created.html.contains("not active yet"), "{}", created.html);
    assert!(created.html.contains("Whales"));
    let lists = polyzing_store::rules::ListStore::lists(&*h.store, h.tenant).await?;
    let id = lists.first().ok_or("no list")?.id;
    h.engine.set_mode(Mode::Stopped);
    let deleted = h.post(&format!("/lists/{id}/delete"), &[]).await?;
    assert!(deleted.hx_redirect.is_none());
    assert!(deleted.html.contains("did not take"), "{}", deleted.html);
    assert!(deleted.html.contains("role=\"alert\""));
    Ok(())
}

#[tokio::test]
async fn the_member_count_is_of_new_rows() -> TestResult {
    let h = harness().await?;
    let created = h
        .post(
            "/lists",
            &[("name", "Whales"), ("kind", "wallets"), ("paste", WALLET_A)],
        )
        .await?;
    let to = created.hx_redirect.ok_or("no redirect")?;
    let same = h
        .post(&format!("{to}/members"), &[("paste", WALLET_A)])
        .await?;
    assert!(same.html.contains("Nothing new"), "{}", same.html);
    assert!(!same.html.contains("Added"), "{}", same.html);
    let mixed = h
        .post(
            &format!("{to}/members"),
            &[("paste", &format!("{WALLET_A}\n{WALLET_B}"))],
        )
        .await?;
    assert!(mixed.html.contains("Added 1 new member"), "{}", mixed.html);
    Ok(())
}
