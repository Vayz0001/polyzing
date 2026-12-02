//! U21d: the rule editor in sections, through the real router and layers over the real SQLite
//! store, with a browser session and its CSRF token as the credential. A "browser" here reads
//! the editor's form fields from the page and posts them back as htmx would, so a test that
//! submits the page unchanged proves each section round-trips.

use std::error::Error;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::{Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::PasswordHash;
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::entitlements::{ConfigEntitlements, Limits};
use polyzing_core::ids::{AlertId, ConfigRevision, DestinationId, RuleId, SourceId, TenantId};
use polyzing_core::rules::ast::{MentionId, RuleBody, RuleStatus};
use polyzing_core::rules::compile::parse_json;
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest};
use polyzing_delivery::kinds::{
    ConfigProblem, ConfigUnreadable, DestinationKindOps, KindRegistry, PrepareError,
    PreparedConfig, VerifyOutcome,
};
use polyzing_store::auth::{AuditActor, NewSource, SourceName, SourceStore, UserStore};
use polyzing_store::rules::{
    AllowedMentions, DestinationStore, NewDestination, RuleStore, SealedConfig, StoredDestination,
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
const PASSWORD: &str = "correct horse battery staple";
const SITE: &str = "http://localhost:18080";
const ROLE: &str = "123456789012345678";
const OTHER_ROLE: &str = "223456789012345678";
const DISCORD_URL: &str = "https://discord.com/api/webhooks/1/abc";

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// Activates every saved revision at once and counts them.
#[derive(Default)]
struct FakeEngine {
    activations: Mutex<Vec<ConfigRevision>>,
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

/// A Discord webhook kind that takes any https URL and seals it as plain JSON.
struct FakeDiscord;

impl DestinationKindOps for FakeDiscord {
    fn prepare<'a>(
        &'a self,
        _tenant: TenantId,
        _id: DestinationId,
        config: &'a Value,
        _current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        let url = config["url"].as_str().unwrap_or_default().to_owned();
        Box::pin(async move {
            if !url.starts_with("https://") {
                return Err(PrepareError::Invalid(vec![ConfigProblem {
                    pointer: "/url".to_owned(),
                    detail: "must be a Discord webhook URL".to_owned(),
                }]));
            }
            Ok(PreparedConfig {
                sealed: url.clone().into_bytes(),
                target: url.into(),
                public: json!({"url": "https://discord.com/api/webhooks/1/****"}),
                reveal: None,
            })
        })
    }

    fn public_config(
        &self,
        _tenant: TenantId,
        _destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        Ok(json!({"url": "https://discord.com/api/webhooks/1/****"}))
    }

    fn verify<'a>(
        &'a self,
        _tenant: TenantId,
        _destination: &'a StoredDestination,
    ) -> BoxFuture<'a, VerifyOutcome> {
        Box::pin(async { VerifyOutcome::Verified })
    }
}

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    tenant: TenantId,
    session: String,
    csrf: String,
    _dir: TempDir,
}

struct Page {
    status: StatusCode,
    html: String,
    location: Option<String>,
    push_url: Option<String>,
}

/// The harness; with `discord`, the process builds Discord webhooks (the fake kind).
async fn harness_with(discord: bool) -> TestResult<Harness> {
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
    let base = support::app_ctx()?;
    let kinds: Vec<(DestinationKind, Arc<dyn DestinationKindOps>)> = if discord {
        vec![(DestinationKind::DiscordWebhook, Arc::new(FakeDiscord))]
    } else {
        Vec::new()
    };
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock.clone()),
        entitlements: Arc::new(ConfigEntitlements::new(Limits::default())),
        ingest: base.ingest,
        engine: Arc::new(FakeEngine::default()),
        committed: base.committed,
        storage: base.storage,
        enrich: base.enrich,
        discord_setup: base.discord_setup,
        health: base.health,
        market_search: base.market_search,
        wallet_status: base.wallet_status,
        public_replay: base.public_replay,
        destination_kinds: Arc::new(KindRegistry::from_contributions(kinds)?),
        api_key_pepper: base.api_key_pepper,
        settings: base.settings,
        metrics: base.metrics,
    };
    let mut harness = Harness {
        app: server::app(ctx),
        store,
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
    let page = harness.get("/rules/new").await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    harness.csrf = csrf_in(&page.html)?;
    Ok(harness)
}

async fn harness() -> TestResult<Harness> {
    harness_with(false).await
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
        let push_url = header("hx-push-url");
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
        Ok(Page {
            status,
            html: String::from_utf8_lossy(&bytes).into_owned(),
            location,
            push_url,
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
    async fn post_as(&self, path: &str, fields: &Form, csrf: Option<&str>) -> TestResult<Page> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.0.iter().map(|(k, v)| (k.as_str(), v.as_str())))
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

    /// A JSON request to the API with the session, as a script in the page would send it.
    async fn api(&self, path: &str, body: &Value) -> TestResult<Page> {
        let request = Request::post(path)
            .header(HOST, "localhost:18080")
            .header(ORIGIN, SITE)
            .header(COOKIE, format!("__Host-pz_session={}", self.session))
            .header("x-csrf-token", self.csrf.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))?;
        self.send(request).await
    }

    async fn post(&self, path: &str, fields: &Form) -> TestResult<Page> {
        self.post_as(path, fields, Some(&self.csrf)).await
    }

    /// The editor's form at `path` as the browser would submit it, after `action`.
    async fn submit(&self, path: &str, form: &Form, action: &str) -> TestResult<Page> {
        let mut form = form.clone();
        form.set("action", action);
        let page = self.post(path, &form).await?;
        assert_eq!(page.status, StatusCode::OK, "{}", page.html);
        Ok(page)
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

    /// A destination stored directly, as the destinations API would after its kind's checks.
    async fn destination(
        &self,
        name: &str,
        kind: DestinationKind,
        auto_route: bool,
        roles: &[&str],
    ) -> TestResult<DestinationId> {
        let existing = self.store.destinations(self.tenant).await?.len();
        let id = DestinationId::new(UtcMillis::from_millis(
            NOW.as_millis() + i64::try_from(existing)?,
        ));
        let roles = roles
            .iter()
            .map(|role| role.parse::<MentionId>())
            .collect::<Result<Vec<_>, _>>()?;
        let new = NewDestination {
            id,
            kind,
            class: kind.default_class(),
            name: name.parse()?,
            auto_route,
            config: SealedConfig {
                sealed: b"{}".to_vec(),
                target: format!("https://example.com/{name}"),
            },
            mentions: AllowedMentions::new(roles, Vec::new())?,
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        self.store
            .create_destination(
                self.tenant,
                &new,
                &Limits::default(),
                AuditActor::System,
                NOW,
            )
            .await?;
        Ok(id)
    }

    /// A rule stored through the store call the API makes; returns its id.
    async fn rule(&self, body: &Value) -> TestResult<RuleId> {
        let body: RuleBody = parse_json(body)?;
        let saved = self
            .store
            .create_rule(
                self.tenant,
                &body,
                RuleStatus::Active,
                &Limits::default(),
                NOW,
            )
            .await?;
        Ok(saved.rule)
    }

    async fn body_of(&self, rule: RuleId) -> TestResult<RuleBody> {
        Ok(self
            .store
            .rule(self.tenant, rule)
            .await?
            .ok_or("no such rule")?
            .current
            .body)
    }

    /// The user rules, without the built-in system rule.
    async fn user_rules(&self) -> TestResult<Vec<RuleId>> {
        Ok(self
            .store
            .rules(self.tenant)
            .await?
            .into_iter()
            .filter(|rule| !rule.built_in)
            .map(|rule| rule.id)
            .collect())
    }
}

// --- A browser's view of the editor form -----------------------------------------------------

/// The fields a form submits, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Form(Vec<(String, String)>);

impl Form {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Replaces every value of `name` with `value`, or adds it.
    fn set(&mut self, name: &str, value: &str) {
        self.remove(name);
        self.0.push((name.to_owned(), value.to_owned()));
    }

    fn add(&mut self, name: &str, value: &str) {
        self.0.push((name.to_owned(), value.to_owned()));
    }

    fn remove(&mut self, name: &str) {
        self.0.retain(|(key, _)| key != name);
    }
}

fn unescape(text: &str) -> String {
    text.replace("&#34;", "\"")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The attributes of a start tag's text (after its name), values unescaped.
fn attributes(tag: &str) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    let mut rest = tag.trim_start();
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '=' || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let name = rest[..end].to_owned();
        rest = &rest[end..];
        let mut value = None;
        if let Some(after) = rest.strip_prefix('=') {
            let quote = after.chars().next().unwrap_or('"');
            let inner = &after[1..];
            let close = inner.find(quote).unwrap_or(inner.len());
            value = Some(unescape(&inner[..close]));
            rest = inner.get(close + 1..).unwrap_or_default();
        } else if end == 0 {
            rest = &rest[1..];
        }
        if !name.is_empty() {
            found.push((name, value));
        }
        rest = rest.trim_start();
    }
    found
}

fn attribute<'a>(attributes: &'a [(String, Option<String>)], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_deref().unwrap_or_default())
}

/// The fields the editor form (`id="rule-editor"`) submits: inputs (checked boxes only),
/// selected options (else a select's first), and textareas. Buttons are left out: a test names
/// the action it clicks.
fn form_of(html: &str) -> TestResult<Form> {
    let start = html.find("id=\"rule-editor\"").ok_or("no editor form")?;
    let end = start + html[start..].find("</form>").ok_or("unterminated form")?;
    let mut html = &html[start..end];
    let mut form = Form::default();
    let mut select: Option<(String, Option<String>, bool)> = None;
    while let Some(open) = html.find('<') {
        html = &html[open + 1..];
        let close = html.find('>').ok_or("unterminated tag")?;
        let tag = &html[..close];
        let name_end = tag.find(char::is_whitespace).unwrap_or(tag.len());
        let (element, rest) = tag.split_at(name_end);
        let attrs = attributes(rest);
        let field = attribute(&attrs, "name").map(str::to_owned);
        match element {
            "input" => {
                let kind = attribute(&attrs, "type").unwrap_or("text");
                let value = attribute(&attrs, "value").unwrap_or_default().to_owned();
                match (kind, field) {
                    ("checkbox", Some(field)) if attribute(&attrs, "checked").is_some() => {
                        form.add(&field, if value.is_empty() { "on" } else { &value });
                    }
                    ("checkbox" | "submit" | "button", _) | (_, None) => {}
                    (_, Some(field)) => form.add(&field, &value),
                }
            }
            "textarea" => {
                let body = &html[close + 1..];
                let text_end = body.find("</textarea>").ok_or("unterminated textarea")?;
                if let Some(field) = field {
                    form.add(&field, &unescape(&body[..text_end]));
                }
            }
            "select" => select = field.map(|field| (field, None, false)),
            "option" => {
                if let Some((_, first, chosen)) = select.as_mut() {
                    let value = attribute(&attrs, "value").unwrap_or_default().to_owned();
                    if attribute(&attrs, "selected").is_some() && !*chosen {
                        *chosen = true;
                        *first = Some(value);
                    } else if first.is_none() {
                        *first = Some(value);
                    }
                }
            }
            "/select" => {
                if let Some((field, Some(value), _)) = select.take() {
                    form.add(&field, &value);
                }
            }
            _ => {}
        }
        html = &html[close + 1..];
    }
    Ok(form)
}

fn connector_rule(source: SourceId, routes: Value) -> Value {
    json!({
        "schema": "polyzing.rule/v1",
        "name": "From the app",
        "trigger": {"kind": "connector", "sources": {"ids": [source.to_string()]}},
        "where": {"field": "event.severity", "op": "gte", "value": "warn"},
        "severity": "from_event",
        "frequency": {"mode": "cooldown", "window": "10m", "group_by": ["event.kind"]},
        "routes": routes,
    })
}

fn edit_path(rule: RuleId) -> String {
    format!("/rules/{rule}/edit")
}

/// Submits the editor of `rule` unchanged and checks the stored body did not change.
async fn round_trips(h: &Harness, rule: RuleId) -> TestResult {
    let before = h.body_of(rule).await?;
    let page = h.get(&edit_path(rule)).await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    let saved = h
        .submit(&edit_path(rule), &form_of(&page.html)?, "save")
        .await?;
    assert!(
        saved.html.contains("role=\"status\""),
        "not saved: {}",
        saved.html
    );
    assert_eq!(h.body_of(rule).await?, before);
    Ok(())
}

// --- Access ------------------------------------------------------------------------------------

#[tokio::test]
async fn the_editor_needs_a_session_and_its_posts_the_csrf_header() -> TestResult {
    let h = harness().await?;
    let anonymous = Request::get("/rules/new")
        .header(HOST, "localhost:18080")
        .body(Body::empty())?;
    let page = h.send(anonymous).await?;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location.as_deref(), Some("/login"));

    let form = form_of(&h.get("/rules/new").await?.html)?;
    let mut save = form.clone();
    save.set("action", "save");
    for csrf in [None, Some("not-the-token")] {
        let page = h.post_as("/rules/new", &save, csrf).await?;
        assert_eq!(
            page.status,
            StatusCode::FORBIDDEN,
            "{csrf:?}: {}",
            page.html
        );
    }
    assert!(h.user_rules().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn unknown_rules_presets_and_fields_are_refused() -> TestResult {
    let h = harness().await?;
    let missing = RuleId::new(NOW);
    assert_eq!(
        h.get(&edit_path(missing)).await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.get("/rules/nope/edit").await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.get("/rules/new?preset=nope").await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.get("/rules/new?colour=red").await?.status,
        StatusCode::BAD_REQUEST
    );
    let form = form_of(&h.get("/rules/new").await?.html)?;
    assert_eq!(
        h.post(&edit_path(missing), &form).await?.status,
        StatusCode::NOT_FOUND
    );
    for (name, value) in [
        ("colour", "red"),
        ("route.10.destination", "dst_x"),
        ("route.0.colour", "red"),
        ("tier.5.level", "info"),
        ("action", "launch"),
        ("tw_mode", "yaml"),
    ] {
        let mut bad = form.clone();
        bad.set(name, value);
        let page = h.post("/rules/new", &bad).await?;
        assert_eq!(
            page.status,
            StatusCode::BAD_REQUEST,
            "{name}: {}",
            page.html
        );
    }
    let mut twice = form.clone();
    twice.add("name", "again");
    assert_eq!(
        h.post("/rules/new", &twice).await?.status,
        StatusCode::BAD_REQUEST
    );
    assert!(h.user_rules().await?.is_empty());
    Ok(())
}

// --- New rules ---------------------------------------------------------------------------------

#[tokio::test]
async fn a_new_rule_prefills_the_auto_route_destinations() -> TestResult {
    let h = harness().await?;
    let a = h
        .destination("chat", DestinationKind::DiscordWebhook, true, &[])
        .await?;
    h.destination("ops", DestinationKind::DiscordWebhook, false, &[])
        .await?;
    let b = h
        .destination("feed", DestinationKind::Webhook, true, &[])
        .await?;
    let form = form_of(&h.get("/rules/new").await?.html)?;
    assert_eq!(
        form.get("route.0.destination"),
        Some(a.to_string().as_str())
    );
    assert_eq!(
        form.get("route.1.destination"),
        Some(b.to_string().as_str())
    );
    assert!(!form.has("route.2.destination"));
    Ok(())
}

#[tokio::test]
async fn a_new_rule_prefills_the_only_human_destination_and_no_other() -> TestResult {
    let h = harness().await?;
    let form = form_of(&h.get("/rules/new").await?.html)?;
    assert!(!form.has("route.0.destination"), "no destinations, no rows");

    h.destination("feed", DestinationKind::Webhook, false, &[])
        .await?;
    let chat = h
        .destination("chat", DestinationKind::DiscordWebhook, false, &[])
        .await?;
    let form = form_of(&h.get("/rules/new").await?.html)?;
    assert_eq!(
        form.get("route.0.destination"),
        Some(chat.to_string().as_str())
    );
    assert!(!form.has("route.1.destination"));

    h.destination("second chat", DestinationKind::DiscordWebhook, false, &[])
        .await?;
    let form = form_of(&h.get("/rules/new").await?.html)?;
    assert!(
        !form.has("route.0.destination"),
        "two Human destinations: no guess"
    );
    Ok(())
}

#[tokio::test]
async fn a_preset_opens_in_forms_with_its_source() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let page = h
        .get(&format!("/rules/new?preset=app_warnings&source={source}"))
        .await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    let form = form_of(&page.html)?;
    assert_eq!(form.get("name"), Some("App warnings"));
    assert_eq!(form.get("tw_mode"), Some("form"));
    assert_eq!(form.get("source"), Some(source.to_string().as_str()));
    assert_eq!(form.get("cond.0.field"), Some("event.severity"));
    assert_eq!(form.get("cond.0.op"), Some("gte"));
    assert_eq!(form.get("cond.0.value"), Some("warn"));
    assert!(!form.has("trigger_json"));
    assert_eq!(form.get("severity_mode"), Some("from_event"));
    assert_eq!(form.get("freq_mode"), Some("cooldown"));
    assert_eq!(form.get("freq_window"), Some("10m"));
    assert_eq!(form.all("freq_group_by"), ["event.kind"]);

    // A preset that needs a source and has none, or a malformed one, says so.
    for query in ["preset=app_warnings", "preset=app_warnings&source=nope"] {
        let page = h.get(&format!("/rules/new?{query}")).await?;
        assert_eq!(page.status, StatusCode::OK, "{query}");
        assert!(
            page.html.contains("role=\"alert\""),
            "{query}: {}",
            page.html
        );
    }
    Ok(())
}

// --- Round trips per section -------------------------------------------------------------------

#[tokio::test]
async fn rules_with_no_one_and_ten_routes_round_trip() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let chat = h
        .destination(
            "chat",
            DestinationKind::DiscordWebhook,
            false,
            &[ROLE, OTHER_ROLE],
        )
        .await?;
    let feed = h
        .destination("feed", DestinationKind::Webhook, false, &[])
        .await?;
    let none = h.rule(&connector_rule(source, json!([]))).await?;
    round_trips(&h, none).await?;
    let form = form_of(&h.get(&edit_path(none)).await?.html)?;
    assert!(!form.has("route.0.destination"));

    let one = h
        .rule(&connector_rule(
            source,
            json!([{
                "destination": chat.to_string(),
                "min_severity": "warn",
                "delivery": {"mode": "digest"},
                "quiet": "silent",
                "silent_below": "error",
                "notify_clear": false,
                "mention": {"roles": [ROLE], "min_severity": "critical"},
                "format": {"style": "compact", "fields": ["event.title", "event.severity"]},
            }]),
        ))
        .await?;
    round_trips(&h, one).await?;
    let form = form_of(&h.get(&edit_path(one)).await?.html)?;
    assert_eq!(form.all("route.0.mention_roles"), [ROLE]);
    assert_eq!(form.get("route.0.quiet"), Some("silent"));

    let mut ten = vec![json!({"destination": chat.to_string()})];
    for n in 1..10 {
        let (kind, format) = if n % 2 == 0 {
            (
                DestinationKind::DiscordWebhook,
                json!({"style": "detailed"}),
            )
        } else {
            (DestinationKind::Webhook, json!({"include_event": true}))
        };
        let destination = h
            .destination(&format!("dest {n}"), kind, false, &[])
            .await?;
        ten.push(json!({"destination": destination.to_string(), "format": format}));
    }
    ten[1]["destination"] = json!(feed.to_string());
    let ten = h.rule(&connector_rule(source, Value::Array(ten))).await?;
    round_trips(&h, ten).await?;
    let page = h.get(&edit_path(ten)).await?;
    let form = form_of(&page.html)?;
    assert!(form.has("route.9.destination"));
    // Ten is the most: adding another is refused with a notice and changes nothing.
    let added = h.submit(&edit_path(ten), &form, "add_route").await?;
    assert!(added.html.contains("role=\"alert\""), "{}", added.html);
    assert!(!form_of(&added.html)?.has("route.10.destination"));

    Ok(())
}

#[tokio::test]
async fn five_tiers_and_every_frequency_field_round_trip() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let mut rule = connector_rule(source, json!([]));
    rule["severity"] = json!({
        "default": "info",
        "tiers": [
            {"when": {"field": "event.amount.usd", "op": "gt", "value": "1000000"}, "level": "critical"},
            {"when": {"field": "event.amount.usd", "op": "gt", "value": "100000"}, "level": "error"},
            {"when": {"field": "event.tags", "op": "contains_any", "value": ["prod", "eu"]}, "level": "warn"},
            {"when": {"any": [
                {"field": "event.title", "op": "contains_text", "value": "down"},
                {"field": "event.severity", "op": "eq", "value": "critical"},
            ]}, "level": "error"},
            {"when": {"field": "event.title", "op": "starts_with", "value": "[ops]"}, "level": "warn"},
        ],
    });
    rule["frequency"] = json!({
        "mode": "cooldown",
        "window": "5m",
        "group_by": ["event.kind", "source"],
        "max_fires": 50,
        "max_age": "1h",
    });
    rule["labels"] = json!(["prod"]);
    rule["on_unknown"] = json!("fire");
    let id = h.rule(&rule).await?;
    round_trips(&h, id).await?;

    let page = h.get(&edit_path(id)).await?;
    let form = form_of(&page.html)?;
    assert_eq!(form.get("severity_mode"), Some("tiered"));
    assert_eq!(form.get("tier.0.field"), Some("event.amount.usd"));
    assert_eq!(form.get("tier.0.level"), Some("critical"));
    assert_eq!(form.get("tier.2.value"), Some(r#"["prod","eu"]"#));
    assert!(
        form.get("tier.3.when")
            .is_some_and(|when| when.contains("\"any\"")),
        "a compound tier keeps its condition as JSON in its row"
    );
    assert_eq!(form.get("tier.4.value"), Some(r#""[ops]""#));
    assert!(!form.has("tier.5.level"));
    assert_eq!(form.get("freq_max_fires"), Some("50"));
    // Five is the most tiers.
    let added = h.submit(&edit_path(id), &form, "add_tier").await?;
    assert!(added.html.contains("role=\"alert\""), "{}", added.html);
    assert!(!form_of(&added.html)?.has("tier.5.level"));

    // Removing one tier saves the other four in order.
    let removed = h.submit(&edit_path(id), &form, "remove_tier.1").await?;
    let saved = h
        .submit(&edit_path(id), &form_of(&removed.html)?, "save")
        .await?;
    assert!(saved.html.contains("role=\"status\""), "{}", saved.html);
    let body = serde_json::to_value(h.body_of(id).await?)?;
    let levels: Vec<_> = body["severity"]["tiers"]
        .as_array()
        .ok_or("no tiers")?
        .iter()
        .map(|tier| tier["level"].clone())
        .collect();
    assert_eq!(
        levels,
        [
            json!("critical"),
            json!("warn"),
            json!("error"),
            json!("warn")
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_where_edited_as_json_leaves_the_other_sections_as_forms() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let chat = h
        .destination("chat", DestinationKind::DiscordWebhook, false, &[ROLE])
        .await?;
    let mut rule = connector_rule(source, json!([{"destination": chat.to_string()}]));
    rule["severity"] = json!({
        "default": "warn",
        "tiers": [{"when": {"field": "event.severity", "op": "eq", "value": "critical"}, "level": "critical"}],
    });
    let id = h.rule(&rule).await?;
    let path = edit_path(id);
    let form = form_of(&h.get(&path).await?.html)?;

    let as_json = h.submit(&path, &form, "to_json").await?;
    let mut form = form_of(&as_json.html)?;
    assert_eq!(form.get("tw_mode"), Some("json"));
    assert!(!form.has("source"));
    let trigger: Value = serde_json::from_str(form.get("trigger_json").ok_or("no trigger")?)?;
    assert_eq!(trigger["sources"]["ids"][0], source.to_string());
    for kept in [
        "route.0.destination",
        "tier.0.field",
        "freq_mode",
        "severity_mode",
    ] {
        assert!(form.has(kept), "{kept} is still a form field");
    }

    let condition = json!({"any": [
        {"field": "event.severity", "op": "gte", "value": "error"},
        {"not": {"field": "event.tags", "op": "contains_any", "value": ["test"]}},
    ]});
    form.set("where_json", &condition.to_string());
    let saved = h.submit(&path, &form, "save").await?;
    assert!(saved.html.contains("role=\"status\""), "{}", saved.html);
    let body = serde_json::to_value(h.body_of(id).await?)?;
    assert_eq!(body["where"], condition);
    assert_eq!(body["routes"], json!([{"destination": chat.to_string()}]));
    assert_eq!(body["severity"]["default"], "warn");
    assert_eq!(body["frequency"]["window"], "10m");

    // Reopened: the condition cannot be a form, so that section stays JSON and no other does.
    let reopened = form_of(&h.get(&path).await?.html)?;
    assert_eq!(reopened.get("tw_mode"), Some("json"));
    assert_eq!(
        reopened.get("route.0.destination"),
        Some(chat.to_string().as_str())
    );
    assert_eq!(reopened.get("tier.0.field"), Some("event.severity"));
    assert_eq!(reopened.get("freq_mode"), Some("cooldown"));
    round_trips(&h, id).await?;

    // Asking for the form again explains why it cannot, and keeps the JSON.
    let back = h.submit(&path, &reopened, "to_form").await?;
    assert!(back.html.contains("role=\"alert\""), "{}", back.html);
    assert_eq!(form_of(&back.html)?.get("tw_mode"), Some("json"));

    // A condition that fits the form goes back to it.
    let mut simple = reopened.clone();
    simple.set(
        "where_json",
        r#"{"field":"event.severity","op":"gte","value":"error"}"#,
    );
    let back = h.submit(&path, &simple, "to_form").await?;
    let back = form_of(&back.html)?;
    assert_eq!(back.get("tw_mode"), Some("form"));
    assert_eq!(back.get("cond.0.value"), Some("error"));
    Ok(())
}

// --- Validation --------------------------------------------------------------------------------

#[tokio::test]
async fn invalid_values_answer_with_their_pointers_and_save_nothing() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let chat = h
        .destination("chat", DestinationKind::DiscordWebhook, false, &[ROLE])
        .await?;
    let page = h
        .get(&format!("/rules/new?preset=app_warnings&source={source}"))
        .await?;
    let form = form_of(&page.html)?;
    assert_eq!(
        form.get("route.0.destination"),
        Some(chat.to_string().as_str())
    );

    let cases: [(&str, &str, &str); 7] = [
        ("freq_window", "forever", "/frequency/window"),
        ("freq_max_fires", "-1", "/frequency/max_fires"),
        ("route.0.destination", "dst_nope", "/routes/0/destination"),
        ("cond.0.value", "loud", "/where/value"),
        ("name", "", "/name"),
        ("event_kinds", "app.*, bad kind", "/trigger/event_kinds/1"),
        ("extra", "[1]", ""),
    ];
    for (field, value, pointer) in cases {
        let mut bad = form.clone();
        bad.set(field, value);
        for action in ["validate", "save"] {
            let page = h.submit("/rules/new", &bad, action).await?;
            assert!(
                page.html.contains(&format!("<code>{pointer}</code>")),
                "{field}={value:?} {action}: no {pointer} in {}",
                page.html
            );
            assert!(page.html.contains("role=\"alert\""));
            assert_eq!(page.push_url, None);
        }
    }
    // Tiers: a value the field cannot take, and a compound condition that is not JSON.
    let mut tiers = form.clone();
    tiers.set("severity_mode", "tiered");
    tiers.set("severity_level", "info");
    tiers.set("tier.0.field", "event.severity");
    tiers.set("tier.0.op", "eq");
    tiers.set("tier.0.value", "loudest");
    tiers.set("tier.0.when", "");
    tiers.set("tier.0.level", "critical");
    tiers.set("tier.1.field", "");
    tiers.set("tier.1.op", "");
    tiers.set("tier.1.value", "");
    tiers.set("tier.1.when", "{not json");
    tiers.set("tier.1.level", "warn");
    let page = h.submit("/rules/new", &tiers, "save").await?;
    assert!(
        page.html.contains("<code>/severity/tiers/1/when</code>"),
        "{}",
        page.html
    );
    let mut fixed = tiers.clone();
    fixed.set(
        "tier.1.when",
        r#"{"field":"event.kind","op":"eq","value":"app.down"}"#,
    );
    let page = h.submit("/rules/new", &fixed, "save").await?;
    assert!(
        page.html
            .contains("<code>/severity/tiers/0/when/value</code>"),
        "{}",
        page.html
    );
    // A mention role the destination does not allow.
    let mut role = form.clone();
    role.add("route.0.mention_roles", OTHER_ROLE);
    let page = h.submit("/rules/new", &role, "save").await?;
    assert!(
        page.html.contains("<code>/routes/0/mention/roles/0</code>"),
        "{}",
        page.html
    );
    // Tiers set while severity is not tiered are not silently dropped.
    let mut stray = fixed.clone();
    stray.set("severity_mode", "from_event");
    let page = h.submit("/rules/new", &stray, "save").await?;
    assert!(
        page.html.contains("<code>/severity</code>"),
        "{}",
        page.html
    );

    assert!(h.user_rules().await?.is_empty());

    // The live check of a valid rule shows its summary and saves nothing.
    let page = h.submit("/rules/new", &form, "validate").await?;
    assert!(page.html.contains("id=\"rule-check\""));
    assert!(page.html.contains("Valid"), "{}", page.html);
    assert!(h.user_rules().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn json_that_does_not_parse_points_at_its_textarea() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let page = h
        .get(&format!(
            "/rules/new?preset=every_source_event&source={source}"
        ))
        .await?;
    let form = form_of(
        &h.submit("/rules/new", &form_of(&page.html)?, "to_json")
            .await?
            .html,
    )?;
    for (field, pointer) in [("trigger_json", "/trigger"), ("where_json", "/where")] {
        let mut bad = form.clone();
        bad.set(field, "{\"kind\": ");
        let page = h.submit("/rules/new", &bad, "validate").await?;
        assert!(
            page.html.contains(&format!("<code>{pointer}</code>")),
            "{}",
            page.html
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_built_in_rule_cannot_be_saved_from_the_editor() -> TestResult {
    let h = harness().await?;
    let id = h.store.ensure_system_rule(h.tenant, NOW).await?;
    let built_in = h
        .store
        .rule(h.tenant, id)
        .await?
        .ok_or("no built-in rule")?;
    assert!(built_in.built_in);
    let before = built_in.current.body.clone();
    let path = edit_path(built_in.id);
    let page = h.get(&path).await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    let saved = h.submit(&path, &form_of(&page.html)?, "save").await?;
    assert!(saved.html.contains("role=\"alert\""), "{}", saved.html);
    assert_eq!(h.body_of(built_in.id).await?, before);
    Ok(())
}

// --- Rows and "+ new" ----------------------------------------------------------------------------

#[tokio::test]
async fn rows_are_added_and_removed_without_saving() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let page = h
        .get(&format!("/rules/new?preset=app_warnings&source={source}"))
        .await?;
    let form = form_of(&page.html)?;
    let added = form_of(&h.submit("/rules/new", &form, "add_route").await?.html)?;
    assert_eq!(added.get("route.0.destination"), Some(""));
    let added = form_of(&h.submit("/rules/new", &added, "add_condition").await?.html)?;
    assert_eq!(added.get("cond.1.field"), Some(""));
    let added = form_of(&h.submit("/rules/new", &added, "add_tier").await?.html)?;
    assert_eq!(added.get("tier.0.level"), Some("info"));
    let removed = form_of(
        &h.submit("/rules/new", &added, "remove_condition.0")
            .await?
            .html,
    )?;
    assert_eq!(removed.get("cond.0.field"), Some(""));
    assert!(!removed.has("cond.1.field"));
    let removed = form_of(
        &h.submit("/rules/new", &removed, "remove_route.0")
            .await?
            .html,
    )?;
    assert!(!removed.has("route.0.destination"));
    assert!(h.user_rules().await?.is_empty());
    // A row that is not there is a form that does not read.
    let mut gone = removed.clone();
    gone.set("action", "remove_route.3");
    assert_eq!(
        h.post("/rules/new", &gone).await?.status,
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

#[tokio::test]
async fn new_destination_posts_to_the_destinations_api_and_adds_a_route() -> TestResult {
    let h = harness_with(true).await?;
    let source = h.source("app").await?;
    let page = h
        .get(&format!("/rules/new?preset=app_warnings&source={source}"))
        .await?;
    let mut form = form_of(&page.html)?;
    assert!(!form.has("route.0.destination"));
    form.set("new_dest_name", "Alerts channel");
    form.set("new_dest_url", "http://not-discord");
    let refused = h.submit("/rules/new", &form, "new_destination").await?;
    assert!(refused.html.contains("role=\"alert\""), "{}", refused.html);
    assert!(refused.html.contains("/config/url"), "{}", refused.html);
    assert!(h.store.destinations(h.tenant).await?.is_empty());

    form.set("new_dest_url", DISCORD_URL);
    let added = h.submit("/rules/new", &form, "new_destination").await?;
    assert!(added.html.contains("role=\"status\""), "{}", added.html);
    assert!(
        !added.html.contains(DISCORD_URL),
        "the webhook URL is never echoed"
    );
    let stored = h.store.destinations(h.tenant).await?;
    let [destination] = stored.as_slice() else {
        return Err("expected one destination".into());
    };
    assert_eq!(destination.class, DestinationClass::Human);
    let form = form_of(&added.html)?;
    assert_eq!(
        form.get("route.0.destination"),
        Some(destination.id.to_string().as_str())
    );
    assert_eq!(form.get("new_dest_name"), Some(""));
    Ok(())
}

#[tokio::test]
async fn new_destination_says_when_discord_webhooks_are_not_built() -> TestResult {
    let h = harness().await?;
    let mut form = form_of(&h.get("/rules/new").await?.html)?;
    form.set("new_dest_name", "Alerts channel");
    form.set("new_dest_url", DISCORD_URL);
    let page = h.submit("/rules/new", &form, "new_destination").await?;
    assert!(page.html.contains("role=\"alert\""), "{}", page.html);
    let mut empty = form.clone();
    empty.set("new_dest_name", "");
    let page = h.submit("/rules/new", &empty, "new_destination").await?;
    assert!(page.html.contains("role=\"alert\""), "{}", page.html);
    assert!(h.store.destinations(h.tenant).await?.is_empty());
    Ok(())
}

// --- The whole flow ----------------------------------------------------------------------------

/// A fresh install with one Discord webhook: "app warnings to Discord, ping a role on
/// critical", made with forms only, reopens in forms.
#[tokio::test]
async fn app_warnings_to_discord_pinging_a_role_on_critical_without_json() -> TestResult {
    let h = harness().await?;
    let source = h.source("my app").await?;
    let discord = h
        .destination(
            "Discord #alerts",
            DestinationKind::DiscordWebhook,
            false,
            &[ROLE],
        )
        .await?;

    let rules = h.get("/rules").await?;
    let link = format!("/rules/new?preset=app_warnings&amp;source={source}");
    assert!(
        rules.html.contains(&link),
        "the rules page links the preset"
    );
    let page = h
        .get(&format!("/rules/new?preset=app_warnings&source={source}"))
        .await?;
    let mut form = form_of(&page.html)?;
    assert!(!form.has("trigger_json"), "the preset opens as a form");
    assert_eq!(
        form.get("route.0.destination"),
        Some(discord.to_string().as_str())
    );
    // The role on the destination's allowed list is offered, unticked.
    assert!(page.html.contains(&format!("value=\"{ROLE}\"")));
    assert!(form.all("route.0.mention_roles").is_empty());

    form.set("name", "App warnings to Discord");
    form.add("route.0.mention_roles", ROLE);
    form.set("route.0.mention_min", "critical");
    let checked = h.submit("/rules/new", &form, "validate").await?;
    assert!(checked.html.contains("Valid"), "{}", checked.html);
    let saved = h.submit("/rules/new", &form, "save").await?;
    assert!(saved.html.contains("role=\"status\""), "{}", saved.html);
    let [id] = h.user_rules().await?[..] else {
        return Err("expected one rule".into());
    };
    assert_eq!(saved.push_url, Some(edit_path(id)));

    let body = serde_json::to_value(h.body_of(id).await?)?;
    assert_eq!(body["name"], "App warnings to Discord");
    assert_eq!(
        body["trigger"]["sources"]["ids"],
        json!([source.to_string()])
    );
    assert_eq!(
        body["where"],
        json!({"field": "event.severity", "op": "gte", "value": "warn"})
    );
    assert_eq!(body["severity"], "from_event");
    assert_eq!(
        body["routes"],
        json!([{
            "destination": discord.to_string(),
            "mention": {"roles": [ROLE], "min_severity": "critical"},
        }])
    );
    let status = h.store.rule(h.tenant, id).await?.ok_or("gone")?.status;
    assert_eq!(status, RuleStatus::Active);

    let reopened = h.get(&edit_path(id)).await?;
    let form = form_of(&reopened.html)?;
    assert_eq!(form.get("tw_mode"), Some("form"));
    assert!(!form.has("trigger_json") && !form.has("where_json"));
    assert_eq!(form.all("route.0.mention_roles"), [ROLE]);
    assert_eq!(form.get("route.0.mention_min"), Some("critical"));
    round_trips(&h, id).await?;
    Ok(())
}

// --- Review round 1 ------------------------------------------------------------------------------

#[tokio::test]
async fn an_empty_fields_list_survives_an_edit_of_another_section() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let chat = h
        .destination("chat", DestinationKind::DiscordWebhook, false, &[])
        .await?;
    let rule = connector_rule(
        source,
        json!([{"destination": chat.to_string(), "format": {"fields": []}}]),
    );
    let created = h.api("/v1/rules", &rule).await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.html);
    let id: RuleId = serde_json::from_str::<Value>(&created.html)?["id"]
        .as_str()
        .ok_or("no id")?
        .parse()?;
    let mut form = form_of(&h.get(&edit_path(id)).await?.html)?;
    form.set("name", "Renamed");
    let saved = h.submit(&edit_path(id), &form, "save").await?;
    assert!(saved.html.contains("role=\"status\""), "{}", saved.html);
    let body = serde_json::to_value(h.body_of(id).await?)?;
    assert_eq!(body["name"], "Renamed");
    assert_eq!(body["routes"][0]["format"], json!({"fields": []}));

    // Ticking "no fields" while also listing some is refused rather than guessed.
    let mut both = form_of(&h.get(&edit_path(id)).await?.html)?;
    assert!(both.has("route.0.no_fields"));
    both.set("route.0.fields", "event.title");
    let page = h.submit(&edit_path(id), &both, "save").await?;
    assert!(
        page.html.contains("<code>/routes/0/format/fields</code>"),
        "{}",
        page.html
    );
    Ok(())
}

#[tokio::test]
async fn a_where_of_all_with_one_leaf_stays_json() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let mut rule = connector_rule(source, json!([]));
    rule["where"] = json!({"all": [{"field": "event.severity", "op": "gte", "value": "warn"}]});
    let id = h.rule(&rule).await?;
    let form = form_of(&h.get(&edit_path(id)).await?.html)?;
    assert_eq!(form.get("tw_mode"), Some("json"));
    round_trips(&h, id).await?;
    assert_eq!(
        serde_json::to_value(h.body_of(id).await?)?["where"],
        rule["where"]
    );
    Ok(())
}

#[tokio::test]
async fn buttons_are_disabled_while_a_request_runs() -> TestResult {
    let h = harness().await?;
    let page = h.get("/rules/new").await?;
    let start = page.html.find("id=\"rule-editor\"").ok_or("no form")?;
    let tag = &page.html[start..start + page.html[start..].find('>').ok_or("tag")?];
    assert!(
        tag.contains("hx-disabled-elt=\"#rule-editor button\""),
        "a double click must not post twice: {tag}"
    );
    Ok(())
}

#[tokio::test]
async fn the_enabled_box_is_only_on_new_rules() -> TestResult {
    let h = harness().await?;
    let new = h.get("/rules/new").await?;
    assert!(new.html.contains("type=\"checkbox\" name=\"enabled\""));
    let source = h.source("app").await?;
    for enabled in [true, false] {
        let mut rule = connector_rule(source, json!([]));
        rule["enabled"] = json!(enabled);
        let id = h.rule(&rule).await?;
        let page = h.get(&edit_path(id)).await?;
        assert!(
            !page.html.contains("type=\"checkbox\" name=\"enabled\""),
            "saving keeps the status, so the edit form has no box: {}",
            page.html
        );
        assert!(page.html.contains("Status: active"), "{}", page.html);
        round_trips(&h, id).await?;
        assert_eq!(h.body_of(id).await?.enabled, enabled);
    }
    Ok(())
}

#[tokio::test]
async fn pointers_name_the_rows_as_shown() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let page = h
        .get(&format!("/rules/new?preset=app_warnings&source={source}"))
        .await?;
    let mut form = form_of(&page.html)?;
    for (index, value) in [(1, ""), (2, "error")] {
        form.set(
            &format!("cond.{index}.field"),
            if value.is_empty() {
                ""
            } else {
                "event.severity"
            },
        );
        form.set(
            &format!("cond.{index}.op"),
            if value.is_empty() { "" } else { "gte" },
        );
        form.set(&format!("cond.{index}.value"), value);
    }
    let page = h.submit("/rules/new", &form, "save").await?;
    assert!(
        page.html.contains("<code>/where/all/1</code>"),
        "{}",
        page.html
    );

    let mut bad = form.clone();
    bad.set("cond.1.field", "event.severity");
    bad.set("cond.1.op", "gte");
    bad.set("cond.1.value", "warn");
    bad.set("cond.2.value", "loudest");
    let page = h.submit("/rules/new", &bad, "save").await?;
    assert!(
        page.html.contains("<code>/where/all/2/value</code>"),
        "{}",
        page.html
    );

    let mut tiers = bad.clone();
    tiers.set("cond.2.value", "error");
    tiers.set("severity_mode", "tiered");
    tiers.set("severity_level", "info");
    for (name, value) in [
        ("tier.0.field", "event.severity"),
        ("tier.0.op", "eq"),
        ("tier.0.value", "critical"),
        ("tier.0.level", "critical"),
        ("tier.1.field", ""),
        ("tier.1.op", ""),
        ("tier.1.value", ""),
        ("tier.1.level", "info"),
    ] {
        tiers.set(name, value);
    }
    let page = h.submit("/rules/new", &tiers, "save").await?;
    assert!(
        page.html.contains("<code>/severity/tiers/1/when</code>"),
        "{}",
        page.html
    );
    assert!(h.user_rules().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_text_value_with_a_newline_round_trips_as_json_text() -> TestResult {
    let h = harness().await?;
    let source = h.source("app").await?;
    let mut rule = connector_rule(source, json!([]));
    rule["where"] =
        json!({"field": "event.title", "op": "contains_text", "value": "line one\nline two"});
    rule["severity"] = json!({
        "default": "info",
        "tiers": [{"when": {"field": "event.title", "op": "contains_text", "value": "a\r\nb"}, "level": "warn"}],
    });
    let id = h.rule(&rule).await?;
    let form = form_of(&h.get(&edit_path(id)).await?.html)?;
    assert_eq!(form.get("tw_mode"), Some("form"));
    assert_eq!(form.get("cond.0.value"), Some(r#""line one\nline two""#));
    assert_eq!(form.get("tier.0.value"), Some(r#""a\r\nb""#));
    round_trips(&h, id).await?;
    Ok(())
}

#[tokio::test]
async fn another_tenants_rules_destinations_and_sources_are_not_reachable() -> TestResult {
    let h = harness().await?;
    let other = h
        .store
        .create_tenant(&polyzing_store::tenancy::TenantSlug::new("other")?, NOW)
        .await?;
    let their_source = h
        .store
        .create_source(
            other,
            &NewSource {
                name: SourceName::new("their app")?,
            },
            &Limits::default(),
            AuditActor::System,
            NOW,
        )
        .await?;
    let their_destination = DestinationId::new(NOW);
    h.store
        .create_destination(
            other,
            &NewDestination {
                id: their_destination,
                kind: DestinationKind::DiscordWebhook,
                class: DestinationClass::Human,
                name: "their chat".parse()?,
                auto_route: true,
                config: SealedConfig {
                    sealed: b"{}".to_vec(),
                    target: "https://example.com/theirs".to_owned(),
                },
                mentions: AllowedMentions::default(),
                digest_every: None,
                digest_max_items: None,
                default_format: None,
                quiet_schedule: None,
            },
            &Limits::default(),
            AuditActor::System,
            NOW,
        )
        .await?;
    let body: RuleBody = parse_json(&connector_rule(their_source, json!([])))?;
    let theirs = h
        .store
        .create_rule(other, &body, RuleStatus::Active, &Limits::default(), NOW)
        .await?
        .rule;

    // Their rule is not found, to read or to save.
    assert_eq!(
        h.get(&edit_path(theirs)).await?.status,
        StatusCode::NOT_FOUND
    );
    let page = h.get("/rules/new").await?;
    let mut form = form_of(&page.html)?;
    assert_eq!(
        h.post(&edit_path(theirs), &form).await?.status,
        StatusCode::NOT_FOUND
    );
    let stored = h.store.rule(other, theirs).await?.ok_or("gone")?;
    assert_eq!(stored.current.body, body);

    // Their destination and source are neither offered nor accepted.
    assert!(!page.html.contains(&their_destination.to_string()));
    assert!(!page.html.contains(&their_source.to_string()));
    assert!(
        !form.has("route.0.destination"),
        "their auto_route is not ours"
    );
    form.set("name", "Mine");
    form.set("source", &their_source.to_string());
    form.set("route.0.destination", &their_destination.to_string());
    let page = h.submit("/rules/new", &form, "save").await?;
    assert!(page.html.contains("role=\"alert\""), "{}", page.html);
    assert!(h.user_rules().await?.is_empty());
    Ok(())
}
