//! U22: the destination, mute and connector pages, through the real router and layers over the
//! real SQLite store and the real engine, with a browser session and its CSRF token as the
//! credential. Destination kinds are fakes that seal what they are given, so a test can check
//! that a pasted URL or a made secret never comes back in a later page.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::crypto::{ApiKey, ApiKeyPepper, PasswordHash};
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::entitlements::{Cap, ConfigEntitlements, Limits};
use polyzing_core::ids::{DestinationId, SourceId, TenantId};
use polyzing_core::rules::ast::{FormatStyle, MuteBody, MuteSubject, MuteTarget};
use polyzing_core::seams::{StopTrigger, stop_signal};
use polyzing_core::severity::Severity;
use polyzing_delivery::kinds::{
    ConfigProblem, ConfigUnreadable, DestinationKindOps, KindRegistry, PrepareError,
    PreparedConfig, VerifyOutcome,
};
use polyzing_engine::engine::{Engine, EngineDeps};
use polyzing_store::alerts::{AlertFilter, AlertStore};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, KeyGrant, NewApiKey, NewSource, SourceName,
    SourceStore, UserStore,
};
use polyzing_store::rules::{
    AllowedMentions, DestinationStore, MuteStore, NewDestination, NewSchedule, RuleStore,
    ScheduleStore, SealedConfig, StoredDestination, TenantSettingsStore,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::{AppCtx, WebSettings};
use polyzing_web::server;
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use url::Url;

use crate::support;

const PASSWORD: &str = "correct horse battery staple";
const SITE: &str = "http://localhost:18080";
/// The token part of a pasted Discord webhook URL, which must never come back.
const TOKEN: &str = "TOKENpart-thatIsSecret";
const ROLE: &str = "123456789012345678";

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// A Discord webhook kind that seals the URL as given and shows only a webhook id.
struct FakeDiscord;

impl DestinationKindOps for FakeDiscord {
    fn prepare<'a>(
        &'a self,
        _tenant: TenantId,
        _id: DestinationId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        let url = config["url"].as_str().map(str::to_owned);
        let kept = current.map(|current| current.config_enc.clone());
        Box::pin(async move {
            let sealed = match (url, kept) {
                (Some(url), _) if url.starts_with("https://discord.com/api/webhooks/") => {
                    url.into_bytes()
                }
                (None, Some(kept)) => kept,
                _ => {
                    return Err(PrepareError::Invalid(vec![ConfigProblem {
                        pointer: "/url".to_owned(),
                        detail: "is not a Discord webhook URL".to_owned(),
                    }]));
                }
            };
            Ok(PreparedConfig {
                sealed,
                target: "1".to_owned().into(),
                public: json!({"webhook_id": "1"}),
                reveal: None,
            })
        })
    }

    fn public_config(
        &self,
        _tenant: TenantId,
        _destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        Ok(json!({"webhook_id": "1"}))
    }

    fn verify<'a>(
        &'a self,
        _tenant: TenantId,
        _destination: &'a StoredDestination,
    ) -> BoxFuture<'a, VerifyOutcome> {
        Box::pin(async {
            VerifyOutcome::Failed {
                detail: "Discord does not know this webhook (HTTP 404).".to_owned(),
            }
        })
    }
}

/// A webhook kind that makes a new secret on create and on every rotation.
#[derive(Default)]
struct FakeWebhook {
    made: AtomicU32,
}

impl FakeWebhook {
    fn secret(number: u32) -> String {
        format!("test-signing-secret-number-{number}")
    }
}

impl DestinationKindOps for FakeWebhook {
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        _id: DestinationId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        let rotate = config.get("rotate_secret") == Some(&Value::Bool(true));
        let reveal = (current.is_none() || rotate)
            .then(|| SecretString::from(Self::secret(self.made.fetch_add(1, Ordering::SeqCst))));
        Box::pin(async move {
            let mut public = match current {
                Some(saved) => self
                    .public_config(tenant, saved)
                    .map_err(|_| PrepareError::Unavailable("unreadable fixture".to_owned()))?,
                None => json!({"url": "https://hooks.example/...", "secret": "whsec_********"}),
            };
            if let Some(body) = config.get("body") {
                public["body"] = body.clone();
            }
            Ok(PreparedConfig {
                sealed: serde_json::to_vec(&public)
                    .map_err(|error| PrepareError::Unavailable(error.to_string()))?,
                target: "https://hooks.example/in".to_owned().into(),
                public,
                reveal,
            })
        })
    }

    fn public_config(
        &self,
        _tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        serde_json::from_slice(&destination.config_enc).map_err(|_| ConfigUnreadable)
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
    store: SqliteStore,
    tenant: TenantId,
    session: String,
    csrf: String,
    _engine: StopTrigger,
    _dir: TempDir,
}

struct Page {
    status: StatusCode,
    html: String,
    cache_control: Option<String>,
    redirect: Option<String>,
}

impl Page {
    fn ok(self) -> TestResult<Self> {
        if self.status == StatusCode::OK {
            Ok(self)
        } else {
            Err(format!("{}: {}", self.status, self.html).into())
        }
    }

    /// The text of the page's first `role="alert"` element, if any.
    fn alert(&self) -> Option<&str> {
        let start = self.html.find("role=\"alert\"")?;
        let rest = &self.html[start..];
        let end = rest.find("</p>").or_else(|| rest.find("</ul>"))?;
        Some(&rest[..end])
    }
}

/// What a harness is set up with.
#[derive(Default)]
struct Setup {
    /// `POLYZING_PUBLIC_URL`.
    public_url: Option<&'static str>,
    limits: Limits,
}

async fn harness() -> TestResult<Harness> {
    harness_with(Setup::default()).await
}

async fn harness_with(setup: Setup) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&clock)).await?;
    let now = clock.now();
    let tenant = store.ensure_default_tenant(now).await?;
    let hash = PasswordHash::hash(&PASSWORD.to_owned().into())?;
    store
        .create_owner(tenant, &hash, AuditActor::System, now)
        .await?;
    let entitlements = Arc::new(ConfigEntitlements::new(setup.limits));
    let (engine, handle) = Engine::new();
    let (stop, signal) = stop_signal();
    let deps = EngineDeps {
        store: store.clone(),
        clock: Arc::clone(&clock),
        entitlements: entitlements.clone(),
        stop: signal,
    };
    drop(tokio::spawn(engine.run(deps)));
    let kinds: Vec<(DestinationKind, Arc<dyn DestinationKindOps>)> = vec![
        (DestinationKind::DiscordWebhook, Arc::new(FakeDiscord)),
        (DestinationKind::Webhook, Arc::new(FakeWebhook::default())),
    ];
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::new(store.clone()),
        clock,
        entitlements,
        ingest: Arc::new(handle.clone()),
        engine: Arc::new(handle),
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
        settings: Arc::new(WebSettings {
            public_url: setup.public_url.map(Url::parse).transpose()?,
            setup_token_path: base.settings.setup_token_path.clone(),
        }),
        metrics: base.metrics,
    };
    let mut harness = Harness {
        app: server::app(ctx),
        store,
        tenant,
        session: String::new(),
        csrf: String::new(),
        _engine: stop,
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
    let page = harness.get("/connector").await?.ok()?;
    harness.csrf = between(&page.html, "hx-headers='{\"X-CSRF-Token\": \"", "\"")
        .ok_or("no CSRF token")?
        .to_owned();
    Ok(harness)
}

/// The text between the first `start` and the next `end` after it.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let len = text[from..].find(end)?;
    Some(&text[from..from + len])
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
        let cache_control = header(CACHE_CONTROL.as_str());
        let redirect = header("hx-redirect");
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
        Ok(Page {
            status,
            html: String::from_utf8_lossy(&bytes).into_owned(),
            cache_control,
            redirect,
        })
    }

    async fn get(&self, path: &str) -> TestResult<Page> {
        let request = Request::get(path)
            .header(HOST, "localhost:18080")
            .header(COOKIE, format!("__Host-pz_session={}", self.session))
            .body(Body::empty())?;
        self.send(request).await
    }

    /// A form post as htmx sends it, with the CSRF header unless `csrf` is `None`.
    async fn post_as(
        &self,
        path: &str,
        fields: &[(&str, &str)],
        csrf: Option<&str>,
    ) -> TestResult<Page> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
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

    /// A post with the session and CSRF header, and any body.
    async fn post_raw(&self, path: &str, content_type: &str, body: String) -> TestResult<Page> {
        let request = Request::post(path)
            .header(HOST, "localhost:18080")
            .header(ORIGIN, SITE)
            .header(COOKIE, format!("__Host-pz_session={}", self.session))
            .header("x-csrf-token", self.csrf.as_str())
            .header(CONTENT_TYPE, content_type)
            .body(Body::from(body))?;
        self.send(request).await
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> TestResult<Page> {
        self.post_as(path, fields, Some(&self.csrf)).await
    }

    async fn destinations(&self) -> TestResult<Vec<StoredDestination>> {
        Ok(self.store.destinations(self.tenant).await?)
    }

    async fn only_destination(&self) -> TestResult<StoredDestination> {
        let mut all = self.destinations().await?;
        assert_eq!(all.len(), 1);
        all.pop().ok_or_else(|| "no destination".into())
    }

    async fn discord(&self, name: &str) -> TestResult<DestinationId> {
        let url = format!("https://discord.com/api/webhooks/1/{TOKEN}");
        self.post(
            "/destinations/new",
            &[
                ("kind", "discord_webhook"),
                ("name", name),
                ("url", &url),
                ("class", "human"),
            ],
        )
        .await?
        .ok()?;
        let made = self.destinations().await?;
        made.iter()
            .find(|destination| destination.name.as_str() == name)
            .map(|destination| destination.id)
            .ok_or_else(|| "not created".into())
    }

    async fn source(&self, name: &str) -> TestResult<SourceId> {
        let new = NewSource {
            name: SourceName::new(name)?,
        };
        let now = SystemClock.now();
        Ok(self
            .store
            .create_source(
                self.tenant,
                &new,
                &Limits::default(),
                AuditActor::System,
                now,
            )
            .await?)
    }
}

/// The API key a page shows: `pzk_` and the characters of a key after it.
fn key_in(html: &str) -> Option<&str> {
    let start = html.find("pzk_")?;
    let rest = &html[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

// --- Destinations -------------------------------------------------------------------------------

#[tokio::test]
async fn a_discord_webhook_url_is_never_echoed_back() -> TestResult {
    let h = harness().await?;
    let page = h
        .post(
            "/destinations/new",
            &[
                ("kind", "discord_webhook"),
                ("name", "Trading desk"),
                (
                    "url",
                    &format!("https://discord.com/api/webhooks/1/{TOKEN}"),
                ),
                ("class", "human"),
                ("roles", ROLE),
                ("users", ""),
            ],
        )
        .await?
        .ok()?;
    assert!(page.html.contains("Created Trading desk."), "{}", page.html);
    assert!(page.html.contains("webhook_id"), "{}", page.html);
    let made = h.only_destination().await?;
    assert_eq!(made.kind, DestinationKind::DiscordWebhook);
    let roles: Vec<String> = made
        .mentions
        .roles()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(roles, [ROLE]);
    for path in [
        format!("/destinations/{}", made.id),
        "/destinations".to_owned(),
    ] {
        let shown = h.get(&path).await?.ok()?;
        assert!(!shown.html.contains(TOKEN), "{path}");
        assert!(!shown.html.contains("api/webhooks"), "{path}");
    }

    // A refused form keeps what was typed, never the URL.
    let refused = h
        .post(
            "/destinations/new",
            &[
                ("kind", "discord_webhook"),
                ("name", "Second"),
                ("url", &format!("http://discord.com/api/webhooks/1/{TOKEN}")),
                ("class", "human"),
            ],
        )
        .await?
        .ok()?;
    assert!(refused.alert().is_some(), "{}", refused.html);
    assert!(refused.html.contains("/config/url"), "{}", refused.html);
    assert!(
        refused.html.contains("value=\"Second\""),
        "{}",
        refused.html
    );
    assert!(!refused.html.contains(TOKEN));
    assert_eq!(h.destinations().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_webhook_signing_secret_is_shown_once_and_never_cached() -> TestResult {
    let h = harness().await?;
    let created = h
        .post(
            "/destinations/new",
            &[
                ("kind", "webhook"),
                ("name", "Ledger"),
                ("url", "https://hooks.example/in"),
                ("class", "machine"),
                ("include_event", "on"),
            ],
        )
        .await?
        .ok()?;
    let first = FakeWebhook::secret(0);
    assert_eq!(created.html.matches(&first).count(), 1, "{}", created.html);
    assert!(created.html.contains("shown only this once"));
    assert_eq!(created.cache_control.as_deref(), Some("no-store"));
    let made = h.only_destination().await?;
    assert_eq!(
        made.default_format.and_then(|format| format.include_event),
        Some(true)
    );
    let detail = format!("/destinations/{}", made.id);
    for path in [detail.as_str(), "/destinations"] {
        let shown = h.get(path).await?.ok()?;
        assert!(!shown.html.contains(&first), "{path}");
        assert!(!shown.html.contains("test-signing-secret"), "{path}");
    }

    let rotated = h
        .post(&format!("{detail}/rotate-secret"), &[])
        .await?
        .ok()?;
    let second = FakeWebhook::secret(1);
    assert_eq!(rotated.html.matches(&second).count(), 1, "{}", rotated.html);
    assert!(!rotated.html.contains(&first));
    assert_eq!(rotated.cache_control.as_deref(), Some("no-store"));
    assert!(!h.get(&detail).await?.ok()?.html.contains(&second));
    Ok(())
}

#[tokio::test]
async fn webhook_api_enforces_the_preset_class_on_create_and_patch() -> TestResult {
    let h = harness().await?;
    let request = async |method, path: &str, body: Value| {
        h.send(
            Request::builder()
                .method(method)
                .uri(path)
                .header(HOST, "localhost:18080")
                .header(ORIGIN, SITE)
                .header(COOKIE, format!("__Host-pz_session={}", h.session))
                .header("x-csrf-token", &h.csrf)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))?,
        )
        .await
    };
    let create = async |name, preset, class: Option<&str>| -> TestResult<String> {
        let mut body = json!({"kind": "webhook", "name": name, "config": {
            "url": "https://hooks.example/in", "body": preset
        }});
        if let Some(class) = class {
            body["class"] = json!(class);
        }
        let reply = request(Method::POST, "/v1/destinations", body).await?;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.html);
        let saved: Value = serde_json::from_str(&reply.html)?;
        assert_eq!(
            saved["class"],
            class.unwrap_or(if preset == "canonical" {
                "machine"
            } else {
                "human"
            })
        );
        Ok(format!(
            "/v1/destinations/{}",
            saved["id"].as_str().ok_or("missing id")?
        ))
    };
    let human = create("Text", "text", None).await?;
    let overridden = create("Machine text", "text", Some("machine")).await?;
    let canonical = create("JSON", "canonical", None).await?;
    let accepted = request(Method::PATCH, &overridden, json!({"class": "human"})).await?;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.html);
    let saved: Value = serde_json::from_str(&accepted.html)?;
    assert_eq!(saved["class"], "human");
    for (path, patch) in [
        (canonical, json!({"class": "human"})),
        (human, json!({"config": {"body": "canonical"}})),
    ] {
        let refused = request(Method::PATCH, &path, patch).await?;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            refused.html
        );
        let problem: Value = serde_json::from_str(&refused.html)?;
        assert_eq!(problem["errors"][0]["pointer"], "/class");
    }
    Ok(())
}

#[tokio::test]
async fn a_webhook_with_unreadable_config_can_still_be_renamed() -> TestResult {
    let h = harness().await?;
    let id = DestinationId::new(SystemClock.now());
    let new = NewDestination {
        id,
        kind: DestinationKind::Webhook,
        class: DestinationClass::Human,
        name: "Unreadable".parse()?,
        auto_route: false,
        mentions: AllowedMentions::default(),
        config: SealedConfig {
            sealed: b"unreadable".to_vec(),
            target: "https://hooks.example/in".to_owned(),
        },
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
            SystemClock.now(),
        )
        .await?;
    let path = format!("/destinations/{id}");
    let form = h.get(&path).await?.ok()?;
    let select =
        between(&form.html, "name=\"webhook_body\"", "</select>").ok_or("no body selector")?;
    let selected = select
        .lines()
        .find(|line| line.contains(" selected"))
        .ok_or("no selected option")?;
    let preset = between(selected, "value=\"", "\"").ok_or("no selected value")?;
    let reply = h
        .post(
            &path,
            &[
                ("name", "Renamed"),
                ("class", "human"),
                ("webhook_body", preset),
            ],
        )
        .await?
        .ok()?;
    let saved = h.only_destination().await?;
    assert_eq!(saved.name.as_str(), "Renamed", "{}", reply.html);
    assert_eq!(saved.config_enc, new.config.sealed);
    Ok(())
}

#[tokio::test]
async fn a_plain_form_post_without_the_csrf_header_is_refused() -> TestResult {
    let h = harness().await?;
    let fields = [("name", "x")];
    for path in [
        "/destinations/new",
        "/destinations",
        "/mutes",
        "/mutes/schedules",
        "/connector/sources",
        "/connector/keys",
    ] {
        let page = h.post_as(path, &fields, None).await?;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert!(h.destinations().await?.is_empty());
    assert!(h.store.sources(h.tenant).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn settings_are_saved_and_emptied_fields_reset_them() -> TestResult {
    let h = harness().await?;
    let id = h.discord("Desk").await?;
    let schedule = h
        .post(
            "/mutes/schedules",
            &[
                ("name", "Nights"),
                ("tz", "Europe/Lisbon"),
                ("behaviour", "digest"),
                ("bypass_at", "critical"),
                ("mon", "22:00-07:00"),
            ],
        )
        .await?
        .ok()?;
    assert!(schedule.alert().is_none(), "{}", schedule.html);
    let schedule_id = h.store.schedules(h.tenant).await?[0].id.to_string();
    let path = format!("/destinations/{id}");
    let saved = h
        .post(
            &path,
            &[
                ("name", "Desk 2"),
                ("url", ""),
                ("class", "human"),
                ("auto_route", "on"),
                ("roles", "1, 2"),
                ("users", "3"),
                ("digest_every", "30m"),
                ("digest_max_items", "10"),
                ("style", "compact"),
                ("quiet_schedule", &schedule_id),
            ],
        )
        .await?
        .ok()?;
    assert!(saved.html.contains("Saved."), "{}", saved.html);
    let stored = h.only_destination().await?;
    assert_eq!(stored.name.as_str(), "Desk 2");
    assert!(stored.auto_route);
    assert_eq!(stored.mentions.roles().len(), 2);
    assert_eq!(stored.mentions.users().len(), 1);
    assert_eq!(
        stored.digest_every.map(|every| every.as_secs()),
        Some(1_800)
    );
    assert_eq!(stored.digest_max_items.map(|items| items.get()), Some(10));
    let style = stored
        .default_format
        .as_ref()
        .and_then(|format| format.style);
    assert_eq!(style, Some(FormatStyle::Compact));
    assert_eq!(
        stored.quiet_schedule.map(|id| id.to_string()),
        Some(schedule_id)
    );
    assert_eq!(
        stored.config_enc,
        format!("https://discord.com/api/webhooks/1/{TOKEN}").into_bytes(),
        "an empty URL keeps the webhook"
    );
    let form = h.get(&path).await?.ok()?;
    assert!(form.html.contains("value=\"30m\""), "{}", form.html);

    let reset = h
        .post(
            &path,
            &[
                ("name", "Desk 2"),
                ("class", "human"),
                ("roles", ""),
                ("users", ""),
            ],
        )
        .await?
        .ok()?;
    assert!(reset.html.contains("Saved."), "{}", reset.html);
    let stored = h.only_destination().await?;
    assert!(!stored.auto_route);
    assert!(stored.mentions.roles().is_empty());
    assert_eq!(stored.digest_every, None);
    assert_eq!(stored.digest_max_items, None);
    assert_eq!(stored.default_format, None);
    assert_eq!(stored.quiet_schedule, None);

    for (field, value, pointer) in [
        ("digest_every", "1m", "/digest_every"),
        ("digest_max_items", "many", "/digest_max_items"),
        ("roles", "12ab", "/mentions"),
        ("class", "machine", "/class"),
    ] {
        let mut fields = vec![("name", "Desk 2"), ("class", "human")];
        fields.retain(|(name, _)| *name != field);
        fields.push((field, value));
        let refused = h.post(&path, &fields).await?.ok()?;
        assert!(refused.alert().is_some(), "{field}: {}", refused.html);
        assert!(refused.html.contains(pointer), "{field}: {}", refused.html);
        assert!(
            refused.html.contains(&format!("value=\"{value}\"")) || field == "class",
            "{field} kept as typed"
        );
    }
    assert_eq!(
        h.only_destination().await?.digest_every,
        None,
        "nothing refused was saved"
    );
    Ok(())
}

#[tokio::test]
async fn the_ops_destination_status_verify_and_delete() -> TestResult {
    let h = harness().await?;
    let id = h.discord("Ops").await?;
    let set = h
        .post("/destinations", &[("ops_destination", &id.to_string())])
        .await?
        .ok()?;
    assert!(set.alert().is_none(), "{}", set.html);
    assert!(set.html.contains("(ops)"), "{}", set.html);
    assert_eq!(
        h.store.tenant_settings(h.tenant).await?.ops_destination,
        Some(id)
    );
    h.post("/destinations", &[("ops_destination", "")])
        .await?
        .ok()?;
    assert_eq!(
        h.store.tenant_settings(h.tenant).await?.ops_destination,
        None
    );

    let path = format!("/destinations/{id}");
    let verified = h.post(&format!("{path}/verify"), &[]).await?.ok()?;
    let alert = verified.alert().ok_or("no alert")?;
    assert!(alert.contains("HTTP 404"), "{alert}");

    let off = h
        .post(&format!("{path}/status"), &[("status", "disabled")])
        .await?
        .ok()?;
    assert!(off.html.contains("Turn on"), "{}", off.html);
    assert_eq!(
        h.only_destination().await?.status,
        DestinationStatus::Disabled
    );
    let bad = h
        .post(&format!("{path}/status"), &[("status", "suspended")])
        .await?;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let deleted = h.post(&format!("{path}/delete"), &[]).await?.ok()?;
    assert_eq!(deleted.redirect.as_deref(), Some("/destinations"));
    assert!(h.destinations().await?.is_empty());
    assert_eq!(h.get(&path).await?.status, StatusCode::NOT_FOUND);
    assert_eq!(
        h.get("/destinations/nope").await?.status,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

// --- Mutes and quiet hours ----------------------------------------------------------------------

#[tokio::test]
async fn mutes_last_fifteen_minutes_to_forever_on_human_or_one_destination() -> TestResult {
    let h = harness().await?;
    let source = h.source("Deploys").await?;
    let destination = h.discord("Desk").await?;
    let subject = format!("source:{source}");
    let page = h
        .post(
            "/mutes",
            &[
                ("subject", &subject),
                ("value", ""),
                ("target", "human"),
                ("spare_at", "error"),
                ("duration", "15m"),
            ],
        )
        .await?
        .ok()?;
    assert!(page.alert().is_none(), "{}", page.html);
    assert!(page.html.contains("source Deploys"), "{}", page.html);
    let target = format!("destination:{destination}");
    h.post(
        "/mutes",
        &[
            ("subject", "wallet"),
            ("value", "0x1111111111111111111111111111111111111111"),
            ("target", &target),
            ("spare_at", "critical"),
            ("duration", "forever"),
        ],
    )
    .await?
    .ok()?;
    let now = SystemClock.now();
    let mutes = h.store.mutes(h.tenant, now).await?;
    assert_eq!(mutes.len(), 2);
    let quarter = mutes
        .iter()
        .find(|mute| mute.body.subject == MuteSubject::Source(source))
        .ok_or("no source mute")?;
    assert_eq!(quarter.body.target, MuteTarget::Human);
    assert_eq!(quarter.body.spare_at, Severity::Error);
    let ends = quarter.body.expires_at.ok_or("no expiry")?;
    let length = ends.saturating_duration_since(quarter.created_at).as_secs();
    assert!((899..=901).contains(&length), "{length}");
    let forever = mutes
        .iter()
        .find(|mute| mute.body.target == MuteTarget::Destination(destination))
        .ok_or("no destination mute")?;
    assert_eq!(forever.body.expires_at, None);

    let refused = h
        .post(
            "/mutes",
            &[
                ("subject", "wallet"),
                ("value", "not-a-wallet"),
                ("target", "human"),
                ("spare_at", "critical"),
                ("duration", "1h"),
            ],
        )
        .await?
        .ok()?;
    assert!(refused.html.contains("/subject/wallet"), "{}", refused.html);
    assert!(
        refused.html.contains("value=\"not-a-wallet\""),
        "{}",
        refused.html
    );
    let typed = h
        .post(
            "/mutes",
            &[
                ("subject", "tag"),
                ("value", " "),
                ("target", "human"),
                ("spare_at", "critical"),
                ("duration", "1m"),
            ],
        )
        .await?
        .ok()?;
    assert!(
        typed.html.contains("/value") && typed.html.contains("/duration"),
        "{}",
        typed.html
    );
    assert_eq!(h.store.mutes(h.tenant, now).await?.len(), 2);

    let unmuted = h
        .post(&format!("/mutes/{}/delete", quarter.id), &[])
        .await?
        .ok()?;
    assert!(
        unmuted.html.contains("The mute was removed."),
        "{}",
        unmuted.html
    );
    assert_eq!(h.store.mutes(h.tenant, now).await?.len(), 1);
    assert_eq!(
        h.post("/mutes/nope/delete", &[]).await?.status,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn schedules_are_created_edited_set_as_default_and_deleted() -> TestResult {
    let h = harness().await?;
    let fields = |name: &'static str, mon: &'static str| {
        vec![
            ("name", name),
            ("tz", "America/New_York"),
            ("behaviour", "silent"),
            ("bypass_at", "error"),
            ("mon", mon),
            ("sat", "00:00-00:00"),
        ]
    };
    h.post(
        "/mutes/schedules",
        &fields("Nights", "22:00-07:00, 12:00-13:00"),
    )
    .await?
    .ok()?;
    let stored = h.store.schedules(h.tenant).await?;
    assert_eq!(stored.len(), 1);
    let id = stored[0].id;
    assert_eq!(stored[0].schedule.days().len(), 2);
    assert_eq!(stored[0].schedule.days()[0].ranges.len(), 2);
    let page = h.get("/mutes").await?.ok()?;
    assert!(
        page.html.contains("value=\"22:00-07:00, 12:00-13:00\""),
        "{}",
        page.html
    );

    let path = format!("/mutes/schedules/{id}");
    h.post(&path, &fields("Late nights", "23:00-06:00"))
        .await?
        .ok()?;
    let edited = &h.store.schedules(h.tenant).await?[0];
    assert_eq!(edited.name.to_string(), "Late nights");
    assert_eq!(edited.schedule.days()[0].ranges.len(), 1);

    let mut bad_zone = fields("Late nights", "23:00-06:00");
    bad_zone[1] = ("tz", "Mars/Olympus");
    let refused = h.post(&path, &bad_zone).await?.ok()?;
    assert!(refused.html.contains("/tz"), "{}", refused.html);
    assert!(
        refused.html.contains("value=\"Mars/Olympus\""),
        "{}",
        refused.html
    );
    let bad_range = h.post(&path, &fields("Late nights", "late")).await?.ok()?;
    assert!(bad_range.html.contains("/days/mon"), "{}", bad_range.html);
    assert_eq!(
        h.store.schedules(h.tenant).await?[0].schedule.tz(),
        "America/New_York"
    );

    h.post(
        "/mutes/default-schedule",
        &[("default_schedule", &id.to_string())],
    )
    .await?
    .ok()?;
    assert_eq!(
        h.store
            .tenant_settings(h.tenant)
            .await?
            .default_quiet_schedule,
        Some(id)
    );
    let in_use = h.post(&format!("{path}/delete"), &[]).await?.ok()?;
    assert!(
        in_use.alert().is_some_and(|alert| alert.contains("in use")),
        "{}",
        in_use.html
    );
    h.post("/mutes/default-schedule", &[("default_schedule", "")])
        .await?
        .ok()?;
    let deleted = h.post(&format!("{path}/delete"), &[]).await?.ok()?;
    assert!(
        deleted.html.contains("The schedule was deleted."),
        "{}",
        deleted.html
    );
    assert!(h.store.schedules(h.tenant).await?.is_empty());
    Ok(())
}

// --- Connector ----------------------------------------------------------------------------------

#[tokio::test]
async fn a_new_source_gets_its_key_once_with_snippets_and_its_rule() -> TestResult {
    let h = harness_with(Setup {
        public_url: Some(SITE),
        ..Setup::default()
    })
    .await?;
    let page = h
        .post(
            "/connector/sources",
            &[("name", "Deploys"), ("default_rule", "on")],
        )
        .await?
        .ok()?;
    assert!(page.alert().is_none(), "{}", page.html);
    assert_eq!(page.cache_control.as_deref(), Some("no-store"));
    let key = key_in(&page.html).ok_or("no key shown")?.to_owned();
    // The key itself, once: the snippets read it from POLYZING_KEY.
    assert_eq!(page.html.matches(&key).count(), 1, "{}", page.html);
    assert_eq!(
        page.html
            .matches("http://localhost:18080/v1/events")
            .count(),
        3
    );
    let sources = h.store.sources(h.tenant).await?;
    assert_eq!(sources.len(), 1);
    let source = sources[0].id;
    let keys = h.store.api_keys(h.tenant).await?;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].grant.source(), Some(source));
    let rules: Vec<_> = h
        .store
        .rules(h.tenant)
        .await?
        .into_iter()
        .filter(|rule| !rule.built_in)
        .collect();
    assert_eq!(rules.len(), 1);
    let body = serde_json::to_value(&rules[0].current.body)?;
    assert_eq!(body["name"], "Every event from Deploys");
    assert_eq!(
        body["trigger"]["sources"]["ids"],
        json!([source.to_string()])
    );
    assert_eq!(body["severity"], "from_event");

    let later = h.get("/connector").await?.ok()?;
    assert!(!later.html.contains(&key), "a key is shown once");
    assert!(
        later.html.contains(&keys[0].id.to_string()),
        "its id is listed"
    );

    // Unticked, there is no rule; the key is still made.
    let plain = h
        .post("/connector/sources", &[("name", "Quiet app")])
        .await?
        .ok()?;
    assert!(key_in(&plain.html).is_some());
    let user_rules = h
        .store
        .rules(h.tenant)
        .await?
        .into_iter()
        .filter(|rule| !rule.built_in)
        .count();
    assert_eq!(user_rules, 1);

    let taken = h
        .post("/connector/sources", &[("name", "Deploys")])
        .await?
        .ok()?;
    assert!(
        taken
            .alert()
            .is_some_and(|alert| alert.contains("Another source has this name")),
        "{}",
        taken.html
    );
    assert!(key_in(&taken.html).is_none());
    Ok(())
}

#[tokio::test]
async fn a_test_event_links_to_the_alert_it_raised() -> TestResult {
    let h = harness().await?;
    h.post(
        "/connector/sources",
        &[("name", "Deploys"), ("default_rule", "on")],
    )
    .await?
    .ok()?;
    let source = h.store.sources(h.tenant).await?[0].id;
    let page = h
        .post(&format!("/connector/sources/{source}/test-event"), &[])
        .await?
        .ok()?;
    let alert = between(&page.html, "href=\"/alerts/", "\"").ok_or_else(|| page.html.clone())?;
    let alerts = h
        .store
        .recent_alerts(h.tenant, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].id.to_string(), alert);

    // Without a rule for it, the page says so.
    let quiet = h.source("Quiet app").await?;
    let page = h
        .post(&format!("/connector/sources/{quiet}/test-event"), &[])
        .await?
        .ok()?;
    assert!(page.html.contains("No rule fired for it"), "{}", page.html);
    assert!(!page.html.contains("href=\"/alerts/"));
    assert_eq!(
        h.post("/connector/sources/nope/test-event", &[])
            .await?
            .status,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn keys_are_made_with_their_scopes_and_revoked() -> TestResult {
    let h = harness_with(Setup {
        public_url: Some(SITE),
        ..Setup::default()
    })
    .await?;
    let made = h
        .post("/connector/keys", &[("alerts_read", "on"), ("source", "")])
        .await?
        .ok()?;
    let key = key_in(&made.html).ok_or("no key")?.to_owned();
    assert!(
        made.html
            .contains("http://localhost:18080/v1/alerts?limit=10"),
        "{}",
        made.html
    );
    let keys = h.store.api_keys(h.tenant).await?;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].grant.source(), None);

    let source = h.source("Deploys").await?.to_string();
    let refused = h
        .post("/connector/keys", &[("events_write", "on"), ("source", "")])
        .await?
        .ok()?;
    assert!(refused.html.contains("/source"), "{}", refused.html);
    assert!(key_in(&refused.html).is_none());
    let none = h
        .post("/connector/keys", &[("source", source.as_str())])
        .await?
        .ok()?;
    assert!(none.alert().is_some(), "{}", none.html);
    assert_eq!(h.store.api_keys(h.tenant).await?.len(), 1);

    let revoked = h
        .post(&format!("/connector/keys/{}/revoke", keys[0].id), &[])
        .await?
        .ok()?;
    assert!(
        revoked.html.contains("The key was revoked."),
        "{}",
        revoked.html
    );
    assert!(revoked.html.contains("revoked 20"), "{}", revoked.html);
    assert!(!revoked.html.contains(&key));
    assert!(h.store.api_keys(h.tenant).await?[0].revoked_at.is_some());
    Ok(())
}

// --- Review round 1 -----------------------------------------------------------------------------

#[tokio::test]
async fn snippets_only_for_a_verified_public_url_and_never_with_the_key() -> TestResult {
    let cases = [
        (None, None),
        (Some("http://alerts.lan:18080"), None),
        (
            Some("http://127.0.0.1:18080/"),
            Some("http://127.0.0.1:18080"),
        ),
        (
            Some("https://alerts.example/pz/"),
            Some("https://alerts.example/pz"),
        ),
    ];
    for (public_url, base) in cases {
        let h = harness_with(Setup {
            public_url,
            ..Setup::default()
        })
        .await?;
        let page = h
            .post("/connector/keys", &[("alerts_read", "on")])
            .await?
            .ok()?;
        let key = key_in(&page.html).ok_or("no key shown")?;
        assert_eq!(
            page.html.matches(key).count(),
            1,
            "{public_url:?}: the key once"
        );
        assert!(page.alert().is_none(), "{public_url:?}: {}", page.html);
        match base {
            Some(base) => {
                let alerts = format!("{base}/v1/alerts?limit=10");
                assert_eq!(page.html.matches(&alerts).count(), 3, "{public_url:?}");
                assert!(page.html.contains("read -rs POLYZING_KEY"), "{}", page.html);
            }
            None => {
                assert!(
                    !page.html.contains("/v1/alerts"),
                    "{public_url:?}: {}",
                    page.html
                );
                assert!(!page.html.contains("<h3>curl</h3>"), "{public_url:?}");
                assert!(
                    page.html
                        .contains("Set POLYZING_PUBLIC_URL (https) to get ready-to-run examples"),
                    "{public_url:?}: {}",
                    page.html
                );
            }
        }
    }

    // A configured URL that cannot go into a snippet is an error, not a fallback.
    let broken = harness_with(Setup {
        public_url: Some("https://alerts.example/it's"),
        ..Setup::default()
    })
    .await?;
    let page = broken
        .post("/connector/keys", &[("alerts_read", "on")])
        .await?
        .ok()?;
    assert!(key_in(&page.html).is_some(), "{}", page.html);
    let alert = page.alert().ok_or("no error notice")?;
    assert!(alert.contains("POLYZING_PUBLIC_URL"), "{alert}");
    assert!(!page.html.contains("/v1/alerts"), "{}", page.html);
    Ok(())
}

#[tokio::test]
async fn a_rename_keeps_the_format_members_the_form_does_not_edit() -> TestResult {
    let h = harness().await?;
    let body = json!({
        "kind": "discord_webhook",
        "name": "Desk",
        "config": {"url": format!("https://discord.com/api/webhooks/1/{TOKEN}")},
        "default_format": {"style": "detailed", "fields": ["event.title"]},
    });
    let made = h
        .post_raw("/v1/destinations", "application/json", body.to_string())
        .await?;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.html);
    let id = h.only_destination().await?.id;
    let path = format!("/destinations/{id}");
    let form = h.get(&path).await?.ok()?;
    assert!(
        form.html.contains("<option value=\"detailed\" selected>"),
        "{}",
        form.html
    );
    let fields_of = |destination: &StoredDestination| {
        destination
            .default_format
            .as_ref()
            .and_then(|format| format.fields.as_ref())
            .map(|fields| serde_json::to_value(fields).unwrap_or_default())
    };
    for style in ["detailed", "compact", ""] {
        h.post(
            &path,
            &[("name", "Desk 2"), ("class", "human"), ("style", style)],
        )
        .await?
        .ok()?;
        let stored = h.only_destination().await?;
        assert_eq!(stored.name.as_str(), "Desk 2");
        assert_eq!(
            fields_of(&stored),
            Some(json!(["event.title"])),
            "style {style:?}"
        );
    }
    let stored = h.only_destination().await?;
    assert_eq!(stored.default_format.and_then(|format| format.style), None);
    Ok(())
}

#[tokio::test]
async fn action_posts_refuse_a_body_they_do_not_expect() -> TestResult {
    let h = harness().await?;
    let destination = h.discord("Desk").await?;
    let delete = format!("/destinations/{destination}/delete");
    for (content_type, body) in [
        ("application/x-www-form-urlencoded", "x=1".to_owned()),
        ("application/json", "{}".to_owned()),
    ] {
        let refused = h.post_raw(&delete, content_type, body).await?;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{content_type}");
    }
    assert_eq!(h.destinations().await?.len(), 1);

    let source = h.source("Deploys").await?;
    h.post(
        "/mutes",
        &[
            ("subject", &format!("source:{source}")),
            ("target", "human"),
            ("spare_at", "critical"),
            ("duration", "1h"),
        ],
    )
    .await?
    .ok()?;
    let now = SystemClock.now();
    let mute = h.store.mutes(h.tenant, now).await?[0].id;
    let refused = h
        .post_raw(
            &format!("/mutes/{mute}/delete"),
            "application/x-www-form-urlencoded",
            "a=1&a=1".to_owned(),
        )
        .await?;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.store.mutes(h.tenant, now).await?.len(), 1);

    h.post("/connector/keys", &[("alerts_read", "on")])
        .await?
        .ok()?;
    let key = h.store.api_keys(h.tenant).await?[0].id;
    let oversized = format!("x={}", "a".repeat(70 * 1024));
    let refused = h
        .post_raw(
            &format!("/connector/keys/{key}/revoke"),
            "application/x-www-form-urlencoded",
            oversized,
        )
        .await?;
    assert!(refused.status.is_client_error(), "{}", refused.status);
    assert!(h.store.api_keys(h.tenant).await?[0].revoked_at.is_none());
    Ok(())
}

#[tokio::test]
async fn settings_pages_keep_no_htmx_history() -> TestResult {
    let h = harness().await?;
    let id = h.discord("Desk").await?;
    let detail = format!("/destinations/{id}");
    for path in [
        "/destinations",
        "/destinations/new",
        detail.as_str(),
        "/mutes",
        "/connector",
        "/rules/new",
    ] {
        let page = h.get(path).await?.ok()?;
        assert!(page.html.contains("hx-history=\"false\""), "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn a_new_key_is_shown_even_when_a_later_step_fails() -> TestResult {
    let h = harness_with(Setup {
        limits: Limits {
            rules: Cap::AtMost(0),
            ..Limits::default()
        },
        ..Setup::default()
    })
    .await?;
    let page = h
        .post(
            "/connector/sources",
            &[("name", "Deploys"), ("default_rule", "on")],
        )
        .await?
        .ok()?;
    assert!(key_in(&page.html).is_some(), "{}", page.html);
    let alert = page.alert().ok_or("no error notice")?;
    assert!(alert.contains("rule was not created"), "{alert}");
    assert_eq!(h.store.api_keys(h.tenant).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn another_tenants_rows_are_neither_shown_nor_touched() -> TestResult {
    let h = harness().await?;
    let now = SystemClock.now();
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, now)
        .await?;
    let source = h
        .store
        .create_source(
            other,
            &NewSource {
                name: SourceName::new("Their app")?,
            },
            &Limits::default(),
            AuditActor::System,
            now,
        )
        .await?;
    let key = ApiKey::generate()?;
    let pepper = support::app_ctx()?.api_key_pepper;
    let new_key = NewApiKey {
        id: key.id(),
        mac: key.mac(&ApiKeyPepper::from_bytes(&pepper)),
        grant: KeyGrant::new(ApiScopes::empty().with(ApiScope::EventsWrite), Some(source))?,
        expires_at: None,
    };
    h.store
        .create_api_key(other, &new_key, AuditActor::System, now)
        .await?;
    let destination = DestinationId::new(now);
    let new_destination = NewDestination {
        id: destination,
        kind: DestinationKind::DiscordWebhook,
        class: DestinationClass::Human,
        name: "Their desk".parse()?,
        auto_route: false,
        config: SealedConfig {
            sealed: b"https://discord.com/api/webhooks/2/theirs".to_vec(),
            target: "2".to_owned(),
        },
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    };
    h.store
        .create_destination(
            other,
            &new_destination,
            &Limits::default(),
            AuditActor::System,
            now,
        )
        .await?;
    let schedule: NewSchedule = NewSchedule {
        name: serde_json::from_value(json!("Their nights"))?,
        schedule: serde_json::from_value(json!({"tz": "UTC", "days": [], "behaviour": "skip"}))?,
    };
    let (schedule, _) = h.store.create_schedule(other, &schedule, now).await?;
    let mute = MuteBody {
        subject: MuteSubject::Source(source),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    let (mute, _) = h.store.create_mute(other, &mute, now).await?;

    for path in ["/destinations", "/mutes", "/connector"] {
        let page = h.get(path).await?.ok()?;
        for theirs in [
            "Their app",
            "Their desk",
            "Their nights",
            &source.to_string(),
            &key.id().to_string(),
            &destination.to_string(),
            &schedule.to_string(),
            &mute.to_string(),
        ] {
            assert!(!page.html.contains(theirs), "{path} shows {theirs}");
        }
    }
    assert_eq!(
        h.get(&format!("/destinations/{destination}")).await?.status,
        StatusCode::NOT_FOUND
    );
    for path in [
        format!("/destinations/{destination}/delete"),
        format!("/destinations/{destination}/verify"),
    ] {
        assert_eq!(
            h.post(&path, &[]).await?.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let save = h
        .post(
            &format!("/destinations/{destination}"),
            &[("name", "Mine now"), ("class", "human")],
        )
        .await?;
    assert_eq!(save.status, StatusCode::NOT_FOUND);
    for path in [
        format!("/mutes/{mute}/delete"),
        format!("/mutes/schedules/{schedule}/delete"),
        format!("/connector/keys/{}/revoke", key.id()),
        format!("/connector/sources/{source}/test-event"),
    ] {
        let page = h.post(&path, &[]).await?;
        assert!(
            page.alert().is_some() || page.status == StatusCode::NOT_FOUND,
            "{path}: {}",
            page.html
        );
    }
    let set_ops = h
        .post(
            "/destinations",
            &[("ops_destination", &destination.to_string())],
        )
        .await?
        .ok()?;
    assert!(set_ops.alert().is_some(), "{}", set_ops.html);
    assert_eq!(
        h.store.tenant_settings(h.tenant).await?.ops_destination,
        None
    );
    assert_eq!(h.store.mutes(other, now).await?.len(), 1);
    assert_eq!(h.store.schedules(other).await?.len(), 1);
    assert!(h.store.api_keys(other).await?[0].revoked_at.is_none());
    let theirs = h.store.destinations(other).await?;
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].name.as_str(), "Their desk");
    let events = h
        .store
        .recent_alerts(other, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert!(events.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_mute_form_spares_what_the_default_quiet_hours_spare() -> TestResult {
    let h = harness().await?;
    let spare_select =
        |html: &str| between(html, "id=\"mute-spare\"", "</select>").map(str::to_owned);
    let before = h.get("/mutes").await?.ok()?;
    let select = spare_select(&before.html).ok_or("no spare_at select")?;
    assert!(select.contains("value=\"critical\" selected"), "{select}");
    h.post(
        "/mutes/schedules",
        &[
            ("name", "Nights"),
            ("tz", "UTC"),
            ("behaviour", "digest"),
            ("bypass_at", "error"),
            ("mon", "22:00-07:00"),
        ],
    )
    .await?
    .ok()?;
    let schedule = h.store.schedules(h.tenant).await?[0].id.to_string();
    h.post(
        "/mutes/default-schedule",
        &[("default_schedule", &schedule)],
    )
    .await?
    .ok()?;
    let after = h.get("/mutes").await?.ok()?;
    let select = spare_select(&after.html).ok_or("no spare_at select")?;
    assert!(select.contains("value=\"error\" selected"), "{select}");
    assert!(!select.contains("value=\"critical\" selected"), "{select}");
    assert!(after.html.contains("default: error"), "{}", after.html);
    Ok(())
}
