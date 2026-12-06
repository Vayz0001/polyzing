//! U17b: the Discord setup API and bot page, with a fake `DiscordSetup`.
//!
//! The real router and layers over the real SQLite store, with an owner's browser session as the
//! credential. The fake answers per tenant as the real helpers do: the tenant's own guilds only,
//! and `NotInstalled` for any other guild.

use std::error::Error;
use std::future::ready;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::crypto::{ApiKey, MasterKey, PasswordHash};
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{DestinationId, TenantId};
use polyzing_core::seams::{
    BotStatus, ButtonAllow, DiscordChannel, DiscordChannelId, DiscordGuild, DiscordGuildId,
    DiscordRole, DiscordRoleId, DiscordSetup, DiscordSetupError,
};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, KeyGrant, NewApiKey, UserStore,
};
use polyzing_store::rules::{AllowedMentions, DestinationStore, NewDestination, SealedConfig};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::AppCtx;
use polyzing_web::server;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use url::Url;

use crate::support;

const PASSWORD: &str = "correct horse battery staple";
const SITE: &str = "http://localhost:18080";
const INVITE: &str =
    "https://discord.com/oauth2/authorize?client_id=123456789012345678&scope=bot&permissions=19456";
const GUILD: u64 = 1_100_000_000_000_000_001;
const OTHER_GUILD: u64 = 1_100_000_000_000_000_002;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// What the fake answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    NotConfigured,
    Ready,
    DiscordDown,
}

/// Setup helpers for one tenant that owns `GUILD`.
struct FakeSetup {
    mode: Mode,
    owner: TenantId,
}

impl FakeSetup {
    fn answer<T>(
        &self,
        tenant: TenantId,
        guild: Option<DiscordGuildId>,
        ok: T,
    ) -> Result<T, DiscordSetupError> {
        match self.mode {
            Mode::NotConfigured => Err(DiscordSetupError::NotConfigured),
            Mode::DiscordDown => Err(DiscordSetupError::Unavailable),
            Mode::Ready if tenant != self.owner => Err(DiscordSetupError::NotInstalled),
            Mode::Ready if guild.is_some_and(|guild| guild.get() != GUILD) => {
                Err(DiscordSetupError::NotInstalled)
            }
            Mode::Ready => Ok(ok),
        }
    }
}

#[cfg(test)]
impl DiscordSetup for FakeSetup {
    fn status(&self) -> BotStatus {
        match self.mode {
            Mode::NotConfigured => BotStatus::NotConfigured,
            Mode::Ready | Mode::DiscordDown => BotStatus::Ready {
                invite_url: Url::parse(INVITE).unwrap(),
            },
        }
    }

    fn guilds(
        &self,
        tenant: TenantId,
    ) -> BoxFuture<'_, Result<Vec<DiscordGuild>, DiscordSetupError>> {
        let guilds = vec![DiscordGuild {
            id: DiscordGuildId::new(GUILD),
            name: "Alpha <b>traders</b>".to_owned(),
        }];
        Box::pin(ready(self.answer(tenant, None, guilds)))
    }

    fn channels(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordChannel>, DiscordSetupError>> {
        let channels = vec![DiscordChannel {
            id: DiscordChannelId::new(301),
            name: "alerts".to_owned(),
        }];
        Box::pin(ready(self.answer(tenant, Some(guild), channels)))
    }

    fn mentionable_roles(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordRole>, DiscordSetupError>> {
        let roles = vec![DiscordRole {
            id: DiscordRoleId::new(202),
            name: "Traders".to_owned(),
        }];
        Box::pin(ready(self.answer(tenant, Some(guild), roles)))
    }

    fn button_allowlist(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<ButtonAllow>, DiscordSetupError>> {
        Box::pin(ready(self.answer(tenant, Some(guild), Vec::new())))
    }

    fn allow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        _allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<(), DiscordSetupError>> {
        Box::pin(ready(self.answer(tenant, Some(guild), ())))
    }

    fn disallow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        _allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<bool, DiscordSetupError>> {
        Box::pin(ready(self.answer(tenant, Some(guild), false)))
    }
}

struct Harness {
    app: Router,
    store: Arc<SqliteStore>,
    tenant: TenantId,
    session: String,
    /// A `destinations:manage` API key of `tenant`.
    key: String,
    _dir: TempDir,
}

struct Answer {
    status: StatusCode,
    content_type: Option<String>,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
}

async fn harness(mode: Mode) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&clock)).await?;
    let tenant = store.ensure_default_tenant(clock.now()).await?;
    let hash = PasswordHash::hash(&PASSWORD.to_owned().into())?;
    store
        .create_owner(tenant, &hash, AuditActor::System, clock.now())
        .await?;
    let master = MasterKey::generate()?;
    let key = ApiKey::generate()?;
    let scopes: ApiScopes = [ApiScope::DestinationsManage].into_iter().collect();
    let new_key = NewApiKey {
        id: key.id(),
        mac: key.mac(&master.api_key_pepper()?),
        grant: KeyGrant::new(scopes, None)?,
        expires_at: None,
    };
    store
        .create_api_key(tenant, &new_key, AuditActor::System, clock.now())
        .await?;
    let store = Arc::new(store);
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock,
        entitlements: base.entitlements,
        ingest: base.ingest,
        engine: base.engine,
        committed: base.committed,
        storage: base.storage,
        enrich: base.enrich,
        discord_setup: Arc::new(FakeSetup {
            mode,
            owner: tenant,
        }),
        health: base.health,
        market_search: base.market_search,
        wallet_status: base.wallet_status,
        public_replay: base.public_replay,
        destination_kinds: base.destination_kinds,
        api_key_pepper: Arc::new(master.api_key_pepper_subkey()?),
        settings: base.settings,
        metrics: base.metrics,
    };
    let app = server::app(ctx);
    let login = Request::post("/login")
        .header(HOST, "localhost:18080")
        .header(ORIGIN, SITE)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "password={}",
            PASSWORD.replace(' ', "+")
        )))?;
    let response = app.clone().oneshot(login).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let session = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| value.strip_prefix("__Host-pz_session="))
        .and_then(|rest| rest.split(';').next())
        .ok_or("no session cookie")?
        .to_owned();
    Ok(Harness {
        app,
        store,
        tenant,
        session,
        key: key.expose_secret().to_owned(),
        _dir: dir,
    })
}

impl Harness {
    async fn get_as(&self, path: &str, session: Option<&str>) -> TestResult<Answer> {
        let mut request = Request::get(path).header(HOST, "localhost:18080");
        if let Some(session) = session {
            request = request.header(COOKIE, format!("__Host-pz_session={session}"));
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::empty())?)
            .await?;
        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
        Ok(Answer {
            status,
            content_type,
            text: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }

    async fn get(&self, path: &str) -> TestResult<Answer> {
        self.get_as(path, Some(&self.session)).await
    }

    /// `method` of `path` with `body` as JSON, with the harness's API key.
    async fn api(&self, method: Method, path: &str, body: &Value) -> TestResult<Answer> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "localhost:18080")
            .header(AUTHORIZATION, format!("Bearer {}", self.key))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(body)?))?;
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
        Ok(Answer {
            status,
            content_type,
            text: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }
}

#[tokio::test]
async fn without_a_bot_the_page_shows_the_setup_steps_and_suggests_a_webhook() -> TestResult {
    let h = harness(Mode::NotConfigured).await?;
    let page = h.get("/discord").await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let html = &page.text;
    assert!(html.contains("No Discord bot is set up."), "{html}");
    assert!(html.contains("href=\"/destinations/new\""), "{html}");
    assert!(html.contains("Discord Developer Portal"), "{html}");
    for line in [
        "POLYZING_DISCORD_TOKEN_FILE: /run/secrets/polyzing_discord_token",
        "secrets:",
        "  polyzing_discord_token:",
        "    file: /srv/polyzing-secrets/discord_token",
        "sudo chown 65532 /srv/polyzing-secrets/discord_token",
    ] {
        assert!(html.contains(line), "{line:?} missing: {html}");
    }
    // The container runs as UID 65532: a file only its host owner can read stops PolyZing at
    // startup, and a file beside the checkout can be committed by mistake.
    for refused in ["chmod 600", "./discord_token.txt", "beside your"] {
        assert!(!html.contains(refused), "{refused:?} present: {html}");
    }
    assert!(!html.contains("Add the bot to a server"), "{html}");

    let bot = h.get("/v1/discord/bot").await?;
    assert_eq!(bot.status, StatusCode::OK);
    assert_eq!(bot.json(), json!({"status": "not_configured"}));
    let guilds = h.get("/v1/discord/guilds").await?;
    assert_eq!(guilds.status, StatusCode::CONFLICT, "{}", guilds.text);
    assert_eq!(
        guilds.content_type.as_deref(),
        Some("application/problem+json")
    );
    assert!(
        guilds.text.contains("POLYZING_DISCORD_TOKEN_FILE"),
        "{}",
        guilds.text
    );
    Ok(())
}

#[tokio::test]
async fn with_a_bot_the_page_shows_the_invite_and_the_tenants_guilds_escaped() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let page = h.get("/discord").await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let html = &page.text;
    assert!(html.contains("Add the bot to a server"), "{html}");
    assert!(
        html.contains(&INVITE.replace('&', "&#38;"))
            || html.contains(&INVITE.replace('&', "&amp;")),
        "{html}"
    );
    assert!(
        html.contains("Alpha &#60;b&#62;traders&#60;/b&#62;")
            || html.contains("Alpha &lt;b&gt;traders&lt;/b&gt;"),
        "{html}"
    );
    assert!(!html.contains("<b>traders"), "{html}");
    assert!(html.contains(&GUILD.to_string()), "{html}");
    assert!(!html.contains("POLYZING_DISCORD_TOKEN_FILE"), "{html}");
    // The destination form cannot make a bot channel destination yet: the page sends people to
    // the API instead of to that form.
    assert!(!html.contains("href=\"/destinations/new\""), "{html}");
    assert!(html.contains("POST /v1/destinations"), "{html}");
    assert!(html.contains("href=\"/v1/openapi.yaml\""), "{html}");

    assert_eq!(
        h.get("/v1/discord/bot").await?.json(),
        json!({"status": "ready", "invite_url": INVITE})
    );
    assert_eq!(
        h.get("/v1/discord/guilds").await?.json(),
        json!({"guilds": [{"id": GUILD.to_string(), "name": "Alpha <b>traders</b>"}]})
    );
    assert_eq!(
        h.get(&format!("/v1/discord/guilds/{GUILD}/channels"))
            .await?
            .json(),
        json!({"channels": [{"id": "301", "name": "alerts"}]})
    );
    assert_eq!(
        h.get(&format!("/v1/discord/guilds/{GUILD}/roles"))
            .await?
            .json(),
        json!({"roles": [{"id": "202", "name": "Traders"}]})
    );
    Ok(())
}

#[tokio::test]
async fn a_guild_the_tenant_does_not_own_is_not_found_like_a_malformed_one() -> TestResult {
    let h = harness(Mode::Ready).await?;
    for path in [
        format!("/v1/discord/guilds/{OTHER_GUILD}/channels"),
        format!("/v1/discord/guilds/{OTHER_GUILD}/roles"),
        "/v1/discord/guilds/0/roles".to_owned(),
        "/v1/discord/guilds/not-a-guild/channels".to_owned(),
    ] {
        let answer = h.get(&path).await?;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{path}: {}",
            answer.text
        );
    }
    Ok(())
}

#[tokio::test]
async fn discord_being_down_is_unavailable_and_the_page_says_so() -> TestResult {
    let h = harness(Mode::DiscordDown).await?;
    let answer = h.get("/v1/discord/guilds").await?;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.text
    );
    let page = h.get("/discord").await?;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.text
            .contains("role=\"alert\">Discord could not be reached"),
        "{}",
        page.text
    );
    Ok(())
}

#[tokio::test]
async fn every_endpoint_needs_a_credential() -> TestResult {
    let h = harness(Mode::Ready).await?;
    for path in [
        "/v1/discord/bot".to_owned(),
        "/v1/discord/guilds".to_owned(),
        format!("/v1/discord/guilds/{GUILD}/channels"),
        format!("/v1/discord/guilds/{GUILD}/roles"),
    ] {
        let answer = h.get_as(&path, None).await?;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let page = h.get_as("/discord", None).await?;
    assert_ne!(page.status, StatusCode::OK);
    assert!(!page.text.contains("Add the bot"), "{}", page.text);
    Ok(())
}

/// The pointers of a validation answer.
fn pointers(answer: &Answer) -> Vec<String> {
    answer.json()["errors"]
        .as_array()
        .map(|errors| {
            errors
                .iter()
                .filter_map(|error| error["pointer"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// People read a bot channel: a Machine class would skip the Human flood guard and quiet policy
/// while still notifying the channel, so neither create nor PATCH may make one Machine-class.
#[tokio::test]
async fn a_bot_channel_is_never_machine_class() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let body = json!({
        "kind": "discord_bot_channel",
        "name": "Chat",
        "class": "machine",
        "config": {"guild_id": GUILD.to_string(), "channel_id": "301"},
    });
    let created = h.api(Method::POST, "/v1/destinations", &body).await?;
    assert_eq!(
        created.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        created.text
    );
    assert_eq!(pointers(&created), ["/class"]);
    assert!(h.store.destinations(h.tenant).await?.is_empty());

    let now = SystemClock.now();
    let id = DestinationId::new(now);
    let new = NewDestination {
        id,
        kind: DestinationKind::DiscordBotChannel,
        class: DestinationClass::Human,
        name: "Chat".parse()?,
        auto_route: false,
        config: SealedConfig {
            sealed: b"sealed elsewhere".to_vec(),
            target: format!("{GUILD}/301"),
        },
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    };
    h.store
        .create_destination(h.tenant, &new, &Limits::default(), AuditActor::System, now)
        .await?;
    let before = h.store.destination(h.tenant, id).await?;
    let patched = h
        .api(
            Method::PATCH,
            &format!("/v1/destinations/{id}"),
            &json!({"class": "machine"}),
        )
        .await?;
    assert_eq!(
        patched.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        patched.text
    );
    assert_eq!(pointers(&patched), ["/class"]);
    assert_eq!(h.store.destination(h.tenant, id).await?, before);
    Ok(())
}
