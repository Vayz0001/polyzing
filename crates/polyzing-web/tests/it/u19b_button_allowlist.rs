//! U19b: the per-guild button allowlist through the API and the Discord bot page, with a fake
//! `DiscordSetup` that keeps each tenant's lists in memory as the real helpers keep them in the
//! store: only the tenant's own guild, at most `MAX_BUTTON_ALLOWS` entries, adding twice once.
//!
//! The real router and layers over the real SQLite store, with an owner's browser session and a
//! `destinations:manage` API key as the credentials.

use std::collections::BTreeSet;
use std::error::Error;
use std::future::ready;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::crypto::{ApiKey, MasterKey, PasswordHash};
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{
    BotStatus, ButtonAllow, DiscordChannel, DiscordGuild, DiscordGuildId, DiscordRole,
    DiscordRoleId, DiscordSetup, DiscordSetupError, DiscordUserId, MAX_BUTTON_ALLOWS,
};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, KeyGrant, NewApiKey, UserStore,
};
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
const ROLE: u64 = 1_200_000_000_000_000_001;
const USER: u64 = 1_400_000_000_000_000_001;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// What the fake answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    NotConfigured,
    Ready,
}

/// Setup helpers for one tenant that owns `GUILD`, with its allowlist in memory.
struct FakeSetup {
    mode: Mode,
    owner: TenantId,
    allowlist: Mutex<BTreeSet<ButtonAllow>>,
}

impl FakeSetup {
    fn admit(&self, tenant: TenantId, guild: DiscordGuildId) -> Result<(), DiscordSetupError> {
        match self.mode {
            Mode::NotConfigured => Err(DiscordSetupError::NotConfigured),
            Mode::Ready if tenant != self.owner || guild.get() != GUILD => {
                Err(DiscordSetupError::NotInstalled)
            }
            Mode::Ready => Ok(()),
        }
    }

    fn list(&self) -> std::sync::MutexGuard<'_, BTreeSet<ButtonAllow>> {
        self.allowlist
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
impl DiscordSetup for FakeSetup {
    fn status(&self) -> BotStatus {
        match self.mode {
            Mode::NotConfigured => BotStatus::NotConfigured,
            Mode::Ready => BotStatus::Ready {
                invite_url: Url::parse(INVITE).unwrap(),
            },
        }
    }

    fn guilds(
        &self,
        tenant: TenantId,
    ) -> BoxFuture<'_, Result<Vec<DiscordGuild>, DiscordSetupError>> {
        let guilds = self.admit(tenant, DiscordGuildId::new(GUILD)).map(|()| {
            vec![DiscordGuild {
                id: DiscordGuildId::new(GUILD),
                name: "Alpha".to_owned(),
            }]
        });
        Box::pin(ready(guilds))
    }

    fn channels(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordChannel>, DiscordSetupError>> {
        Box::pin(ready(self.admit(tenant, guild).map(|()| Vec::new())))
    }

    fn mentionable_roles(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordRole>, DiscordSetupError>> {
        Box::pin(ready(self.admit(tenant, guild).map(|()| Vec::new())))
    }

    fn button_allowlist(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<ButtonAllow>, DiscordSetupError>> {
        let listed = self
            .admit(tenant, guild)
            .map(|()| self.list().iter().copied().collect());
        Box::pin(ready(listed))
    }

    fn allow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<(), DiscordSetupError>> {
        let added = self.admit(tenant, guild).and_then(|()| {
            let mut list = self.list();
            if !list.contains(&allow) && list.len() >= MAX_BUTTON_ALLOWS {
                return Err(DiscordSetupError::AllowlistFull);
            }
            list.insert(allow);
            Ok(())
        });
        Box::pin(ready(added))
    }

    fn disallow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<bool, DiscordSetupError>> {
        let removed = self
            .admit(tenant, guild)
            .map(|()| self.list().remove(&allow));
        Box::pin(ready(removed))
    }
}

/// The credential a request carries.
#[derive(Clone, Copy)]
enum As {
    /// The owner's session, with its CSRF token and the site's origin.
    Owner,
    /// The owner's session cookie alone.
    OwnerWithoutCsrf,
    /// The `destinations:manage` API key.
    Key,
    /// No credential.
    Nobody,
}

struct Harness {
    app: Router,
    setup: Arc<FakeSetup>,
    session: String,
    csrf: String,
    key: String,
    _dir: TempDir,
}

struct Answer {
    status: StatusCode,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    fn pointers(&self) -> Vec<String> {
        self.json()["errors"]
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
    let setup = Arc::new(FakeSetup {
        mode,
        owner: tenant,
        allowlist: Mutex::new(BTreeSet::new()),
    });
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::new(store),
        clock,
        entitlements: base.entitlements,
        ingest: base.ingest,
        engine: base.engine,
        committed: base.committed,
        storage: base.storage,
        enrich: base.enrich,
        discord_setup: Arc::clone(&setup) as Arc<dyn DiscordSetup>,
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
    let mut h = Harness {
        app,
        setup,
        session,
        csrf: String::new(),
        key: key.expose_secret().to_owned(),
        _dir: dir,
    };
    let page = h.send(As::Owner, Method::GET, "/discord", None).await?;
    let marker = "hx-headers='{\"X-CSRF-Token\": \"";
    h.csrf = page
        .text
        .split_once(marker)
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(token, _)| token.to_owned())
        .ok_or("no CSRF token on the page")?;
    Ok(h)
}

/// A request body: JSON for the API, a form for the page.
enum Sent<'a> {
    Json(&'a Value),
    Form(&'a str),
}

impl Harness {
    async fn send(
        &self,
        who: As,
        method: Method,
        path: &str,
        body: Option<Sent<'_>>,
    ) -> TestResult<Answer> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "localhost:18080");
        request = match who {
            As::Owner => request
                .header(COOKIE, format!("__Host-pz_session={}", self.session))
                .header(ORIGIN, SITE)
                .header("x-csrf-token", &self.csrf),
            As::OwnerWithoutCsrf => request
                .header(COOKIE, format!("__Host-pz_session={}", self.session))
                .header(ORIGIN, SITE),
            As::Key => request.header(AUTHORIZATION, format!("Bearer {}", self.key)),
            // The site's own origin, so the request is refused for its missing credential.
            As::Nobody => request.header(ORIGIN, SITE),
        };
        let body = match body {
            None => Body::empty(),
            Some(Sent::Json(json)) => {
                request = request.header(CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(json)?)
            }
            Some(Sent::Form(form)) => {
                request = request.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
                Body::from(form.to_owned())
            }
        };
        let response = self.app.clone().oneshot(request.body(body)?).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
        Ok(Answer {
            status,
            text: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }

    async fn api(&self, method: Method, path: &str, body: Option<&Value>) -> TestResult<Answer> {
        self.send(As::Owner, method, path, body.map(Sent::Json))
            .await
    }

    fn allowed(&self) -> Vec<ButtonAllow> {
        self.setup.list().iter().copied().collect()
    }
}

fn list_path(guild: u64) -> String {
    format!("/v1/discord/guilds/{guild}/button-allowlist")
}

fn role(id: u64) -> ButtonAllow {
    ButtonAllow::Role(DiscordRoleId::new(id))
}

fn user(id: u64) -> ButtonAllow {
    ButtonAllow::User(DiscordUserId::new(id))
}

#[tokio::test]
async fn the_owner_lists_adds_and_removes_roles_and_users() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let path = list_path(GUILD);
    let empty = h.api(Method::GET, &path, None).await?;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.text);
    assert_eq!(empty.json(), json!({"roles": [], "users": []}));

    let added = h
        .api(
            Method::POST,
            &path,
            Some(&json!({"kind": "role", "id": ROLE.to_string()})),
        )
        .await?;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text);
    assert_eq!(
        added.json(),
        json!({"roles": [ROLE.to_string()], "users": []})
    );
    let user_body = json!({"kind": "user", "id": USER.to_string()});
    h.api(Method::POST, &path, Some(&user_body)).await?;
    // Adding again is idempotent.
    let again = h.api(Method::POST, &path, Some(&user_body)).await?;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    let both = json!({"roles": [ROLE.to_string()], "users": [USER.to_string()]});
    assert_eq!(again.json(), both);
    assert_eq!(h.api(Method::GET, &path, None).await?.json(), both);
    assert_eq!(h.allowed(), [role(ROLE), user(USER)]);

    let removed = h
        .api(Method::DELETE, &format!("{path}/role/{ROLE}"), None)
        .await?;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text);
    let gone = h
        .api(Method::DELETE, &format!("{path}/role/{ROLE}"), None)
        .await?;
    assert_eq!(gone.status, StatusCode::NOT_FOUND, "{}", gone.text);
    // The same number as the other kind is another entry.
    let other_kind = h
        .api(Method::DELETE, &format!("{path}/role/{USER}"), None)
        .await?;
    assert_eq!(other_kind.status, StatusCode::NOT_FOUND);
    assert_eq!(h.allowed(), [user(USER)]);
    Ok(())
}

#[tokio::test]
async fn ids_are_parsed_at_the_boundary() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let path = list_path(GUILD);
    let past_range = (u64::try_from(i64::MAX)? + 1).to_string();
    let bodies = [
        (json!({"kind": "role", "id": "0"}), "/id"),
        (json!({"kind": "role", "id": "-1"}), "/id"),
        (json!({"kind": "role", "id": "abc"}), "/id"),
        (json!({"kind": "role", "id": ""}), "/id"),
        (json!({"kind": "role", "id": "007"}), "/id"),
        (json!({"kind": "role", "id": "+7"}), "/id"),
        (json!({"kind": "role", "id": " 7"}), "/id"),
        (json!({"kind": "user", "id": past_range}), "/id"),
        (json!({"kind": "user", "id": u64::MAX.to_string()}), "/id"),
        (json!({"kind": "role", "id": 7}), "/id"),
        // @everyone has the guild's id, and every member holds it.
        (json!({"kind": "role", "id": GUILD.to_string()}), "/id"),
        (json!({"kind": "member", "id": "7"}), "/kind"),
        (json!({"id": "7"}), ""),
        (json!({"kind": "role"}), ""),
        (json!({"kind": "role", "id": "7", "name": "x"}), "/name"),
        (json!(["role", "7"]), ""),
    ];
    for (body, pointer) in bodies {
        let answer = h.api(Method::POST, &path, Some(&body)).await?;
        assert_eq!(
            answer.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {}",
            answer.text
        );
        assert_eq!(answer.pointers(), [pointer], "{body}: {}", answer.text);
    }
    let not_json = h
        .send(
            As::Owner,
            Method::POST,
            &path,
            Some(Sent::Form("kind=role&id=7")),
        )
        .await?;
    assert_eq!(
        not_json.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        not_json.text
    );
    // The same id passes for a user: only the role id the guild shares is @everyone's.
    let guild_as_user = json!({"kind": "user", "id": GUILD.to_string()});
    let answer = h.api(Method::POST, &path, Some(&guild_as_user)).await?;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    assert_eq!(h.allowed(), [user(GUILD)]);

    for bad in [
        format!("{path}/role/0"),
        format!("{path}/role/abc"),
        format!("{path}/role/{past_range}"),
        format!("{path}/roles/{ROLE}"),
        format!("{path}/member/{ROLE}"),
    ] {
        let answer = h.api(Method::DELETE, &bad, None).await?;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{bad}: {}",
            answer.text
        );
    }
    Ok(())
}

#[tokio::test]
async fn another_or_an_unknown_guild_is_not_found() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let body = json!({"kind": "role", "id": ROLE.to_string()});
    for guild in [
        OTHER_GUILD.to_string(),
        "0".to_owned(),
        "not-a-guild".to_owned(),
    ] {
        let path = format!("/v1/discord/guilds/{guild}/button-allowlist");
        for (method, path, body) in [
            (Method::GET, path.clone(), None),
            (Method::POST, path.clone(), Some(&body)),
            (Method::DELETE, format!("{path}/role/{ROLE}"), None),
        ] {
            let answer = h.api(method.clone(), &path, body).await?;
            assert_eq!(
                answer.status,
                StatusCode::NOT_FOUND,
                "{method} {path}: {}",
                answer.text
            );
        }
    }
    assert!(h.allowed().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_full_list_is_a_conflict_and_keeps_what_it_holds() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let path = list_path(GUILD);
    let cap = u64::try_from(MAX_BUTTON_ALLOWS)?;
    for id in 1..=cap {
        let answer = h
            .api(
                Method::POST,
                &path,
                Some(&json!({"kind": "user", "id": id.to_string()})),
            )
            .await?;
        assert_eq!(answer.status, StatusCode::OK, "{id}: {}", answer.text);
    }
    let full = h
        .api(
            Method::POST,
            &path,
            Some(&json!({"kind": "role", "id": ROLE.to_string()})),
        )
        .await?;
    assert_eq!(full.status, StatusCode::CONFLICT, "{}", full.text);
    assert!(full.text.contains("100"), "{}", full.text);
    let again = h
        .api(
            Method::POST,
            &path,
            Some(&json!({"kind": "user", "id": "1"})),
        )
        .await?;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    assert_eq!(h.allowed().len(), MAX_BUTTON_ALLOWS);
    Ok(())
}

#[tokio::test]
async fn without_a_bot_the_allowlist_is_a_conflict() -> TestResult {
    let h = harness(Mode::NotConfigured).await?;
    let path = list_path(GUILD);
    let listed = h.api(Method::GET, &path, None).await?;
    assert_eq!(listed.status, StatusCode::CONFLICT, "{}", listed.text);
    let added = h
        .api(
            Method::POST,
            &path,
            Some(&json!({"kind": "role", "id": ROLE.to_string()})),
        )
        .await?;
    assert_eq!(added.status, StatusCode::CONFLICT, "{}", added.text);
    Ok(())
}

#[tokio::test]
async fn only_the_owners_session_with_its_csrf_token_edits_the_allowlist() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let path = list_path(GUILD);
    let body = json!({"kind": "role", "id": ROLE.to_string()});
    let delete = format!("{path}/role/{ROLE}");
    for (who, status) in [
        (As::Key, StatusCode::FORBIDDEN),
        (As::Nobody, StatusCode::UNAUTHORIZED),
        (As::OwnerWithoutCsrf, StatusCode::FORBIDDEN),
    ] {
        let posted = h
            .send(who, Method::POST, &path, Some(Sent::Json(&body)))
            .await?;
        assert_eq!(posted.status, status, "POST: {}", posted.text);
        let deleted = h.send(who, Method::DELETE, &delete, None).await?;
        assert_eq!(deleted.status, status, "DELETE: {}", deleted.text);
        let page = h
            .send(
                who,
                Method::POST,
                &format!("/discord/guilds/{GUILD}/button-allowlist"),
                Some(Sent::Form(&format!("kind=role&id={ROLE}"))),
            )
            .await?;
        assert_ne!(page.status, StatusCode::OK, "page: {}", page.text);
        assert!(h.allowed().is_empty());
    }
    for (who, status) in [
        (As::Key, StatusCode::FORBIDDEN),
        (As::Nobody, StatusCode::UNAUTHORIZED),
    ] {
        let listed = h.send(who, Method::GET, &path, None).await?;
        assert_eq!(listed.status, status, "GET: {}", listed.text);
    }
    h.setup.list().insert(role(ROLE));
    let deleted = h
        .send(As::OwnerWithoutCsrf, Method::DELETE, &delete, None)
        .await?;
    assert_eq!(deleted.status, StatusCode::FORBIDDEN);
    assert_eq!(h.allowed(), [role(ROLE)]);
    Ok(())
}

#[tokio::test]
async fn the_bot_page_lists_adds_and_removes_allowed_roles_and_users() -> TestResult {
    let h = harness(Mode::Ready).await?;
    let page = h.send(As::Owner, Method::GET, "/discord", None).await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.text.contains("Manage Server"), "{}", page.text);
    let action = format!("/discord/guilds/{GUILD}/button-allowlist");
    assert!(
        page.text.contains(&format!("hx-post=\"{action}\"")),
        "{}",
        page.text
    );

    let added = h
        .send(
            As::Owner,
            Method::POST,
            &action,
            Some(Sent::Form(&format!("kind=role&id={ROLE}"))),
        )
        .await?;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text);
    assert!(added.text.contains("role=\"status\""), "{}", added.text);
    let user_added = h
        .send(
            As::Owner,
            Method::POST,
            &action,
            Some(Sent::Form(&format!("kind=user&id={USER}"))),
        )
        .await?;
    assert_eq!(user_added.status, StatusCode::OK, "{}", user_added.text);
    assert_eq!(h.allowed(), [role(ROLE), user(USER)]);
    let remove = format!("{action}/role/{ROLE}/delete");
    assert!(user_added.text.contains(&remove), "{}", user_added.text);
    assert!(
        user_added
            .text
            .contains(&format!("{action}/user/{USER}/delete"))
    );

    // A refusal is shown on the page, beside the form.
    let refused = h
        .send(
            As::Owner,
            Method::POST,
            &action,
            Some(Sent::Form("kind=role&id=0")),
        )
        .await?;
    assert_eq!(refused.status, StatusCode::OK, "{}", refused.text);
    assert!(refused.text.contains("role=\"alert\""), "{}", refused.text);
    assert_eq!(h.allowed(), [role(ROLE), user(USER)]);

    let removed = h
        .send(As::Owner, Method::POST, &remove, Some(Sent::Form("")))
        .await?;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.text);
    assert_eq!(h.allowed(), [user(USER)]);
    assert!(!removed.text.contains(&remove), "{}", removed.text);

    // A guild or entry the page cannot name is not found, and nothing changes.
    for path in [
        "/discord/guilds/not-a-guild/button-allowlist".to_owned(),
        format!("/discord/guilds/{GUILD}/button-allowlist/admin/{USER}/delete"),
        format!("/discord/guilds/{GUILD}/button-allowlist/user/0/delete"),
    ] {
        let answer = h
            .send(
                As::Owner,
                Method::POST,
                &path,
                Some(Sent::Form("kind=role&id=7")),
            )
            .await?;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{path}: {}",
            answer.text
        );
    }
    assert_eq!(h.allowed(), [user(USER)]);
    Ok(())
}

#[tokio::test]
async fn noncanonical_spellings_of_a_guild_or_an_entry_are_refused_on_every_route() -> TestResult {
    let h = harness(Mode::Ready).await?;
    h.setup.list().insert(role(ROLE));
    let user_body = json!({"kind": "user", "id": USER.to_string()});
    for guild in [
        format!("0{GUILD}"),
        format!("00{GUILD}"),
        format!("+{GUILD}"),
    ] {
        let api = format!("/v1/discord/guilds/{guild}/button-allowlist");
        let page = format!("/discord/guilds/{guild}/button-allowlist");
        let answers = [
            h.api(Method::GET, &api, None).await?,
            h.api(Method::POST, &api, Some(&user_body)).await?,
            h.api(Method::DELETE, &format!("{api}/role/{ROLE}"), None)
                .await?,
            h.send(
                As::Owner,
                Method::POST,
                &page,
                Some(Sent::Form(&format!("kind=user&id={USER}"))),
            )
            .await?,
            h.send(
                As::Owner,
                Method::POST,
                &format!("{page}/role/{ROLE}/delete"),
                Some(Sent::Form("")),
            )
            .await?,
        ];
        for (n, answer) in answers.iter().enumerate() {
            assert_eq!(
                answer.status,
                StatusCode::NOT_FOUND,
                "{guild} #{n}: {}",
                answer.text
            );
        }
    }
    for id in [format!("0{ROLE}"), format!("00{ROLE}"), format!("+{ROLE}")] {
        let api = format!("{}/role/{id}", list_path(GUILD));
        let answer = h.api(Method::DELETE, &api, None).await?;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{id}: {}",
            answer.text
        );
        let page = format!("/discord/guilds/{GUILD}/button-allowlist/role/{id}/delete");
        let answer = h
            .send(As::Owner, Method::POST, &page, Some(Sent::Form("")))
            .await?;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{id}: {}",
            answer.text
        );
    }
    assert_eq!(h.allowed(), [role(ROLE)], "nothing changed");
    Ok(())
}
