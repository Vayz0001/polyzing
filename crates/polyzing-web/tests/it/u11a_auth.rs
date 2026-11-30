//! U11a: login lockout, session ids, CSRF, API keys skipping CSRF, and the setup token flow.
//!
//! The flows run through the real router and layers over a real SQLite auth store. SQLite does
//! not implement the other store traits yet, so [`AuthStore`] forwards the auth traits to it
//! and answers "closed" for the rest, as `support::NullStore` does.

use std::error::Error;
use std::fmt::{self, Write as _};
use std::future::{Future, ready};
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN, RETRY_AFTER,
    SET_COOKIE, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::{Router, routing};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{
    ApiKey, ApiKeyPepper, MasterKey, PasswordHash, SessionTokenHash, SetupToken,
};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    AlertId, ApiKeyId, ConfigRevision, DeliveryId, DestinationId, DigestId, EventId, ListId,
    MuteId, RuleId, RuleVersion, ScheduleId, Seq, SourceId, StateGeneration, TenantId, UserId,
};
use polyzing_core::rules::ast::{ListBody, ListMember, MuteBody, RuleBody, RuleStatus};
use polyzing_store::alerts::{
    AlertDetail, AlertFilter, AlertMatch, AlertStore, AlertSummary, FloodTrip, TransitionRow,
};
use polyzing_store::auth::{
    ApiKeyStore, ApiKeySummary, ApiScope, ApiScopes, AuditAction, AuditEntry, AuditLog, KeyGrant,
    KeyUse, NewApiKey, NewSession, NewSource, OwnerCredentials, Role, SessionStore, SourceName,
    SourcePatch, SourceStore, StoredApiKey, StoredAuditEntry, StoredSession, StoredSource,
    StoredUser, UserStore,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{
    DedupHit, DedupLookup, EventFilter, EventStore, StoredEvent, StreamTopic,
};
use polyzing_store::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryError, DeliveryQueue, DigestClose, DigestMember,
    DueDigest, ExternalId, LeaseOutcome, SkipReason,
};
use polyzing_store::rules::{
    ActiveDestination, ConfigSnapshot, DestinationPatch, DestinationStatusChange, DestinationStore,
    ListStore, MuteStore, NewDestination, NewSchedule, RuleCounters, RuleStateRow, RuleStateStore,
    RuleStatusChange, RuleStore, SavedRule, ScheduleStore, StoredDestination, StoredList,
    StoredMute, StoredRule, StoredRuleVersion, StoredSchedule, SuppressionRow, TenantSettings,
    TenantSettingsPatch, TenantSettingsStore,
};
use polyzing_store::tenancy::{Tenant, TenantSlug, TenantStatus, TenantStore};
use polyzing_store::usage::{UsageIncrement, UsageRow, UsageStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::{AppCtx, WebSettings};
use polyzing_web::principal::{Actor, Principal};
use polyzing_web::problem::Problem;
use polyzing_web::server::{self, with_layers};
use secrecy::SecretBox;
use tower::ServiceExt as _;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use url::Url;

use crate::support;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const PASSWORD: &str = "correct horse battery staple";
/// The origin every same-site request comes from: the Host the tests send, over http.
const SITE: &str = "http://localhost:18080";

/// What a helper failed on, outside the assertions.
type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

// --- The store --------------------------------------------------------------------------------

/// SQLite for the auth traits, "closed" for the others; `suspended` makes every tenant read as
/// suspended, and `refuse_deletes` makes every session delete fail as a full writer would.
struct AuthStore {
    sqlite: SqliteStore,
    suspended: AtomicBool,
    refuse_deletes: AtomicBool,
}

impl AuthStore {
    fn as_seen(&self, row: Tenant) -> Tenant {
        if self.suspended.load(Ordering::SeqCst) {
            Tenant {
                status: TenantStatus::Suspended,
                ..row
            }
        } else {
            row
        }
    }
}

/// Forwards the listed trait methods to SQLite.
macro_rules! forward {
    ($(fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $out:ty;)*) => {
        $(
            fn $name(&self $(, $arg: $ty)*) -> impl Future<Output = StoreResult<$out>> + Send {
                self.sqlite.$name($($arg),*)
            }
        )*
    };
}

/// Implements the listed trait methods as "the store is closed".
macro_rules! closed {
    ($(fn $name:ident(&self $(, $arg:ty)*) -> $out:ty;)*) => {
        $(
            fn $name(&self $(, _: $arg)*) -> impl Future<Output = StoreResult<$out>> + Send {
                ready(Err(StoreError::Closed))
            }
        )*
    };
}

impl TenantStore for AuthStore {
    forward! {
        fn ensure_default_tenant(&self, now: UtcMillis) -> TenantId;
        fn create_tenant(&self, slug: &TenantSlug, now: UtcMillis) -> TenantId;
        fn config_revision(&self, tenant: TenantId) -> ConfigRevision;
    }

    async fn tenant(&self, tenant: TenantId) -> StoreResult<Option<Tenant>> {
        Ok(self
            .sqlite
            .tenant(tenant)
            .await?
            .map(|row| self.as_seen(row)))
    }

    async fn tenants(&self) -> StoreResult<Vec<Tenant>> {
        let rows = self.sqlite.tenants().await?;
        Ok(rows.into_iter().map(|row| self.as_seen(row)).collect())
    }
}

impl UserStore for AuthStore {
    forward! {
        fn create_owner(&self, tenant: TenantId, password: &PasswordHash, now: UtcMillis) -> UserId;
        fn owner_credentials(&self, tenant: TenantId) -> Option<OwnerCredentials>;
        fn set_password(
            &self,
            tenant: TenantId,
            user: UserId,
            password: &PasswordHash,
            now: UtcMillis
        ) -> u64;
        fn user(&self, tenant: TenantId, user: UserId) -> Option<StoredUser>;
        fn role(&self, tenant: TenantId, user: UserId) -> Option<Role>;
    }
}

impl SessionStore for AuthStore {
    forward! {
        fn create_session(&self, tenant: TenantId, session: &NewSession) -> ();
        fn session(&self, token: &SessionTokenHash, now: UtcMillis) -> Option<StoredSession>;
        fn touch_session(&self, tenant: TenantId, token: &SessionTokenHash, now: UtcMillis) -> ();
        fn delete_user_sessions(&self, tenant: TenantId, user: UserId) -> u64;
    }

    fn delete_session(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        self.delete_or_refuse(tenant, token)
    }
}

impl AuthStore {
    async fn delete_or_refuse(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
    ) -> StoreResult<()> {
        if self.refuse_deletes.load(Ordering::SeqCst) {
            return Err(StoreError::Saturated);
        }
        self.sqlite.delete_session(tenant, token).await
    }
}

impl SourceStore for AuthStore {
    forward! {
        fn create_source(
            &self,
            tenant: TenantId,
            source: &NewSource,
            limits: &Limits,
            now: UtcMillis
        ) -> SourceId;
        fn update_source(
            &self,
            tenant: TenantId,
            id: SourceId,
            patch: &SourcePatch,
            now: UtcMillis
        ) -> ();
        fn delete_source(&self, tenant: TenantId, id: SourceId) -> ();
        fn source(&self, tenant: TenantId, id: SourceId) -> Option<StoredSource>;
        fn sources(&self, tenant: TenantId) -> Vec<StoredSource>;
    }
}

impl ApiKeyStore for AuthStore {
    forward! {
        fn create_api_key(&self, tenant: TenantId, key: &NewApiKey, now: UtcMillis) -> ();
        fn api_key(&self, id: ApiKeyId, now: UtcMillis) -> Option<StoredApiKey>;
        fn api_keys(&self, tenant: TenantId) -> Vec<ApiKeySummary>;
        fn revoke_api_key(&self, tenant: TenantId, id: ApiKeyId, now: UtcMillis) -> ();
        fn record_key_uses(&self, uses: &[KeyUse]) -> ();
    }
}

impl AuditLog for AuthStore {
    forward! {
        fn append_audit(&self, tenant: TenantId, entry: &AuditEntry) -> ();
        fn audit_entries(&self, tenant: TenantId, limit: NonZeroU32) -> Vec<StoredAuditEntry>;
    }
}

impl RuleStore for AuthStore {
    closed! {
        fn create_rule(&self, TenantId, &RuleBody, RuleStatus, &Limits, UtcMillis) -> SavedRule;
        fn save_rule(&self, TenantId, RuleId, &RuleBody, &Limits, UtcMillis) -> SavedRule;
        fn set_rule_status(&self, TenantId, RuleId, &RuleStatusChange, UtcMillis) -> ConfigRevision;
        fn delete_rule(&self, TenantId, RuleId, UtcMillis) -> ConfigRevision;
        fn rule(&self, TenantId, RuleId) -> Option<StoredRule>;
        fn rules(&self, TenantId) -> Vec<StoredRule>;
        fn rule_versions(&self, TenantId, RuleId) -> Vec<StoredRuleVersion>;
        fn rule_version(&self, TenantId, RuleId, RuleVersion) -> Option<StoredRuleVersion>;
        fn ensure_system_rule(&self, TenantId, UtcMillis) -> RuleId;
        fn record_activation(&self, TenantId, &[(RuleId, RuleVersion)], UtcMillis) -> ();
        fn snapshot(&self, TenantId) -> ConfigSnapshot;
    }
}

impl RuleStateStore for AuthStore {
    closed! {
        fn load_rule_state(&self, TenantId, &[(RuleId, StateGeneration)]) -> Vec<RuleStateRow>;
        fn prune_rule_state(&self, UtcMillis) -> u64;
        fn rule_counters(&self, TenantId, RuleId, UtcMillis, UtcMillis) -> Vec<RuleCounters>;
        fn suppressions(&self, TenantId, RuleId, NonZeroU32) -> Vec<SuppressionRow>;
        fn suppressions_for_fact(&self, TenantId, RuleId, &FactKey) -> Vec<SuppressionRow>;
    }
}

impl ListStore for AuthStore {
    closed! {
        fn create_list(&self, TenantId, &ListBody, UtcMillis) -> (ListId, ConfigRevision);
        fn update_list(&self, TenantId, ListId, &ListBody, UtcMillis) -> ConfigRevision;
        fn delete_list(&self, TenantId, ListId, UtcMillis) -> ConfigRevision;
        fn list(&self, TenantId, ListId) -> Option<StoredList>;
        fn lists(&self, TenantId) -> Vec<StoredList>;
        fn add_members(
            &self,
            TenantId,
            ListId,
            &[ListMember],
            &Limits,
            UtcMillis
        ) -> ConfigRevision;
        fn remove_members(&self, TenantId, ListId, &[ListMember], UtcMillis) -> ConfigRevision;
    }
}

impl DestinationStore for AuthStore {
    closed! {
        fn create_destination(
            &self,
            TenantId,
            &NewDestination,
            &Limits,
            UtcMillis
        ) -> (DestinationId, ConfigRevision);
        fn update_destination(
            &self,
            TenantId,
            DestinationId,
            &DestinationPatch,
            UtcMillis
        ) -> ConfigRevision;
        fn set_destination_status(
            &self,
            TenantId,
            DestinationId,
            &DestinationStatusChange,
            UtcMillis
        ) -> ConfigRevision;
        fn delete_destination(&self, TenantId, DestinationId, UtcMillis) -> ConfigRevision;
        fn destination(&self, TenantId, DestinationId) -> Option<StoredDestination>;
        fn destinations(&self, TenantId) -> Vec<StoredDestination>;
        fn active_destinations(&self) -> Vec<ActiveDestination>;
    }
}

impl MuteStore for AuthStore {
    closed! {
        fn create_mute(&self, TenantId, &MuteBody, UtcMillis) -> (MuteId, ConfigRevision);
        fn delete_mute(&self, TenantId, MuteId, UtcMillis) -> ConfigRevision;
        fn mutes(&self, TenantId, UtcMillis) -> Vec<StoredMute>;
    }
}

impl ScheduleStore for AuthStore {
    closed! {
        fn create_schedule(
            &self,
            TenantId,
            &NewSchedule,
            UtcMillis
        ) -> (ScheduleId, ConfigRevision);
        fn update_schedule(&self, TenantId, ScheduleId, &NewSchedule, UtcMillis) -> ConfigRevision;
        fn delete_schedule(&self, TenantId, ScheduleId, UtcMillis) -> ConfigRevision;
        fn schedule(&self, TenantId, ScheduleId) -> Option<StoredSchedule>;
        fn schedules(&self, TenantId) -> Vec<StoredSchedule>;
    }
}

impl TenantSettingsStore for AuthStore {
    closed! {
        fn tenant_settings(&self, TenantId) -> TenantSettings;
        fn update_tenant_settings(
            &self,
            TenantId,
            &TenantSettingsPatch,
            UtcMillis
        ) -> ConfigRevision;
    }
}

impl AlertStore for AuthStore {
    closed! {
        fn alerts_for_facts(&self, &[FactKey]) -> Vec<AlertMatch>;
        fn flood_trips_since(&self, UtcMillis) -> Vec<FloodTrip>;
        fn open_signal_alerts(&self) -> Vec<AlertMatch>;
        fn transitions_after(&self, TenantId, Seq, &AlertFilter, NonZeroU32) -> Vec<TransitionRow>;
        fn recent_alerts(
            &self,
            TenantId,
            Option<Seq>,
            &AlertFilter,
            NonZeroU32
        ) -> Vec<AlertSummary>;
        fn alert(&self, TenantId, AlertId) -> Option<AlertDetail>;
        fn alert_for_fact(&self, TenantId, RuleId, &FactKey) -> Option<AlertDetail>;
        fn acknowledge(&self, TenantId, AlertId, UtcMillis) -> ();
    }
}

impl EventStore for AuthStore {
    closed! {
        fn lookup_dedup(&self, &[DedupLookup]) -> Vec<DedupHit>;
        fn events_after(&self, TenantId, Seq, &EventFilter, NonZeroU32) -> Vec<StoredEvent>;
        fn events_between(&self, TenantId, UtcMillis, UtcMillis, NonZeroU32) -> Vec<StoredEvent>;
        fn event(&self, TenantId, EventId) -> Option<StoredEvent>;
        fn pruned_through(&self, TenantId, StreamTopic) -> Option<Seq>;
    }
}

impl DeliveryQueue for AuthStore {
    closed! {
        fn claim(
            &self,
            TenantId,
            DestinationId,
            &ClaimToken,
            UtcMillis,
            Duration,
            NonZeroU32
        ) -> Vec<ClaimedDelivery>;
        fn mark_sent(&self, TenantId, DeliveryId, &ClaimToken, UtcMillis) -> LeaseOutcome;
        fn complete(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            Option<&ExternalId>,
            UtcMillis
        ) -> LeaseOutcome;
        fn retry_at(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            UtcMillis,
            &DeliveryError
        ) -> LeaseOutcome;
        fn fail(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            &DeliveryError,
            UtcMillis
        ) -> LeaseOutcome;
        fn expire(&self, TenantId, DeliveryId, &ClaimToken, UtcMillis) -> LeaseOutcome;
        fn skip(&self, TenantId, DeliveryId, &ClaimToken, &SkipReason, UtcMillis) -> LeaseOutcome;
        fn renew(&self, TenantId, DeliveryId, &ClaimToken, UtcMillis) -> LeaseOutcome;
        fn next_due(&self, TenantId, DestinationId) -> Option<UtcMillis>;
        fn release_all_leases(&self, UtcMillis) -> u64;
        fn due_digests(&self, UtcMillis) -> Vec<DueDigest>;
        fn digest_members(&self, TenantId, DigestId) -> Vec<DigestMember>;
        fn close_digest(&self, TenantId, DigestId, &DigestClose, UtcMillis) -> Option<DeliveryId>;
        fn requeue_skipped(&self, TenantId, DestinationId, UtcMillis) -> u64;
    }
}

impl UsageStore for AuthStore {
    closed! {
        fn add(&self, &[UsageIncrement]) -> ();
        fn usage(&self, TenantId, UtcMillis, UtcMillis) -> Vec<UsageRow>;
    }
}

// --- The app ----------------------------------------------------------------------------------

/// The app over a fresh database with the default tenant, and what the tests reach into.
struct Harness {
    app: Router,
    store: Arc<AuthStore>,
    clock: ManualClock,
    tenant: TenantId,
    token_path: PathBuf,
    /// The instance's master key; stored key MACs come from its pepper.
    master: MasterKey,
    /// Its pepper subkey, the bytes `AppCtx::api_key_pepper` holds.
    pepper_subkey: Arc<SecretBox<[u8; 32]>>,
    _dir: TempDir,
}

async fn harness() -> TestResult<Harness> {
    harness_at(None).await
}

/// The production app, `server::app` with nothing injected, deployed at `public_url`, plus the
/// test routes below, over a fresh database with the default tenant.
async fn harness_at(public_url: Option<&str>) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let sqlite =
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?;
    let tenant = sqlite.ensure_default_tenant(NOW).await?;
    let store = Arc::new(AuthStore {
        sqlite,
        suspended: AtomicBool::new(false),
        refuse_deletes: AtomicBool::new(false),
    });
    let token_path = dir.path().join("setup-token");
    let settings = Arc::new(WebSettings {
        public_url: public_url.map(Url::parse).transpose()?,
        setup_token_path: token_path.clone(),
    });
    let master = MasterKey::generate()?;
    let pepper_subkey = Arc::new(master.api_key_pepper_subkey()?);
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock.clone()),
        entitlements: base.entitlements,
        ingest: base.ingest,
        engine: base.engine,
        committed: base.committed,
        storage: base.storage,
        enrich: base.enrich,
        discord_setup: base.discord_setup,
        health: base.health,
        market_search: base.market_search,
        wallet_status: base.wallet_status,
        public_replay: base.public_replay,
        destination_kinds: base.destination_kinds,
        api_key_pepper: Arc::clone(&pepper_subkey),
        settings: Arc::clone(&settings),
        metrics: base.metrics,
    };
    let test_routes = Router::new()
        .route("/whoami", routing::get(whoami).post(whoami))
        .route("/v1/whoami", routing::get(whoami).post(whoami))
        .route("/v1/rules-write", routing::post(rules_write))
        .route("/v1/owner-only", routing::get(owner_only))
        .with_state(ctx.clone());
    let app = server::app(ctx).merge(with_layers(test_routes, &settings));
    Ok(Harness {
        app,
        store,
        clock,
        tenant,
        token_path,
        master,
        pepper_subkey,
        _dir: dir,
    })
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> TestResult<Answer> {
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1024 * 1024).await?;
        Ok(Answer {
            status,
            headers,
            body,
        })
    }

    /// Creates the Owner with `password`, as setup would.
    async fn owner(&self, password: &str) -> TestResult<UserId> {
        let hash = PasswordHash::hash(&password.to_owned().into())?;
        Ok(self.store.create_owner(self.tenant, &hash, NOW).await?)
    }

    /// Logs in with `password` and returns the answer.
    async fn login(&self, password: &str) -> TestResult<Answer> {
        self.send(form("/login", &[("password", password)])?).await
    }

    /// The tenant's audit actions, oldest first.
    async fn audit(&self) -> TestResult<Vec<AuditAction>> {
        let limit = NonZeroU32::new(100).ok_or("zero")?;
        let mut entries = self.store.audit_entries(self.tenant, limit).await?;
        entries.reverse();
        Ok(entries.into_iter().map(|entry| entry.action).collect())
    }

    fn write_setup_token(&self) -> TestResult<String> {
        let token = SetupToken::generate()?;
        write_private(&self.token_path, token.expose_secret())?;
        Ok(token.expose_secret().to_owned())
    }
}

/// Says who the request acts for: `user <id> <csrf token>` or `key <id> <scopes>`.
async fn whoami(principal: Principal) -> String {
    match principal.actor() {
        Actor::User(user) => format!("user {} {}", user.user(), user.csrf_token()),
        Actor::ApiKey(key) => format!("key {} {}", key.key(), key.grant().scopes()),
    }
}

async fn rules_write(principal: Principal) -> Result<&'static str, Problem> {
    principal.require(ApiScope::RulesWrite)?;
    Ok("allowed")
}

async fn owner_only(principal: Principal) -> Result<&'static str, Problem> {
    principal.owner()?;
    Ok("allowed")
}

/// A logged-in browser: its session cookie and CSRF token.
struct Browser {
    session: String,
    csrf: String,
}

impl Harness {
    /// Logs in with the Owner's password and reads the session's CSRF token.
    async fn browser(&self) -> TestResult<Browser> {
        let answer = self.login(PASSWORD).await?;
        assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text());
        let session = answer.session_cookie().ok_or("no session")?;
        let me = self.send(with_session(get("/whoami")?, &session)?).await?;
        assert_eq!(me.status, StatusCode::OK, "{}", me.text());
        let csrf = me
            .text()
            .split(' ')
            .nth(2)
            .ok_or("no CSRF token")?
            .to_owned();
        Ok(Browser { session, csrf })
    }

    /// Stores a new key with `scopes` (and a source when they include `events:write`).
    async fn key(&self, scopes: &[ApiScope]) -> TestResult<ApiKey> {
        let key = ApiKey::generate()?;
        let scopes: ApiScopes = scopes.iter().copied().collect();
        let source = if scopes.contains(ApiScope::EventsWrite) {
            let name = SourceName::new(&format!("app {}", key.id()))?;
            let source = NewSource { name };
            Some(
                self.store
                    .create_source(self.tenant, &source, &Limits::default(), NOW)
                    .await?,
            )
        } else {
            None
        };
        let new = NewApiKey {
            id: key.id(),
            mac: key.mac(&self.master.api_key_pepper()?),
            grant: KeyGrant::new(scopes, source)?,
            expires_at: None,
        };
        self.store.create_api_key(self.tenant, &new, NOW).await?;
        Ok(key)
    }
}

/// `request` with the session cookie and `csrf` in the CSRF header.
fn with_csrf(request: Request<Body>, browser: &Browser, csrf: &str) -> TestResult<Request<Body>> {
    let mut request = with_session(request, &browser.session)?;
    request.headers_mut().insert("x-csrf-token", csrf.parse()?);
    Ok(request)
}

/// `request` with `Authorization: Bearer <key>`.
fn with_key(mut request: Request<Body>, key: &str) -> TestResult<Request<Body>> {
    request
        .headers_mut()
        .insert(AUTHORIZATION, format!("Bearer {key}").parse()?);
    Ok(request)
}

/// `request` as if it came over a connection from `peer`.
fn from_peer(peer: &str, mut request: Request<Body>) -> TestResult<Request<Body>> {
    let address: SocketAddr = peer.parse()?;
    request.extensions_mut().insert(ConnectInfo(address));
    Ok(request)
}

/// A POST with no Origin, as a non-browser client sends it.
fn bare_post(path: &str) -> TestResult<Request<Body>> {
    Ok(Request::post(path)
        .header(HOST, "localhost:18080")
        .body(Body::empty())?)
}

/// Writes `contents` to `path` with mode 0600, as first boot writes the setup token.
fn write_private(path: &std::path::Path, contents: &str) -> TestResult {
    std::fs::write(path, contents)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// An answer, read whole.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Answer {
    fn header(&self, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or_default()
    }

    /// The session cookie's value this answer sets, if it sets one.
    fn session_cookie(&self) -> Option<String> {
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| value.strip_prefix("__Host-pz_session="))
            .and_then(|rest| rest.split(';').next())
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    }
}

/// A same-site request: the Host the tests use and, for anything but GET, its Origin.
fn request(method: Method, path: &str) -> axum::http::request::Builder {
    let builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(HOST, "localhost:18080");
    if method == Method::GET {
        builder
    } else {
        builder.header(ORIGIN, SITE)
    }
}

fn get(path: &str) -> TestResult<Request<Body>> {
    Ok(request(Method::GET, path).body(Body::empty())?)
}

/// `fields` URL-encoded, as a browser posts a form.
fn encode(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

/// A same-site form post.
fn form(path: &str, fields: &[(&str, &str)]) -> TestResult<Request<Body>> {
    Ok(request(Method::POST, path)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(encode(fields)))?)
}

/// `request` carrying the session cookie `session`.
fn with_session(mut request: Request<Body>, session: &str) -> TestResult<Request<Body>> {
    request
        .headers_mut()
        .insert(COOKIE, format!("__Host-pz_session={session}").parse()?);
    Ok(request)
}

// --- Captured logs ----------------------------------------------------------------------------

/// Every event and span field logged on this thread while it is the default subscriber.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<String>>);

impl Captured {
    fn text(&self) -> String {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn push(&self, metadata: &Metadata<'_>, record: impl FnOnce(&mut dyn Visit)) {
        let mut line = Line(format!("{} {}: ", metadata.level(), metadata.target()));
        record(&mut line);
        let mut text = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        text.push_str(&line.0);
        text.push('\n');
    }
}

struct Line(String);

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let _ = write!(self.0, "{}={value:?} ", field.name());
    }
}

impl Subscriber for Captured {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &Attributes<'_>) -> Id {
        self.push(span.metadata(), |visit| span.record(visit));
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, values: &Record<'_>) {
        let mut line = Line(String::new());
        values.record(&mut line);
        let mut text = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        text.push_str(&line.0);
        text.push('\n');
    }
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        self.push(event.metadata(), |visit| event.record(visit));
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

// --- Setup ------------------------------------------------------------------------------------

#[tokio::test]
async fn setup_needs_the_token_sets_the_password_and_deletes_the_token() -> TestResult {
    let logs = Captured::default();
    let _logging = tracing::subscriber::set_default(logs.clone());
    // tracing-core caches each callsite's interest when the callsite is first hit. While a single
    // dispatcher is registered it asks only the hitting thread's default, so a log line another
    // test hits first would be cached as unwanted and never reach this thread's subscriber. A
    // second live dispatcher makes it ask every registered one.
    let _second_dispatcher = tracing::Dispatch::new(logs.clone());
    let h = harness().await?;
    let token = h.write_setup_token()?;

    for path in ["/setup", "/setup?token=", "/setup?token=wrong"] {
        let answer = h.send(get(path)?).await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
    }
    let wrong = SetupToken::generate()?;
    let answer = h
        .send(get(&format!("/setup?token={}", wrong.expose_secret()))?)
        .await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);

    let page = h.send(get(&format!("/setup?token={token}"))?).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.header(CACHE_CONTROL), Some("no-store"));
    assert!(page.text().contains("name=\"password\""), "{}", page.text());

    let fields = |token: &str, password: &str, confirm: &str| {
        form(
            "/setup",
            &[
                ("token", token),
                ("password", password),
                ("password_confirm", confirm),
            ],
        )
    };
    let refused = h.send(fields("", PASSWORD, PASSWORD)?).await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let refused = h
        .send(fields(wrong.expose_secret(), PASSWORD, PASSWORD)?)
        .await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let mismatch = h
        .send(fields(&token, PASSWORD, "another password")?)
        .await?;
    assert_eq!(mismatch.status, StatusCode::UNPROCESSABLE_ENTITY);
    let short = h.send(fields(&token, "short", "short")?).await?;
    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(h.store.owner_credentials(h.tenant).await?.is_none());
    assert!(h.token_path.exists());

    let mut cross_site = fields(&token, PASSWORD, PASSWORD)?;
    cross_site
        .headers_mut()
        .insert(ORIGIN, "https://evil.example".parse()?);
    assert_eq!(h.send(cross_site).await?.status, StatusCode::FORBIDDEN);

    let done = h.send(fields(&token, PASSWORD, PASSWORD)?).await?;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    assert_eq!(done.header(LOCATION), Some("/login"));
    assert!(!h.token_path.exists(), "the token is deleted after use");
    assert!(h.store.owner_credentials(h.tenant).await?.is_some());
    assert_eq!(h.audit().await?, [AuditAction::Setup]);

    let reused = h
        .send(fields(
            &token,
            "a different password",
            "a different password",
        )?)
        .await?;
    assert_eq!(reused.status, StatusCode::FORBIDDEN);
    let answer = h.send(get(&format!("/setup?token={token}"))?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(h.login(PASSWORD).await?.status, StatusCode::SEE_OTHER);

    let logged = logs.text();
    assert!(!logged.contains(&token), "the token was logged:\n{logged}");
    assert!(
        logged.contains(&h.token_path.display().to_string()),
        "the token's path is logged:\n{logged}"
    );
    Ok(())
}

#[tokio::test]
async fn setup_refuses_a_token_file_it_cannot_use() -> TestResult {
    let h = harness().await?;
    let token = SetupToken::generate()?;
    let link = format!("/setup?token={}", token.expose_secret());
    assert_eq!(
        h.send(get(&link)?).await?.status,
        StatusCode::FORBIDDEN,
        "no file"
    );
    write_private(&h.token_path, "not a token")?;
    assert_eq!(
        h.send(get(&link)?).await?.status,
        StatusCode::FORBIDDEN,
        "malformed"
    );
    write_private(&h.token_path, &format!("{}\n", token.expose_secret()))?;
    assert_eq!(
        h.send(get(&link)?).await?.status,
        StatusCode::OK,
        "a trailing newline"
    );
    h.owner(PASSWORD).await?;
    assert_eq!(
        h.send(get(&link)?).await?.status,
        StatusCode::FORBIDDEN,
        "set up already"
    );
    Ok(())
}

// --- Login ------------------------------------------------------------------------------------

#[tokio::test]
async fn the_login_page_is_a_form_until_setup_is_done() -> TestResult {
    let h = harness().await?;
    let before = h.send(get("/login")?).await?;
    assert_eq!(before.status, StatusCode::OK);
    assert!(before.text().contains("setup-url"), "{}", before.text());
    assert!(!before.text().contains("name=\"password\""));
    assert_eq!(h.login(PASSWORD).await?.status, StatusCode::FORBIDDEN);

    h.owner(PASSWORD).await?;
    let page = h.send(get("/login")?).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.header(CACHE_CONTROL), Some("no-store"));
    assert!(page.text().contains("name=\"password\""), "{}", page.text());
    assert!(page.text().contains("action=\"/login\""));
    Ok(())
}

#[tokio::test]
async fn login_sets_a_host_only_strict_cookie_and_a_new_session_each_time() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let first = h.login(PASSWORD).await?;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    assert_eq!(first.header(LOCATION), Some("/"));
    let cookie = first.header(SET_COOKIE).ok_or("no cookie")?;
    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(
            cookie.split("; ").any(|part| part == attribute),
            "{attribute}: {cookie}"
        );
    }
    assert!(!cookie.contains("Domain"), "{cookie}");
    let first_session = first.session_cookie().ok_or("no session")?;
    let page = h
        .send(with_session(get("/login")?, &first_session)?)
        .await?;
    assert_eq!(
        page.status,
        StatusCode::SEE_OTHER,
        "a live session skips the form"
    );

    let second = h
        .send(with_session(
            form("/login", &[("password", PASSWORD)])?,
            &first_session,
        )?)
        .await?;
    let second_session = second.session_cookie().ok_or("no session")?;
    assert_ne!(first_session, second_session);
    let old = h
        .send(with_session(get("/login")?, &first_session)?)
        .await?;
    assert_eq!(
        old.status,
        StatusCode::OK,
        "the session a login replaces ends"
    );
    let new = h
        .send(with_session(get("/login")?, &second_session)?)
        .await?;
    assert_eq!(new.status, StatusCode::SEE_OTHER);
    assert_eq!(h.audit().await?, [AuditAction::Login, AuditAction::Login]);
    Ok(())
}

#[tokio::test]
async fn wrong_passwords_lock_logins_out_and_failures_are_audited_sparingly() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    for attempt in 0..5 {
        let answer = h.login("not the password").await?;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{attempt}");
        assert!(
            answer.text().contains("Wrong password"),
            "{}",
            answer.text()
        );
        assert_eq!(answer.session_cookie(), None);
    }
    let locked = h.login(PASSWORD).await?;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "even the right password"
    );
    assert_eq!(locked.header(RETRY_AFTER), Some("60"));
    assert!(
        locked.text().contains("Too many login attempts"),
        "{}",
        locked.text()
    );
    assert_eq!(locked.session_cookie(), None);
    h.clock.advance(Duration::from_secs(30));
    let still = h.login(PASSWORD).await?;
    assert_eq!(still.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(still.header(RETRY_AFTER), Some("30"));
    assert_eq!(
        h.audit().await?,
        [AuditAction::LoginFailed, AuditAction::LockedOut],
        "one failure entry a minute and one per lockout"
    );

    h.clock.advance(Duration::from_secs(30));
    assert_eq!(h.login(PASSWORD).await?.status, StatusCode::SEE_OTHER);
    assert_eq!(
        h.audit().await?,
        [
            AuditAction::LoginFailed,
            AuditAction::LockedOut,
            AuditAction::Login
        ]
    );
    Ok(())
}

#[tokio::test]
async fn login_refuses_cross_site_posts_and_malformed_forms() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let mut cross_site = form("/login", &[("password", PASSWORD)])?;
    cross_site
        .headers_mut()
        .insert(ORIGIN, "https://evil.example".parse()?);
    assert_eq!(h.send(cross_site).await?.status, StatusCode::FORBIDDEN);
    let mut no_origin = form("/login", &[("password", PASSWORD)])?;
    no_origin.headers_mut().remove(ORIGIN);
    assert_eq!(h.send(no_origin).await?.status, StatusCode::FORBIDDEN);
    for fields in [
        &[][..],
        &[("password", PASSWORD), ("password", PASSWORD)][..],
        &[("password", PASSWORD), ("next", "/")][..],
    ] {
        let answer = h.send(form("/login", fields)?).await?;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{fields:?}");
    }
    assert_eq!(h.audit().await?, [], "nothing was attempted");
    Ok(())
}

#[tokio::test]
async fn logout_ends_the_session_and_clears_the_cookie() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    let without_token = with_session(
        request(Method::POST, "/logout").body(Body::empty())?,
        &browser.session,
    )?;
    assert_eq!(h.send(without_token).await?.status, StatusCode::FORBIDDEN);
    let still = h
        .send(with_session(get("/whoami")?, &browser.session)?)
        .await?;
    assert_eq!(
        still.status,
        StatusCode::OK,
        "a refused logout ends nothing"
    );

    let logout = request(Method::POST, "/logout").body(Body::empty())?;
    let answer = h.send(with_csrf(logout, &browser, &browser.csrf)?).await?;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(answer.header(LOCATION), Some("/login"));
    let cleared = answer.header(SET_COOKIE).ok_or("no cookie")?;
    assert!(cleared.starts_with("__Host-pz_session=;"), "{cleared}");
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
    let gone = h
        .send(with_session(get("/whoami")?, &browser.session)?)
        .await?;
    assert_eq!(gone.status, StatusCode::SEE_OTHER);
    assert_eq!(gone.header(LOCATION), Some("/login"));

    let htmx = request(Method::POST, "/logout")
        .header("hx-request", "true")
        .body(Body::empty())?;
    let answer = h.send(with_session(htmx, &browser.session)?).await?;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "no session left: just clear the cookie"
    );
    assert_eq!(answer.header("hx-redirect"), Some("/login"));
    assert_eq!(h.audit().await?, [AuditAction::Login, AuditAction::Logout]);
    Ok(())
}

#[tokio::test]
async fn csrf_missing_wrong_or_cross_site_is_403() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    let other = h.browser().await?;
    assert_ne!(browser.csrf, other.csrf);
    let post = || request(Method::POST, "/whoami").body(Body::empty());

    let missing = with_session(post()?, &browser.session)?;
    assert_eq!(
        h.send(missing).await?.status,
        StatusCode::FORBIDDEN,
        "missing"
    );
    for wrong in [other.csrf.as_str(), "x", ""] {
        let answer = h.send(with_csrf(post()?, &browser, wrong)?).await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "wrong: {wrong:?}");
    }
    for (name, value) in [
        ("origin", "https://evil.example"),
        ("origin", "null"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-site", "same-site"),
    ] {
        let mut request = with_csrf(post()?, &browser, &browser.csrf)?;
        request.headers_mut().insert(name, value.parse()?);
        let answer = h.send(request).await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{name}: {value}");
    }
    let unknown = with_csrf(bare_post("/whoami")?, &browser, &browser.csrf)?;
    assert_eq!(
        h.send(unknown).await?.status,
        StatusCode::FORBIDDEN,
        "no Origin"
    );

    let allowed = h.send(with_csrf(post()?, &browser, &browser.csrf)?).await?;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.text());
    let mut fetch_metadata = with_csrf(bare_post("/whoami")?, &browser, &browser.csrf)?;
    fetch_metadata
        .headers_mut()
        .insert("sec-fetch-site", "same-origin".parse()?);
    assert_eq!(h.send(fetch_metadata).await?.status, StatusCode::OK);
    let read = h
        .send(with_session(get("/whoami")?, &browser.session)?)
        .await?;
    assert_eq!(read.status, StatusCode::OK, "GET needs no token");
    Ok(())
}

#[tokio::test]
async fn api_keys_skip_csrf_and_never_read_cookies() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    let reader = h.key(&[ApiScope::AlertsRead]).await?;
    let writer = h
        .key(&[ApiScope::EventsWrite, ApiScope::RulesWrite])
        .await?;

    let answer = h
        .send(with_key(bare_post("/v1/whoami")?, reader.expose_secret())?)
        .await?;
    assert_eq!(answer.status, StatusCode::OK, "no Origin, no CSRF token");
    assert_eq!(answer.text(), format!("key {} alerts:read", reader.id()));
    let with_cookie = with_session(bare_post("/v1/whoami")?, &browser.session)?;
    let answer = h
        .send(with_key(with_cookie, reader.expose_secret())?)
        .await?;
    assert_eq!(
        answer.text(),
        format!("key {} alerts:read", reader.id()),
        "the key, not the session"
    );

    let other = ApiKey::generate()?;
    let wrong_secret = format!("pzk_{}_{}", reader.id(), URL_SAFE_NO_PAD.encode([0x5a; 32]));
    let parsed = ApiKey::parse(&wrong_secret)?;
    assert_eq!(
        parsed.id(),
        reader.id(),
        "the fixture names the reader's key"
    );
    assert_ne!(wrong_secret, reader.expose_secret(), "with another secret");
    for bad in [wrong_secret.as_str(), "pzk_nope", other.expose_secret()] {
        let request = with_csrf(
            request(Method::POST, "/v1/whoami").body(Body::empty())?,
            &browser,
            &browser.csrf,
        )?;
        let answer = h.send(with_key(request, bad)?).await?;
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "a bad key never falls back to the cookie"
        );
        assert_eq!(answer.header(WWW_AUTHENTICATE), Some("Bearer"));
    }
    let mut basic = with_session(get("/v1/whoami")?, &browser.session)?;
    basic
        .headers_mut()
        .insert(AUTHORIZATION, "Basic b3duZXI6cHc=".parse()?);
    assert_eq!(h.send(basic).await?.status, StatusCode::UNAUTHORIZED);

    let scoped = |key: &ApiKey| with_key(bare_post("/v1/rules-write")?, key.expose_secret());
    let refused = h.send(scoped(&reader)?).await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.header(CONTENT_TYPE),
        Some("application/problem+json")
    );
    assert!(
        refused.text().contains("/forbidden-scope"),
        "{}",
        refused.text()
    );
    assert_eq!(h.send(scoped(&writer)?).await?.status, StatusCode::OK);
    let owner_post = with_csrf(
        request(Method::POST, "/v1/rules-write").body(Body::empty())?,
        &browser,
        &browser.csrf,
    )?;
    assert_eq!(
        h.send(owner_post).await?.status,
        StatusCode::OK,
        "an Owner session has every scope"
    );
    let key_as_owner = with_key(get("/v1/owner-only")?, writer.expose_secret())?;
    assert_eq!(h.send(key_as_owner).await?.status, StatusCode::FORBIDDEN);
    let session_as_owner = with_session(get("/v1/owner-only")?, &browser.session)?;
    assert_eq!(h.send(session_as_owner).await?.status, StatusCode::OK);

    h.store.revoke_api_key(h.tenant, reader.id(), NOW).await?;
    let revoked = h
        .send(with_key(get("/v1/whoami")?, reader.expose_secret())?)
        .await?;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn requests_without_a_credential_get_the_login_page_or_401() -> TestResult {
    let h = harness().await?;
    let page = h.send(get("/whoami")?).await?;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.header(LOCATION), Some("/login"));
    let api = h.send(get("/v1/whoami")?).await?;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.header(CONTENT_TYPE), Some("application/problem+json"));
    assert_eq!(api.header(WWW_AUTHENTICATE), Some("Bearer"));
    let post = h
        .send(request(Method::POST, "/whoami").body(Body::empty())?)
        .await?;
    assert_eq!(
        post.status,
        StatusCode::UNAUTHORIZED,
        "only page reads are redirected"
    );
    let forged = h
        .send(with_session(
            get("/v1/whoami")?,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )?)
        .await?;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn sessions_end_after_eight_idle_hours_or_seven_days() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let read =
        |session: &str| -> TestResult<Request<Body>> { with_session(get("/v1/whoami")?, session) };

    let idle = h.browser().await?;
    let just_under = 8 * HOUR - MINUTE;
    h.clock.advance(just_under);
    assert_eq!(h.send(read(&idle.session)?).await?.status, StatusCode::OK);
    h.clock.advance(just_under);
    assert_eq!(
        h.send(read(&idle.session)?).await?.status,
        StatusCode::OK,
        "each use moves the idle expiry"
    );
    h.clock.advance(8 * HOUR);
    assert_eq!(
        h.send(read(&idle.session)?).await?.status,
        StatusCode::UNAUTHORIZED
    );

    let busy = h.browser().await?;
    for _ in 0..23 {
        h.clock.advance(7 * HOUR);
        assert_eq!(h.send(read(&busy.session)?).await?.status, StatusCode::OK);
    }
    h.clock.advance(7 * HOUR);
    assert_eq!(
        h.send(read(&busy.session)?).await?.status,
        StatusCode::UNAUTHORIZED,
        "seven days however busy"
    );
    Ok(())
}

#[tokio::test]
async fn a_suspended_tenant_is_refused_with_its_problem() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    let key = h.key(&[ApiScope::AlertsRead]).await?;
    h.store.suspended.store(true, Ordering::SeqCst);
    for request in [
        with_session(get("/v1/whoami")?, &browser.session)?,
        with_key(get("/v1/whoami")?, key.expose_secret())?,
    ] {
        let answer = h.send(request).await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert!(
            answer.text().contains("/tenant-suspended"),
            "{}",
            answer.text()
        );
    }
    Ok(())
}

#[tokio::test]
async fn keys_made_with_the_master_keys_pepper_verify_through_the_subkey() -> TestResult {
    let h = harness().await?;
    let key = ApiKey::generate()?;
    assert_eq!(
        key.mac(&ApiKeyPepper::from_bytes(&h.pepper_subkey)),
        key.mac(&h.master.api_key_pepper()?),
        "the web's pepper is the master key's"
    );
    let stored = h.key(&[ApiScope::AlertsRead]).await?;
    let answer = h
        .send(with_key(get("/v1/whoami")?, stored.expose_secret())?)
        .await?;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());

    let other_master = MasterKey::generate()?;
    let foreign = ApiKey::generate()?;
    let new = NewApiKey {
        id: foreign.id(),
        mac: foreign.mac(&other_master.api_key_pepper()?),
        grant: KeyGrant::new(ApiScopes::empty().with(ApiScope::AlertsRead), None)?,
        expires_at: None,
    };
    h.store.create_api_key(h.tenant, &new, NOW).await?;
    let answer = h
        .send(with_key(get("/v1/whoami")?, foreign.expose_secret())?)
        .await?;
    assert_eq!(
        answer.status,
        StatusCode::UNAUTHORIZED,
        "another instance's pepper"
    );
    Ok(())
}

#[tokio::test]
async fn metrics_need_the_owner_unless_the_client_is_on_loopback() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    let key = h.key(ApiScope::ALL).await?;
    let remote = |request: Request<Body>| from_peer("192.0.2.1:443", request);
    let is_metrics = |answer: &Answer| {
        answer.header(CONTENT_TYPE) == Some("text/plain; version=0.0.4; charset=utf-8")
    };

    let local = h
        .send(from_peer("127.0.0.1:50000", get("/metrics")?)?)
        .await?;
    assert_eq!(local.status, StatusCode::OK);
    assert!(is_metrics(&local));

    let owner = h
        .send(remote(with_session(get("/metrics")?, &browser.session)?)?)
        .await?;
    assert_eq!(owner.status, StatusCode::OK, "{}", owner.text());
    assert!(is_metrics(&owner));

    let with_key_only = h
        .send(remote(with_key(get("/metrics")?, key.expose_secret())?)?)
        .await?;
    assert_eq!(
        with_key_only.status,
        StatusCode::FORBIDDEN,
        "a key is not the Owner"
    );
    assert!(
        with_key_only.text().contains("/forbidden-scope"),
        "{}",
        with_key_only.text()
    );

    let nobody = h.send(remote(get("/metrics")?)?).await?;
    assert_eq!(
        nobody.status,
        StatusCode::UNAUTHORIZED,
        "no redirect to the login page"
    );
    assert!(
        nobody.text().contains("/unauthenticated"),
        "{}",
        nobody.text()
    );

    h.clock.advance(8 * HOUR);
    let expired = h
        .send(remote(with_session(get("/metrics")?, &browser.session)?)?)
        .await?;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    for answer in [&with_key_only, &nobody, &expired] {
        assert!(!is_metrics(answer));
    }
    Ok(())
}

// --- Review round 1 -----------------------------------------------------------------------------

/// A same-site form post to `path` from `host` with `origin` and, when given, `Sec-Fetch-Site`.
fn form_from(
    path: &str,
    fields: &[(&str, &str)],
    host: &str,
    origin: &str,
    fetch_site: Option<&str>,
) -> TestResult<Request<Body>> {
    let mut request = form(path, fields)?;
    let headers = request.headers_mut();
    headers.insert(HOST, host.parse()?);
    headers.insert(ORIGIN, origin.parse()?);
    if let Some(site) = fetch_site {
        headers.insert("sec-fetch-site", site.parse()?);
    }
    Ok(request)
}

#[tokio::test]
async fn native_form_posts_with_a_null_origin_need_same_origin_fetch_metadata() -> TestResult {
    let h = harness().await?;
    let token = h.write_setup_token()?;
    let setup = [
        ("token", token.as_str()),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let host = "localhost:18080";
    for fetch_site in [None, Some("cross-site"), Some("same-site"), Some("none")] {
        let answer = h
            .send(form_from("/setup", &setup, host, "null", fetch_site)?)
            .await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{fetch_site:?}");
    }
    let done = h
        .send(form_from(
            "/setup",
            &setup,
            host,
            "null",
            Some("same-origin"),
        )?)
        .await?;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());

    let login = [("password", PASSWORD)];
    let refused = h
        .send(form_from("/login", &login, host, "null", None)?)
        .await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "a null origin alone");
    let cross = h
        .send(form_from(
            "/login",
            &login,
            host,
            "https://evil.example",
            Some("cross-site"),
        )?)
        .await?;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);
    let answer = h
        .send(form_from(
            "/login",
            &login,
            host,
            "null",
            Some("same-origin"),
        )?)
        .await?;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text());
    assert!(answer.session_cookie().is_some());
    Ok(())
}

#[tokio::test]
async fn an_https_deployment_refuses_its_http_origin() -> TestResult {
    let h = harness_at(Some("https://alerts.example.com/")).await?;
    h.owner(PASSWORD).await?;
    let login = [("password", PASSWORD)];
    let public_host = "alerts.example.com";
    let downgraded = h
        .send(form_from(
            "/login",
            &login,
            public_host,
            "http://alerts.example.com",
            None,
        )?)
        .await?;
    assert_eq!(
        downgraded.status,
        StatusCode::FORBIDDEN,
        "http is another origin"
    );
    assert!(
        !downgraded.text().contains("POLYZING_PUBLIC_URL"),
        "the public URL is set: {}",
        downgraded.text()
    );
    let rewritten = h
        .send(form_from(
            "/login",
            &login,
            "127.0.0.1:18080",
            "http://alerts.example.com",
            None,
        )?)
        .await?;
    assert_eq!(rewritten.status, StatusCode::FORBIDDEN);
    let public = h
        .send(form_from(
            "/login",
            &login,
            "127.0.0.1:18080",
            "https://alerts.example.com",
            None,
        )?)
        .await?;
    assert_eq!(
        public.status,
        StatusCode::SEE_OTHER,
        "the public origin, Host rewritten"
    );
    let local = h
        .send(form_from(
            "/login",
            &login,
            "127.0.0.1:18080",
            "http://127.0.0.1:18080",
            None,
        )?)
        .await?;
    assert_eq!(
        local.status,
        StatusCode::SEE_OTHER,
        "direct loopback access"
    );
    Ok(())
}

#[tokio::test]
async fn without_a_public_url_only_loopback_origins_are_this_site() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let login = [("password", PASSWORD)];
    for (host, origin) in [
        ("alerts.example.com", "https://alerts.example.com"),
        ("alerts.example.com", "http://alerts.example.com"),
        ("127.0.0.1:18080", "https://127.0.0.1:18080"),
        ("evil.example:18080", "http://evil.example:18080"),
    ] {
        let answer = h
            .send(form_from("/login", &login, host, origin, None)?)
            .await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{origin} to {host}");
        assert!(
            answer
                .text()
                .contains("remote access needs POLYZING_PUBLIC_URL"),
            "{origin} to {host}: {}",
            answer.text()
        );
    }
    for (host, origin) in [
        ("localhost:18080", "http://localhost:18080"),
        ("127.0.0.1:18080", "http://127.0.0.1:18080"),
        ("[::1]:18080", "http://[::1]:18080"),
    ] {
        let answer = h
            .send(form_from("/login", &login, host, origin, None)?)
            .await?;
        assert_eq!(answer.status, StatusCode::SEE_OTHER, "{origin} to {host}");
    }
    Ok(())
}

#[tokio::test]
async fn a_session_that_cannot_be_deleted_is_not_reported_as_ended() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    h.store.refuse_deletes.store(true, Ordering::SeqCst);

    let logout = request(Method::POST, "/logout").body(Body::empty())?;
    let answer = h.send(with_csrf(logout, &browser, &browser.csrf)?).await?;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.header(SET_COOKIE), None, "the cookie is kept");
    let still = h
        .send(with_session(get("/whoami")?, &browser.session)?)
        .await?;
    assert_eq!(still.status, StatusCode::OK);

    let rotation = with_session(form("/login", &[("password", PASSWORD)])?, &browser.session)?;
    let answer = h.send(rotation).await?;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        answer.session_cookie(),
        None,
        "no new session beside the old one"
    );
    assert_eq!(
        h.audit().await?,
        [AuditAction::Login],
        "only the first login"
    );

    h.store.refuse_deletes.store(false, Ordering::SeqCst);
    let logout = request(Method::POST, "/logout").body(Body::empty())?;
    let answer = h.send(with_csrf(logout, &browser, &browser.csrf)?).await?;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(h.audit().await?, [AuditAction::Login, AuditAction::Logout]);
    Ok(())
}

#[tokio::test]
async fn an_authorization_header_never_touches_the_session_cookie() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    let key = h.key(&[ApiScope::AlertsRead]).await?;
    let bad = "pzk_nope";

    let logout = request(Method::POST, "/logout").body(Body::empty())?;
    let answer = h
        .send(with_key(with_csrf(logout, &browser, &browser.csrf)?, bad)?)
        .await?;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.header(SET_COOKIE), None);
    let logout = request(Method::POST, "/logout").body(Body::empty())?;
    let answer = h
        .send(with_key(
            with_csrf(logout, &browser, &browser.csrf)?,
            key.expose_secret(),
        )?)
        .await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.header(SET_COOKIE), None);

    let page = h
        .send(with_key(
            with_session(get("/login")?, &browser.session)?,
            bad,
        )?)
        .await?;
    assert_eq!(
        page.status,
        StatusCode::UNAUTHORIZED,
        "not a redirect from the cookie"
    );
    assert_eq!(page.header(LOCATION), None);
    assert_eq!(page.header(SET_COOKIE), None);

    let login = with_session(form("/login", &[("password", PASSWORD)])?, &browser.session)?;
    let answer = h.send(with_key(login, bad)?).await?;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.header(SET_COOKIE), None);

    let still = h
        .send(with_session(get("/whoami")?, &browser.session)?)
        .await?;
    assert_eq!(still.status, StatusCode::OK, "the session is untouched");
    assert_eq!(h.audit().await?, [AuditAction::Login]);
    Ok(())
}

#[tokio::test]
async fn a_suspended_tenant_cannot_log_in() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    h.store.suspended.store(true, Ordering::SeqCst);
    let answer = h.login(PASSWORD).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.session_cookie(), None);
    assert_eq!(h.audit().await?, []);
    Ok(())
}

#[tokio::test]
async fn a_suspended_tenant_cannot_be_set_up() -> TestResult {
    let h = harness().await?;
    let token = h.write_setup_token()?;
    h.store.suspended.store(true, Ordering::SeqCst);
    let page = h.send(get(&format!("/setup?token={token}"))?).await?;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    let fields = [
        ("token", token.as_str()),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let answer = h.send(form("/setup", &fields)?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(
        h.store.owner_credentials(h.tenant).await?.is_none(),
        "no Owner"
    );
    assert!(h.token_path.exists(), "the token is kept for later");
    Ok(())
}

#[tokio::test]
async fn setup_refuses_a_token_file_others_can_read_or_a_symlink() -> TestResult {
    let h = harness().await?;
    let token = h.write_setup_token()?;
    let link = format!("/setup?token={token}");
    assert_eq!(h.send(get(&link)?).await?.status, StatusCode::OK, "0600");

    for mode in [0o640, 0o604, 0o700, 0o660] {
        std::fs::set_permissions(&h.token_path, std::fs::Permissions::from_mode(mode))?;
        let answer = h.send(get(&link)?).await?;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{mode:o}");
    }
    std::fs::set_permissions(&h.token_path, std::fs::Permissions::from_mode(0o400))?;
    assert_eq!(
        h.send(get(&link)?).await?.status,
        StatusCode::OK,
        "0400 is stricter"
    );

    let target = h.token_path.with_file_name("elsewhere");
    std::fs::rename(&h.token_path, &target)?;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::symlink(&target, &h.token_path)?;
    let answer = h.send(get(&link)?).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "a symlink");
    Ok(())
}

#[tokio::test]
async fn logging_in_with_the_cookie_of_an_ended_session_starts_a_new_one() -> TestResult {
    let h = harness().await?;
    h.owner(PASSWORD).await?;
    let browser = h.browser().await?;
    let logout = request(Method::POST, "/logout").body(Body::empty())?;
    let answer = h.send(with_csrf(logout, &browser, &browser.csrf)?).await?;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);

    let again = with_session(form("/login", &[("password", PASSWORD)])?, &browser.session)?;
    let answer = h.send(again).await?;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.text());
    let session = answer.session_cookie().ok_or("no new session cookie")?;
    assert_ne!(session, browser.session);
    let me = h.send(with_session(get("/whoami")?, &session)?).await?;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(
        h.audit().await?,
        [AuditAction::Login, AuditAction::Logout, AuditAction::Login]
    );
    Ok(())
}
