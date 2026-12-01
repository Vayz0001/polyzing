//! The auth contract suite (U09): users, sessions, sources, API keys and the audit log.

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKeyMac, PasswordHash, SessionTokenHash};
use polyzing_core::entitlements::{Cap, LimitExceeded, LimitKind, Limits};
use polyzing_core::ids::{ApiKeyId, SourceId, TenantId, UserId};

use crate::auth::{
    ApiKeyStore, ApiKeySummary, ApiScope, ApiScopes, AuditAction, AuditActor, AuditEntry, AuditLog,
    AuditTarget, CredentialRevision, CsrfToken, KeyGrant, KeyUse, NewApiKey, NewSession, NewSource,
    Role, SessionStore, SourceName, SourcePatch, SourceStatus, SourceStore, StoredAuditEntry,
    StoredSession, StoredSource, StoredUser, UserStore,
};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::{StoreError, StoreResult};
use crate::tenancy::{TenantSlug, TenantStore};

/// When the suite starts; stores never read a clock.
const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
/// A session's idle timeout and lifetime (A §9).
const IDLE: Duration = Duration::from_secs(8 * 3600);
const LIFETIME: Duration = Duration::from_secs(7 * 86_400);
const MILLI: Duration = Duration::from_millis(1);
const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(86_400);

/// Well-formed argon2id hashes; the suite stores them and never verifies a password.
const PHC_A: &str = concat!(
    "$argon2id$v=19$m=19456,t=2,p=1$",
    "q+dgdmqTlgnIls3JfkLdOg$",
    "MVG+k552CEG96Rn1Skw9VPP7drdyfA97dJjWmLoGHh4"
);
const PHC_B: &str = concat!(
    "$argon2id$v=19$m=19456,t=2,p=1$",
    "+cUud3uneiCqjRf6daILRQ$",
    "G8MqTCVc491diZ6KFwdVdc8RYtYZad1pfg3g0Mp1Jos"
);
const PHC_C: &str = concat!(
    "$argon2id$v=19$m=19456,t=2,p=1$",
    "Yak3A1Y0/SBaVrGLl3qziQ$",
    "pX/sT2AA+tHWardEzPnODBs/Jjl0mrkAlHUwGWZv7Xs"
);

/// `T0` plus `offset`.
fn at(offset: Duration) -> UtcMillis {
    T0.saturating_add(offset)
}

/// One millisecond before `time`.
fn just_before(time: UtcMillis) -> UtcMillis {
    time.saturating_sub(MILLI)
}

fn password(suite: &Suite, phc: &str) -> Result<PasswordHash, ContractFailure> {
    PasswordHash::parse(phc).map_err(|error| suite.failure("a valid PHC string", error))
}

fn tenant_slug(suite: &Suite, slug: &str) -> Result<TenantSlug, ContractFailure> {
    TenantSlug::new(slug).map_err(|error| suite.failure("a valid slug", error))
}

fn source_name(suite: &Suite, name: &str) -> Result<SourceName, ContractFailure> {
    SourceName::new(name).map_err(|error| suite.failure("a valid source name", error))
}

fn scopes(list: &[ApiScope]) -> ApiScopes {
    list.iter().copied().collect()
}

fn grant(
    suite: &Suite,
    list: &[ApiScope],
    source: Option<SourceId>,
) -> Result<KeyGrant, ContractFailure> {
    KeyGrant::new(scopes(list), source).map_err(|error| suite.failure("a valid grant", error))
}

/// A session of `user` at credential revision `revision`, whose token hash and CSRF token are
/// made of `n`.
fn new_session(
    n: u8,
    user: UserId,
    revision: CredentialRevision,
    created_at: UtcMillis,
) -> NewSession {
    NewSession {
        token: SessionTokenHash::from_bytes([n; 32]),
        user,
        credential_revision: revision,
        csrf: CsrfToken::from_bytes([!n; CsrfToken::LEN]),
        created_at,
        idle_timeout: IDLE,
        absolute_expires_at: created_at.saturating_add(LIFETIME),
    }
}

fn new_key(n: u8, grant: KeyGrant, expires_at: Option<UtcMillis>) -> NewApiKey {
    NewApiKey {
        id: ApiKeyId::from_bytes([n; 10]),
        mac: ApiKeyMac::from_bytes([n; 32]),
        grant,
        expires_at,
    }
}

/// The credential revision of `tenant`'s Owner.
async fn revision<S: UserStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
) -> Result<CredentialRevision, ContractFailure> {
    suite
        .ok("owner_credentials", store.owner_credentials(tenant).await)?
        .map(|credentials| credentials.revision)
        .ok_or_else(|| suite.failure("the owner's credentials", "None"))
}

/// Fails unless `result` is the error `expected` names and `matches` accepts.
fn refused<T>(
    suite: &Suite,
    expected: &str,
    result: StoreResult<T>,
    matches: impl FnOnce(&StoreError) -> bool,
) -> Result<(), ContractFailure> {
    match result {
        Err(error) if matches(&error) => Ok(()),
        Err(error) => Err(suite.failure(expected, format_args!("{error:?}"))),
        Ok(_) => Err(suite.failure(expected, "success")),
    }
}

fn not_found<T>(suite: &Suite, result: StoreResult<T>) -> Result<(), ContractFailure> {
    refused(suite, "StoreError::NotFound", result, |error| {
        matches!(error, StoreError::NotFound)
    })
}

fn conflict<T>(suite: &Suite, result: StoreResult<T>) -> Result<(), ContractFailure> {
    refused(suite, "StoreError::Conflict", result, |error| {
        matches!(error, StoreError::Conflict)
    })
}

/// The session of `token` live at `now`.
async fn live<S: SessionStore>(
    suite: &Suite,
    store: &S,
    token: &SessionTokenHash,
    now: UtcMillis,
) -> Result<StoredSession, ContractFailure> {
    suite
        .ok("session", store.session(token, now).await)?
        .ok_or_else(|| suite.failure(format_args!("a live session at {now:?}"), "None"))
}

/// Fails unless no session of `token` is live at `now`.
async fn gone<S: SessionStore>(
    suite: &Suite,
    store: &S,
    token: &SessionTokenHash,
    now: UtcMillis,
) -> Result<(), ContractFailure> {
    match suite.ok("session", store.session(token, now).await)? {
        None => Ok(()),
        Some(session) => Err(suite.failure(
            format_args!("no live session at {now:?}"),
            format_args!(
                "a session of {} going idle at {:?}",
                session.user, session.idle_expires_at
            ),
        )),
    }
}

/// The tenant and grant of the key `id` usable at `now`, after checking its MAC.
async fn usable<S: ApiKeyStore>(
    suite: &Suite,
    store: &S,
    key: &NewApiKey,
    now: UtcMillis,
) -> Result<(TenantId, KeyGrant), ContractFailure> {
    let stored = suite
        .ok("api_key", store.api_key(key.id, now).await)?
        .ok_or_else(|| suite.failure(format_args!("a usable key at {now:?}"), "None"))?;
    suite.eq("key id", &key.id, &stored.id)?;
    suite.eq("key MAC", &key.mac, &stored.mac)?;
    suite.eq("key expiry", &key.expires_at, &stored.expires_at)?;
    Ok((stored.tenant, stored.grant))
}

/// Fails unless the key `id` is unusable at `now`.
async fn unusable<S: ApiKeyStore>(
    suite: &Suite,
    store: &S,
    id: ApiKeyId,
    now: UtcMillis,
) -> Result<(), ContractFailure> {
    match suite.ok("api_key", store.api_key(id, now).await)? {
        None => Ok(()),
        Some(key) => Err(suite.failure(
            format_args!("no usable key at {now:?}"),
            format_args!("a key of {} with {:?}", key.tenant, key.grant),
        )),
    }
}

fn summary(key: &NewApiKey, created_at: UtcMillis) -> ApiKeySummary {
    ApiKeySummary {
        id: key.id,
        grant: key.grant,
        created_at,
        expires_at: key.expires_at,
        revoked_at: None,
        last_used_at: None,
    }
}

fn stored_entry(entry: &AuditEntry) -> StoredAuditEntry {
    StoredAuditEntry {
        actor: entry.actor,
        action: entry.action,
        target: entry.target,
        at: entry.at,
    }
}

/// Runs the auth suite against `backend`. Cases:
/// - one owner per tenant;
/// - sessions at their idle and absolute expiry edges;
/// - `set_password` deletes the user's sessions in its own transaction: reopen the store right
///   after it, and the old session token is rejected;
/// - a revoked or expired key, or one whose source was deleted, is not returned;
/// - credential lookups return the row's own tenant;
/// - two-tenant isolation of every read.
///
/// Sources (names unique per tenant, the plan limit), key uses and the audit log are covered
/// too, including the entry each mutation writes with its change. Tenant a's owner holds the expiry cases' sessions; tenant b's owner the logout and
/// password cases', so every count is exact.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_auth<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: ApiKeyStore + AuditLog + SessionStore + SourceStore + TenantStore + UserStore,
{
    let mut suite = Suite::new("auth");
    let store = suite.ok("open", backend.open().await)?;
    let a = suite.ok(
        "ensure_default_tenant",
        store.ensure_default_tenant(T0).await,
    )?;
    let slug = TenantSlug::new("second").map_err(|error| suite.failure("a valid slug", error))?;
    let b = suite.ok("create_tenant", store.create_tenant(&slug, T0).await)?;
    let (password_a, password_b, password_c) = (
        password(&suite, PHC_A)?,
        password(&suite, PHC_B)?,
        password(&suite, PHC_C)?,
    );

    suite.case("a tenant has no owner before setup");
    let credentials = suite.ok("owner_credentials", store.owner_credentials(a).await)?;
    suite.eq("credentials before setup", &true, &credentials.is_none())?;

    suite.case("one owner per tenant");
    let owner_a = suite.ok(
        "create_owner",
        store
            .create_owner(a, &password_a, AuditActor::System, T0)
            .await,
    )?;
    conflict(
        &suite,
        store
            .create_owner(a, &password_b, AuditActor::System, T0)
            .await,
    )?;
    let owner_b = suite.ok(
        "create_owner",
        store
            .create_owner(b, &password_b, AuditActor::System, T0)
            .await,
    )?;
    if owner_a == owner_b {
        return Err(suite.failure("a new user id", owner_b));
    }
    for (tenant, owner, password) in [(a, owner_a, &password_a), (b, owner_b, &password_b)] {
        let credentials = suite
            .ok("owner_credentials", store.owner_credentials(tenant).await)?
            .ok_or_else(|| suite.failure("the owner's credentials", "None"))?;
        suite.eq("owner", &owner, &credentials.user)?;
        suite.eq("owner's password", password, &credentials.password)?;
        let role = suite.ok("role", store.role(tenant, owner).await)?;
        suite.eq("owner's role", &Some(Role::Owner), &role)?;
        let user = suite.ok("user", store.user(tenant, owner).await)?;
        let expected = StoredUser {
            id: owner,
            created_at: T0,
            password_changed_at: Some(T0),
        };
        suite.eq("owner", &Some(expected), &user)?;
    }
    let (rev_a, rev_b) = (
        revision(&suite, &store, a).await?,
        revision(&suite, &store, b).await?,
    );

    suite.case("a session is live until its idle expiry");
    let s1 = new_session(1, owner_a, rev_a, T0);
    suite.ok(
        "create_session",
        store.create_session(a, &s1, AuditActor::System).await,
    )?;
    let session = live(&suite, &store, &s1.token, T0).await?;
    suite.eq("tenant", &a, &session.tenant)?;
    suite.eq("user", &owner_a, &session.user)?;
    suite.eq("CSRF token", &s1.csrf, &session.csrf)?;
    suite.eq("created at", &T0, &session.created_at)?;
    suite.eq("idle expiry", &at(IDLE), &session.idle_expires_at)?;
    suite.eq(
        "absolute expiry",
        &at(LIFETIME),
        &session.absolute_expires_at,
    )?;
    live(&suite, &store, &s1.token, just_before(at(IDLE))).await?;
    gone(&suite, &store, &s1.token, at(IDLE)).await?;
    not_found(&suite, store.touch_session(a, &s1.token, at(IDLE)).await)?;
    gone(&suite, &store, &s1.token, at(IDLE)).await?;

    suite.case("a touch moves the idle expiry forward");
    let s2 = new_session(2, owner_a, rev_a, T0);
    suite.ok(
        "create_session",
        store.create_session(a, &s2, AuditActor::System).await,
    )?;
    let touched = just_before(at(IDLE));
    suite.ok(
        "touch_session",
        store.touch_session(a, &s2.token, touched).await,
    )?;
    let session = live(&suite, &store, &s2.token, at(IDLE)).await?;
    suite.eq(
        "idle expiry",
        &touched.saturating_add(IDLE),
        &session.idle_expires_at,
    )?;
    live(
        &suite,
        &store,
        &s2.token,
        just_before(touched.saturating_add(IDLE)),
    )
    .await?;
    gone(&suite, &store, &s2.token, touched.saturating_add(IDLE)).await?;

    suite.case("a session ends at its absolute expiry however recently touched");
    let absolute = at(IDLE + IDLE / 2);
    let s3 = NewSession {
        absolute_expires_at: absolute,
        ..new_session(3, owner_a, rev_a, T0)
    };
    suite.ok(
        "create_session",
        store.create_session(a, &s3, AuditActor::System).await,
    )?;
    let touched = at(IDLE / 2);
    suite.ok(
        "touch_session",
        store.touch_session(a, &s3.token, touched).await,
    )?;
    let session = live(&suite, &store, &s3.token, touched).await?;
    suite.eq("idle expiry", &absolute, &session.idle_expires_at)?;
    suite.ok(
        "touch_session",
        store
            .touch_session(a, &s3.token, just_before(absolute))
            .await,
    )?;
    live(&suite, &store, &s3.token, just_before(absolute)).await?;
    gone(&suite, &store, &s3.token, absolute).await?;
    let s4 = NewSession {
        idle_timeout: LIFETIME,
        absolute_expires_at: at(IDLE),
        ..new_session(4, owner_a, rev_a, T0)
    };
    suite.ok(
        "create_session",
        store.create_session(a, &s4, AuditActor::System).await,
    )?;
    let session = live(&suite, &store, &s4.token, T0).await?;
    suite.eq(
        "idle expiry capped at creation",
        &at(IDLE),
        &session.idle_expires_at,
    )?;
    let s5 = NewSession {
        idle_timeout: Duration::ZERO,
        ..new_session(5, owner_a, rev_a, T0)
    };
    suite.ok(
        "create_session",
        store.create_session(a, &s5, AuditActor::System).await,
    )?;
    gone(&suite, &store, &s5.token, T0).await?;

    suite.case("logout deletes one session, log out everywhere the rest");
    let s6 = new_session(6, owner_b, rev_b, T0);
    let s7 = new_session(7, owner_b, rev_b, T0);
    for session in [&s6, &s7] {
        suite.ok(
            "create_session",
            store.create_session(b, session, AuditActor::System).await,
        )?;
    }
    conflict(
        &suite,
        store.create_session(b, &s6, AuditActor::System).await,
    )?;
    suite.ok(
        "delete_session",
        store
            .delete_session(b, &s6.token, AuditActor::System, T0)
            .await,
    )?;
    gone(&suite, &store, &s6.token, T0).await?;
    live(&suite, &store, &s7.token, T0).await?;
    not_found(
        &suite,
        store
            .delete_session(b, &s6.token, AuditActor::System, T0)
            .await,
    )?;
    let deleted = suite.ok(
        "delete_user_sessions",
        store
            .delete_user_sessions(b, owner_b, AuditActor::System, T0)
            .await,
    )?;
    suite.eq("sessions deleted", &1, &deleted)?;
    gone(&suite, &store, &s7.token, T0).await?;
    let deleted = suite.ok(
        "delete_user_sessions",
        store
            .delete_user_sessions(b, owner_b, AuditActor::System, T0)
            .await,
    )?;
    suite.eq("sessions deleted", &0, &deleted)?;

    suite.case("set_password deletes the user's sessions in its own transaction");
    let changed = at(MINUTE);
    let s8 = new_session(8, owner_b, rev_b, T0);
    let s9 = new_session(9, owner_b, rev_b, T0);
    for session in [&s8, &s9] {
        suite.ok(
            "create_session",
            store.create_session(b, session, AuditActor::System).await,
        )?;
    }
    let deleted = suite.ok(
        "set_password",
        store
            .set_password(b, owner_b, &password_c, AuditActor::System, changed)
            .await,
    )?;
    suite.eq("sessions deleted", &2, &deleted)?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    gone(&suite, &store, &s8.token, changed).await?;
    gone(&suite, &store, &s9.token, changed).await?;
    live(&suite, &store, &s2.token, changed).await?;
    let credentials = suite
        .ok("owner_credentials", store.owner_credentials(b).await)?
        .ok_or_else(|| suite.failure("the owner's credentials", "None"))?;
    suite.eq("new password", &password_c, &credentials.password)?;
    let user = suite.ok("user", store.user(b, owner_b).await)?;
    let changed_at = user.and_then(|user| user.password_changed_at);
    suite.eq("password changed at", &Some(changed), &changed_at)?;

    suite.case("a login that checked the password before it changed creates no session");
    let before = revision(&suite, &store, b).await?;
    suite.ok(
        "set_password",
        store
            .set_password(b, owner_b, &password_b, AuditActor::System, changed)
            .await,
    )?;
    let stale = new_session(12, owner_b, before, changed);
    conflict(
        &suite,
        store.create_session(b, &stale, AuditActor::System).await,
    )?;
    gone(&suite, &store, &stale.token, changed).await?;
    let after = revision(&suite, &store, b).await?;
    if after == before {
        return Err(suite.failure("a new credential revision", format_args!("{after:?}")));
    }
    let s10 = new_session(10, owner_b, after, changed);
    suite.ok(
        "create_session",
        store.create_session(b, &s10, AuditActor::System).await,
    )?;
    live(&suite, &store, &s10.token, changed).await?;

    suite.case("sources are named uniquely per tenant");
    let app = source_name(&suite, "app")?;
    let worker = source_name(&suite, "worker")?;
    let limits = Limits::default();
    let new_source = |name: &SourceName| NewSource { name: name.clone() };
    let src_app = suite.ok(
        "create_source",
        store
            .create_source(a, &new_source(&app), &limits, AuditActor::System, T0)
            .await,
    )?;
    let src_worker = suite.ok(
        "create_source",
        store
            .create_source(
                a,
                &new_source(&worker),
                &limits,
                AuditActor::System,
                at(MILLI),
            )
            .await,
    )?;
    conflict(
        &suite,
        store
            .create_source(a, &new_source(&app), &limits, AuditActor::System, T0)
            .await,
    )?;
    let src_b = suite.ok(
        "create_source",
        store
            .create_source(b, &new_source(&app), &limits, AuditActor::System, T0)
            .await,
    )?;
    let expected_app = StoredSource {
        id: src_app,
        name: app.clone(),
        status: SourceStatus::Active,
        created_at: T0,
        updated_at: T0,
    };
    let row = suite.ok("source", store.source(a, src_app).await)?;
    suite.eq("source", &Some(expected_app.clone()), &row)?;
    let ids: Vec<SourceId> = suite
        .ok("sources", store.sources(a).await)?
        .into_iter()
        .map(|source| source.id)
        .collect();
    suite.eq("sources, oldest first", &vec![src_app, src_worker], &ids)?;

    suite.case("a source is renamed and paused");
    let renamed = source_name(&suite, "app 2")?;
    let patch = SourcePatch {
        name: Some(renamed.clone()),
        status: Some(SourceStatus::Paused),
    };
    suite.ok(
        "update_source",
        store
            .update_source(a, src_app, &patch, AuditActor::System, at(MINUTE))
            .await,
    )?;
    let expected_app = StoredSource {
        name: renamed,
        status: SourceStatus::Paused,
        updated_at: at(MINUTE),
        ..expected_app
    };
    let row = suite.ok("source", store.source(a, src_app).await)?;
    suite.eq("source", &Some(expected_app.clone()), &row)?;
    let resume = SourcePatch {
        status: Some(SourceStatus::Active),
        ..SourcePatch::default()
    };
    suite.ok(
        "update_source",
        store
            .update_source(a, src_app, &resume, AuditActor::System, at(DAY))
            .await,
    )?;
    let row = suite.ok("source", store.source(a, src_app).await)?;
    let status = row.map(|source| (source.name, source.status));
    suite.eq(
        "name and status",
        &Some((expected_app.name, SourceStatus::Active)),
        &status,
    )?;
    let taken = SourcePatch {
        name: Some(worker.clone()),
        ..SourcePatch::default()
    };
    conflict(
        &suite,
        store
            .update_source(a, src_app, &taken, AuditActor::System, at(DAY))
            .await,
    )?;
    let unknown = SourceId::new(T0);
    not_found(
        &suite,
        store
            .update_source(a, unknown, &resume, AuditActor::System, at(DAY))
            .await,
    )?;
    not_found(
        &suite,
        store
            .delete_source(a, unknown, AuditActor::System, T0)
            .await,
    )?;

    suite.case("the source limit is checked when creating");
    let capped = Limits {
        sources: Cap::AtMost(2),
        ..Limits::default()
    };
    let third = source_name(&suite, "third")?;
    refused(
        &suite,
        "StoreError::Limit(Sources, 2)",
        store
            .create_source(a, &new_source(&third), &capped, AuditActor::System, T0)
            .await,
        |error| {
            matches!(
                error,
                StoreError::Limit(LimitExceeded {
                    kind: LimitKind::Sources,
                    max: 2
                })
            )
        },
    )?;
    let count = suite.ok("sources", store.sources(a).await)?.len();
    suite.eq("source count", &2, &count)?;
    let third_b = suite.ok(
        "create_source",
        store
            .create_source(
                b,
                &new_source(&third),
                &capped,
                AuditActor::System,
                at(MILLI),
            )
            .await,
    )?;

    suite.case("API keys are looked up by key id");
    let read_grant = grant(&suite, &[ApiScope::AlertsRead, ApiScope::EventsRead], None)?;
    let write_grant = grant(&suite, &[ApiScope::EventsWrite], Some(src_app))?;
    let read_key = new_key(1, read_grant, None);
    let write_key = new_key(2, write_grant, Some(at(DAY)));
    suite.ok(
        "create_api_key",
        store
            .create_api_key(a, &read_key, AuditActor::System, T0)
            .await,
    )?;
    suite.ok(
        "create_api_key",
        store
            .create_api_key(a, &write_key, AuditActor::System, at(MILLI))
            .await,
    )?;
    conflict(
        &suite,
        store
            .create_api_key(a, &read_key, AuditActor::System, T0)
            .await,
    )?;
    let found = usable(&suite, &store, &read_key, T0).await?;
    suite.eq("tenant and grant", &(a, read_grant), &found)?;
    let found = usable(&suite, &store, &write_key, T0).await?;
    suite.eq("tenant and grant", &(a, write_grant), &found)?;
    unusable(&suite, &store, ApiKeyId::from_bytes([9; 10]), T0).await?;
    let keys = suite.ok("api_keys", store.api_keys(a).await)?;
    let expected = vec![summary(&read_key, T0), summary(&write_key, at(MILLI))];
    suite.eq("keys, oldest first", &expected, &keys)?;

    suite.case("credential lookups return the row's own tenant");
    let key_b = new_key(
        3,
        grant(&suite, &[ApiScope::EventsWrite], Some(src_b))?,
        None,
    );
    suite.ok(
        "create_api_key",
        store
            .create_api_key(b, &key_b, AuditActor::System, T0)
            .await,
    )?;
    let found = usable(&suite, &store, &key_b, T0).await?;
    suite.eq("key's tenant", &b, &found.0)?;
    let session = live(&suite, &store, &s10.token, changed).await?;
    suite.eq("session's tenant", &b, &session.tenant)?;
    let session = live(&suite, &store, &s2.token, changed).await?;
    suite.eq("session's tenant", &a, &session.tenant)?;

    suite.case("an expired key is not returned");
    usable(&suite, &store, &write_key, just_before(at(DAY))).await?;
    unusable(&suite, &store, write_key.id, at(DAY)).await?;

    suite.case("a revoked key is not returned");
    suite.ok(
        "revoke_api_key",
        store
            .revoke_api_key(a, read_key.id, AuditActor::System, at(MINUTE))
            .await,
    )?;
    unusable(&suite, &store, read_key.id, at(MINUTE)).await?;
    unusable(&suite, &store, read_key.id, T0).await?;
    suite.ok(
        "revoke_api_key",
        store
            .revoke_api_key(a, read_key.id, AuditActor::System, at(DAY))
            .await,
    )?;
    let keys = suite.ok("api_keys", store.api_keys(a).await)?;
    let revoked = keys.first().and_then(|key| key.revoked_at);
    suite.eq("revoked at, the first time", &Some(at(MINUTE)), &revoked)?;
    not_found(
        &suite,
        store
            .revoke_api_key(a, ApiKeyId::from_bytes([9; 10]), AuditActor::System, T0)
            .await,
    )?;

    suite.case("a key whose source was deleted is not returned");
    let worker_key = new_key(
        4,
        grant(&suite, &[ApiScope::EventsWrite], Some(src_worker))?,
        None,
    );
    suite.ok(
        "create_api_key",
        store
            .create_api_key(a, &worker_key, AuditActor::System, T0)
            .await,
    )?;
    usable(&suite, &store, &worker_key, T0).await?;
    suite.ok(
        "delete_source",
        store
            .delete_source(a, src_worker, AuditActor::System, T0)
            .await,
    )?;
    unusable(&suite, &store, worker_key.id, T0).await?;
    let row = suite.ok("source", store.source(a, src_worker).await)?;
    suite.eq("deleted source", &None, &row)?;
    not_found(
        &suite,
        store
            .delete_source(a, src_worker, AuditActor::System, T0)
            .await,
    )?;
    usable(&suite, &store, &write_key, T0).await?;
    usable(&suite, &store, &key_b, T0).await?;

    suite.case("key uses record the latest use");
    suite.ok("record_key_uses", store.record_key_uses(&[]).await)?;
    let use_at = |key: &NewApiKey, tenant, at| KeyUse {
        tenant,
        key: key.id,
        at,
    };
    let uses = [
        use_at(&write_key, a, at(MINUTE)),
        use_at(&write_key, a, at(MILLI)),
        use_at(&key_b, b, at(MILLI)),
        use_at(&key_b, b, at(MILLI)),
        use_at(&worker_key, a, at(DAY)),
    ];
    suite.ok("record_key_uses", store.record_key_uses(&uses).await)?;
    let older = [use_at(&write_key, a, T0)];
    suite.ok("record_key_uses", store.record_key_uses(&older).await)?;
    let last_used = |keys: Vec<ApiKeySummary>, id: ApiKeyId| {
        keys.into_iter()
            .find(|key| key.id == id)
            .and_then(|key| key.last_used_at)
    };
    let keys = suite.ok("api_keys", store.api_keys(a).await)?;
    suite.eq(
        "write key's last use",
        &Some(at(MINUTE)),
        &last_used(keys, write_key.id),
    )?;
    let keys = suite.ok("api_keys", store.api_keys(a).await)?;
    suite.eq("read key's last use", &None, &last_used(keys, read_key.id))?;
    let keys = suite.ok("api_keys", store.api_keys(b).await)?;
    suite.eq(
        "b's key's last use",
        &Some(at(MILLI)),
        &last_used(keys, key_b.id),
    )?;

    suite.case("the audit log lists the newest entries first");
    // Two tenants without users: every mutation above wrote entries of its own to a and b.
    let (c, d) = (
        suite.ok(
            "create_tenant",
            store
                .create_tenant(&tenant_slug(&suite, "third")?, T0)
                .await,
        )?,
        suite.ok(
            "create_tenant",
            store
                .create_tenant(&tenant_slug(&suite, "fourth")?, T0)
                .await,
        )?,
    );
    // Only events that change no row are appended on their own; every actor and target kind
    // round-trips.
    let entries = [
        AuditEntry {
            actor: AuditActor::System,
            action: AuditAction::LockedOut,
            target: Some(AuditTarget::User(owner_a)),
            at: T0,
        },
        AuditEntry {
            actor: AuditActor::User(owner_a),
            action: AuditAction::LoginFailed,
            target: Some(AuditTarget::ApiKey(write_key.id)),
            at: at(MILLI),
        },
        AuditEntry {
            actor: AuditActor::User(owner_a),
            action: AuditAction::LockedOut,
            target: Some(AuditTarget::Source(src_worker)),
            at: at(MILLI),
        },
        AuditEntry {
            actor: AuditActor::ApiKey(write_key.id),
            action: AuditAction::LoginFailed,
            target: None,
            at: at(MINUTE),
        },
        AuditEntry {
            actor: AuditActor::Unauthenticated,
            action: AuditAction::LoginFailed,
            target: Some(AuditTarget::User(owner_a)),
            at: at(MINUTE),
        },
        AuditEntry {
            actor: AuditActor::Unauthenticated,
            action: AuditAction::LockedOut,
            target: None,
            at: at(DAY),
        },
    ];
    for entry in &entries {
        suite.ok("append_audit", store.append_audit(c, entry).await)?;
    }
    let entry_b = AuditEntry {
        actor: AuditActor::Unauthenticated,
        action: AuditAction::LoginFailed,
        target: None,
        at: changed,
    };
    suite.ok("append_audit", store.append_audit(d, &entry_b).await)?;
    let newest_first: Vec<StoredAuditEntry> = entries.iter().rev().map(stored_entry).collect();
    let all = NonZeroU32::new(10).unwrap_or(NonZeroU32::MIN);
    let found = suite.ok("audit_entries", store.audit_entries(c, all).await)?;
    suite.eq("c's entries", &newest_first, &found)?;
    let found = suite.ok(
        "audit_entries",
        store.audit_entries(c, NonZeroU32::MIN).await,
    )?;
    suite.eq("c's newest entry", &newest_first[..1], &found[..])?;
    let found = suite.ok("audit_entries", store.audit_entries(d, all).await)?;
    suite.eq("d's entries", &vec![stored_entry(&entry_b)], &found)?;

    suite.case("each mutation writes its own audit entry, and a refused one none");
    let e = suite.ok(
        "create_tenant",
        store
            .create_tenant(&tenant_slug(&suite, "audited")?, T0)
            .await,
    )?;
    let owner_e = suite.ok(
        "create_owner",
        store
            .create_owner(e, &password_a, AuditActor::Unauthenticated, T0)
            .await,
    )?;
    let user_e = AuditActor::User(owner_e);
    let session_e = new_session(20, owner_e, revision(&suite, &store, e).await?, at(MILLI));
    suite.ok(
        "create_session",
        store.create_session(e, &session_e, user_e).await,
    )?;
    let src_e = suite.ok(
        "create_source",
        store
            .create_source(e, &new_source(&app), &limits, user_e, at(MINUTE))
            .await,
    )?;
    suite.ok(
        "update_source",
        store
            .update_source(e, src_e, &resume, user_e, at(MINUTE * 2))
            .await,
    )?;
    let key_e = new_key(
        20,
        grant(&suite, &[ApiScope::EventsWrite], Some(src_e))?,
        None,
    );
    suite.ok(
        "create_api_key",
        store
            .create_api_key(e, &key_e, user_e, at(MINUTE * 3))
            .await,
    )?;
    for minutes in [4, 5] {
        suite.ok(
            "revoke_api_key",
            store
                .revoke_api_key(e, key_e.id, user_e, at(MINUTE * minutes))
                .await,
        )?;
    }
    suite.ok(
        "delete_source",
        store.delete_source(e, src_e, user_e, at(MINUTE * 6)).await,
    )?;
    suite.ok(
        "delete_session",
        store
            .delete_session(e, &session_e.token, user_e, at(MINUTE * 7))
            .await,
    )?;
    suite.ok(
        "delete_user_sessions",
        store
            .delete_user_sessions(e, owner_e, AuditActor::System, at(MINUTE * 8))
            .await,
    )?;
    suite.ok(
        "set_password",
        store
            .set_password(e, owner_e, &password_b, AuditActor::System, at(MINUTE * 9))
            .await,
    )?;
    let refused_at = at(DAY);
    conflict(
        &suite,
        store.create_owner(e, &password_c, user_e, refused_at).await,
    )?;
    conflict(&suite, store.create_session(e, &session_e, user_e).await)?;
    not_found(
        &suite,
        store
            .delete_session(e, &session_e.token, user_e, refused_at)
            .await,
    )?;
    not_found(
        &suite,
        store
            .set_password(e, owner_a, &password_c, user_e, refused_at)
            .await,
    )?;
    not_found(
        &suite,
        store
            .update_source(e, src_e, &resume, user_e, refused_at)
            .await,
    )?;
    not_found(
        &suite,
        store.delete_source(e, src_e, user_e, refused_at).await,
    )?;
    not_found(
        &suite,
        store
            .create_api_key(e, &new_key(21, write_grant, None), user_e, refused_at)
            .await,
    )?;
    not_found(
        &suite,
        store.revoke_api_key(e, key_b.id, user_e, refused_at).await,
    )?;
    let entry = |actor, action, target, at| StoredAuditEntry {
        actor,
        action,
        target: Some(target),
        at,
    };
    let (user, source, key) = (
        AuditTarget::User(owner_e),
        AuditTarget::Source(src_e),
        AuditTarget::ApiKey(key_e.id),
    );
    let oldest_first = vec![
        entry(AuditActor::Unauthenticated, AuditAction::Setup, user, T0),
        entry(user_e, AuditAction::Login, user, at(MILLI)),
        entry(user_e, AuditAction::SourceCreated, source, at(MINUTE)),
        entry(user_e, AuditAction::SourceUpdated, source, at(MINUTE * 2)),
        entry(user_e, AuditAction::ApiKeyCreated, key, at(MINUTE * 3)),
        entry(user_e, AuditAction::ApiKeyRevoked, key, at(MINUTE * 4)),
        entry(user_e, AuditAction::ApiKeyRevoked, key, at(MINUTE * 5)),
        entry(user_e, AuditAction::SourceDeleted, source, at(MINUTE * 6)),
        entry(user_e, AuditAction::Logout, user, at(MINUTE * 7)),
        entry(
            AuditActor::System,
            AuditAction::SessionsRevoked,
            user,
            at(MINUTE * 8),
        ),
        entry(
            AuditActor::System,
            AuditAction::PasswordChanged,
            user,
            at(MINUTE * 9),
        ),
    ];
    let newest_first: Vec<StoredAuditEntry> = oldest_first.into_iter().rev().collect();
    let limit = NonZeroU32::new(20).unwrap_or(NonZeroU32::MIN);
    let found = suite.ok("audit_entries", store.audit_entries(e, limit).await)?;
    suite.eq("e's entries", &newest_first, &found)?;

    suite.case("each tenant reads and writes only its own rows");
    suite.eq(
        "a's user from b",
        &None,
        &suite.ok("user", store.user(b, owner_a).await)?,
    )?;
    suite.eq(
        "a's role from b",
        &None,
        &suite.ok("role", store.role(b, owner_a).await)?,
    )?;
    not_found(
        &suite,
        store
            .set_password(b, owner_a, &password_b, AuditActor::System, changed)
            .await,
    )?;
    let credentials = suite
        .ok("owner_credentials", store.owner_credentials(a).await)?
        .map(|credentials| credentials.password);
    suite.eq("a's password", &Some(password_a), &credentials)?;
    not_found(&suite, store.touch_session(b, &s2.token, changed).await)?;
    let b_entries = suite.ok("audit_entries", store.audit_entries(b, all).await)?;
    not_found(
        &suite,
        store
            .delete_session(b, &s2.token, AuditActor::System, T0)
            .await,
    )?;
    let deleted = suite.ok(
        "delete_user_sessions",
        store
            .delete_user_sessions(b, owner_a, AuditActor::System, T0)
            .await,
    )?;
    suite.eq("a's sessions deleted from b", &0, &deleted)?;
    let found = suite.ok("audit_entries", store.audit_entries(b, all).await)?;
    suite.eq(
        "b's entries after naming a's session and user",
        &b_entries,
        &found,
    )?;
    live(&suite, &store, &s2.token, changed).await?;
    not_found(
        &suite,
        store
            .create_session(
                b,
                &new_session(11, owner_a, rev_a, changed),
                AuditActor::System,
            )
            .await,
    )?;
    gone(
        &suite,
        &store,
        &SessionTokenHash::from_bytes([11; 32]),
        changed,
    )
    .await?;
    suite.eq(
        "a's source from b",
        &None,
        &suite.ok("source", store.source(b, src_app).await)?,
    )?;
    let ids: Vec<SourceId> = suite
        .ok("sources", store.sources(b).await)?
        .into_iter()
        .map(|source| source.id)
        .collect();
    suite.eq("b's sources, oldest first", &vec![src_b, third_b], &ids)?;
    not_found(
        &suite,
        store
            .update_source(b, src_app, &resume, AuditActor::System, changed)
            .await,
    )?;
    not_found(
        &suite,
        store
            .delete_source(b, src_app, AuditActor::System, T0)
            .await,
    )?;
    let a_source_key = new_key(
        5,
        grant(&suite, &[ApiScope::EventsWrite], Some(src_app))?,
        None,
    );
    not_found(
        &suite,
        store
            .create_api_key(b, &a_source_key, AuditActor::System, changed)
            .await,
    )?;
    unusable(&suite, &store, a_source_key.id, changed).await?;
    not_found(
        &suite,
        store
            .revoke_api_key(b, write_key.id, AuditActor::System, changed)
            .await,
    )?;
    usable(&suite, &store, &write_key, changed).await?;
    let keys: Vec<ApiKeyId> = suite
        .ok("api_keys", store.api_keys(b).await)?
        .into_iter()
        .map(|key| key.id)
        .collect();
    suite.eq("b's keys", &vec![key_b.id], &keys)?;
    let foreign_use = [use_at(&write_key, b, at(DAY))];
    suite.ok("record_key_uses", store.record_key_uses(&foreign_use).await)?;
    let keys = suite.ok("api_keys", store.api_keys(a).await)?;
    suite.eq(
        "write key's last use",
        &Some(at(MINUTE)),
        &last_used(keys, write_key.id),
    )?;
    let unknown = TenantId::new(T0);
    let found = suite.ok("audit_entries", store.audit_entries(unknown, all).await)?;
    suite.eq("an unknown tenant's entries", &Vec::new(), &found)?;
    let found = suite.ok("owner_credentials", store.owner_credentials(unknown).await)?;
    suite.eq("an unknown tenant's owner", &true, &found.is_none())?;

    Ok(suite.passed())
}
