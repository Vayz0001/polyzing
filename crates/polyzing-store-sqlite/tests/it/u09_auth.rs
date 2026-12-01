//! U09: the auth contract suite on SQLite, and what only a real database shows: hashes and
//! keys verified in core after a round trip, the schema's own refusals, concurrent setups and
//! session housekeeping.

use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::ApiKeyMac;
use polyzing_core::crypto::{ApiKey, MasterKey, PasswordHash, SessionTokenHash, Verdict};
use polyzing_core::ids::{ApiKeyId, TenantId};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, CsrfToken, KeyGrant, NewApiKey, NewSession,
    NewSource, OwnerCredentials, SessionStore, SourceName, SourcePatch, SourceStatus, SourceStore,
    UserStore,
};
use polyzing_store::contract::{self, Backend, SuiteReport};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use rusqlite::ffi;
use rusqlite::types::Value;

use crate::u06b_tenancy::SqliteBackend;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const HOUR: Duration = Duration::from_secs(3600);
const PHC: &str = concat!(
    "$argon2id$v=19$m=19456,t=2,p=1$",
    "q+dgdmqTlgnIls3JfkLdOg$",
    "MVG+k552CEG96Rn1Skw9VPP7drdyfA97dJjWmLoGHh4"
);

#[tokio::test]
async fn the_auth_suite_passes() {
    let report = contract::run_auth(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "auth",
        cases: 20,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

/// What a raw SQL job fails with.
#[derive(Debug, thiserror::Error)]
enum JobError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
}

impl JobError {
    fn extended_code(&self) -> Option<i32> {
        match self {
            Self::Sqlite(error) => error.sqlite_error().map(|error| error.extended_code),
            Self::Store(_) => None,
        }
    }
}

/// Runs `sql` on the writer, as a store unit's own SQL would, and counts the rows it changed.
async fn execute(
    store: &SqliteStore,
    sql: &'static str,
    values: Vec<Value>,
) -> Result<usize, JobError> {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            Ok(tx.execute(sql, rusqlite::params_from_iter(values))?)
        })
        .await
}

async fn count(store: &SqliteStore, sql: &'static str, values: Vec<Value>) -> StoreResult<i64> {
    store
        .reads()
        .with(move |tx| tx.query_row(sql, rusqlite::params_from_iter(values), |row| row.get(0)))
        .await
}

fn blob(bytes: &[u8]) -> Value {
    Value::Blob(bytes.to_vec())
}

fn tenant_blob(tenant: TenantId) -> Value {
    blob(tenant.as_uuid().as_bytes())
}

async fn open() -> StoreResult<(SqliteBackend, SqliteStore, TenantId)> {
    let backend = SqliteBackend::default();
    let store = backend.open().await?;
    let tenant = store.ensure_default_tenant(NOW).await?;
    Ok((backend, store, tenant))
}

fn password() -> StoreResult<PasswordHash> {
    PasswordHash::parse(PHC).map_err(|error| StoreError::Backend(error.into()))
}

/// Creates the tenant's Owner and returns its credentials.
async fn owner(store: &SqliteStore, tenant: TenantId) -> StoreResult<OwnerCredentials> {
    store
        .create_owner(tenant, &password()?, AuditActor::System, NOW)
        .await?;
    store
        .owner_credentials(tenant)
        .await?
        .ok_or(StoreError::NotFound)
}

/// A session of `owner`, at its credential revision, whose token hash and CSRF token are made
/// of `n`.
fn session(
    n: u8,
    owner: &OwnerCredentials,
    created_at: UtcMillis,
    idle_timeout: Duration,
) -> NewSession {
    NewSession {
        token: SessionTokenHash::from_bytes([n; 32]),
        user: owner.user,
        credential_revision: owner.revision,
        csrf: CsrfToken::from_bytes([n; CsrfToken::LEN]),
        created_at,
        idle_timeout,
        absolute_expires_at: created_at.saturating_add(HOUR * 24 * 7),
    }
}

#[tokio::test]
async fn a_stored_password_hash_verifies_the_password_it_was_made_from() {
    let (_backend, store, tenant) = open().await.unwrap();
    let hash = tokio::task::spawn_blocking(|| PasswordHash::hash(&"correct horse battery".into()))
        .await
        .unwrap()
        .unwrap();
    let owner = store
        .create_owner(tenant, &hash, AuditActor::System, NOW)
        .await
        .unwrap();
    let credentials = store.owner_credentials(tenant).await.unwrap().unwrap();
    assert_eq!(credentials.user, owner);
    let verdicts = tokio::task::spawn_blocking(move || {
        (
            credentials.password.verify(&"correct horse battery".into()),
            credentials
                .password
                .verify(&"correct horse battery ".into()),
        )
    })
    .await
    .unwrap();
    assert_eq!(verdicts, (Ok(Verdict::Match), Ok(Verdict::Mismatch)));
}

#[tokio::test]
async fn a_key_is_found_by_its_id_and_its_secret_checked_in_core() {
    let (_backend, store, tenant) = open().await.unwrap();
    let pepper = MasterKey::generate().unwrap().api_key_pepper().unwrap();
    let key = ApiKey::generate().unwrap();
    let grant = KeyGrant::new(ApiScopes::empty().with(ApiScope::AlertsRead), None).unwrap();
    let new_key = NewApiKey {
        id: key.id(),
        mac: key.mac(&pepper),
        grant,
        expires_at: None,
    };
    store
        .create_api_key(tenant, &new_key, AuditActor::System, NOW)
        .await
        .unwrap();

    let presented = ApiKey::parse(key.expose_secret()).unwrap();
    let stored = store.api_key(presented.id(), NOW).await.unwrap().unwrap();
    assert_eq!((stored.tenant, stored.grant), (tenant, grant));
    assert_eq!(presented.verify(&pepper, &stored.mac), Verdict::Match);

    let other = ApiKey::generate().unwrap();
    let other_secret = other
        .expose_secret()
        .strip_prefix(&format!("pzk_{}_", other.id()))
        .unwrap();
    let forged = ApiKey::parse(&format!("pzk_{}_{other_secret}", key.id())).unwrap();
    let stored = store.api_key(forged.id(), NOW).await.unwrap().unwrap();
    assert_eq!(forged.verify(&pepper, &stored.mac), Verdict::Mismatch);
    let other_pepper = MasterKey::generate().unwrap().api_key_pepper().unwrap();
    assert_eq!(
        presented.verify(&other_pepper, &stored.mac),
        Verdict::Mismatch
    );
}

#[tokio::test]
async fn the_schema_refuses_a_key_whose_source_does_not_follow_its_scopes() {
    let (_backend, store, tenant) = open().await.unwrap();
    let source = store
        .create_source(
            tenant,
            &NewSource {
                name: SourceName::new("app").unwrap(),
            },
            &Default::default(),
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    let source = blob(source.as_uuid().as_bytes());
    let insert = "INSERT INTO api_keys (key_id, tenant_id, hmac, scopes, source_id, created_at)
                  VALUES (?1, ?2, ?3, ?4, ?5, 0)";
    let row = |n: u8, scopes: &str, source: &Value| {
        vec![
            blob(&[n; 10]),
            tenant_blob(tenant),
            blob(&[n; 32]),
            Value::Text(scopes.to_owned()),
            source.clone(),
        ]
    };
    for (n, scopes, source) in [
        (1, "events:write", &Value::Null),
        (2, "events:read events:write", &Value::Null),
        (3, "alerts:read", &source),
        (4, "", &Value::Null),
    ] {
        let error = execute(&store, insert, row(n, scopes, source))
            .await
            .unwrap_err();
        assert_eq!(
            error.extended_code(),
            Some(ffi::SQLITE_CONSTRAINT_CHECK),
            "{scopes:?}: {error:?}"
        );
    }
    for (n, scopes, source) in [
        (5, "events:write", &source),
        (6, "alerts:read events:write", &source),
        (7, "alerts:read", &Value::Null),
    ] {
        assert_eq!(
            execute(&store, insert, row(n, scopes, source))
                .await
                .unwrap(),
            1
        );
    }
}

#[tokio::test]
async fn one_of_many_concurrent_setups_creates_the_owner() {
    let (_backend, store, tenant) = open().await.unwrap();
    let password = password().unwrap();
    let setups: Vec<_> = (0..8)
        .map(|_| {
            let (store, password) = (store.clone(), password.clone());
            tokio::spawn(async move {
                store
                    .create_owner(tenant, &password, AuditActor::System, NOW)
                    .await
            })
        })
        .collect();
    let mut created = Vec::new();
    for setup in setups {
        match setup.await.unwrap() {
            Ok(user) => created.push(user),
            Err(error) => assert!(matches!(error, StoreError::Conflict), "{error:?}"),
        }
    }
    assert_eq!(created.len(), 1);
    let users = count(
        &store,
        "SELECT count(*) FROM users WHERE tenant_id = ?1",
        vec![tenant_blob(tenant)],
    )
    .await
    .unwrap();
    let identities = count(
        &store,
        "SELECT count(*) FROM user_identities WHERE tenant_id = ?1",
        vec![tenant_blob(tenant)],
    )
    .await
    .unwrap();
    assert_eq!((users, identities), (1, 1));
}

#[tokio::test]
async fn an_owner_needs_an_existing_tenant() {
    let (_backend, store, _tenant) = open().await.unwrap();
    let password = password().unwrap();
    let unknown = TenantId::new(NOW);
    assert!(matches!(
        store
            .create_owner(unknown, &password, AuditActor::System, NOW)
            .await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(
        count(&store, "SELECT count(*) FROM users", vec![])
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn a_new_session_clears_only_its_users_expired_ones() {
    let (_backend, store, a) = open().await.unwrap();
    let b = store
        .create_tenant(&TenantSlug::new("b").unwrap(), NOW)
        .await
        .unwrap();
    let (owner_a, owner_b) = (
        owner(&store, a).await.unwrap(),
        owner(&store, b).await.unwrap(),
    );
    store
        .create_session(a, &session(1, &owner_a, NOW, HOUR), AuditActor::System)
        .await
        .unwrap();
    store
        .create_session(a, &session(2, &owner_a, NOW, HOUR * 3), AuditActor::System)
        .await
        .unwrap();
    store
        .create_session(b, &session(3, &owner_b, NOW, HOUR), AuditActor::System)
        .await
        .unwrap();
    let later = NOW.saturating_add(HOUR * 2);
    store
        .create_session(a, &session(4, &owner_a, later, HOUR), AuditActor::System)
        .await
        .unwrap();
    let tokens = |n: u8| blob(&[n; 32]);
    for (n, kept) in [(1, 0), (2, 1), (3, 1), (4, 1)] {
        let rows = count(
            &store,
            "SELECT count(*) FROM sessions WHERE token_hash = ?1",
            vec![tokens(n)],
        )
        .await
        .unwrap();
        assert_eq!(rows, kept, "session {n}");
    }
}

#[tokio::test]
async fn a_touch_never_moves_the_idle_expiry_back() {
    let (_backend, store, tenant) = open().await.unwrap();
    let owner = owner(&store, tenant).await.unwrap();
    let new = session(1, &owner, NOW, HOUR);
    store
        .create_session(tenant, &new, AuditActor::System)
        .await
        .unwrap();
    let half = NOW.saturating_add(HOUR / 2);
    store.touch_session(tenant, &new.token, half).await.unwrap();
    store.touch_session(tenant, &new.token, NOW).await.unwrap();
    let live = store.session(&new.token, NOW).await.unwrap().unwrap();
    assert_eq!(live.idle_expires_at, half.saturating_add(HOUR));
}

#[tokio::test]
async fn a_tampered_password_hash_is_an_error_not_credentials() {
    let (_backend, store, tenant) = open().await.unwrap();
    owner(&store, tenant).await.unwrap();
    let over_budget = PHC.replace("m=19456", "m=4194304");
    let changed = execute(
        &store,
        "UPDATE user_identities SET credential = ?1",
        vec![Value::Text(over_budget)],
    )
    .await
    .unwrap();
    assert_eq!(changed, 1);
    assert!(matches!(
        store.owner_credentials(tenant).await,
        Err(StoreError::Backend(_))
    ));
}

#[tokio::test]
async fn a_reused_token_hash_conflicts_even_after_its_session_expired() {
    let (_backend, store, tenant) = open().await.unwrap();
    let owner = owner(&store, tenant).await.unwrap();
    let first = session(1, &owner, NOW, HOUR);
    store
        .create_session(tenant, &first, AuditActor::System)
        .await
        .unwrap();
    let later = NOW.saturating_add(HOUR * 2);
    let reused = session(1, &owner, later, HOUR);
    assert!(store.session(&first.token, later).await.unwrap().is_none());
    assert!(matches!(
        store
            .create_session(tenant, &reused, AuditActor::System)
            .await,
        Err(StoreError::Conflict)
    ));
    assert!(store.session(&reused.token, later).await.unwrap().is_none());
}

#[tokio::test]
async fn a_password_change_whose_session_delete_fails_changes_nothing() {
    let (backend, store, tenant) = open().await.unwrap();
    let old = owner(&store, tenant).await.unwrap();
    let live = session(1, &old, NOW, HOUR);
    store
        .create_session(tenant, &live, AuditActor::System)
        .await
        .unwrap();
    execute(
        &store,
        "CREATE TRIGGER sessions_refuse_delete BEFORE DELETE ON sessions
         BEGIN SELECT RAISE(ABORT, 'test: the session delete fails'); END",
        vec![],
    )
    .await
    .unwrap();
    let new = tokio::task::spawn_blocking(|| PasswordHash::hash(&"a new password".into()))
        .await
        .unwrap()
        .unwrap();
    let changed = NOW.saturating_add(HOUR / 4);
    assert!(matches!(
        store
            .set_password(tenant, old.user, &new, AuditActor::System, changed)
            .await,
        Err(StoreError::Backend(_))
    ));

    let store = backend.reopen(store).await.unwrap();
    let credentials = store.owner_credentials(tenant).await.unwrap().unwrap();
    assert!(credentials.password == old.password, "the old hash remains");
    assert_eq!(credentials.revision, old.revision);
    let session = store.session(&live.token, changed).await.unwrap().unwrap();
    assert_eq!(session.user, old.user);
    let user = store.user(tenant, old.user).await.unwrap().unwrap();
    assert_eq!(user.password_changed_at, Some(NOW));
}

/// Whether `result` failed because the audit insert was refused.
fn audit_refused<T>(result: StoreResult<T>) -> bool {
    matches!(result, Err(StoreError::Backend(_)))
}

#[tokio::test]
async fn a_mutation_whose_audit_entry_cannot_be_written_changes_nothing() {
    let (_backend, store, tenant) = open().await.unwrap();
    let other = store
        .create_tenant(&TenantSlug::new("b").unwrap(), NOW)
        .await
        .unwrap();
    let owner = owner(&store, tenant).await.unwrap();
    let live = session(1, &owner, NOW, HOUR);
    store
        .create_session(tenant, &live, AuditActor::System)
        .await
        .unwrap();
    let app = NewSource {
        name: SourceName::new("app").unwrap(),
    };
    let source = store
        .create_source(tenant, &app, &Default::default(), AuditActor::System, NOW)
        .await
        .unwrap();
    let grant =
        KeyGrant::new(ApiScopes::empty().with(ApiScope::EventsWrite), Some(source)).unwrap();
    let key = |n: u8| NewApiKey {
        id: ApiKeyId::from_bytes([n; 10]),
        mac: ApiKeyMac::from_bytes([n; 32]),
        grant,
        expires_at: None,
    };
    store
        .create_api_key(tenant, &key(1), AuditActor::System, NOW)
        .await
        .unwrap();
    let entries_before = count(&store, "SELECT count(*) FROM audit_log", vec![])
        .await
        .unwrap();
    assert_eq!(entries_before, 4, "setup, login, source and key");
    execute(
        &store,
        "CREATE TRIGGER audit_log_refuse_insert BEFORE INSERT ON audit_log
         BEGIN SELECT RAISE(ABORT, 'test: the audit insert fails'); END",
        vec![],
    )
    .await
    .unwrap();

    let user = AuditActor::User(owner.user);
    let later = NOW.saturating_add(HOUR);
    assert!(audit_refused(
        store
            .create_owner(other, &password().unwrap(), user, later)
            .await
    ));
    assert!(store.owner_credentials(other).await.unwrap().is_none());
    let new_password = PasswordHash::parse(concat!(
        "$argon2id$v=19$m=19456,t=2,p=1$",
        "+cUud3uneiCqjRf6daILRQ$",
        "G8MqTCVc491diZ6KFwdVdc8RYtYZad1pfg3g0Mp1Jos"
    ))
    .unwrap();
    assert!(audit_refused(
        store
            .set_password(tenant, owner.user, &new_password, user, later)
            .await
    ));
    let credentials = store.owner_credentials(tenant).await.unwrap().unwrap();
    assert!(
        credentials.password == owner.password,
        "the old hash remains"
    );
    assert_eq!(credentials.revision, owner.revision);
    let second = session(2, &owner, later, HOUR);
    assert!(audit_refused(
        store.create_session(tenant, &second, user).await
    ));
    assert!(store.session(&second.token, later).await.unwrap().is_none());
    assert!(audit_refused(
        store.delete_session(tenant, &live.token, user, NOW).await
    ));
    assert!(audit_refused(
        store
            .delete_user_sessions(tenant, owner.user, user, NOW)
            .await
    ));
    assert!(store.session(&live.token, NOW).await.unwrap().is_some());

    let worker = NewSource {
        name: SourceName::new("worker").unwrap(),
    };
    assert!(audit_refused(
        store
            .create_source(tenant, &worker, &Default::default(), user, later)
            .await
    ));
    let pause = SourcePatch {
        name: Some(SourceName::new("renamed").unwrap()),
        status: Some(SourceStatus::Paused),
    };
    assert!(audit_refused(
        store
            .update_source(tenant, source, &pause, user, later)
            .await
    ));
    assert!(audit_refused(
        store.delete_source(tenant, source, user, later).await
    ));
    let sources = store.sources(tenant).await.unwrap();
    assert_eq!(sources.len(), 1);
    let kept = sources.first().unwrap();
    assert_eq!(
        (kept.id, kept.name.as_str(), kept.status, kept.updated_at),
        (source, "app", SourceStatus::Active, NOW)
    );

    assert!(audit_refused(
        store.create_api_key(tenant, &key(2), user, later).await
    ));
    assert!(store.api_key(key(2).id, later).await.unwrap().is_none());
    assert!(audit_refused(
        store.revoke_api_key(tenant, key(1).id, user, later).await
    ));
    assert!(store.api_key(key(1).id, later).await.unwrap().is_some());

    assert_eq!(
        count(&store, "SELECT count(*) FROM audit_log", vec![])
            .await
            .unwrap(),
        entries_before
    );
}
