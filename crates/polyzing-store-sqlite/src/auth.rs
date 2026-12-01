//! Users, sessions, sources, API keys and the audit log on SQLite (migration 0003).
//!
//! Ids, hashes, MACs and CSRF tokens are stored as their bytes; roles, providers, statuses,
//! scopes and audit actions by their names. Writes go through the writer's control lane, except
//! key uses, which are batched bookkeeping nobody waits on and take the facts lane; reads go
//! through the read pool. A write that names a row its tenant does not have (the tenant itself,
//! a user, a source) answers `StoreError::NotFound`, and a taken unique key
//! `StoreError::Conflict`.
//!
//! Creating a session checks the user's credential revision in the same transaction, and also
//! deletes the user's sessions that have expired by then, so the table stays bounded without a
//! pruner.
//!
//! Every audited mutation inserts its `audit_log` row in its own writer job, after its change:
//! a failed insert fails the job, whose savepoint rolls the change back with it.

use std::error::Error;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKeyMac, PasswordHash, SessionTokenHash};
use polyzing_core::entitlements::{self, Action, Growth, Limits};
use polyzing_core::ids::{ApiKeyId, DestinationId, SourceId, TenantId, UserId};
use polyzing_store::auth::{
    ApiKeyStore, ApiKeySummary, ApiScopes, AuditAction, AuditActor, AuditEntry, AuditLog,
    AuditTarget, CredentialRevision, CsrfToken, IdentityProvider, KeyGrant, KeyUse, NewApiKey,
    NewSession, NewSource, OwnerCredentials, Role, SessionStore, SourceName, SourcePatch,
    SourceStatus, SourceStore, StoredApiKey, StoredAuditEntry, StoredSession, StoredSource,
    StoredUser, UnknownName, UserStore, idle_expiry,
};
use polyzing_store::error::{StoreError, StoreResult};
use rusqlite::types::Type;
use rusqlite::{OptionalExtension, Row, Transaction, ffi};
use uuid::Uuid;

use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::writer::WriteLane;

/// The provider of the Owner's password.
const LOCAL_PASSWORD: &str = IdentityProvider::LocalPassword.as_str();

/// A failed write as a [`StoreError`]: a taken unique key is `Conflict`, a reference to a row
/// that does not exist for the tenant is `NotFound`.
fn write_error(error: rusqlite::Error) -> StoreError {
    match error.sqlite_error().map(|error| error.extended_code) {
        Some(ffi::SQLITE_CONSTRAINT_UNIQUE | ffi::SQLITE_CONSTRAINT_PRIMARYKEY) => {
            StoreError::Conflict
        }
        Some(ffi::SQLITE_CONSTRAINT_FOREIGNKEY) => StoreError::NotFound,
        _ => store_error(error),
    }
}

/// `NotFound` unless a statement changed a row.
const fn changed(rows: usize) -> StoreResult<()> {
    if rows == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

fn count(rows: usize) -> u64 {
    u64::try_from(rows).unwrap_or(u64::MAX)
}

/// A stored value of type `ty` in column `idx` that does not parse.
fn invalid(
    idx: usize,
    ty: Type,
    error: impl Into<Box<dyn Error + Send + Sync>>,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(idx, ty, error.into())
}

fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn time_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<UtcMillis> {
    row.get(idx).map(UtcMillis::from_millis)
}

fn optional_time_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<UtcMillis>> {
    Ok(row.get::<_, Option<i64>>(idx)?.map(UtcMillis::from_millis))
}

fn uuid_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Uuid> {
    row.get::<_, [u8; 16]>(idx).map(Uuid::from_bytes)
}

fn named_at<T: FromStr<Err = UnknownName>>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T> {
    let name: String = row.get(idx)?;
    name.parse()
        .map_err(|error: UnknownName| invalid(idx, Type::Text, error))
}

fn revision_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<CredentialRevision> {
    let stored: i64 = row.get(idx)?;
    u64::try_from(stored)
        .map(CredentialRevision::new)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(idx, stored))
}

fn user_key(user: UserId) -> [u8; 16] {
    *user.as_uuid().as_bytes()
}

fn source_key(source: SourceId) -> [u8; 16] {
    *source.as_uuid().as_bytes()
}

// --- Users ------------------------------------------------------------------------------------

fn insert_owner(
    tx: &Transaction<'_>,
    tenant: TenantId,
    password: &str,
    now: UtcMillis,
) -> StoreResult<UserId> {
    let user = UserId::new(now);
    let (tenant, id, now) = (tenant_key(tenant), user_key(user), now.as_millis());
    tx.execute(
        "INSERT INTO users (id, tenant_id, created_at) VALUES (?1, ?2, ?3)",
        (id, tenant, now),
    )
    .map_err(write_error)?;
    tx.execute(
        "INSERT INTO user_identities (tenant_id, user_id, provider, credential, created_at,
         updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
        (tenant, id, LOCAL_PASSWORD, password, now),
    )
    .map_err(write_error)?;
    tx.execute(
        "INSERT INTO memberships (tenant_id, user_id, role, created_at) VALUES (?1, ?2, ?3, ?4)",
        (tenant, id, Role::Owner.as_str(), now),
    )
    .map_err(write_error)?;
    Ok(user)
}

/// Whether `user` is one of the tenant's users.
fn is_member(tx: &Transaction<'_>, tenant: TenantId, user: UserId) -> StoreResult<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = ?1 AND id = ?2)",
        (tenant_key(tenant), user_key(user)),
        |row| row.get(0),
    )
    .map_err(store_error)
}

fn replace_password(
    tx: &Transaction<'_>,
    tenant: TenantId,
    user: UserId,
    password: &str,
    now: UtcMillis,
) -> StoreResult<u64> {
    let (tenant, user) = (tenant_key(tenant), user_key(user));
    let updated = tx
        .execute(
            "UPDATE user_identities SET credential = ?4, updated_at = ?5
             WHERE tenant_id = ?1 AND user_id = ?2 AND provider = ?3",
            (tenant, user, LOCAL_PASSWORD, password, now.as_millis()),
        )
        .map_err(store_error)?;
    changed(updated)?;
    tx.execute(
        "UPDATE users SET credential_revision = credential_revision + 1
         WHERE tenant_id = ?1 AND id = ?2",
        (tenant, user),
    )
    .map_err(store_error)?;
    let deleted = tx
        .execute(
            "DELETE FROM sessions WHERE tenant_id = ?1 AND user_id = ?2",
            (tenant, user),
        )
        .map_err(store_error)?;
    Ok(count(deleted))
}

impl UserStore for SqliteStore {
    async fn create_owner(
        &self,
        tenant: TenantId,
        password: &PasswordHash,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<UserId> {
        let password = password.as_phc().to_owned();
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let user = insert_owner(tx, tenant, &password, now)?;
                let entry = audited(actor, AuditAction::Setup, AuditTarget::User(user), now);
                insert_audit(tx, tenant, &entry)?;
                Ok(user)
            })
            .await
    }

    async fn owner_credentials(&self, tenant: TenantId) -> StoreResult<Option<OwnerCredentials>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT m.user_id, i.credential, u.credential_revision FROM memberships m
                     JOIN user_identities i ON i.tenant_id = m.tenant_id
                         AND i.user_id = m.user_id AND i.provider = ?3
                     JOIN users u ON u.tenant_id = m.tenant_id AND u.id = m.user_id
                     WHERE m.tenant_id = ?1 AND m.role = ?2",
                    (tenant_key(tenant), Role::Owner.as_str(), LOCAL_PASSWORD),
                    |row| {
                        let phc: String = row.get(1)?;
                        Ok(OwnerCredentials {
                            user: UserId::from_uuid(uuid_at(row, 0)?),
                            password: PasswordHash::parse(&phc)
                                .map_err(|error| invalid(1, Type::Text, error))?,
                            revision: revision_at(row, 2)?,
                        })
                    },
                )
                .optional()
            })
            .await
    }

    async fn set_password(
        &self,
        tenant: TenantId,
        user: UserId,
        password: &PasswordHash,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<u64> {
        let password = password.as_phc().to_owned();
        let entry = audited(
            actor,
            AuditAction::PasswordChanged,
            AuditTarget::User(user),
            now,
        );
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let deleted = replace_password(tx, tenant, user, &password, now)?;
                insert_audit(tx, tenant, &entry)?;
                Ok(deleted)
            })
            .await
    }

    async fn user(&self, tenant: TenantId, user: UserId) -> StoreResult<Option<StoredUser>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT u.id, u.created_at, i.updated_at FROM users u
                     LEFT JOIN user_identities i ON i.tenant_id = u.tenant_id
                         AND i.user_id = u.id AND i.provider = ?3
                     WHERE u.tenant_id = ?1 AND u.id = ?2",
                    (tenant_key(tenant), user_key(user), LOCAL_PASSWORD),
                    |row| {
                        Ok(StoredUser {
                            id: UserId::from_uuid(uuid_at(row, 0)?),
                            created_at: time_at(row, 1)?,
                            password_changed_at: optional_time_at(row, 2)?,
                        })
                    },
                )
                .optional()
            })
            .await
    }

    async fn role(&self, tenant: TenantId, user: UserId) -> StoreResult<Option<Role>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT role FROM memberships WHERE tenant_id = ?1 AND user_id = ?2",
                    (tenant_key(tenant), user_key(user)),
                    |row| named_at(row, 0),
                )
                .optional()
            })
            .await
    }
}

// --- Sessions ---------------------------------------------------------------------------------

/// Creates a session at the user's current credential revision: a login that checked a
/// password changed since gets `Conflict`. Clears the user's expired sessions first, except one
/// holding the same token hash, which stays to make a reused hash a `Conflict` too.
fn insert_session(tx: &Transaction<'_>, tenant: TenantId, session: &NewSession) -> StoreResult<()> {
    let (tenant, user) = (tenant_key(tenant), user_key(session.user));
    let current = tx
        .query_row(
            "SELECT credential_revision FROM users WHERE tenant_id = ?1 AND id = ?2",
            (tenant, user),
            |row| revision_at(row, 0),
        )
        .optional()
        .map_err(store_error)?
        .ok_or(StoreError::NotFound)?;
    if current != session.credential_revision {
        return Err(StoreError::Conflict);
    }
    let created_at = session.created_at.as_millis();
    tx.execute(
        "DELETE FROM sessions WHERE tenant_id = ?1 AND user_id = ?2 AND token_hash <> ?4
             AND (idle_expires_at <= ?3 OR absolute_expires_at <= ?3)",
        (tenant, user, created_at, session.token.as_bytes()),
    )
    .map_err(store_error)?;
    tx.execute(
        "INSERT INTO sessions (token_hash, tenant_id, user_id, csrf_token, created_at,
             idle_timeout_ms, idle_expires_at, absolute_expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        (
            session.token.as_bytes(),
            tenant,
            user,
            session.csrf.as_bytes(),
            created_at,
            millis(session.idle_timeout),
            session.idle_expires_at().as_millis(),
            session.absolute_expires_at.as_millis(),
        ),
    )
    .map_err(write_error)?;
    Ok(())
}

/// Moves a live session's idle expiry to `now` plus its idle timeout, capped at its absolute
/// expiry; a clock that stepped back never moves it earlier.
fn touch(
    tx: &Transaction<'_>,
    tenant: TenantId,
    token: &SessionTokenHash,
    now: UtcMillis,
) -> StoreResult<()> {
    let live = tx
        .query_row(
            "SELECT idle_timeout_ms, idle_expires_at, absolute_expires_at FROM sessions
             WHERE token_hash = ?1 AND tenant_id = ?2
                 AND idle_expires_at > ?3 AND absolute_expires_at > ?3",
            (token.as_bytes(), tenant_key(tenant), now.as_millis()),
            |row| {
                let timeout: i64 = row.get(0)?;
                let timeout = u64::try_from(timeout)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, timeout))?;
                Ok((
                    Duration::from_millis(timeout),
                    time_at(row, 1)?,
                    time_at(row, 2)?,
                ))
            },
        )
        .optional()
        .map_err(store_error)?;
    let (timeout, idle_expires_at, absolute_expires_at) = live.ok_or(StoreError::NotFound)?;
    let next = idle_expiry(now, timeout, absolute_expires_at).max(idle_expires_at);
    tx.execute(
        "UPDATE sessions SET idle_expires_at = ?3 WHERE token_hash = ?1 AND tenant_id = ?2",
        (token.as_bytes(), tenant_key(tenant), next.as_millis()),
    )
    .map_err(store_error)?;
    Ok(())
}

impl SessionStore for SqliteStore {
    async fn create_session(
        &self,
        tenant: TenantId,
        session: &NewSession,
        actor: AuditActor,
    ) -> StoreResult<()> {
        let session = session.clone();
        let entry = audited(
            actor,
            AuditAction::Login,
            AuditTarget::User(session.user),
            session.created_at,
        );
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                insert_session(tx, tenant, &session)?;
                insert_audit(tx, tenant, &entry)
            })
            .await
    }

    async fn session(
        &self,
        token: &SessionTokenHash,
        now: UtcMillis,
    ) -> StoreResult<Option<StoredSession>> {
        let token = *token.as_bytes();
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT tenant_id, user_id, csrf_token, created_at, idle_expires_at,
                         absolute_expires_at FROM sessions
                     WHERE token_hash = ?1 AND idle_expires_at > ?2 AND absolute_expires_at > ?2",
                    (token, now.as_millis()),
                    |row| {
                        Ok(StoredSession {
                            tenant: TenantId::from_uuid(uuid_at(row, 0)?),
                            user: UserId::from_uuid(uuid_at(row, 1)?),
                            csrf: CsrfToken::from_bytes(row.get(2)?),
                            created_at: time_at(row, 3)?,
                            idle_expires_at: time_at(row, 4)?,
                            absolute_expires_at: time_at(row, 5)?,
                        })
                    },
                )
                .optional()
            })
            .await
    }

    async fn touch_session(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let token = *token;
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                touch(tx, tenant, &token, now)
            })
            .await
    }

    async fn delete_session(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let token = *token.as_bytes();
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let user = tx
                    .query_row(
                        "DELETE FROM sessions WHERE token_hash = ?1 AND tenant_id = ?2
                         RETURNING user_id",
                        (token, tenant_key(tenant)),
                        |row| uuid_at(row, 0).map(UserId::from_uuid),
                    )
                    .optional()
                    .map_err(store_error)?
                    .ok_or(StoreError::NotFound)?;
                let entry = audited(actor, AuditAction::Logout, AuditTarget::User(user), now);
                insert_audit(tx, tenant, &entry)
            })
            .await
    }

    async fn delete_user_sessions(
        &self,
        tenant: TenantId,
        user: UserId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<u64> {
        let entry = audited(
            actor,
            AuditAction::SessionsRevoked,
            AuditTarget::User(user),
            now,
        );
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let deleted = tx
                    .execute(
                        "DELETE FROM sessions WHERE tenant_id = ?1 AND user_id = ?2",
                        (tenant_key(tenant), user_key(user)),
                    )
                    .map_err(store_error)?;
                // Another tenant's user has no sessions here and gets no entry in this log.
                if is_member(tx, tenant, user)? {
                    insert_audit(tx, tenant, &entry)?;
                }
                Ok(count(deleted))
            })
            .await
    }
}

// --- Sources ----------------------------------------------------------------------------------

const SOURCE_COLUMNS: &str = "id, name, status, created_at, updated_at";

fn source_row(row: &Row<'_>) -> rusqlite::Result<StoredSource> {
    let name: String = row.get(1)?;
    Ok(StoredSource {
        id: SourceId::from_uuid(uuid_at(row, 0)?),
        name: SourceName::new(&name).map_err(|error| invalid(1, Type::Text, error))?,
        status: named_at(row, 2)?,
        created_at: time_at(row, 3)?,
        updated_at: time_at(row, 4)?,
    })
}

fn insert_source(
    tx: &Transaction<'_>,
    tenant: TenantId,
    name: &str,
    limits: &Limits,
    now: UtcMillis,
) -> StoreResult<SourceId> {
    let tenant = tenant_key(tenant);
    let existing: i64 = tx
        .query_row(
            "SELECT count(*) FROM sources WHERE tenant_id = ?1",
            [tenant],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    let growth = Growth {
        existing: u32::try_from(existing).unwrap_or(u32::MAX),
        adding: 1,
    };
    entitlements::check(limits, Action::AddSources(growth)).map_err(StoreError::Limit)?;
    let id = SourceId::new(now);
    tx.execute(
        "INSERT INTO sources (id, tenant_id, name, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
        (
            source_key(id),
            tenant,
            name,
            SourceStatus::Active.as_str(),
            now.as_millis(),
        ),
    )
    .map_err(write_error)?;
    Ok(id)
}

impl SourceStore for SqliteStore {
    async fn create_source(
        &self,
        tenant: TenantId,
        source: &NewSource,
        limits: &Limits,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<SourceId> {
        let (name, limits) = (source.name.as_str().to_owned(), limits.clone());
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let id = insert_source(tx, tenant, &name, &limits, now)?;
                let entry = audited(
                    actor,
                    AuditAction::SourceCreated,
                    AuditTarget::Source(id),
                    now,
                );
                insert_audit(tx, tenant, &entry)?;
                Ok(id)
            })
            .await
    }

    async fn update_source(
        &self,
        tenant: TenantId,
        id: SourceId,
        patch: &SourcePatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let name = patch.name.as_ref().map(|name| name.as_str().to_owned());
        let status = patch.status.map(SourceStatus::as_str);
        let entry = audited(
            actor,
            AuditAction::SourceUpdated,
            AuditTarget::Source(id),
            now,
        );
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let updated = tx
                    .execute(
                        "UPDATE sources SET name = coalesce(?3, name),
                             status = coalesce(?4, status), updated_at = ?5
                         WHERE tenant_id = ?1 AND id = ?2",
                        (
                            tenant_key(tenant),
                            source_key(id),
                            name,
                            status,
                            now.as_millis(),
                        ),
                    )
                    .map_err(write_error)?;
                changed(updated)?;
                insert_audit(tx, tenant, &entry)
            })
            .await
    }

    async fn delete_source(
        &self,
        tenant: TenantId,
        id: SourceId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let entry = audited(
            actor,
            AuditAction::SourceDeleted,
            AuditTarget::Source(id),
            now,
        );
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                // The source's keys go with it (ON DELETE CASCADE).
                let deleted = tx
                    .execute(
                        "DELETE FROM sources WHERE tenant_id = ?1 AND id = ?2",
                        (tenant_key(tenant), source_key(id)),
                    )
                    .map_err(store_error)?;
                changed(deleted)?;
                insert_audit(tx, tenant, &entry)
            })
            .await
    }

    async fn source(&self, tenant: TenantId, id: SourceId) -> StoreResult<Option<StoredSource>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    &format!(
                        "SELECT {SOURCE_COLUMNS} FROM sources WHERE tenant_id = ?1 AND id = ?2"
                    ),
                    (tenant_key(tenant), source_key(id)),
                    source_row,
                )
                .optional()
            })
            .await
    }

    async fn sources(&self, tenant: TenantId) -> StoreResult<Vec<StoredSource>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(&format!(
                    "SELECT {SOURCE_COLUMNS} FROM sources WHERE tenant_id = ?1
                     ORDER BY created_at, id"
                ))?;
                rows.query_map([tenant_key(tenant)], source_row)?.collect()
            })
            .await
    }
}

// --- API keys ---------------------------------------------------------------------------------

/// The grant stored in columns `scopes` and `scopes + 1` (the source).
fn grant_at(row: &Row<'_>, scopes: usize) -> rusqlite::Result<KeyGrant> {
    let source = scopes.saturating_add(1);
    let names: String = row.get(scopes)?;
    let set: ApiScopes = names
        .parse()
        .map_err(|error| invalid(scopes, Type::Text, error))?;
    let source_id = row
        .get::<_, Option<[u8; 16]>>(source)?
        .map(|bytes| SourceId::from_uuid(Uuid::from_bytes(bytes)));
    KeyGrant::new(set, source_id).map_err(|error| invalid(source, Type::Blob, error))
}

impl ApiKeyStore for SqliteStore {
    async fn create_api_key(
        &self,
        tenant: TenantId,
        key: &NewApiKey,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let key = key.clone();
        let entry = audited(
            actor,
            AuditAction::ApiKeyCreated,
            AuditTarget::ApiKey(key.id),
            now,
        );
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                tx.execute(
                    "INSERT INTO api_keys (key_id, tenant_id, hmac, scopes, source_id, created_at,
                         expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    (
                        key.id.as_bytes(),
                        tenant_key(tenant),
                        key.mac.as_bytes(),
                        key.grant.scopes().to_string(),
                        key.grant.source().map(source_key),
                        now.as_millis(),
                        key.expires_at.map(UtcMillis::as_millis),
                    ),
                )
                .map_err(write_error)?;
                insert_audit(tx, tenant, &entry)
            })
            .await
    }

    async fn api_key(&self, id: ApiKeyId, now: UtcMillis) -> StoreResult<Option<StoredApiKey>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT k.tenant_id, k.hmac, k.scopes, k.source_id, k.expires_at
                     FROM api_keys k
                     WHERE k.key_id = ?1 AND k.revoked_at IS NULL
                         AND (k.expires_at IS NULL OR k.expires_at > ?2)
                         AND (k.source_id IS NULL OR EXISTS (
                             SELECT 1 FROM sources s
                             WHERE s.tenant_id = k.tenant_id AND s.id = k.source_id))",
                    (id.as_bytes(), now.as_millis()),
                    |row| {
                        Ok(StoredApiKey {
                            tenant: TenantId::from_uuid(uuid_at(row, 0)?),
                            id,
                            mac: ApiKeyMac::from_bytes(row.get(1)?),
                            grant: grant_at(row, 2)?,
                            expires_at: optional_time_at(row, 4)?,
                        })
                    },
                )
                .optional()
            })
            .await
    }

    async fn api_keys(&self, tenant: TenantId) -> StoreResult<Vec<ApiKeySummary>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(
                    "SELECT key_id, scopes, source_id, created_at, expires_at, revoked_at,
                         last_used_at
                     FROM api_keys WHERE tenant_id = ?1 ORDER BY created_at, key_id",
                )?;
                rows.query_map([tenant_key(tenant)], |row| {
                    Ok(ApiKeySummary {
                        id: ApiKeyId::from_bytes(row.get(0)?),
                        grant: grant_at(row, 1)?,
                        created_at: time_at(row, 3)?,
                        expires_at: optional_time_at(row, 4)?,
                        revoked_at: optional_time_at(row, 5)?,
                        last_used_at: optional_time_at(row, 6)?,
                    })
                })?
                .collect()
            })
            .await
    }

    async fn revoke_api_key(
        &self,
        tenant: TenantId,
        id: ApiKeyId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<()> {
        let entry = audited(
            actor,
            AuditAction::ApiKeyRevoked,
            AuditTarget::ApiKey(id),
            now,
        );
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                let updated = tx
                    .execute(
                        "UPDATE api_keys SET revoked_at = coalesce(revoked_at, ?3)
                         WHERE tenant_id = ?1 AND key_id = ?2",
                        (tenant_key(tenant), id.as_bytes(), now.as_millis()),
                    )
                    .map_err(store_error)?;
                changed(updated)?;
                insert_audit(tx, tenant, &entry)
            })
            .await
    }

    async fn record_key_uses(&self, uses: &[KeyUse]) -> StoreResult<()> {
        if uses.is_empty() {
            return Ok(());
        }
        let uses: Vec<([u8; 16], [u8; 10], i64)> = uses
            .iter()
            .map(|used| {
                (
                    tenant_key(used.tenant),
                    *used.key.as_bytes(),
                    used.at.as_millis(),
                )
            })
            .collect();
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                let mut update = tx
                    .prepare_cached(
                        "UPDATE api_keys SET last_used_at = max(coalesce(last_used_at, ?3), ?3)
                         WHERE tenant_id = ?1 AND key_id = ?2",
                    )
                    .map_err(store_error)?;
                for used in uses {
                    update.execute(used).map_err(store_error)?;
                }
                Ok(())
            })
            .await
    }
}

// --- Audit log --------------------------------------------------------------------------------

const USER: &str = "user";
const API_KEY: &str = "api_key";
const SYSTEM: &str = "system";
const UNAUTHENTICATED: &str = "unauthenticated";
const SOURCE: &str = "source";
const DESTINATION: &str = "destination";

fn actor_columns(actor: AuditActor) -> (&'static str, Option<Vec<u8>>) {
    match actor {
        AuditActor::User(user) => (USER, Some(user_key(user).to_vec())),
        AuditActor::ApiKey(key) => (API_KEY, Some(key.as_bytes().to_vec())),
        AuditActor::System => (SYSTEM, None),
        AuditActor::Unauthenticated => (UNAUTHENTICATED, None),
    }
}

fn target_columns(target: AuditTarget) -> (&'static str, Vec<u8>) {
    match target {
        AuditTarget::User(user) => (USER, user_key(user).to_vec()),
        AuditTarget::Source(source) => (SOURCE, source_key(source).to_vec()),
        AuditTarget::ApiKey(key) => (API_KEY, key.as_bytes().to_vec()),
        AuditTarget::Destination(destination) => {
            (DESTINATION, destination.as_uuid().as_bytes().to_vec())
        }
    }
}

/// The fixed-length id in `bytes`, read from column `idx`.
fn id_bytes<const N: usize>(idx: usize, bytes: &[u8]) -> rusqlite::Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| invalid(idx, Type::Blob, format!("expected a {N}-byte id")))
}

fn actor_at(row: &Row<'_>, kind: usize, id: usize) -> rusqlite::Result<AuditActor> {
    let name: String = row.get(kind)?;
    let bytes: Option<Vec<u8>> = row.get(id)?;
    match (name.as_str(), bytes) {
        (USER, Some(bytes)) => Ok(AuditActor::User(UserId::from_uuid(Uuid::from_bytes(
            id_bytes(id, &bytes)?,
        )))),
        (API_KEY, Some(bytes)) => Ok(AuditActor::ApiKey(ApiKeyId::from_bytes(id_bytes(
            id, &bytes,
        )?))),
        (SYSTEM, None) => Ok(AuditActor::System),
        (UNAUTHENTICATED, None) => Ok(AuditActor::Unauthenticated),
        _ => Err(invalid(
            kind,
            Type::Text,
            format!("unknown audit actor {name:?}"),
        )),
    }
}

fn target_at(row: &Row<'_>, kind: usize, id: usize) -> rusqlite::Result<Option<AuditTarget>> {
    let name: Option<String> = row.get(kind)?;
    let bytes: Option<Vec<u8>> = row.get(id)?;
    let uuid = |bytes: &[u8]| id_bytes(id, bytes).map(Uuid::from_bytes);
    match (name.as_deref(), bytes) {
        (None, None) => Ok(None),
        (Some(USER), Some(bytes)) => Ok(Some(AuditTarget::User(UserId::from_uuid(uuid(&bytes)?)))),
        (Some(SOURCE), Some(bytes)) => Ok(Some(AuditTarget::Source(SourceId::from_uuid(uuid(
            &bytes,
        )?)))),
        (Some(API_KEY), Some(bytes)) => Ok(Some(AuditTarget::ApiKey(ApiKeyId::from_bytes(
            id_bytes(id, &bytes)?,
        )))),
        (Some(DESTINATION), Some(bytes)) => Ok(Some(AuditTarget::Destination(
            DestinationId::from_uuid(uuid(&bytes)?),
        ))),
        _ => Err(invalid(
            kind,
            Type::Text,
            format!("unknown audit target {name:?}"),
        )),
    }
}

/// The entry of `actor` doing `action` to `target` at `at`.
pub(crate) const fn audited(
    actor: AuditActor,
    action: AuditAction,
    target: AuditTarget,
    at: UtcMillis,
) -> AuditEntry {
    AuditEntry {
        actor,
        action,
        target: Some(target),
        at,
    }
}

/// Appends `entry` to the tenant's audit log in `tx`.
pub(crate) fn insert_audit(
    tx: &Transaction<'_>,
    tenant: TenantId,
    entry: &AuditEntry,
) -> StoreResult<()> {
    let (actor_kind, actor_id) = actor_columns(entry.actor);
    let (target_kind, target_id) = entry.target.map(target_columns).unzip();
    tx.prepare_cached(
        "INSERT INTO audit_log (tenant_id, at, actor_kind, actor_id, action, target_kind,
             target_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .and_then(|mut insert| {
        insert.execute((
            tenant_key(tenant),
            entry.at.as_millis(),
            actor_kind,
            actor_id,
            entry.action.as_str(),
            target_kind,
            target_id,
        ))
    })
    .map_err(write_error)?;
    Ok(())
}

impl AuditLog for SqliteStore {
    async fn append_audit(&self, tenant: TenantId, entry: &AuditEntry) -> StoreResult<()> {
        let entry = entry.clone();
        self.writer()
            .run(WriteLane::Control, move |tx, _| {
                insert_audit(tx, tenant, &entry)
            })
            .await
    }

    async fn audit_entries(
        &self,
        tenant: TenantId,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<StoredAuditEntry>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(
                    "SELECT at, actor_kind, actor_id, action, target_kind, target_id
                     FROM audit_log WHERE tenant_id = ?1 ORDER BY at DESC, id DESC LIMIT ?2",
                )?;
                rows.query_map((tenant_key(tenant), limit.get()), |row| {
                    Ok(StoredAuditEntry {
                        at: time_at(row, 0)?,
                        actor: actor_at(row, 1, 2)?,
                        action: named_at(row, 3)?,
                        target: target_at(row, 4, 5)?,
                    })
                })?
                .collect()
            })
            .await
    }
}
