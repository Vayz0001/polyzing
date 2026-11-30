//! Users, sessions, connector sources, API keys and the audit log (A §8.3, §9, §10.2).
//!
//! Stub: U09 fills the types and the SQLite implementation. Credentials are verified in core
//! (U03): this store holds hashes only and never sees a password, token or key secret.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{PasswordHash, SessionTokenHash};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{ApiKeyId, SourceId, TenantId, UserId};

use crate::error::StoreResult;

/// A member's role in a tenant. v1 has the Owner only; roles are a hosted seam (A §11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Full control of the tenant: one per self-host instance.
    Owner,
}

/// A user of a tenant, without credentials. Fields: U09.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredUser {}

/// The tenant owner's user id and password hash, for login. Fields: U09.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerCredentials {}

/// A session to create: token hash, CSRF token, user, idle and absolute expiry (A §9).
/// Fields: U09.
#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {}

/// A live session: tenant, user, CSRF token and expiries. Fields: U09.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSession {}

/// A connector source to create: name and settings. Fields: U09.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSource {}

/// A change to a connector source: name, status. Fields: U09.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourcePatch {}

/// A connector source. Fields: U09.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSource {}

/// An API key to store: key id, HMAC of the secret, scopes, the source (required with
/// `events:write` and only with it), expiry (A §8.3). Fields: U09.
#[derive(Clone, PartialEq, Eq)]
pub struct NewApiKey {}

/// A usable API key as a credential lookup returns it: tenant, HMAC, scopes, source. Fields: U09.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredApiKey {}

/// An API key as listed to its owner, without its HMAC. Fields: U09.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiKeySummary {}

/// One use of an API key, batched in memory to update `last_used`. Fields: U09.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyUse {}

/// An audit entry to append: actor, action, target, time. Fields: U09.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {}

/// A stored audit entry. Fields: U09.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAuditEntry {}

/// Users, memberships and the local password identity.
pub trait UserStore: Send + Sync {
    /// Creates the tenant's Owner with a local password identity (first-boot setup);
    /// `StoreError::Conflict` when the tenant already has one.
    fn create_owner(
        &self,
        tenant: TenantId,
        password: &PasswordHash,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<UserId>> + Send;

    /// The Owner's credentials for login, or `None` before setup.
    fn owner_credentials(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Option<OwnerCredentials>>> + Send;

    /// Replaces a user's password hash and, in the same transaction, deletes every session of
    /// that user, returning how many it deleted. No old session outlives a password change, even
    /// across a crash or restart; the caller then creates the session the change is made from
    /// anew (A §9: a new id on password change).
    fn set_password(
        &self,
        tenant: TenantId,
        user: UserId,
        password: &PasswordHash,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<u64>> + Send;

    /// One user of the tenant.
    fn user(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> impl Future<Output = StoreResult<Option<StoredUser>>> + Send;

    /// The user's role in the tenant, or `None` when not a member.
    fn role(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> impl Future<Output = StoreResult<Option<Role>>> + Send;
}

/// Server-side sessions (A §9).
pub trait SessionStore: Send + Sync {
    /// Stores a new session; login and password change always create a new one.
    fn create_session(
        &self,
        tenant: TenantId,
        session: &NewSession,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// The session with this token hash if it is live at `now` (neither its idle nor its
    /// absolute expiry passed). A credential lookup: the tenant comes from the row.
    fn session(
        &self,
        token: &SessionTokenHash,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Option<StoredSession>>> + Send;

    /// Moves the session's idle expiry forward from `now`, never past its absolute expiry.
    fn touch_session(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Deletes one session (logout).
    fn delete_session(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Deletes every session of a user ("log out everywhere") and counts them. A password
    /// change does this itself (`UserStore::set_password`).
    fn delete_user_sessions(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
}

/// Connector sources.
pub trait SourceStore: Send + Sync {
    /// Creates a source, checking `Limits::sources` in the same transaction.
    fn create_source(
        &self,
        tenant: TenantId,
        source: &NewSource,
        limits: &Limits,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<SourceId>> + Send;

    /// Changes a source.
    fn update_source(
        &self,
        tenant: TenantId,
        id: SourceId,
        patch: &SourcePatch,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Deletes a source; its keys stop working.
    fn delete_source(
        &self,
        tenant: TenantId,
        id: SourceId,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// One source of the tenant.
    fn source(
        &self,
        tenant: TenantId,
        id: SourceId,
    ) -> impl Future<Output = StoreResult<Option<StoredSource>>> + Send;

    /// The tenant's sources.
    fn sources(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Vec<StoredSource>>> + Send;
}

/// Tenant API keys (A §8.3).
pub trait ApiKeyStore: Send + Sync {
    /// Stores a key generated and hashed in core. A `NewApiKey` carries a source exactly when
    /// its scopes include `events:write` (A §8.3), so the store has no invalid key to refuse.
    fn create_api_key(
        &self,
        tenant: TenantId,
        key: &NewApiKey,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// The key with this id if it is usable at `now`: neither revoked nor expired, and its
    /// source still exists. A credential lookup: the tenant comes from the row, and the caller
    /// verifies the secret in constant time (U03).
    fn api_key(
        &self,
        id: ApiKeyId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Option<StoredApiKey>>> + Send;

    /// The tenant's keys, without hashes.
    fn api_keys(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Vec<ApiKeySummary>>> + Send;

    /// Revokes a key at `now`.
    fn revoke_api_key(
        &self,
        tenant: TenantId,
        id: ApiKeyId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Records batched key uses, across tenants, in one writer job (`last_used`).
    fn record_key_uses(&self, uses: &[KeyUse]) -> impl Future<Output = StoreResult<()>> + Send;
}

/// The tenant's audit log (A §10.2; kept 365 days).
pub trait AuditLog: Send + Sync {
    /// Appends one entry.
    fn append_audit(
        &self,
        tenant: TenantId,
        entry: &AuditEntry,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// The tenant's latest entries, newest first, at most `limit`.
    fn audit_entries(
        &self,
        tenant: TenantId,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<StoredAuditEntry>>> + Send;
}
