//! Users, sessions, connector sources, API keys and the audit log (A §8.3, §9, §10.2).
//!
//! Credentials are verified in core (U03): this store holds hashes only and never sees a
//! password, session token or key secret. A session's CSRF token is the one value kept in clear,
//! since every page embeds it.
//!
//! Values stored by name (roles, identity providers, source statuses, API scopes, audit actions)
//! round-trip through their `as_str` and `FromStr`; scope names are the public ones of A §8.3.

use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKeyMac, PasswordHash, SessionTokenHash};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{ApiKeyId, DestinationId, SourceId, TenantId, UserId};

use crate::error::StoreResult;

/// A stored or presented name that is none of its type's values.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown {what} {name:?}")]
pub struct UnknownName {
    /// The type the name was read as.
    pub what: &'static str,
    /// The name.
    pub name: String,
}

/// Declares a fieldless enum stored by name, with `ALL`, `as_str`, `Display` and `FromStr`.
macro_rules! named_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident = $text:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The stored name.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = UnknownName;

            fn from_str(name: &str) -> Result<Self, UnknownName> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|value| value.as_str() == name)
                    .ok_or_else(|| UnknownName {
                        what: stringify!($name),
                        name: name.to_owned(),
                    })
            }
        }
    };
}

named_enum! {
    /// A member's role in a tenant. v1 has the Owner only; roles are a hosted seam (A §11).
    pub enum Role {
        /// Full control of the tenant: one per self-host instance.
        Owner = "owner",
    }
}

named_enum! {
    /// How a user proves who they are (A §11: `Authenticator`). v1 has the local password;
    /// hosted adds Discord OAuth, email links and SIWE.
    pub enum IdentityProvider {
        /// A password, stored as its argon2id hash.
        LocalPassword = "local_password",
    }
}

/// A user of a tenant, without credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredUser {
    /// Its id.
    pub id: UserId,
    /// When it was created.
    pub created_at: UtcMillis,
    /// When its local password was last set, or `None` when it has none.
    pub password_changed_at: Option<UtcMillis>,
}

/// A user's credential revision: it changes whenever the user's password changes, so a login
/// that checked an older password cannot mint a session after the change (see
/// [`NewSession::credential_revision`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CredentialRevision(u64);

impl CredentialRevision {
    /// Revision `n`.
    #[must_use]
    pub const fn new(n: u64) -> Self {
        Self(n)
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The tenant owner's user id and password hash, for login.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerCredentials {
    /// The Owner.
    pub user: UserId,
    /// The Owner's password hash, checked in core on a blocking thread (U03).
    pub password: PasswordHash,
    /// The revision `password` belongs to; the session a login creates carries it.
    pub revision: CredentialRevision,
}

/// A session's CSRF synchronizer token (A §9): 32 random bytes that every request other than
/// GET must present. It is stored in clear, since pages embed it, and is worth nothing without
/// the session cookie. Equality is constant time, so comparing a presented token with the
/// stored one leaks nothing through timing.
#[derive(Clone, Copy, Eq)]
pub struct CsrfToken([u8; Self::LEN]);

impl CsrfToken {
    /// Bytes in a token.
    pub const LEN: usize = 32;

    /// The token of these bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl PartialEq for CsrfToken {
    /// Through `ApiKeyMac`'s equality, core's constant-time comparison of 32 bytes (U03), so
    /// this crate carries no comparison of its own.
    fn eq(&self, other: &Self) -> bool {
        ApiKeyMac::from_bytes(self.0) == ApiKeyMac::from_bytes(other.0)
    }
}

impl fmt::Debug for CsrfToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CsrfToken([REDACTED])")
    }
}

/// When a session used at `from` goes idle: `idle_timeout` later, but never after
/// `absolute_expires_at`. Saturates instead of overflowing.
#[must_use]
pub fn idle_expiry(
    from: UtcMillis,
    idle_timeout: Duration,
    absolute_expires_at: UtcMillis,
) -> UtcMillis {
    from.saturating_add(idle_timeout).min(absolute_expires_at)
}

/// A session to create: token hash, CSRF token, user, idle and absolute expiry (A §9: idle 8 h,
/// absolute 7 d). An expiry is the first instant at which the session is no longer live.
#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {
    /// The SHA-256 of the session token; the token itself never reaches the store. A hash
    /// already stored is `StoreError::Conflict`.
    pub token: SessionTokenHash,
    /// The user it authenticates; a user of another tenant is `StoreError::NotFound`.
    pub user: UserId,
    /// The revision of the credentials the login checked, from [`OwnerCredentials`]. Checked
    /// in the creating transaction: once the user's password changed, the revision no longer
    /// matches and the session is `StoreError::Conflict`, even within the same millisecond.
    pub credential_revision: CredentialRevision,
    /// Its CSRF token.
    pub csrf: CsrfToken,
    /// When it was created.
    pub created_at: UtcMillis,
    /// How long it lives unused: it goes idle this long after its creation or latest touch.
    pub idle_timeout: Duration,
    /// When it ends, however recently it was used.
    pub absolute_expires_at: UtcMillis,
}

impl NewSession {
    /// Its idle expiry at creation.
    #[must_use]
    pub fn idle_expires_at(&self) -> UtcMillis {
        idle_expiry(self.created_at, self.idle_timeout, self.absolute_expires_at)
    }
}

/// A live session: tenant, user, CSRF token and expiries.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSession {
    /// The tenant, taken from the row.
    pub tenant: TenantId,
    /// The user it authenticates.
    pub user: UserId,
    /// Its CSRF token.
    pub csrf: CsrfToken,
    /// When it was created.
    pub created_at: UtcMillis,
    /// When it goes idle unless touched first.
    pub idle_expires_at: UtcMillis,
    /// When it ends however recently it was used.
    pub absolute_expires_at: UtcMillis,
}

/// A connector source's name, unique within its tenant (a taken name is
/// `StoreError::Conflict`): 1 to [`MAX_CHARS`](Self::MAX_CHARS) characters, no control
/// characters, no leading or trailing whitespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SourceName(String);

/// Text that is not a [`SourceName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "a source name is 1 to 64 characters, without control characters or surrounding whitespace"
)]
pub struct InvalidSourceName;

impl SourceName {
    /// The most characters a name may have.
    pub const MAX_CHARS: usize = 64;

    /// `text` as a source name.
    ///
    /// # Errors
    ///
    /// [`InvalidSourceName`] unless `text` follows the rules above.
    pub fn new(text: &str) -> Result<Self, InvalidSourceName> {
        let valid = (1..=Self::MAX_CHARS).contains(&text.chars().count())
            && !text.chars().any(char::is_control)
            && text.trim() == text;
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidSourceName)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SourceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

named_enum! {
    /// Whether a connector source takes events. Pausing keeps its keys and rules; what ingest
    /// answers for a paused source is the connector API's (U14).
    pub enum SourceStatus {
        /// Takes events.
        Active = "active",
        /// Paused by its owner.
        Paused = "paused",
    }
}

/// A connector source to create. It starts active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSource {
    /// Its name.
    pub name: SourceName,
}

/// A change to a connector source: name, status. A field left `None` keeps its value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourcePatch {
    /// The new name.
    pub name: Option<SourceName>,
    /// The new status.
    pub status: Option<SourceStatus>,
}

/// A connector source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSource {
    /// Its id.
    pub id: SourceId,
    /// Its name.
    pub name: SourceName,
    /// Whether it takes events.
    pub status: SourceStatus,
    /// When it was created.
    pub created_at: UtcMillis,
    /// When it was last changed, or created.
    pub updated_at: UtcMillis,
}

named_enum! {
    /// What an API key may do (A §8.3). The names are the public ones.
    pub enum ApiScope {
        /// Ingest events into the key's source.
        EventsWrite = "events:write",
        /// Pull and stream the tenant's events.
        EventsRead = "events:read",
        /// Pull and stream alerts, transitions and deliveries; acknowledge alerts.
        AlertsRead = "alerts:read",
        /// Read rules.
        RulesRead = "rules:read",
        /// Write rules, lists, mutes and schedules.
        RulesWrite = "rules:write",
        /// Manage destinations.
        DestinationsManage = "destinations:manage",
    }
}

/// A set of [`ApiScope`]s. Its text form is their names in [`ApiScope::ALL`] order, separated
/// by single spaces; the empty set is the empty text.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ApiScopes {
    /// One bit per scope, from [`scope_bit`].
    bits: u8,
}

const fn scope_bit(scope: ApiScope) -> u8 {
    match scope {
        ApiScope::EventsWrite => 1,
        ApiScope::EventsRead => 1 << 1,
        ApiScope::AlertsRead => 1 << 2,
        ApiScope::RulesRead => 1 << 3,
        ApiScope::RulesWrite => 1 << 4,
        ApiScope::DestinationsManage => 1 << 5,
    }
}

impl ApiScopes {
    /// No scope.
    #[must_use]
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    /// This set with `scope` added.
    #[must_use]
    pub const fn with(self, scope: ApiScope) -> Self {
        Self {
            bits: self.bits | scope_bit(scope),
        }
    }

    /// Whether the set holds `scope`.
    #[must_use]
    pub const fn contains(self, scope: ApiScope) -> bool {
        self.bits & scope_bit(scope) != 0
    }

    /// Whether the set holds no scope.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.bits == 0
    }

    /// The scopes in the set, in [`ApiScope::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = ApiScope> {
        ApiScope::ALL
            .iter()
            .copied()
            .filter(move |scope| self.contains(*scope))
    }
}

impl FromIterator<ApiScope> for ApiScopes {
    fn from_iter<I: IntoIterator<Item = ApiScope>>(scopes: I) -> Self {
        scopes.into_iter().fold(Self::empty(), Self::with)
    }
}

impl fmt::Debug for ApiScopes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set()
            .entries(self.iter().map(ApiScope::as_str))
            .finish()
    }
}

impl fmt::Display for ApiScopes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, scope) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            f.write_str(scope.as_str())?;
        }
        Ok(())
    }
}

impl FromStr for ApiScopes {
    type Err = UnknownName;

    /// Scope names separated by single spaces, in any order.
    fn from_str(text: &str) -> Result<Self, UnknownName> {
        if text.is_empty() {
            return Ok(Self::empty());
        }
        text.split(' ').map(str::parse::<ApiScope>).collect()
    }
}

/// What an API key may do: its scopes, and the source it writes events to. A grant has a
/// source exactly when its scopes include `events:write`, so a consumer-only app gets a key
/// without one (A §8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyGrant {
    scopes: ApiScopes,
    source: Option<SourceId>,
}

/// Why scopes and a source do not make a [`KeyGrant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidKeyGrant {
    /// The scopes are empty.
    #[error("an API key needs at least one scope")]
    NoScopes,
    /// `events:write` without a source.
    #[error("an events:write key needs a source")]
    SourceRequired,
    /// A source without `events:write`.
    #[error("only an events:write key has a source")]
    SourceNotAllowed,
}

impl KeyGrant {
    /// The grant of `scopes` and `source`.
    ///
    /// # Errors
    ///
    /// [`InvalidKeyGrant`] for empty scopes, `events:write` without a source, or a source
    /// without `events:write`.
    pub const fn new(scopes: ApiScopes, source: Option<SourceId>) -> Result<Self, InvalidKeyGrant> {
        match (scopes.contains(ApiScope::EventsWrite), source) {
            _ if scopes.is_empty() => Err(InvalidKeyGrant::NoScopes),
            (true, None) => Err(InvalidKeyGrant::SourceRequired),
            (false, Some(_)) => Err(InvalidKeyGrant::SourceNotAllowed),
            (true, Some(_)) | (false, None) => Ok(Self { scopes, source }),
        }
    }

    /// The scopes.
    #[must_use]
    pub const fn scopes(&self) -> ApiScopes {
        self.scopes
    }

    /// The source events are written to, present exactly with `events:write`.
    #[must_use]
    pub const fn source(&self) -> Option<SourceId> {
        self.source
    }
}

/// An API key to store: key id, HMAC of the secret, scopes, the source (required with
/// `events:write` and only with it, which [`KeyGrant`] guarantees), expiry (A §8.3).
#[derive(Clone, PartialEq, Eq)]
pub struct NewApiKey {
    /// The key id, which looks the key up; an id already stored, in any tenant, is
    /// `StoreError::Conflict`.
    pub id: ApiKeyId,
    /// `HMAC-SHA256(pepper, secret)`, made in core.
    pub mac: ApiKeyMac,
    /// What it may do. Its source must be one of the tenant's, or the key is
    /// `StoreError::NotFound`.
    pub grant: KeyGrant,
    /// When it stops working, if ever.
    pub expires_at: Option<UtcMillis>,
}

/// A usable API key as a credential lookup returns it: tenant, HMAC, scopes, source.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredApiKey {
    /// The tenant, taken from the row.
    pub tenant: TenantId,
    /// The key id.
    pub id: ApiKeyId,
    /// The stored MAC, which core verifies the presented secret against in constant time.
    pub mac: ApiKeyMac,
    /// What it may do.
    pub grant: KeyGrant,
    /// When it stops working, if ever.
    pub expires_at: Option<UtcMillis>,
}

/// An API key as listed to its owner, without its HMAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiKeySummary {
    /// The key id.
    pub id: ApiKeyId,
    /// What it may do.
    pub grant: KeyGrant,
    /// When it was created.
    pub created_at: UtcMillis,
    /// When it stops working, if ever.
    pub expires_at: Option<UtcMillis>,
    /// When it was revoked, if it was; revoking it again keeps the first time.
    pub revoked_at: Option<UtcMillis>,
    /// Its latest recorded use, if any.
    pub last_used_at: Option<UtcMillis>,
}

/// One use of an API key, batched in memory to update `last_used`. A use older than the one
/// recorded, or of a key that no longer exists, changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyUse {
    /// The key's tenant.
    pub tenant: TenantId,
    /// The key.
    pub key: ApiKeyId,
    /// When it was used.
    pub at: UtcMillis,
}

/// Who did what an audit entry records: the principal's actor (A §11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditActor {
    /// A user, through a session.
    User(UserId),
    /// An API key.
    ApiKey(ApiKeyId),
    /// PolyZing itself, or the operator through the CLI.
    System,
    /// A request without a valid credential, such as a failed login. Nothing it presented is
    /// stored.
    Unauthenticated,
}

named_enum! {
    /// What an audit entry records.
    pub enum AuditAction {
        /// The Owner was created, from the setup link, the password file or the CLI.
        Setup = "auth.setup",
        /// A login created a session.
        Login = "auth.login",
        /// A login was refused. Written rate-limited by the web (U11a), never once per refused
        /// request.
        LoginFailed = "auth.login_failed",
        /// Repeated failures locked logins out for a while (A §9).
        LockedOut = "auth.locked_out",
        /// A session was ended (`SessionStore::delete_session`): by its user logging out, or
        /// because a login replaced it. It records the session's end, not that the user asked
        /// to log out.
        Logout = "auth.logout",
        /// A password was changed; its user's sessions were deleted.
        PasswordChanged = "auth.password_changed",
        /// Every session of a user was deleted ("log out everywhere").
        SessionsRevoked = "auth.sessions_revoked",
        /// A connector source was created.
        SourceCreated = "source.created",
        /// A connector source was renamed, paused or resumed.
        SourceUpdated = "source.updated",
        /// A connector source was deleted, and its keys with it.
        SourceDeleted = "source.deleted",
        /// An API key was created.
        ApiKeyCreated = "api_key.created",
        /// An API key was revoked.
        ApiKeyRevoked = "api_key.revoked",
        /// A destination was created.
        DestinationCreated = "destination.created",
        /// A destination's settings or config were changed: a name, a class, a target, anything
        /// but its status alone.
        DestinationChanged = "destination.changed",
        /// A destination was paused, resumed, disabled or suspended.
        DestinationStatusChanged = "destination.status_changed",
        /// A destination was deleted.
        DestinationDeleted = "destination.deleted",
        /// A destination's secret, such as a webhook's signing secret, was replaced by a new one.
        DestinationSecretRotated = "destination.secret_rotated",
    }
}

/// What an audit entry's action was done to. Kept by id: an entry outlives what it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditTarget {
    /// A user.
    User(UserId),
    /// A connector source.
    Source(SourceId),
    /// An API key.
    ApiKey(ApiKeyId),
    /// A destination.
    Destination(DestinationId),
}

/// An audit entry to append: actor, action, target, time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// Who did it.
    pub actor: AuditActor,
    /// What they did.
    pub action: AuditAction,
    /// What they did it to, when it was one thing.
    pub target: Option<AuditTarget>,
    /// When.
    pub at: UtcMillis,
}

/// A stored audit entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAuditEntry {
    /// Who did it.
    pub actor: AuditActor,
    /// What they did.
    pub action: AuditAction,
    /// What they did it to, when it was one thing.
    pub target: Option<AuditTarget>,
    /// When.
    pub at: UtcMillis,
}

/// Users, memberships and the local password identity.
///
/// Every mutation of this trait, [`SessionStore`], [`SourceStore`], [`ApiKeyStore`] and
/// [`DestinationStore`](crate::rules::DestinationStore) that takes an [`AuditActor`] appends its
/// own audit entry (actor, the method's fixed [`AuditAction`] and target, time) in the
/// transaction that makes the change: the change and its entry commit together, and when the
/// entry cannot be written the change rolls back and the error is returned. A call that fails
/// (`NotFound`, `Conflict`, a limit) writes no entry. [`AuditLog::append_audit`] is only for
/// events that change no row, such as a refused login.
pub trait UserStore: Send + Sync {
    /// Creates the tenant's Owner with a local password identity (first-boot setup);
    /// `StoreError::Conflict` when the tenant already has one. Audited as
    /// [`AuditAction::Setup`] of the new user.
    fn create_owner(
        &self,
        tenant: TenantId,
        password: &PasswordHash,
        actor: AuditActor,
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
    /// anew (A §9: a new id on password change). Audited as [`AuditAction::PasswordChanged`]
    /// of `user`.
    fn set_password(
        &self,
        tenant: TenantId,
        user: UserId,
        password: &PasswordHash,
        actor: AuditActor,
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
    /// Stores a new session; login and password change always create a new one. Audited as
    /// [`AuditAction::Login`] of the session's user, at its `created_at`.
    fn create_session(
        &self,
        tenant: TenantId,
        session: &NewSession,
        actor: AuditActor,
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

    /// Deletes one session (logout, or the session a login replaces). Audited as
    /// [`AuditAction::Logout`] of the session's user.
    fn delete_session(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Deletes every session of a user ("log out everywhere") and counts them. A password
    /// change does this itself (`UserStore::set_password`). Audited as
    /// [`AuditAction::SessionsRevoked`] of `user`, even when it deleted none; a user of another
    /// tenant deletes nothing and gets no entry.
    fn delete_user_sessions(
        &self,
        tenant: TenantId,
        user: UserId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
}

/// Connector sources.
pub trait SourceStore: Send + Sync {
    /// Creates a source, checking `Limits::sources` in the same transaction. Audited as
    /// [`AuditAction::SourceCreated`].
    fn create_source(
        &self,
        tenant: TenantId,
        source: &NewSource,
        limits: &Limits,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<SourceId>> + Send;

    /// Changes a source. Audited as [`AuditAction::SourceUpdated`].
    fn update_source(
        &self,
        tenant: TenantId,
        id: SourceId,
        patch: &SourcePatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Deletes a source; its keys stop working. Audited as [`AuditAction::SourceDeleted`].
    fn delete_source(
        &self,
        tenant: TenantId,
        id: SourceId,
        actor: AuditActor,
        now: UtcMillis,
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
    /// Audited as [`AuditAction::ApiKeyCreated`].
    fn create_api_key(
        &self,
        tenant: TenantId,
        key: &NewApiKey,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// The key with this id if it is usable at `now`: neither revoked nor expired, and its
    /// source still exists. A credential lookup: the tenant comes from the row, and the caller
    /// verifies the secret in constant time (U03). A paused source's keys are still returned:
    /// ingest (U14) must refuse their events.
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

    /// Revokes a key at `now`. Audited as [`AuditAction::ApiKeyRevoked`], also when the key was
    /// revoked already (which keeps the first time).
    fn revoke_api_key(
        &self,
        tenant: TenantId,
        id: ApiKeyId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Records batched key uses, across tenants, in one writer job (`last_used`).
    fn record_key_uses(&self, uses: &[KeyUse]) -> impl Future<Output = StoreResult<()>> + Send;
}

/// The tenant's audit log (A §10.2; kept 365 days).
pub trait AuditLog: Send + Sync {
    /// Appends one entry about something that changed no row, such as a refused login or a
    /// lockout. A mutation writes its own entry (see [`UserStore`]).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_unknown_names_are_refused() {
        for role in Role::ALL {
            assert_eq!(role.as_str().parse(), Ok(*role));
        }
        for provider in IdentityProvider::ALL {
            assert_eq!(provider.as_str().parse(), Ok(*provider));
        }
        for status in SourceStatus::ALL {
            assert_eq!(status.as_str().parse(), Ok(*status));
        }
        for scope in ApiScope::ALL {
            assert_eq!(scope.as_str().parse(), Ok(*scope));
        }
        for action in AuditAction::ALL {
            assert_eq!(action.as_str().parse(), Ok(*action));
        }
        assert_eq!(
            "Owner".parse::<Role>(),
            Err(UnknownName {
                what: "Role",
                name: "Owner".to_owned()
            })
        );
        assert!("events:Write".parse::<ApiScope>().is_err());
        assert!("".parse::<SourceStatus>().is_err());
    }

    #[test]
    fn scope_names_are_the_public_ones() {
        let names: Vec<&str> = ApiScope::ALL.iter().map(|scope| scope.as_str()).collect();
        assert_eq!(
            names,
            [
                "events:write",
                "events:read",
                "alerts:read",
                "rules:read",
                "rules:write",
                "destinations:manage"
            ]
        );
    }

    #[test]
    fn scope_sets_print_in_canonical_order_and_parse_back() {
        let all: ApiScopes = ApiScope::ALL.iter().copied().collect();
        assert_eq!(
            all.to_string(),
            "events:write events:read alerts:read rules:read rules:write destinations:manage"
        );
        assert_eq!(all.to_string().parse(), Ok(all));
        let some: ApiScopes = [
            ApiScope::RulesRead,
            ApiScope::AlertsRead,
            ApiScope::RulesRead,
        ]
        .into_iter()
        .collect();
        assert_eq!(some.to_string(), "alerts:read rules:read");
        assert_eq!("rules:read alerts:read".parse(), Ok(some));
        assert_eq!("".parse(), Ok(ApiScopes::empty()));
        assert_eq!(ApiScopes::empty().to_string(), "");
        assert!(ApiScopes::empty().is_empty());
        for bad in [
            " ",
            "alerts:read ",
            "alerts:read  rules:read",
            "alerts:read,rules:read",
        ] {
            assert!(bad.parse::<ApiScopes>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_set_holds_exactly_the_scopes_added() {
        let set = ApiScopes::empty()
            .with(ApiScope::EventsWrite)
            .with(ApiScope::DestinationsManage);
        for scope in ApiScope::ALL {
            let expected = matches!(scope, ApiScope::EventsWrite | ApiScope::DestinationsManage);
            assert_eq!(set.contains(*scope), expected, "{scope}");
        }
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            [ApiScope::EventsWrite, ApiScope::DestinationsManage]
        );
    }

    #[test]
    fn a_grant_has_a_source_exactly_with_events_write() {
        let write = ApiScopes::empty().with(ApiScope::EventsWrite);
        let read = ApiScopes::empty().with(ApiScope::AlertsRead);
        let both = write.with(ApiScope::EventsRead);
        let source = SourceId::new(UtcMillis::from_millis(1_764_000_000_000));
        assert_eq!(
            KeyGrant::new(write, None),
            Err(InvalidKeyGrant::SourceRequired)
        );
        assert_eq!(
            KeyGrant::new(both, None),
            Err(InvalidKeyGrant::SourceRequired)
        );
        assert_eq!(
            KeyGrant::new(read, Some(source)),
            Err(InvalidKeyGrant::SourceNotAllowed)
        );
        assert_eq!(
            KeyGrant::new(ApiScopes::empty(), None),
            Err(InvalidKeyGrant::NoScopes)
        );
        assert_eq!(
            KeyGrant::new(ApiScopes::empty(), Some(source)),
            Err(InvalidKeyGrant::NoScopes)
        );
        let grant = KeyGrant::new(both, Some(source)).unwrap();
        assert_eq!((grant.scopes(), grant.source()), (both, Some(source)));
        let grant = KeyGrant::new(read, None).unwrap();
        assert_eq!((grant.scopes(), grant.source()), (read, None));
    }

    #[test]
    fn source_names_are_short_printable_and_trimmed() {
        let longest = "é".repeat(SourceName::MAX_CHARS);
        for good in ["a", "my app", "deploys (prod)", "ünïcode", longest.as_str()] {
            assert_eq!(
                SourceName::new(good).map(|n| n.as_str().to_owned()),
                Ok(good.to_owned())
            );
        }
        let too_long = "a".repeat(SourceName::MAX_CHARS + 1);
        for bad in [
            "",
            " ",
            " app",
            "app ",
            "a\tb",
            "a\nb",
            "\u{7f}",
            too_long.as_str(),
        ] {
            assert_eq!(SourceName::new(bad), Err(InvalidSourceName), "{bad:?}");
        }
    }

    #[test]
    fn idle_expiry_is_capped_by_the_absolute_one_and_saturates() {
        let t0 = UtcMillis::from_millis(1_000);
        let hour = Duration::from_secs(3600);
        let far = UtcMillis::from_millis(i64::MAX);
        assert_eq!(
            idle_expiry(t0, hour, far),
            UtcMillis::from_millis(3_601_000)
        );
        assert_eq!(
            idle_expiry(t0, hour, UtcMillis::from_millis(2_000)),
            UtcMillis::from_millis(2_000)
        );
        assert_eq!(idle_expiry(t0, Duration::ZERO, far), t0);
        assert_eq!(idle_expiry(t0, Duration::MAX, far), far);
    }

    #[test]
    fn csrf_tokens_are_equal_only_byte_for_byte() {
        let token = CsrfToken::from_bytes([7; CsrfToken::LEN]);
        assert_eq!(token, CsrfToken::from_bytes([7; CsrfToken::LEN]));
        for i in [0, CsrfToken::LEN / 2, CsrfToken::LEN - 1] {
            let mut bytes = [7; CsrfToken::LEN];
            bytes[i] ^= 1;
            assert_ne!(token, CsrfToken::from_bytes(bytes), "byte {i}");
        }
    }

    #[test]
    fn secrets_are_redacted_from_debug_output() {
        let token = CsrfToken::from_bytes([0xab; CsrfToken::LEN]);
        assert_eq!(format!("{token:?}"), "CsrfToken([REDACTED])");
    }
}
