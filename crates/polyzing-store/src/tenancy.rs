//! Tenants and their config revisions (A §11).
//!
//! Self-host serves one tenant, created on first boot; the trait already serves many. A tenant's
//! settings (default quiet schedule, ops destination) belong to `rules::TenantSettingsStore`.

use std::fmt;
use std::future::Future;
use std::str::FromStr;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, TenantId};

use crate::error::StoreResult;

/// A tenant row (A §10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tenant {
    /// Its id.
    pub id: TenantId,
    /// Its unique short name.
    pub slug: TenantSlug,
    /// Whether it is served.
    pub status: TenantStatus,
    /// Its current config revision.
    pub config_revision: ConfigRevision,
    /// When it was created.
    pub created_at: UtcMillis,
}

/// Whether a tenant is served. A suspended tenant gets 403 and its deliveries are not claimed;
/// a downgrade suspends, never deletes (A §11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TenantStatus {
    /// Served.
    Active,
    /// Not served; its data is kept.
    Suspended,
}

impl TenantStatus {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }
}

/// A stored status name that is not a [`TenantStatus`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown tenant status {0:?}")]
pub struct UnknownTenantStatus(pub String);

impl FromStr for TenantStatus {
    type Err = UnknownTenantStatus;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        [Self::Active, Self::Suspended]
            .into_iter()
            .find(|status| status.as_str() == name)
            .ok_or_else(|| UnknownTenantStatus(name.to_owned()))
    }
}

/// A tenant's unique, URL-safe short name: 1 to 63 lowercase ASCII letters, digits and hyphens,
/// starting and ending with a letter or digit, so it also works as a DNS label.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TenantSlug(String);

/// Text that is not a [`TenantSlug`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "a tenant slug is 1 to 63 lowercase letters, digits and hyphens, starting and ending with a letter or digit"
)]
pub struct InvalidTenantSlug;

impl TenantSlug {
    /// The longest slug, in characters.
    pub const MAX_LEN: usize = 63;

    /// The slug of the instance's default tenant.
    pub const DEFAULT: &'static str = "default";

    /// `text` as a slug.
    ///
    /// # Errors
    ///
    /// [`InvalidTenantSlug`] unless `text` follows the rules above.
    pub fn new(text: &str) -> Result<Self, InvalidTenantSlug> {
        let bytes = text.as_bytes();
        let allowed = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-';
        let alnum =
            |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let valid = bytes.len() <= Self::MAX_LEN
            && bytes.iter().all(allowed)
            && alnum(bytes.first())
            && alnum(bytes.last());
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidTenantSlug)
        }
    }

    /// The slug of the instance's default tenant.
    #[must_use]
    pub fn default_tenant() -> Self {
        Self(Self::DEFAULT.to_owned())
    }

    /// The slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TenantSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Tenants and their config revisions.
pub trait TenantStore: Send + Sync {
    /// The instance's default tenant, slug [`TenantSlug::DEFAULT`]: created on first boot, the
    /// same id on every later call. Self-host serves only this tenant. `StoreError::Conflict`
    /// when it does not exist yet and another tenant already took its slug.
    fn ensure_default_tenant(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<TenantId>> + Send;

    /// Creates another tenant, active at config revision 0; `StoreError::Conflict` when the
    /// slug is taken. Used by hosted deployments, the `tenant` CLI and the two-tenant contract
    /// suites.
    fn create_tenant(
        &self,
        slug: &TenantSlug,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<TenantId>> + Send;

    /// One tenant.
    fn tenant(&self, tenant: TenantId) -> impl Future<Output = StoreResult<Option<Tenant>>> + Send;

    /// Every tenant, oldest first, for startup work done per tenant: activation, the built-in
    /// system rule, delivery actors.
    fn tenants(&self) -> impl Future<Output = StoreResult<Vec<Tenant>>> + Send;

    /// The tenant's current config revision; `StoreError::NotFound` for an unknown tenant.
    fn config_revision(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_lowercase_letters_digits_and_inner_hyphens() {
        for good in [
            "a",
            "default",
            "acme-2",
            "0",
            "a-b-c",
            &"x".repeat(TenantSlug::MAX_LEN),
        ] {
            assert_eq!(
                TenantSlug::new(good).map(|s| s.as_str().to_owned()),
                Ok(good.to_owned())
            );
        }
        let too_long = "x".repeat(TenantSlug::MAX_LEN + 1);
        for bad in [
            "",
            "-a",
            "a-",
            "-",
            "Acme",
            "a_b",
            "a b",
            "a.b",
            "é",
            too_long.as_str(),
        ] {
            assert_eq!(TenantSlug::new(bad), Err(InvalidTenantSlug), "{bad:?}");
        }
    }

    #[test]
    fn the_default_slug_is_valid() {
        assert_eq!(
            TenantSlug::new(TenantSlug::DEFAULT),
            Ok(TenantSlug::default_tenant())
        );
    }

    #[test]
    fn statuses_round_trip_through_their_names() {
        for status in [TenantStatus::Active, TenantStatus::Suspended] {
            assert_eq!(status.as_str().parse(), Ok(status));
        }
        assert_eq!(
            "Active".parse::<TenantStatus>(),
            Err(UnknownTenantStatus("Active".to_owned()))
        );
    }
}
