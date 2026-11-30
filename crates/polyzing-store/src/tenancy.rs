//! Tenants and their config revisions (A §11).
//!
//! Stub: U06b fills the types and the SQLite implementation. Self-host serves one tenant,
//! created on first boot; the trait already serves many.

use std::future::Future;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, TenantId};

use crate::error::StoreResult;

/// A tenant row: slug, plan, status, config revision, default quiet schedule and ops
/// destination (A §10.2). Fields: U06b.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tenant {}

/// A tenant's unique, URL-safe short name. Representation: U06b.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TenantSlug {}

/// Tenants and their config revisions.
pub trait TenantStore: Send + Sync {
    /// The instance's default tenant: created on first boot, the same id on every later call.
    /// Self-host serves only this tenant.
    fn ensure_default_tenant(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<TenantId>> + Send;

    /// Creates another tenant; `StoreError::Conflict` when the slug is taken. Used by hosted
    /// deployments, the `tenant` CLI and the two-tenant contract suites.
    fn create_tenant(
        &self,
        slug: &TenantSlug,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<TenantId>> + Send;

    /// One tenant.
    fn tenant(&self, tenant: TenantId) -> impl Future<Output = StoreResult<Option<Tenant>>> + Send;

    /// Every tenant, for startup work done per tenant: activation, the built-in system rule,
    /// delivery actors.
    fn tenants(&self) -> impl Future<Output = StoreResult<Vec<Tenant>>> + Send;

    /// The tenant's current config revision.
    fn config_revision(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;
}
