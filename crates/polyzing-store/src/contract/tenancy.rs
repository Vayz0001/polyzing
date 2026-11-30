//! The tenancy contract suite (U06b).

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, TenantId};

use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::StoreError;
use crate::tenancy::{TenantSlug, TenantStatus, TenantStore};

/// When the suite's tenants are created; stores never read a clock.
const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const T1: UtcMillis = UtcMillis::from_millis(1_764_000_060_000);

/// Runs the tenancy suite against `backend`: the default tenant is created once and returned on
/// every later call, also after a reopen; a second tenant gets its own id and a taken slug is a
/// conflict; each tenant reads only its own row. Config revision order is covered by
/// `u06b_tenancy.rs` and the rules suite (U12).
///
/// # Errors
///
/// The first case that failed.
pub async fn run_tenancy<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: TenantStore,
{
    let mut suite = Suite::new("tenancy");

    suite.case("a new store has no tenant");
    let store = suite.ok("open", backend.open().await)?;
    let tenants = suite.ok("tenants", store.tenants().await)?;
    suite.eq("tenant count", &0, &tenants.len())?;

    suite.case("the default tenant is created once");
    let default = suite.ok(
        "ensure_default_tenant",
        store.ensure_default_tenant(T0).await,
    )?;
    let again = suite.ok(
        "ensure_default_tenant",
        store.ensure_default_tenant(T1).await,
    )?;
    suite.eq("default tenant on the second call", &default, &again)?;
    let row = suite.ok("tenant", store.tenant(default).await)?;
    let row = row.ok_or_else(|| suite.failure("the default tenant's row", "None"))?;
    suite.eq("id", &default, &row.id)?;
    suite.eq("slug", &TenantSlug::default_tenant(), &row.slug)?;
    suite.eq("status", &TenantStatus::Active, &row.status)?;
    suite.eq(
        "config revision",
        &ConfigRevision::new(0),
        &row.config_revision,
    )?;
    suite.eq("created at", &T0, &row.created_at)?;

    suite.case("the default tenant survives a reopen");
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let reopened = suite.ok(
        "ensure_default_tenant",
        store.ensure_default_tenant(T1).await,
    )?;
    suite.eq("default tenant after reopen", &default, &reopened)?;
    let tenants = suite.ok("tenants", store.tenants().await)?;
    suite.eq("tenant count", &1, &tenants.len())?;

    suite.case("a second tenant gets its own id");
    let slug = TenantSlug::new("second").map_err(|error| suite.failure("a valid slug", error))?;
    let second = suite.ok("create_tenant", store.create_tenant(&slug, T1).await)?;
    if second == default {
        return Err(suite.failure("a new id", second));
    }
    let ids: Vec<TenantId> = suite
        .ok("tenants", store.tenants().await)?
        .into_iter()
        .map(|tenant| tenant.id)
        .collect();
    suite.eq("tenants, oldest first", &vec![default, second], &ids)?;

    suite.case("a taken slug is a conflict");
    for taken in [slug.clone(), TenantSlug::default_tenant()] {
        match store.create_tenant(&taken, T1).await {
            Err(StoreError::Conflict) => {}
            other => return Err(suite.failure("StoreError::Conflict", format_args!("{other:?}"))),
        }
    }
    let tenants = suite.ok("tenants", store.tenants().await)?;
    suite.eq("tenant count", &2, &tenants.len())?;

    suite.case("each tenant reads only its own row");
    for (id, slug) in [(default, TenantSlug::default_tenant()), (second, slug)] {
        let row = suite.ok("tenant", store.tenant(id).await)?;
        let row = row.ok_or_else(|| suite.failure("the tenant's row", "None"))?;
        suite.eq("id", &id, &row.id)?;
        suite.eq("slug", &slug, &row.slug)?;
        let revision = suite.ok("config_revision", store.config_revision(id).await)?;
        suite.eq("config revision", &ConfigRevision::new(0), &revision)?;
    }

    suite.case("an unknown tenant is absent");
    let unknown = TenantId::new(T1);
    let row = suite.ok("tenant", store.tenant(unknown).await)?;
    suite.eq("unknown tenant's row", &None, &row)?;
    match store.config_revision(unknown).await {
        Err(StoreError::NotFound) => {}
        other => return Err(suite.failure("StoreError::NotFound", format_args!("{other:?}"))),
    }

    Ok(suite.passed())
}
