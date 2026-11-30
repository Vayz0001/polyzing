//! The tenancy contract suite. The tenant store (U06b fills it).
//!
//! Stub: U06b.

use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::tenancy::TenantStore;

/// Runs the tenancy suite against `backend`: the default tenant is created once and returned on
/// every later call, also after a reopen; a second tenant gets its own id and a taken slug is a
/// conflict; config revisions strictly increase; each tenant reads only its own row.
#[expect(clippy::todo, reason = "stub: U06b")]
pub async fn run_tenancy<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: TenantStore,
{
    todo!()
}
