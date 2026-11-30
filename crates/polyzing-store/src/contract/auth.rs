//! The auth contract suite. Users, sessions, sources, API keys and the audit log (U09 fills it).
//!
//! Stub: U09.

use crate::auth::{ApiKeyStore, AuditLog, SessionStore, SourceStore, UserStore};
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::tenancy::TenantStore;

/// Runs the auth suite against `backend`. Cases:
/// - one owner per tenant;
/// - sessions at their idle and absolute expiry edges;
/// - `set_password` deletes the user's sessions in its own transaction: reopen the store right
///   after it, and the old session token is rejected;
/// - a revoked or expired key, or one whose source was deleted, is not returned;
/// - credential lookups return the row's own tenant;
/// - two-tenant isolation of every read.
#[expect(clippy::todo, reason = "stub: U09")]
pub async fn run_auth<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: ApiKeyStore + AuditLog + SessionStore + SourceStore + TenantStore + UserStore,
{
    todo!()
}
