//! Tenants on SQLite.
//!
//! Stub: U06b fills this module (migration 0001 and `TenantStore` on `SqliteStore`).

use polyzing_core::ids::{ConfigRevision, TenantId};
use rusqlite::Transaction;

use crate::batch::TxError;

/// Bumps the tenant's config revision inside `tx` and returns the new value. Every save of
/// rules, lists, destinations, mutes, schedules or tenant settings calls it in its own
/// transaction (A §6.3 step 1).
#[expect(clippy::todo, reason = "stub: U06b")]
pub fn bump_config_revision(
    _tx: &Transaction<'_>,
    _tenant: TenantId,
) -> Result<ConfigRevision, TxError> {
    todo!()
}
