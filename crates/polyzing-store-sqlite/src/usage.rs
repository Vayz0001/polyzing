//! Usage counters on SQLite.
//!
//! Stub: U08 fills this module (the `usage_daily` table of migration 0002 and `UsageStore` on
//! `SqliteStore`). Any job that does metered work calls `incr` inside its own transaction.

use polyzing_store::usage::{GaugeSample, UsageIncrement};
use rusqlite::Transaction;

use crate::batch::TxError;

/// Adds a flow increment to its tenant, UTC day and metric (`BatchItem::Usage`, delivery
/// bookkeeping, API request flushes).
#[expect(clippy::todo, reason = "stub: U08")]
pub fn incr(_tx: &Transaction<'_>, _increment: &UsageIncrement) -> Result<(), TxError> {
    todo!()
}

/// Records a gauge sample, keeping the day's maximum (the pruner's daily sample, U24).
#[expect(clippy::todo, reason = "stub: U08")]
pub fn sample_gauge(_tx: &Transaction<'_>, _sample: &GaugeSample) -> Result<(), TxError> {
    todo!()
}
