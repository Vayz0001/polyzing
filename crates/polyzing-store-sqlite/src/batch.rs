//! `commit_batch` on SQLite: one writer job that applies a batch's items in order (A §6.7).
//!
//! Stub: U08 fills `apply_batch` and implements `BatchCommitter` on `SqliteStore`; U2C adds the
//! `FinalityCommit` arm. Frozen by U00b2: `TxError` and `apply_batch`'s signature.

use polyzing_store::batch::{Batch, CommitError, Committed};
use rusqlite::Transaction;

use crate::writer::SeqAlloc;

/// Why a transaction function failed on one item.
#[derive(Debug, thiserror::Error)]
pub enum TxError {
    /// The insert hit an existing row. In `commit_batch` that row should have been seen by the
    /// engine's queries: the whole batch rolls back with `CommitError::Conflict` naming the item.
    #[error("the row already exists")]
    Conflict,
    /// SQLite failed.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
}

/// Applies every item of `batch` in order inside `tx`, each through its module's transaction
/// function: `events::insert_event`, `alerts::insert_alert`, `alerts::insert_transition`,
/// `alerts::set_alert_finality`, `seen::write_seen_fact`, `rules::write_rule_state`,
/// `rules::insert_suppression`, `rules::add_rule_counters` and `usage::incr`. The first
/// `TxError::Conflict` at item `i` is `CommitError::Conflict(i)`, and the job's savepoint rolls
/// back whole.
#[expect(clippy::todo, reason = "stub: U08")]
pub fn apply_batch(
    _tx: &Transaction<'_>,
    _seq: &mut SeqAlloc,
    _batch: &Batch,
) -> Result<Committed, CommitError> {
    todo!()
}
