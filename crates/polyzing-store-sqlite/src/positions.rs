//! Finalized positions on SQLite (migration 0007).
//!
//! Stub: U33 (milestone 2). Frozen by U2C: the signature of `write_finalized`, the transaction
//! function `commit_batch` calls.

use polyzing_core::seams::FinalizedPosition;
use rusqlite::Transaction;

use crate::batch::TxError;

/// Writes the rows of `positions` (one per wallet and token) for a batch's
/// `BatchItem::FinalityCommit`, before its cursor advance, by the forward-only rule of
/// `FinalizedPosition`: a row older by `applied_through` than the stored one is ignored, and a
/// newer or same-block row replaces it. Never `TxError::Conflict`.
#[expect(clippy::todo, reason = "stub: U33")]
pub fn write_finalized(
    _tx: &Transaction<'_>,
    _positions: &[FinalizedPosition],
) -> Result<(), TxError> {
    todo!()
}
