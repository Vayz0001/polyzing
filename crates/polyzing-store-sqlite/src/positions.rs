//! Finalized positions on SQLite (migration 0007).
//!
//! Stub: U33 (milestone 2). Frozen by U2C: the signature of `write_finalized`, the transaction
//! function `commit_batch` calls.

use polyzing_core::seams::FinalizedPosition;
use rusqlite::Transaction;

use crate::batch::TxError;

/// Replaces the rows of `positions` (one per wallet and token) for a batch's
/// `BatchItem::FinalityCommit`, before its cursor advance. Never `TxError::Conflict`.
#[expect(clippy::todo, reason = "stub: U33")]
pub fn write_finalized(
    _tx: &Transaction<'_>,
    _positions: &[FinalizedPosition],
) -> Result<(), TxError> {
    todo!()
}
