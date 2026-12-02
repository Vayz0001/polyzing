//! The chain cursor, coverage, gaps and fills on SQLite (migration 0006).
//!
//! Stub: U31 (milestone 2). Frozen by U2C: the signature of `write_chain_cursor`, the transaction
//! function `commit_batch` calls.

use polyzing_core::seams::ChainBlock;
use rusqlite::Transaction;

use crate::batch::TxError;

/// Advances `chain_cursor` to `through_block` with its hash and time, for a batch's
/// `BatchItem::FinalityCommit` after its positions. The cursor never moves back: a block at or
/// below the stored one leaves it. Never `TxError::Conflict`.
#[expect(clippy::todo, reason = "stub: U31")]
pub fn write_chain_cursor(
    _tx: &Transaction<'_>,
    _through_block: &ChainBlock,
) -> Result<(), TxError> {
    todo!()
}
