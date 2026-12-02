//! The market catalogue, token map and source cursors on SQLite (migration 0005).
//!
//! Stub: U30 (milestone 2). Frozen by U2C: the signature of `write_source_cursor`, the
//! transaction function `commit_batch` calls.

use polyzing_core::seams::SourceCursor;
use rusqlite::Transaction;

use crate::batch::TxError;

/// Replaces the stored value of `cursor`'s key for a batch's `BatchItem::SourceCursor`, in the
/// transaction of the facts it covers. Never `TxError::Conflict`.
#[expect(clippy::todo, reason = "stub: U30")]
pub fn write_source_cursor(_tx: &Transaction<'_>, _cursor: &SourceCursor) -> Result<(), TxError> {
    todo!()
}
