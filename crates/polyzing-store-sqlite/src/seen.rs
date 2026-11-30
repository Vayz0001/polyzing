//! Seen public facts on SQLite.
//!
//! Stub: U08 fills this module (the `seen_facts` table of migration 0002 and `SeenFacts` on
//! `SqliteStore`).

use polyzing_store::seen::SeenFactWrite;
use rusqlite::Transaction;

use crate::batch::TxError;

/// Applies one change to `seen_facts` of a batch (`BatchItem::SeenFact`). `TxError::Conflict`
/// when a first sighting finds the fact already recorded.
#[expect(clippy::todo, reason = "stub: U08")]
pub fn write_seen_fact(_tx: &Transaction<'_>, _write: &SeenFactWrite) -> Result<(), TxError> {
    todo!()
}
