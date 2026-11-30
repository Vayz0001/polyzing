//! Events and connector dedup on SQLite.
//!
//! Stub: U08 fills this module (the `events` and `public_events` tables of migration 0002 and
//! `EventStore` on `SqliteStore`).

use polyzing_store::events::NewEvent;
use rusqlite::Transaction;

use crate::batch::TxError;
use crate::writer::SeqAlloc;

/// Inserts one event of a batch (`BatchItem::Event`), giving a tenant event the next `seq`.
/// `TxError::Conflict` when its dedup key or fact key is already committed.
#[expect(clippy::todo, reason = "stub: U08")]
pub fn insert_event(
    _tx: &Transaction<'_>,
    _seq: &mut SeqAlloc,
    _event: &NewEvent,
) -> Result<(), TxError> {
    todo!()
}
