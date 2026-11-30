//! The delivery outbox on SQLite: the claim of A §7.2, fenced row updates and digest windows.
//!
//! Stub: U08 fills this module (the `deliveries` and `digests` tables of migration 0002 and
//! `DeliveryQueue` on `SqliteStore`).

use polyzing_store::outbox::NewDelivery;
use rusqlite::Transaction;

use crate::batch::TxError;

/// Inserts the delivery rows of one transition, opening the digest windows that digested rows
/// join. `TxError::Conflict` when a row with the same `(transition_id, destination_id)` exists.
#[expect(clippy::todo, reason = "stub: U08")]
pub fn insert_deliveries(
    _tx: &Transaction<'_>,
    _deliveries: &[NewDelivery],
) -> Result<(), TxError> {
    todo!()
}
