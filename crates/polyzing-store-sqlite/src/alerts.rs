//! Alerts and transitions on SQLite.
//!
//! Stub: U08 fills this module (the `alerts` and `alert_transitions` tables of migration 0002
//! and `AlertStore` on `SqliteStore`).

use polyzing_store::alerts::{AlertFinalityChange, NewAlert, NewTransition};
use rusqlite::Transaction;

use crate::batch::TxError;
use crate::writer::SeqAlloc;

/// Inserts a new alert of a batch (`BatchItem::Alert`): the alert row, its `fired` transition
/// with the next `seq`, and its delivery rows through `outbox::insert_deliveries`.
/// `TxError::Conflict` when the alert, transition or a delivery row exists.
#[expect(clippy::todo, reason = "stub: U08")]
pub fn insert_alert(
    _tx: &Transaction<'_>,
    _seq: &mut SeqAlloc,
    _alert: &NewAlert,
) -> Result<(), TxError> {
    todo!()
}

/// Inserts a later transition of a batch (`BatchItem::Transition`) with the next `seq`, updates
/// the alert row, and inserts its delivery rows. `TxError::Conflict` when the transition or a
/// delivery row exists.
#[expect(clippy::todo, reason = "stub: U08")]
pub fn insert_transition(
    _tx: &Transaction<'_>,
    _seq: &mut SeqAlloc,
    _transition: &NewTransition,
) -> Result<(), TxError> {
    todo!()
}

/// Updates an alert's finality without a transition (`BatchItem::AlertFinality`).
#[expect(clippy::todo, reason = "stub: U08")]
pub fn set_alert_finality(
    _tx: &Transaction<'_>,
    _change: &AlertFinalityChange,
) -> Result<(), TxError> {
    todo!()
}
