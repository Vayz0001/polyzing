//! Rules, rule state, lists, destinations, mutes, schedules and tenant settings on SQLite.
//!
//! Stub: U12 fills this module (migration 0004 and the rules-store traits on `SqliteStore`),
//! including the three transaction functions `commit_batch` calls.

use polyzing_store::rules::{NewSuppression, RuleCountersIncrement, RuleStateWrite};
use rusqlite::Transaction;

use crate::batch::TxError;

/// Replaces the stored state of one `(rule, state_generation, group)` (`BatchItem::RuleState`).
#[expect(clippy::todo, reason = "stub: U12")]
pub fn write_rule_state(_tx: &Transaction<'_>, _write: &RuleStateWrite) -> Result<(), TxError> {
    todo!()
}

/// Records a stopped fire (`BatchItem::Suppression`), keeping at most 1,000 per rule.
#[expect(clippy::todo, reason = "stub: U12")]
pub fn insert_suppression(
    _tx: &Transaction<'_>,
    _suppression: &NewSuppression,
) -> Result<(), TxError> {
    todo!()
}

/// Adds to a rule's counters for one UTC day (`BatchItem::RuleCounters`).
#[expect(clippy::todo, reason = "stub: U12")]
pub fn add_rule_counters(
    _tx: &Transaction<'_>,
    _counters: &RuleCountersIncrement,
) -> Result<(), TxError> {
    todo!()
}
