//! `commit_batch`: the engine's one typed write (A §6.7).
//!
//! The SQLite implementation runs one writer job calling the transaction function of each item's
//! module in order. Frozen by U00b2: the names, `commit_batch`'s signature, `CommitError::Conflict`
//! and `BatchItem`'s variants (BUILD-PLAN 0.1). U2C added
//! `BatchItem::FinalityCommit { through_block, positions }` and, with owner approval,
//! `BatchItem::SourceCursor` for milestone 2.

use std::future::Future;
use std::sync::Arc;

use polyzing_core::ids::Seq;
use polyzing_core::seams::{ChainBlock, FinalizedPosition, SourceCursor};

use crate::alerts::{AlertFinalityChange, NewAlert, NewTransition};
use crate::error::StoreError;
use crate::events::NewEvent;
use crate::rules::{NewSuppression, RuleCountersIncrement, RuleStateWrite};
use crate::seen::SeenFactWrite;
use crate::usage::UsageIncrement;

/// Everything one engine batch commits, in order.
///
/// Items commit in this order, and the `seq` values they get follow it. Inserts use
/// `ON CONFLICT DO NOTHING`: a row the engine's queries should have seen is a bug, and the whole
/// batch rolls back with `CommitError::Conflict` naming the item (A §6.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Batch {
    /// The items, in commit order. `CommitError::Conflict` indexes into this.
    pub items: Vec<BatchItem>,
    /// The writer lane the batch waits in.
    pub lane: BatchLane,
}

/// Which writer lane a batch waits in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BatchLane {
    /// The batch carries an ingest reply someone is waiting on.
    Control,
    /// A batch of source facts.
    #[default]
    Facts,
}

/// One write of an engine batch. Variants frozen (BUILD-PLAN 0.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchItem {
    /// A connector or system event, or a public fact an alert references.
    Event(NewEvent),
    /// A new alert with its `fired` transition and delivery rows.
    Alert(NewAlert),
    /// An `updated`, `cleared` or `retracted` transition of an existing alert with its
    /// delivery rows.
    Transition(NewTransition),
    /// A finality change of an existing alert, without a transition.
    AlertFinality(AlertFinalityChange),
    /// A change to `seen_facts`.
    SeenFact(SeenFactWrite),
    /// Staged rule state of one `(rule, state_generation, group)` (U12).
    RuleState(RuleStateWrite),
    /// A stopped fire: cooldown, `max_fires`, `max_age`, `Unknown` or shadow (U12).
    Suppression(NewSuppression),
    /// Daily rule counters: matches, fires and suppressions (U12).
    RuleCounters(RuleCountersIncrement),
    /// A usage flow increment.
    Usage(UsageIncrement),
    /// The chain's finality step (`polyzing_core::seams::FinalityCommit`, A §3.3, §6.7): the
    /// finalized positions of the swept range, then `chain_cursor` to `through_block`. It comes
    /// after the facts sent before it, so the cursor never passes a fact that is not durable.
    /// It never conflicts, and nothing it writes moves back: the cursor stays when
    /// `through_block` is at or below it, and each position row follows
    /// `polyzing_core::seams::FinalizedPosition`'s rule on `applied_through`.
    FinalityCommit {
        /// The new chain cursor (U31's `chain::write_chain_cursor`).
        through_block: ChainBlock,
        /// The finalized rows that changed, at most one per wallet and token (U33's
        /// `positions::write_finalized`). Shared, so a batch rebuilt after a conflict does not
        /// copy them again.
        positions: Arc<[FinalizedPosition]>,
    },
    /// A source cursor advance (`polyzing_core::seams::FactsItem::Cursor`), after the facts it
    /// covers, so the watermark and those facts commit together. Replaces the stored value of its
    /// key (U30's `markets::write_source_cursor`); never conflicts.
    SourceCursor(SourceCursor),
}

/// What a committed batch reports back to the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Committed {
    /// The highest `seq` the batch assigned, or `None` when it assigned none (no tenant event
    /// and no transition). The writer's high-water mark is at least this once the batch
    /// resolves.
    pub last_seq: Option<Seq>,
}

/// Why a batch did not commit. Nothing of it is written either way.
#[derive(Debug, thiserror::Error)]
pub enum CommitError {
    /// The item at this index of `Batch::items` hit a row the engine's queries missed. The
    /// engine drops its overlay, reloads, marks that item `Duplicate`, counts
    /// `commit_conflict_total` and rebuilds the batch without it (A §6.7).
    #[error("batch item {0} conflicts with a committed row")]
    Conflict(usize),
    /// The store failed. `StoreError::Fatal` makes the engine exit with code 75.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The engine's single write path.
pub trait BatchCommitter: Send + Sync {
    /// Commits every item of `batch` in one writer job, all or nothing, and resolves after
    /// COMMIT. The writer then publishes its new high-water `seq` (A §6.7).
    ///
    /// The job runs on the writer's control lane when the batch carries an ingest reply, and on
    /// the facts lane otherwise, as `Batch::lane` says.
    fn commit_batch(
        &self,
        batch: Batch,
    ) -> impl Future<Output = Result<Committed, CommitError>> + Send;
}
