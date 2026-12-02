//! The positions contract suite (milestone 2).
//!
//! Stub: U2C declared `run_positions`; U33 fills it.

use crate::batch::BatchCommitter;
use crate::chain::ChainStore;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::positions::PositionStore;

/// Runs the positions suite against `backend`: rows written by a `FinalityCommit` round-trip
/// with their state and `Unknown` reason, after a reopen too, ordered by wallet and token; a
/// later commit with a newer or equal `applied_through` replaces a wallet-token's row and leaves
/// the others; positions and cursor commit together or not at all, so a batch that rolls back
/// leaves both; reads of no wallet, an unknown wallet and a repeated wallet; `forget_wallets`
/// deletes only the wallets named. The rows are global, so there is no tenant to isolate.
///
/// The forward-only rule of `FinalizedPosition` is specified by these cases, which U33 makes
/// pass under these names:
/// - `older_applied_through_is_ignored`: a commit whose row has an older `applied_through` than
///   the stored row leaves the stored row, even when its `through_block` is below the cursor;
/// - `same_block_rebaseline_replaces`: a row with the same `applied_through` replaces the stored
///   one (`Unknown` back to `Known` with a new size and `baseline_block`);
/// - `newer_applied_through_replaces`: a newer row replaces the stored one;
/// - `same_block_rows_apply_in_write_order`: `Unknown` at B, then `Known` at B, then the first
///   `Unknown` row again leaves `Unknown` stored: last write wins, which is why the tracker never
///   replays a superseded row (`FinalizedPosition`'s producer invariant);
/// - `older_applied_through_is_ignored_after_reopen` and
///   `same_block_rebaseline_replaces_after_reopen`: the same two cases against a reopened store.
#[expect(clippy::todo, reason = "stub: U33")]
pub async fn run_positions<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + ChainStore + PositionStore,
{
    todo!()
}
