//! The chain contract suite (milestone 2).
//!
//! Stub: U2C declared `run_chain`; U31 fills it.

use crate::batch::BatchCommitter;
use crate::chain::ChainStore;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::seen::SeenFacts;

/// Runs the chain suite against `backend`: no cursor before the first `FinalityCommit`; a
/// `FinalityCommit` with no positions advances it with its hash and time, after a reopen too;
/// a commit at or below the stored cursor leaves it; a batch whose other item conflicts leaves
/// the cursor where it was; seen facts recorded with blocks are found by `in_blocks`; gaps and
/// fills round-trip, newest gaps first and fills oldest first within their limits, a fill's newer
/// revision replaces it, and fills are read only for the wallets asked. The rows are global, so
/// there is no tenant to isolate.
#[expect(clippy::todo, reason = "stub: U31")]
pub async fn run_chain<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + ChainStore + SeenFacts,
{
    todo!()
}
