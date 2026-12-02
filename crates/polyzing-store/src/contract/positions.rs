//! The positions contract suite (milestone 2).
//!
//! Stub: U2C declared `run_positions`; U33 fills it.

use crate::batch::BatchCommitter;
use crate::chain::ChainStore;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::positions::PositionStore;

/// Runs the positions suite against `backend`: rows written by a `FinalityCommit` round-trip
/// with their state and `Unknown` reason, after a reopen too, ordered by wallet and token; a
/// later commit replaces a wallet-token's row and leaves the others; positions and cursor commit
/// together or not at all, so a batch that rolls back leaves both; reads of no wallet, an unknown
/// wallet and a repeated wallet; `forget_wallets` deletes only the wallets named. The rows are
/// global, so there is no tenant to isolate.
#[expect(clippy::todo, reason = "stub: U33")]
pub async fn run_positions<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + ChainStore + PositionStore,
{
    todo!()
}
