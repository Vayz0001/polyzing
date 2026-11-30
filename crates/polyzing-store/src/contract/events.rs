//! The events contract suite. Connector and system events, dedup and seen facts (U08 fills it).
//!
//! Stub: U08.

use crate::batch::BatchCommitter;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::events::EventStore;
use crate::seen::SeenFacts;
use crate::tenancy::TenantStore;
use crate::usage::UsageStore;

/// Runs the events suite against `backend`: a dedup key committed in one batch is found while the
/// next is built, across commits and after a reopen, with the hash that tells duplicate from
/// conflict; a conflicting insert rolls the whole batch back and names its item; seen facts
/// round-trip and rows older than 2 h are not returned; a cursor never skips a row under
/// interleaved commits; duplicates leave events and usage unchanged; two-tenant isolation of every
/// read.
#[expect(clippy::todo, reason = "stub: U08")]
pub async fn run_events<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + EventStore + SeenFacts + TenantStore + UsageStore,
{
    todo!()
}
