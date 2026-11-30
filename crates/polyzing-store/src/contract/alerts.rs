//! The alerts contract suite. Alerts and transitions (U08 fills it).
//!
//! Stub: U08.

use crate::alerts::AlertStore;
use crate::batch::BatchCommitter;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::tenancy::TenantStore;
use crate::usage::UsageStore;

/// Runs the alerts suite against `backend`: alerts are found by every fact key in one lookup;
/// transitions read back in `seq` order with their `facts_json`; a finality change writes no
/// transition; duplicates within a batch, across batches and after a reopen leave alerts,
/// deliveries and usage unchanged; acknowledging is idempotent; two-tenant isolation of every read.
#[expect(clippy::todo, reason = "stub: U08")]
pub async fn run_alerts<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: AlertStore + BatchCommitter + TenantStore + UsageStore,
{
    todo!()
}
