//! The outbox contract suite. The delivery outbox (U08 fills it).
//!
//! Stub: U08.

use crate::alerts::AlertStore;
use crate::batch::BatchCommitter;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::outbox::DeliveryQueue;
use crate::tenancy::TenantStore;
use crate::usage::UsageStore;

/// Runs the outbox suite against `backend`: claims take due rows and expired leases only; a stale
/// holder's writes are `Lost` and change nothing; a correction is not claimable while its firing is
/// unfinished; `attempts` counts only `mark_sent`; `release_all_leases` makes leased rows due now;
/// a digest closes once and an empty window yields no row; skipped rows re-queue; two-tenant
/// isolation of every read.
#[expect(clippy::todo, reason = "stub: U08")]
pub async fn run_outbox<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: AlertStore + BatchCommitter + DeliveryQueue + TenantStore + UsageStore,
{
    todo!()
}
