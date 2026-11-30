//! The rules contract suite. Rules, rule state, lists, destinations, mutes, schedules and tenant
//! settings (U12 fills it).
//!
//! Stub: U12.

use crate::batch::BatchCommitter;
use crate::contract::{Backend, ContractFailure, SuiteReport};
use crate::rules::{
    DestinationStore, ListStore, MuteStore, RuleStateStore, RuleStore, ScheduleStore,
    TenantSettingsStore,
};
use crate::tenancy::TenantStore;

/// Runs the rules suite against `backend`: versions are immutable; the revision strictly increases
/// across concurrent saves; a routes-only save keeps the state generation and a `where` save
/// changes it; state of an older generation is never loaded; state survives a reopen; pruning
/// removes only expired groups without an open alert; suppressions stay capped at 1,000 per rule;
/// `config_generation` changes on a target edit and not on a rename or secret rotation; the system
/// rule cannot be deleted; settings refuse another tenant's destination; two-tenant isolation of
/// every read.
#[expect(clippy::todo, reason = "stub: U12")]
pub async fn run_rules<B>(_backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter
        + DestinationStore
        + ListStore
        + MuteStore
        + RuleStateStore
        + RuleStore
        + ScheduleStore
        + TenantSettingsStore
        + TenantStore,
{
    todo!()
}
