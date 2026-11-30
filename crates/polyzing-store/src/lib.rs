//! PolyZing storage traits, and behind the `contract-tests` feature the suites every backend
//! must pass.
//!
//! Every trait follows the same rules (A §10.6, §11):
//! - Methods return `impl Future<Output = StoreResult<T>> + Send`. There is no store supertrait:
//!   a component is generic over exactly the traits it uses.
//! - Tenant data is reached through a `TenantId` passed first, and every query on it filters by
//!   that tenant. The few cross-tenant methods (the engine's batched lookups, credential
//!   lookups, startup and maintenance sweeps) say so in their docs.
//! - Stores never read a clock: callers pass `now` from their `Clock`, so `ManualClock` drives
//!   expiry and horizons in tests.
//! - Reading one row returns `Option`, `None` meaning absent. Updating or deleting a row that
//!   does not exist is `StoreError::NotFound`.
//! - Every save that changes what rules compile from (rules, lists, destinations, mutes,
//!   schedules, tenant settings) bumps the tenant's config revision in the same transaction and
//!   returns the new revision (A §6.3).
//! - An action a plan limits takes the tenant's `Limits` and checks them inside the transaction
//!   that counts current usage, so two concurrent creates cannot both pass (A §11).
//! - The engine writes only through `batch::BatchCommitter::commit_batch`.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. Frozen by U00b2, changed only with owner approval:
//! every type name, trait item and function signature declared here, and `BatchItem`'s
//! variants (U2C adds `FinalityCommit`). Placeholder types have their fields filled by the
//! unit that owns the module.

pub mod alerts;
pub mod auth;
pub mod batch;
pub mod chain;
#[cfg(feature = "contract-tests")]
pub mod contract;
pub mod discord;
pub mod error;
pub mod events;
pub mod export;
pub mod markets;
pub mod outbox;
pub mod positions;
pub mod retention;
pub mod rules;
pub mod seen;
pub mod tenancy;
pub mod usage;
