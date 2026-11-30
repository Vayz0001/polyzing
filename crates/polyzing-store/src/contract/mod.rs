//! Contract suites every storage backend must pass (A §10.6), compiled with the
//! `contract-tests` feature. polyzing-store-sqlite enables it through its dev-dependency and
//! runs each suite from its `tests/it` binary.
//!
//! Stub: U06b fills `SuiteReport` and `ContractFailure`; each suite's body belongs to the unit
//! named on its runner. Suites follow production lint rules, so a failed case is returned as a
//! `ContractFailure`, never a panic. Every suite covers two-tenant isolation for each read and
//! list it touches (A §10.6). Frozen by U00b2: the names, `Backend`'s items and the runner
//! signatures of the milestone 1 suites; U2C adds the runners of `markets`, `chain` and
//! `positions`, U24 the one of `retention`.

use std::future::Future;

use crate::error::StoreResult;

pub mod alerts;
pub mod auth;
pub mod chain;
pub mod events;
pub mod markets;
pub mod outbox;
pub mod positions;
pub mod retention;
pub mod rules;
pub mod tenancy;

pub use alerts::run_alerts;
pub use auth::run_auth;
pub use events::run_events;
pub use outbox::run_outbox;
pub use rules::run_rules;
pub use tenancy::run_tenancy;

/// A storage backend under test: opens fresh stores, and reopens one as a restart would.
pub trait Backend: Sync {
    /// The store under test. Each runner requires the store traits its suite exercises.
    type Store: Send + Sync;

    /// Opens a new, empty, migrated store with no tenant.
    fn open(&self) -> impl Future<Output = StoreResult<Self::Store>> + Send;

    /// Closes `store` and opens the same data again, as a process restart would.
    fn reopen(&self, store: Self::Store) -> impl Future<Output = StoreResult<Self::Store>> + Send;
}

/// A passed suite: its name and how many cases ran, so the caller can check that every
/// declared suite ran (BUILD-PLAN 0.1). Fields: U06b.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteReport {}

/// The first failed case of a suite: suite, case, and what was expected and found.
/// Fields: U06b.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractFailure {}
