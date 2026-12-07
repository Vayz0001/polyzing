//! Contract suites every storage backend must pass (A §10.6), compiled with the
//! `contract-tests` feature. polyzing-store-sqlite enables it through its dev-dependency and
//! runs each suite from its `tests/it` binary.
//!
//! Each suite's body belongs to the unit named on its runner. Suites follow production lint
//! rules, so a failed case is returned as a `ContractFailure`, never a panic; [`Suite`] counts
//! cases and builds the failures. Every suite covers two-tenant isolation for each read and
//! list it touches (A §10.6). Frozen by U00b2: the names, `Backend`'s items and the runner
//! signatures of the milestone 1 suites; U2C added the runners of `markets`, `chain` and
//! `positions`, U24 adds the one of `retention`.

use std::fmt;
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
pub use chain::run_chain;
pub use events::run_events;
pub use markets::run_markets;
pub use outbox::run_outbox;
pub use positions::run_positions;
pub use rules::{run_rule_save_as, run_rules};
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
/// declared suite ran (BUILD-PLAN 0.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteReport {
    /// The suite.
    pub suite: &'static str,
    /// How many cases passed.
    pub cases: u32,
}

/// The first failed case of a suite: suite, case, and what was expected and found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractFailure {
    /// The suite.
    pub suite: &'static str,
    /// The case that failed.
    pub case: &'static str,
    /// What the case expected.
    pub expected: String,
    /// What the store did instead.
    pub found: String,
}

impl fmt::Display for ContractFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}: expected {}, found {}",
            self.suite, self.case, self.expected, self.found
        )
    }
}

impl std::error::Error for ContractFailure {}

/// A suite in progress: the case running now and how many ran before it.
///
/// A runner calls [`Suite::case`] before each case, checks each step with [`Suite::ok`] and
/// [`Suite::eq`] using `?`, and ends with [`Suite::passed`].
#[derive(Debug)]
pub struct Suite {
    name: &'static str,
    case: &'static str,
    cases: u32,
}

impl Suite {
    /// Starts suite `name`, before its first case.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            case: "setup",
            cases: 0,
        }
    }

    /// Starts case `name`; the case before it passed.
    pub fn case(&mut self, name: &'static str) {
        self.cases = self.cases.saturating_add(1);
        self.case = name;
    }

    /// The failure of the current case: `expected`, and what was `found` instead.
    #[must_use]
    pub fn failure(
        &self,
        expected: impl fmt::Display,
        found: impl fmt::Display,
    ) -> ContractFailure {
        ContractFailure {
            suite: self.name,
            case: self.case,
            expected: expected.to_string(),
            found: found.to_string(),
        }
    }

    /// The value of `result`, which `step` describes; a failure when it is an error.
    ///
    /// # Errors
    ///
    /// The current case's failure when `result` is an error.
    pub fn ok<T>(&self, step: &str, result: StoreResult<T>) -> Result<T, ContractFailure> {
        result.map_err(|error| {
            self.failure(format_args!("{step} to succeed"), format_args!("{error:?}"))
        })
    }

    /// Checks that `what` is `expected`.
    ///
    /// # Errors
    ///
    /// The current case's failure when `found` differs.
    pub fn eq<T>(&self, what: &str, expected: &T, found: &T) -> Result<(), ContractFailure>
    where
        T: fmt::Debug + PartialEq + ?Sized,
    {
        if expected == found {
            Ok(())
        } else {
            Err(self.failure(
                format_args!("{what} = {expected:?}"),
                format_args!("{found:?}"),
            ))
        }
    }

    /// The report once the last case passed: a failed case returns early, so every case started
    /// has passed.
    #[must_use]
    pub fn passed(self) -> SuiteReport {
        SuiteReport {
            suite: self.name,
            cases: self.cases,
        }
    }
}
