//! The error every store operation returns.
//!
//! Stub: U06b owns this module. The variants below are the ones other units rely on before
//! U06b is built (U06a's full lane, the engine's exit 75, the API's limit errors).

use polyzing_core::entitlements::LimitExceeded;

/// A failure inside a storage backend, kept as the source of a [`StoreError`].
pub type BackendError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Why a store operation failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The writer's lane is full. Ingest answers 503 with `Retry-After`; other callers retry
    /// later (A §3.9).
    #[error("the writer queue is full")]
    Saturated,
    /// The store has shut down, or its writer stopped after a fatal error.
    #[error("the store is closed")]
    Closed,
    /// An update or delete named a row that does not exist for this tenant.
    #[error("no such row")]
    NotFound,
    /// The write conflicts with existing state: a taken name or slug, an owner that already
    /// exists, the built-in system rule, a version that changed underneath.
    #[error("the write conflicts with existing state")]
    Conflict,
    /// A plan limit refused the action (`limit-exceeded`, A §8.4).
    #[error("plan limit reached: {0:?}")]
    Limit(LimitExceeded),
    /// A read ran past its time limit and was stopped (dry runs and explains stop after 2 s,
    /// A §10.1).
    #[error("the read ran past its time limit")]
    TimedOut,
    /// The database failed on commit with an I/O, full-disk or corruption error. The process
    /// exits with code 75 so its supervisor restarts it (A §6.7).
    #[error("fatal storage failure: {0}")]
    Fatal(#[source] BackendError),
    /// Any other backend failure.
    #[error("storage failure: {0}")]
    Backend(#[source] BackendError),
}

/// The result of a store operation.
pub type StoreResult<T> = Result<T, StoreError>;
