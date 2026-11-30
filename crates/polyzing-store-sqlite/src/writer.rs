//! The writer thread: the one connection that writes (A §10.1).
//!
//! Stub: U06a fills this module: `Writer::spawn(path)`, the bounded control and facts lanes,
//! group commit (each loop iteration drains every queued job, control first, into one
//! transaction with one SAVEPOINT per job), `synchronous=FULL`, `busy_timeout` with retry on
//! `SQLITE_BUSY`, the classifier that treats only `SQLITE_IOERR`, `SQLITE_FULL` and
//! `SQLITE_CORRUPT` as fatal, and the `watch` of the high-water `seq`. Frozen by U00b2:
//! `WriteLane`'s variants, `SeqAlloc` and the job signature of `WriterHandle::run`.

use polyzing_store::error::StoreError;
use rusqlite::Transaction;

/// Which bounded queue a job waits in. Every group transaction runs the control jobs queued
/// so far before the facts jobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriteLane {
    /// Work someone is waiting on: web saves, delivery bookkeeping, batches that carry ingest
    /// replies.
    Control,
    /// Bulk work: batches of source facts, maintenance writes.
    Facts,
}

/// Hands out `seq` values inside one writer transaction, strictly increasing and in commit
/// order (A §10.1). Only the writer makes one. Fields: U06a.
#[derive(Debug)]
pub struct SeqAlloc {}

/// Sends jobs to the writer thread. Cheap to clone. Fields: U06a.
#[derive(Clone, Debug)]
pub struct WriterHandle {}

impl WriterHandle {
    /// Runs `job` on the writer thread and returns its result once the transaction it ran in
    /// has committed.
    ///
    /// The job runs inside its own savepoint of a group transaction. If it returns `Err`, only
    /// its savepoint rolls back and the error comes back unchanged; if it returns `Ok`, the value
    /// comes back after COMMIT, never before. Writer failures arrive converted into `E`:
    /// `StoreError::Saturated` at once when `lane` is full, `StoreError::Closed` when the writer
    /// has stopped, and `StoreError::Fatal` when the group's COMMIT failed with an I/O,
    /// full-disk or corruption error, after which the process exits with code 75 (A §6.7).
    ///
    /// A job holds the only write connection: it must not wait on anything but SQLite.
    #[expect(clippy::todo, reason = "stub: U06a")]
    pub async fn run<T, E, F>(&self, _lane: WriteLane, _job: F) -> Result<T, E>
    where
        F: FnOnce(&Transaction<'_>, &mut SeqAlloc) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
    {
        todo!()
    }
}
