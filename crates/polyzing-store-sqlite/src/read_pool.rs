//! Read connections: four for the web and API, each call under a progress-handler time limit, and
//! the engine's own reader with a fresh read transaction per query (A §10.1).
//!
//! Every read runs on tokio's blocking pool inside a fresh deferred transaction, so it sees one
//! snapshot that includes every commit made before it started. The connections open read-only,
//! since only the writer writes, and refuse a database the writer has not switched to WAL.

use std::ffi::c_int;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use polyzing_core::clock::Clock;
use polyzing_store::error::{StoreError, StoreResult};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use tokio::sync::Semaphore;

use crate::pragmas::{self, PragmaError};

/// Read connections in a [`ReadPool`].
pub const READ_CONNECTIONS: usize = 4;

/// How long a pool read may run before it is stopped: dry runs and explains stop after 2 s.
pub const READ_TIME_LIMIT: Duration = Duration::from_secs(2);

/// SQLite virtual-machine steps between two checks of a pool read's deadline.
const STEPS_PER_CHECK: c_int = 1_000;

/// Pool reads in this process asked for and not yet ended, over every [`ReadPool`].
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Pool reads of every [`ReadPool`] in this process that were asked for and have not ended:
/// waiting for a connection or running.
///
/// For test harnesses that move a manual clock while the app reads: waiting for none before each
/// move keeps a read from running out its limit on time the harness moved rather than time the
/// read took. Production never reads it.
#[must_use]
pub fn reads_in_flight() -> usize {
    IN_FLIGHT.load(Ordering::Acquire)
}

/// Counts one read in [`reads_in_flight`] for as long as it lives.
struct InFlight;

impl InFlight {
    fn start() -> Self {
        IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The web and API's read connections. Cheap to clone.
///
/// A call waits for a free connection, then reads under a time limit counted on the pool's
/// [`Clock`]: once the clock reaches the limit, SQLite stops the query, and a read that finishes
/// at or past the limit is discarded too; either way the call answers [`StoreError::TimedOut`].
#[derive(Clone, Debug)]
pub struct ReadPool {
    pool: Arc<Pool>,
}

#[derive(Debug)]
struct Pool {
    connections: Vec<Mutex<Connection>>,
    /// One permit per connection, so a permit holder always finds one unlocked.
    free: Arc<Semaphore>,
    clock: Arc<dyn Clock>,
    limit: Duration,
}

impl ReadPool {
    /// Opens [`READ_CONNECTIONS`] read-only connections to the database at `path`; each read
    /// may run for `limit` on `clock` ([`READ_TIME_LIMIT`] in production).
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when a connection cannot be opened or the database is not in WAL
    /// ([`PragmaError::NotWal`]).
    pub fn open(path: &Path, clock: Arc<dyn Clock>, limit: Duration) -> StoreResult<Self> {
        let connections = (0..READ_CONNECTIONS)
            .map(|_| open_reader(path).map(Mutex::new))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| StoreError::Backend(error.into()))?;
        Ok(Self {
            pool: Arc::new(Pool {
                connections,
                free: Arc::new(Semaphore::new(READ_CONNECTIONS)),
                clock,
                limit,
            }),
        })
    }

    /// Runs `read` in a fresh read transaction on a free connection, waiting for one when all
    /// are busy.
    ///
    /// # Errors
    ///
    /// [`StoreError::TimedOut`] when the read ran past the pool's limit and was stopped, and
    /// [`StoreError::Backend`] for any other failure, including an error from `read`.
    pub async fn with<T, F>(&self, read: F) -> StoreResult<T>
    where
        F: FnOnce(&Transaction<'_>) -> rusqlite::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let in_flight = InFlight::start();
        let permit = Arc::clone(&self.pool.free)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        let pool = Arc::clone(&self.pool);
        tokio::task::spawn_blocking(move || {
            // Released only after the connection is unlocked again, and the read counted until
            // then even when the caller stopped waiting for it.
            let _permit = permit;
            let _in_flight = in_flight;
            pool.read(read)
        })
        .await
        .map_err(|error| StoreError::Backend(error.into()))?
    }
}

impl Pool {
    fn read<T>(
        &self,
        read: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> StoreResult<T> {
        let mut conn = self
            .free_connection()
            .ok_or_else(|| StoreError::Backend("no free read connection".into()))?;
        let deadline = self.clock.now().saturating_add(self.limit);
        let stopped = Arc::new(AtomicBool::new(false));
        let check = {
            let clock = Arc::clone(&self.clock);
            let stopped = Arc::clone(&stopped);
            move || {
                let late = clock.now() >= deadline;
                if late {
                    stopped.store(true, Ordering::Relaxed);
                }
                // true makes SQLite stop the statement with SQLITE_INTERRUPT.
                late
            }
        };
        conn.progress_handler(STEPS_PER_CHECK, Some(check))
            .map_err(|error| StoreError::Backend(error.into()))?;
        let outcome = in_read_transaction(&conn, read);
        conn.progress_handler(STEPS_PER_CHECK, None::<fn() -> bool>)
            .map_err(|error| StoreError::Backend(error.into()))?;
        // The handler runs only every STEPS_PER_CHECK steps, so a short read can end past the
        // deadline without it ever running; and whatever `read` made of an interruption, the read
        // did not finish.
        if stopped.load(Ordering::Relaxed) || self.clock.now() >= deadline {
            return Err(StoreError::TimedOut);
        }
        outcome.map_err(|error| StoreError::Backend(error.into()))
    }

    /// An unlocked connection. With a permit held there is always one, since every other permit
    /// holder locks at most one.
    fn free_connection(&self) -> Option<MutexGuard<'_, Connection>> {
        self.connections
            .iter()
            .find_map(|connection| match connection.try_lock() {
                Ok(conn) => Some(conn),
                // A read that panicked left nothing half done: its transaction rolled back as it
                // unwound.
                Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => None,
            })
    }
}

/// The engine's own read connection, so engine batches never wait behind web reads (A §6.7).
/// Cheap to clone. Its reads have no time limit.
#[derive(Clone, Debug)]
pub struct EngineReader {
    conn: Arc<Mutex<Connection>>,
}

impl EngineReader {
    /// Opens a read-only connection to the database at `path`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when it cannot be opened or the database is not in WAL
    /// ([`PragmaError::NotWal`]).
    pub fn open(path: &Path) -> StoreResult<Self> {
        let conn = open_reader(path).map_err(|error| StoreError::Backend(error.into()))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs `read` in a fresh read transaction, which sees every commit made before the call.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] for any failure, including an error from `read`.
    pub async fn with<T, F>(&self, read: F) -> StoreResult<T>
    where
        F: FnOnce(&Transaction<'_>) -> rusqlite::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            // A read that panicked left nothing half done: its transaction rolled back as it
            // unwound.
            let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
            in_read_transaction(&conn, read).map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .map_err(|error| StoreError::Backend(error.into()))?
    }
}

/// Opens a read-only connection, refusing a database that is not in WAL.
fn open_reader(path: &Path) -> Result<Connection, PragmaError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    pragmas::configure_reader(&conn, pragmas::BUSY_TIMEOUT)?;
    Ok(conn)
}

/// Runs `read` in a deferred transaction and ends it, so the snapshot is fresh for every call
/// and never held between calls.
fn in_read_transaction<T>(
    conn: &Connection,
    read: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
    let value = read(&tx)?;
    // Nothing was written, so ending the transaction is a rollback; finish skips it when SQLite
    // already ended the transaction.
    tx.finish()?;
    Ok(value)
}
