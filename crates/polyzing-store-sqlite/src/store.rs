//! The SQLite store: one value that implements every polyzing-store trait.
//!
//! [`SqliteStore::open`] migrates the database on its own connection, reads the highest `seq`
//! already committed there, then starts the writer, the read pool, the engine's reader and the
//! maintenance thread. Each store unit implements its traits on `SqliteStore` in its own module,
//! so wiring passes one value everywhere and the contract suites run against it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::Seq;
use polyzing_store::error::{StoreError, StoreResult};
use rusqlite::Connection;

use crate::maintenance::{DfFreeSpace, Maintenance};
use crate::migrate::{self, MIGRATIONS};
use crate::outbox::QueueChanges;
use crate::pragmas::{self, PragmaError};
use crate::read_pool::{EngineReader, READ_TIME_LIMIT, ReadPool};
use crate::writer::{
    ErrorClass, STOP_CHECKPOINT_BUSY_TIMEOUT, Writer, WriterHandle, WriterOptions, classify,
};

/// The columns that hold a committed `seq` (A §10.2): assigned to events and alert transitions
/// (migration 0002), kept in `retention_marks` once the pruner has removed every row up to it,
/// and kept in `instance.seq_floor` (migration 0015) once a deleted tenant took the highest
/// ones with it. A table that does not exist yet adds nothing; a missing column is an error.
const SEQ_COLUMNS: [(&str, &str); 4] = [
    ("events", "seq"),
    ("alert_transitions", "seq"),
    ("retention_marks", "pruned_through_seq"),
    ("instance", "seq_floor"),
];

/// How long before its deadline [`SqliteStore::close_by`] cuts short the writer's WAL checkpoint
/// on stop, leaving the writer time to end SQLite's busy wait, which an interrupt cannot cut, and
/// to close the connection.
pub const CHECKPOINT_CUT_MARGIN: Duration = Duration::from_secs(1);

const _: () = assert!(
    CHECKPOINT_CUT_MARGIN.as_millis() > STOP_CHECKPOINT_BUSY_TIMEOUT.as_millis(),
    "the margin must outlast the checkpoint's busy wait"
);

/// How often [`SqliteStore::close_by`] cuts again after its first cut, since SQLite drops an
/// interrupt that arrives just before the checkpoint statement starts.
const CUT_AGAIN_EVERY: Duration = Duration::from_millis(50);

/// The SQLite implementation of the polyzing-store traits. Cheap to clone; every clone shares
/// one writer, read pool, engine reader and maintenance thread.
#[derive(Clone, Debug)]
pub struct SqliteStore {
    path: Arc<PathBuf>,
    writer: WriterHandle,
    reads: ReadPool,
    engine: EngineReader,
    maintenance: Maintenance,
    queue: QueueChanges,
    /// The writer's owning side, taken by [`SqliteStore::close`].
    owner: Arc<Mutex<Option<Writer>>>,
    /// For [`SqliteStore::close_by`]'s deadline.
    clock: Arc<dyn Clock>,
}

impl SqliteStore {
    /// Opens the database at `path`, creating it if needed: applies pending migrations, then
    /// starts the writer after the highest committed `seq`, the read pool (reads limited to
    /// [`READ_TIME_LIMIT`] on `clock`), the engine's reader and the maintenance thread. The
    /// caller holds the instance lock (A §10.1) and takes a backup before migrating when it wants
    /// one ([`migrate::pending`] says whether any are due).
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when the database cannot be opened, a migration changed after it
    /// was applied or failed ([`migrate::MigrateError`] as the source), or a thread cannot start;
    /// [`StoreError::Fatal`] for an I/O, full-disk or corruption error while migrating.
    pub async fn open(path: &Path, clock: Arc<dyn Clock>) -> StoreResult<Self> {
        Self::open_with(path, clock, WriterOptions::default()).await
    }

    /// [`SqliteStore::open`] with the writer sized by `writer`. A
    /// [`WriterOptions::stop_checkpoint_busy_timeout`] longer than [`CHECKPOINT_CUT_MARGIN`] can
    /// make [`SqliteStore::close_by`] overrun its deadline.
    ///
    /// # Errors
    ///
    /// As [`SqliteStore::open`].
    pub async fn open_with(
        path: &Path,
        clock: Arc<dyn Clock>,
        writer: WriterOptions,
    ) -> StoreResult<Self> {
        Self::open_with_read_limit(path, clock, writer, READ_TIME_LIMIT).await
    }

    /// [`SqliteStore::open_with`] with each pool read limited to `read_limit` on `clock` instead
    /// of [`READ_TIME_LIMIT`]: for test harnesses whose clock runs faster than their reads.
    ///
    /// # Errors
    ///
    /// As [`SqliteStore::open`].
    pub async fn open_with_read_limit(
        path: &Path,
        clock: Arc<dyn Clock>,
        writer: WriterOptions,
        read_limit: Duration,
    ) -> StoreResult<Self> {
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || Self::open_blocking(path, clock, writer, read_limit))
            .await
            .map_err(|error| StoreError::Backend(error.into()))?
    }

    fn open_blocking(
        path: PathBuf,
        clock: Arc<dyn Clock>,
        options: WriterOptions,
        read_limit: Duration,
    ) -> StoreResult<Self> {
        let start = prepare(&path, clock.as_ref())?;
        let writer = Writer::spawn_with(&path, start, options)?;
        let reads = ReadPool::open(&path, Arc::clone(&clock), read_limit)?;
        let engine = EngineReader::open(&path)?;
        let maintenance = Maintenance::spawn(&path, Arc::new(DfFreeSpace::default()))?;
        Ok(Self {
            path: Arc::new(path),
            writer: writer.handle(),
            reads,
            engine,
            maintenance,
            queue: QueueChanges::new(),
            owner: Arc::new(Mutex::new(Some(writer))),
            clock,
        })
    }

    /// The database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The writer, for jobs.
    #[must_use]
    pub const fn writer(&self) -> &WriterHandle {
        &self.writer
    }

    /// The web and API's read connections.
    #[must_use]
    pub const fn reads(&self) -> &ReadPool {
        &self.reads
    }

    /// The engine's own read connection.
    #[must_use]
    pub const fn engine_reader(&self) -> &EngineReader {
        &self.engine
    }

    /// Changes that make delivery rows due without a new `seq`; delivery actors wait on them
    /// beside the writer's high-water mark (U08).
    #[must_use]
    pub const fn queue_changes(&self) -> &QueueChanges {
        &self.queue
    }

    /// The maintenance thread: checkpoints and backups.
    #[must_use]
    pub const fn maintenance(&self) -> &Maintenance {
        &self.maintenance
    }

    /// Shuts the writer down after its queued jobs and its WAL checkpoint on stop
    /// ([`Writer::shutdown`]) and stops the maintenance thread; from then on every clone's writes
    /// and maintenance answer [`StoreError::Closed`]. Read connections close with the last clone.
    ///
    /// # Errors
    ///
    /// [`StoreError::Fatal`] when the writer had stopped on a fatal error, and
    /// [`StoreError::Closed`] when it was closed already.
    pub async fn close(&self) -> StoreResult<()> {
        let stopped = self.take_writer()?.shutdown().await;
        self.maintenance.close().await;
        stopped
    }

    /// [`SqliteStore::close`] for a shutdown that must end by `deadline` on the store's clock:
    /// from [`CHECKPOINT_CUT_MARGIN`] before it, the WAL checkpoint on stop is skipped if it has
    /// not started and cut short if it runs. Committing the queued jobs is never cut.
    ///
    /// # Errors
    ///
    /// As [`SqliteStore::close`].
    pub async fn close_by(&self, deadline: UtcMillis) -> StoreResult<()> {
        let writer = self.take_writer()?;
        let cut = writer.checkpoint_cut();
        let mut cut_at = deadline.saturating_sub(CHECKPOINT_CUT_MARGIN);
        // Before the shutdown can wake the writer: it checks the cutoff as it starts the
        // checkpoint, whenever this loop gets to run.
        cut.cut_from(Arc::clone(&self.clock), cut_at);
        let stopping = writer.shutdown();
        tokio::pin!(stopping);
        let stopped = loop {
            tokio::select! {
                stopped = &mut stopping => break stopped,
                () = self.clock.sleep_until(cut_at) => {
                    cut.cut();
                    cut_at = self.clock.now().saturating_add(CUT_AGAIN_EVERY);
                }
            }
        };
        self.maintenance.close().await;
        stopped
    }

    /// The writer's owning side, once: a second close finds it gone.
    fn take_writer(&self) -> StoreResult<Writer> {
        self.owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or(StoreError::Closed)
    }
}

/// Migrates the database at `path` on a connection of its own, configured as the writer's so
/// the database is in WAL before any reader opens, and returns the highest committed `seq`.
fn prepare(path: &Path, clock: &dyn Clock) -> StoreResult<Seq> {
    let mut conn = Connection::open(path).map_err(store_error)?;
    pragmas::configure_writer(&conn, pragmas::BUSY_TIMEOUT).map_err(|error| match error {
        PragmaError::Sqlite(error) => store_error(error),
        error @ PragmaError::NotWal(_) => StoreError::Backend(error.into()),
    })?;
    migrate::migrate(&mut conn, MIGRATIONS, clock.now()).map_err(|error| match error {
        migrate::MigrateError::Sqlite(error)
        | migrate::MigrateError::Failed { source: error, .. }
            if classify(&error) == ErrorClass::Fatal =>
        {
            StoreError::Fatal(error.into())
        }
        error => StoreError::Backend(error.into()),
    })?;
    let start = highest_seq(&conn).map_err(store_error)?;
    conn.close().map_err(|(_, error)| store_error(error))?;
    Ok(start)
}

/// The highest `seq` committed in `conn`'s database, or [`Seq::ZERO`] when there is none.
pub(crate) fn highest_seq(conn: &Connection) -> rusqlite::Result<Seq> {
    let mut highest = 0_i64;
    for (table, column) in SEQ_COLUMNS {
        let exists: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )?;
        if exists {
            let max: i64 = conn.query_row(
                &format!("SELECT coalesce(max({column}), 0) FROM {table}"),
                [],
                |row| row.get(0),
            )?;
            highest = highest.max(max);
        }
    }
    Seq::new(highest).ok_or(rusqlite::Error::IntegralValueOutOfRange(0, highest))
}

/// A SQLite error as a [`StoreError`]: [`StoreError::Fatal`] for an I/O, full-disk or
/// corruption error ([`classify`]), [`StoreError::Backend`] otherwise.
pub(crate) fn store_error(error: rusqlite::Error) -> StoreError {
    match classify(&error) {
        ErrorClass::Fatal => StoreError::Fatal(error.into()),
        ErrorClass::Busy | ErrorClass::Other => StoreError::Backend(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(schema: &str) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(schema).unwrap();
        conn
    }

    #[test]
    fn a_database_without_seq_tables_starts_at_zero() {
        assert_eq!(highest_seq(&conn("")).unwrap(), Seq::ZERO);
        let empty = conn(
            "CREATE TABLE events (seq INTEGER);
             CREATE TABLE alert_transitions (seq INTEGER);
             CREATE TABLE retention_marks (pruned_through_seq INTEGER);",
        );
        assert_eq!(highest_seq(&empty).unwrap(), Seq::ZERO);
    }

    #[test]
    fn the_start_is_the_highest_seq_of_every_table() {
        for (events, transitions, pruned, highest) in [(7, 3, 5, 7), (3, 9, 5, 9), (3, 4, 12, 12)] {
            let conn = conn(&format!(
                "CREATE TABLE events (seq INTEGER);
                 CREATE TABLE alert_transitions (seq INTEGER);
                 CREATE TABLE retention_marks (pruned_through_seq INTEGER);
                 INSERT INTO events VALUES (1), ({events});
                 INSERT INTO alert_transitions VALUES (2), ({transitions});
                 INSERT INTO retention_marks VALUES ({pruned});"
            ));
            assert_eq!(highest_seq(&conn).unwrap(), Seq::new(highest).unwrap());
        }
    }

    #[test]
    fn the_floor_a_deleted_tenant_left_counts_when_it_is_the_highest() {
        let db = conn(
            "CREATE TABLE events (seq INTEGER);
             CREATE TABLE alert_transitions (seq INTEGER);
             CREATE TABLE retention_marks (pruned_through_seq INTEGER);
             CREATE TABLE instance (seq_floor INTEGER);
             INSERT INTO events VALUES (3);
             INSERT INTO alert_transitions VALUES (4);
             INSERT INTO retention_marks VALUES (2);
             INSERT INTO instance VALUES (50);",
        );
        assert_eq!(highest_seq(&db).unwrap(), Seq::new(50).unwrap());
        db.execute_batch("INSERT INTO events VALUES (51);").unwrap();
        assert_eq!(highest_seq(&db).unwrap(), Seq::new(51).unwrap());
        let empty = conn("CREATE TABLE instance (seq_floor INTEGER);");
        assert_eq!(highest_seq(&empty).unwrap(), Seq::ZERO);
    }

    #[test]
    fn a_seq_table_without_its_column_is_an_error() {
        assert!(highest_seq(&conn("CREATE TABLE events (id INTEGER);")).is_err());
    }
}
