//! Connection pragmas: WAL, `synchronous=FULL` on the writer, foreign keys, `busy_timeout`,
//! `journal_size_limit` (A §10.1).
//!
//! The writer switches the database to WAL when it opens, and a reader refuses a database that is
//! not in WAL, so no reader can ever block the writer. STRICT is a table option rather than a
//! pragma: [`non_strict_tables`] lists the tables created without it.

use std::time::Duration;

use rusqlite::Connection;

/// How long a connection waits on another's lock before SQLite answers `SQLITE_BUSY`.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The size a WAL is cut back to when it restarts after a checkpoint: 64 MiB (A §10.1).
pub const JOURNAL_SIZE_LIMIT_BYTES: i64 = 64 * 1024 * 1024;

/// The writer's page cache: 16 MiB. SQLite's 2 MiB default holds too few of the index pages a batch
/// of alerts touches, so the writer read them again and spilled dirty ones. 64 MiB measured no
/// faster (docs/perf.md).
pub const WRITER_CACHE_KIB: i64 = 16 * 1024;

/// Why a connection could not be configured.
#[derive(Debug, thiserror::Error)]
pub enum PragmaError {
    /// SQLite refused a pragma.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    /// The database is in another journal mode, which SQLite reports in lower case: an in-memory
    /// database, or a reader opened before the writer.
    #[error("journal_mode is {0}, not wal")]
    NotWal(String),
}

/// Configures the write connection: `busy_timeout`, WAL, `synchronous=FULL` (in WAL, NORMAL can
/// lose acknowledged commits on power loss), foreign keys, `journal_size_limit`,
/// `wal_autocheckpoint=0` and a page cache of [`WRITER_CACHE_KIB`].
///
/// The writer never checkpoints while it runs, so no commit pays for one: checkpoints belong to the
/// maintenance connection (U06b, A §10.1), and the writer runs only one, on a clean stop, after its
/// last commit (`crate::writer`).
///
/// # Errors
///
/// [`PragmaError::NotWal`] when SQLite keeps another journal mode, or any SQLite error.
pub fn configure_writer(conn: &Connection, busy_timeout: Duration) -> Result<(), PragmaError> {
    // First, so that switching to WAL waits for a lock held elsewhere instead of failing.
    set_busy_timeout(conn, busy_timeout)?;
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "wal", |row| row.get(0))?;
    ensure_wal(mode)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "journal_size_limit", JOURNAL_SIZE_LIMIT_BYTES)?;
    conn.pragma_update(None, "wal_autocheckpoint", 0)?;
    // Negative: SQLite reads it as KiB, not pages.
    conn.pragma_update(None, "cache_size", -WRITER_CACHE_KIB)?;
    Ok(())
}

/// Configures a read connection: `busy_timeout`, after checking that the database is in WAL.
///
/// # Errors
///
/// [`PragmaError::NotWal`] when the database is not in WAL, or any SQLite error.
pub fn configure_reader(conn: &Connection, busy_timeout: Duration) -> Result<(), PragmaError> {
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    ensure_wal(mode)?;
    set_busy_timeout(conn, busy_timeout)?;
    Ok(())
}

/// The ordinary tables of the main schema that are not STRICT, in name order. SQLite's own
/// `sqlite_*` tables are left out; they are never STRICT.
///
/// # Errors
///
/// Any SQLite error.
pub fn non_strict_tables(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut tables = conn.prepare(
        "SELECT name FROM pragma_table_list
         WHERE schema = 'main' AND type = 'table' AND strict = 0 AND name NOT GLOB 'sqlite_*'
         ORDER BY name",
    )?;
    tables.query_map([], |row| row.get(0))?.collect()
}

/// Sets `busy_timeout` in whole milliseconds, saturating at SQLite's largest (`i32::MAX` ms).
pub(crate) fn set_busy_timeout(conn: &Connection, timeout: Duration) -> rusqlite::Result<()> {
    let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    conn.pragma_update(None, "busy_timeout", millis)
}

fn ensure_wal(mode: String) -> Result<(), PragmaError> {
    if mode.eq_ignore_ascii_case("wal") {
        Ok(())
    } else {
        Err(PragmaError::NotWal(mode))
    }
}
