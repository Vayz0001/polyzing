//! The backup schedule: `POLYZING_BACKUP_AT` (default 03:30 UTC) and `POLYZING_BACKUP_KEEP`
//! (default 7) (A §10.5).
//!
//! Stub: U25b fills [`BackupConfig`] and sets [`BUILT`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true. U25b sets it when it fills
/// the section.
pub const BUILT: bool = false;

/// The backup schedule. Fields: U25b.
#[derive(Clone, Debug)]
pub struct BackupConfig {}

impl BackupConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    #[expect(clippy::todo, reason = "stub: U25b")]
    pub fn from_env(_env: &Env) -> Result<Self, ConfigError> {
        todo!()
    }

    /// The section's variables for `polyzing config check`, secrets redacted.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U25b")]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        todo!()
    }
}
