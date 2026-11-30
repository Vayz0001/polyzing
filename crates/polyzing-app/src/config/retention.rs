//! Retention: `POLYZING_RETENTION_*`, how long each kind of row is kept (A §10.4, milestone 2).
//!
//! Stub: U24 fills [`RetentionConfig`] and sets [`BUILT`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true. U24 sets it when it fills
/// the section.
pub const BUILT: bool = false;

/// Retention. Fields: U24.
#[derive(Clone, Debug)]
pub struct RetentionConfig {}

impl RetentionConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    #[expect(clippy::todo, reason = "stub: U24")]
    pub fn from_env(_env: &Env) -> Result<Self, ConfigError> {
        todo!()
    }

    /// The section's variables for `polyzing config check`, secrets redacted.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U24")]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        todo!()
    }
}
