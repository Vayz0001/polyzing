//! The core section: `POLYZING_DATA_DIR` (default `./data`), `POLYZING_BIND` (default
//! `127.0.0.1:18080`), `POLYZING_PUBLIC_URL`, `POLYZING_ROLES` (default `all`),
//! `POLYZING_ADMIN_PASSWORD_FILE` and `POLYZING_LOG` (A §14). Every component reads it, so it
//! has no `BUILT` flag.
//!
//! Stub: U25a fills [`CoreConfig`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// The core section. Fields: U25a.
#[derive(Clone, Debug)]
pub struct CoreConfig {}

impl CoreConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    #[expect(clippy::todo, reason = "stub: U25a")]
    pub fn from_env(_env: &Env) -> Result<Self, ConfigError> {
        todo!()
    }

    /// The section's variables for `polyzing config check`, secrets redacted.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U25a")]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        todo!()
    }
}
