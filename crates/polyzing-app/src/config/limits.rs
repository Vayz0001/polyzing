//! Tenant limits and the instance capacity: `POLYZING_LIMIT_*`, the `Limits` every tenant gets
//! on self-host (default unlimited) and the operator's instance-wide caps (A §6.5, §11). While
//! it is not built, `run_with` gives every tenant `Limits::default()`.
//!
//! Stub: U25b fills [`LimitsConfig`] and sets [`BUILT`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true. U25b sets it when it fills
/// the section.
pub const BUILT: bool = false;

/// Tenant limits and the instance capacity. Fields: U25b.
#[derive(Clone, Debug)]
pub struct LimitsConfig {}

impl LimitsConfig {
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
