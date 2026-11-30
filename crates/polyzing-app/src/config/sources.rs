//! The Polymarket sources: `POLYZING_SOURCES` (default `auto`; it can only switch parts off),
//! `POLYZING_RPC_WSS`, `POLYZING_RPC_HTTPS`, `POLYZING_RPC_HOT`, `POLYZING_CONTRACTS_FILE`,
//! `POLYZING_DATA_API_URL`, `POLYZING_GAMMA_URL`, `POLYZING_CLOB_URL` and
//! `POLYZING_CLOB_WS_URL` (A §14, milestone 2).
//!
//! Stub: U45 fills [`SourcesConfig`] and sets [`BUILT`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true. U45 sets it when it fills
/// the section.
pub const BUILT: bool = false;

/// The Polymarket sources. Fields: U45.
#[derive(Clone, Debug)]
pub struct SourcesConfig {}

impl SourcesConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    #[expect(clippy::todo, reason = "stub: U45")]
    pub fn from_env(_env: &Env) -> Result<Self, ConfigError> {
        todo!()
    }

    /// The section's variables for `polyzing config check`, secrets redacted.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U45")]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        todo!()
    }
}
