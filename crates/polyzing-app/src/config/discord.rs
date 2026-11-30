//! Discord: `POLYZING_DISCORD_PROXY`, the admin-only setting that redirects every Discord
//! request, for tests against the fake Discord (A §7.4).
//!
//! Stub: U17 fills [`DiscordConfig`] and sets [`BUILT`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true. U17 sets it when it fills
/// the section.
pub const BUILT: bool = false;

/// Discord. Fields: U17.
#[derive(Clone, Debug)]
pub struct DiscordConfig {}

impl DiscordConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    #[expect(clippy::todo, reason = "stub: U17")]
    pub fn from_env(_env: &Env) -> Result<Self, ConfigError> {
        todo!()
    }

    /// The section's variables for `polyzing config check`, secrets redacted.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U17")]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        todo!()
    }
}
