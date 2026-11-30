//! The Discord bot: `POLYZING_DISCORD_TOKEN_FILE`, the bot token, read from the file (A §7.4,
//! milestone 2). The gateway (U19a) uses the same section.
//!
//! Stub: U17b fills [`DiscordBotConfig`] and sets [`BUILT`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true. U17b sets it when it fills
/// the section.
pub const BUILT: bool = false;

/// The Discord bot. Fields: U17b.
#[derive(Clone, Debug)]
pub struct DiscordBotConfig {}

impl DiscordBotConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    #[expect(clippy::todo, reason = "stub: U17b")]
    pub fn from_env(_env: &Env) -> Result<Self, ConfigError> {
        todo!()
    }

    /// The section's variables for `polyzing config check`, secrets redacted.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U17b")]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        todo!()
    }
}
