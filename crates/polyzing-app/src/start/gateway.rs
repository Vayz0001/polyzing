//! The gateway component: the twilight gateway with buttons (U19a) and slash commands (U19) (A
//! §7.4, milestone 2).
//!
//! Stub: U19a fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::discord::DiscordConfig;
use crate::config::discord_bot::DiscordBotConfig;

/// Whether this component is built: `run_with` starts it only while true. U19a sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component. `discord` carries the admin proxy setting the bot's requests honour.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U19a")]
pub async fn start(
    _ctx: &StartCtx,
    _discord: &DiscordConfig,
    _bot: &DiscordBotConfig,
) -> Result<Component, StartError> {
    todo!()
}
