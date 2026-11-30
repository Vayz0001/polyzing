//! The Discord bot component: contributes the bot-channel `Sender` and `DestinationKindOps` and the
//! `discord_setup` web part, and claims guilds at startup on self-host (A §7.4, milestone 2).
//!
//! Stub: U17b fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::discord::DiscordConfig;
use crate::config::discord_bot::DiscordBotConfig;

/// Whether this component is built: `run_with` starts it only while true. U17b sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component. `discord` carries the admin proxy setting the bot's requests honour.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U17b")]
pub async fn start(
    _ctx: &StartCtx,
    _discord: &DiscordConfig,
    _bot: &DiscordBotConfig,
) -> Result<Component, StartError> {
    todo!()
}
