//! The Discord component: contributes the Discord webhook `Sender` and `DestinationKindOps` (A
//! §7.4); it has no tasks.
//!
//! Stub: U17 fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::discord::DiscordConfig;

/// Whether this component is built: `run_with` starts it only while true. U17 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U17")]
pub async fn start(_ctx: &StartCtx, _cfg: &DiscordConfig) -> Result<Component, StartError> {
    todo!()
}
