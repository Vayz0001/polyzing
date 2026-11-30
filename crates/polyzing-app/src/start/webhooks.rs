//! The webhooks component: contributes the webhook `Sender` and `DestinationKindOps` on the egress
//! client (A §7.5, §13); it has no tasks.
//!
//! Stub: U16 fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::webhooks::WebhooksConfig;

/// Whether this component is built: `run_with` starts it only while true. U16 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U16")]
pub async fn start(_ctx: &StartCtx, _cfg: &WebhooksConfig) -> Result<Component, StartError> {
    todo!()
}
