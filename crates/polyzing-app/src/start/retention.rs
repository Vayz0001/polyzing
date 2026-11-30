//! The retention component: the pruner every 10 minutes and the daily gauge samples (A §10.4,
//! milestone 2).
//!
//! Stub: U24 fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::retention::RetentionConfig;

/// Whether this component is built: `run_with` starts it only while true. U24 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U24")]
pub async fn start(_ctx: &StartCtx, _cfg: &RetentionConfig) -> Result<Component, StartError> {
    todo!()
}
