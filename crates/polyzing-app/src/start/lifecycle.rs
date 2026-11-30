//! The lifecycle component: new markets, closures and resolution stages (A §3.4, milestone 2).
//!
//! Stub: U36 fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::sources::SourcesConfig;

/// Whether this component is built: `run_with` starts it only while true. U36 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U36")]
pub async fn start(_ctx: &StartCtx, _cfg: &SourcesConfig) -> Result<Component, StartError> {
    todo!()
}
