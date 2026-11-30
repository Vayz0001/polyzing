//! The digests component: the digest closer, closing clock-aligned windows after re-checking mutes
//! and quiet hours (A §7.7).
//!
//! Stub: U23 fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};

/// Whether this component is built: `run_with` starts it only while true. U23 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts the digest closer.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U23")]
pub async fn start(_ctx: &StartCtx) -> Result<Component, StartError> {
    todo!()
}
