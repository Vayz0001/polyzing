//! The sources component: the token resolver, chain pipeline, positions, reconciler, failover and
//! market-state shards under the demand-driven controller; provides the `health`, `market_search`
//! and `enrich` web parts (A §3, milestone 2).
//!
//! Stub: U45 fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::sources::SourcesConfig;

/// Whether this component is built: `run_with` starts it only while true. U45 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U45")]
pub async fn start(_ctx: &StartCtx, _cfg: &SourcesConfig) -> Result<Component, StartError> {
    todo!()
}
