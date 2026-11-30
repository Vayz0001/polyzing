//! The sources component: the token resolver, chain pipeline, positions, reconciler, failover and
//! market-state shards under the demand-driven controller; provides the `health`,
//! `market_search`, `enrich` and `wallet_status` web parts (A §3, milestone 2).
//!
//! Stub: U45 fills `start` and sets [`BUILT`]; U2C and U45 fill [`SourceLinks`]. Frozen by
//! U00b3: the signature of `start`, the name `SourceLinks` and `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::sources::SourcesConfig;

/// Whether this component is built: `run_with` starts it only while true. U45 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// What the sources component shares with the lifecycle component (U36): the token resolver, the
/// market catalogue and the CLOB lifecycle socket's hints, so lifecycle never builds a second
/// copy. It lives here rather than in `polyzing_core::seams` because its fields are
/// polyzing-sources types. Fields: U2C and U45.
#[derive(Clone, Debug)]
pub struct SourceLinks {}

/// Starts this component, and returns the links `run_with` hands to `lifecycle::start`.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U45")]
pub async fn start(
    _ctx: &StartCtx,
    _cfg: &SourcesConfig,
) -> Result<(Component, SourceLinks), StartError> {
    todo!()
}
