//! The sources component: the token resolver, chain pipeline, positions, reconciler, failover and
//! market-state shards under the demand-driven controller; provides the `health`,
//! `market_search`, `enrich` and `wallet_status` web parts (A §3, milestone 2).
//!
//! Stub: U45 fills `start` and sets [`BUILT`], and builds the [`SourceLinks`] U2C declared.
//! Frozen by U00b3: the signature of `start`, the name `SourceLinks` and `BUILT`; by U2C: the
//! fields of `SourceLinks`, which lifecycle (U36) reads while U45 builds them.

use polyzing_sources::chain::ChainResolution;
use polyzing_sources::clob::MarketHint;
use polyzing_sources::data_api::tokens::TokenResolver;
use polyzing_sources::gamma::catalogue::Catalogue;
use tokio::sync::broadcast;

use super::{Component, StartCtx, StartError};
use crate::config::sources::SourcesConfig;

/// Whether this component is built: `run_with` starts it only while true. U45 sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// What the sources component shares with the lifecycle component (U36): the token resolver, the
/// market catalogue, the CLOB lifecycle socket's hints and the chain's finalized resolutions, so
/// lifecycle never builds a second copy. It lives here rather than in `polyzing_core::seams`
/// because its fields are polyzing-sources types.
///
/// Hints and resolutions are broadcast: a receiver that falls behind misses some and is told so,
/// which costs nothing that `/v2/resolutions` and Gamma's `createdAt` poll do not recover
/// (A §3.2).
#[derive(Clone, Debug)]
pub struct SourceLinks {
    /// The token resolver (U30), shared with the chain task, the pollers and ingest.
    pub tokens: TokenResolver,
    /// The Gamma market catalogue (U30).
    pub catalogue: Catalogue,
    /// New-market and resolution hints from the CLOB lifecycle socket (U35); subscribe for a
    /// receiver.
    pub market_hints: broadcast::Sender<MarketHint>,
    /// Condition resolutions the chain task saw on S4, once finalized (U31); subscribe for a
    /// receiver.
    pub chain_resolutions: broadcast::Sender<ChainResolution>,
}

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
