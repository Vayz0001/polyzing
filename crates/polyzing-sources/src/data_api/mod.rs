//! The Data API v2 (A §3.4, §3.8): the typed client, the token resolver, the reconciler and the
//! failover poller with their feeds, and the resolutions poller.
//!
//! Filled by U2C: [`MarketResolver`], the seam the chain pipeline (U31) and every poller enrich
//! facts through while the token resolver (U30) is built beside them. The submodules are stubs
//! for the units they name.

pub mod client;
pub mod failover;
pub mod feeds;
pub mod reconcile;
pub mod resolutions;
pub mod tokens;
pub mod types;

use futures_util::future::BoxFuture;
use polyzing_core::event::kinds::MarketLink;
use polyzing_core::ids::TokenId;

/// Resolves outcome tokens to their markets before a fact leaves its source, so the engine never
/// waits on the network (A §2, §3.3). Implemented by [`tokens::TokenResolver`] (U30).
pub trait MarketResolver: Send + Sync {
    /// The market of each of `tokens`, in the same order.
    ///
    /// Completes within 2 s whatever the network does: a token it cannot resolve by then is
    /// `MarketLink::Unknown` and counted. Known tokens answer at once; misses are batched with
    /// other callers' within 200 ms into `/v2/tokens` calls of at most 50 ids, and a miss is not
    /// asked again for 10 min. Callers never pass a combo id: the decoder marks a PositionManager
    /// module-3 leg `MarketLink::Combo` itself (U28).
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>>;
}
