//! The enrichment seam of the ingest path.
//!
//! Facts are enriched before they enter an engine lane, so the engine never waits on the
//! network (A §2, §3.3). Polymarket sources enrich their own facts; connector events are
//! enriched by the ingest handler (U14) through [`EnrichHook`], which milestone 2 implements
//! with the token resolver (U30, wired by U45). It lives in core so polyzing-web never depends
//! on polyzing-sources.

use futures_util::future::BoxFuture;

use crate::event::connector::ConnectorEvent;

/// Fills in the markets of connector events before they are submitted to the engine.
pub trait EnrichHook: Send + Sync {
    /// Resolves, in place, the market each event names in `subject.market`.
    ///
    /// Completes within 2 s whatever the network does (A §3.3): a market it cannot resolve by
    /// then keeps `MarketLink::Unknown` and is counted. It never fails the request, because
    /// an unresolved market is a fact about the event, which rules evaluate as `Unknown`.
    /// Combo ids are never looked up, and events without a market subject are left unchanged.
    fn enrich<'a>(&'a self, events: &'a mut [ConnectorEvent]) -> BoxFuture<'a, ()>;
}
