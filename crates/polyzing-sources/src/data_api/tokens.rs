//! The token resolver: a token map (LRU of 200k, backed by `tokens`), misses cached 10 min,
//! pre-warmed from new-market hints, unknown tokens batched within 200 ms and answered within 2 s;
//! also the ingest `EnrichHook` (A §3.3, §5).
//!
//! Stub: U30 fills [`TokenResolver`] (milestone 2). Frozen by U2C: the name and its
//! implementations of [`MarketResolver`] and `EnrichHook`.

use futures_util::future::BoxFuture;
use polyzing_core::enrich::EnrichHook;
use polyzing_core::event::connector::ConnectorEvent;
use polyzing_core::event::kinds::MarketLink;
use polyzing_core::ids::TokenId;

use crate::data_api::MarketResolver;

/// The process's one token resolver, shared by the chain task, the pollers and the ingest
/// handler; clones share it. Fields and methods: U30.
#[derive(Clone, Debug)]
pub struct TokenResolver {}

impl MarketResolver for TokenResolver {
    #[expect(clippy::todo, reason = "stub: U30")]
    fn markets<'a>(&'a self, _tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        todo!()
    }
}

impl EnrichHook for TokenResolver {
    #[expect(clippy::todo, reason = "stub: U30")]
    fn enrich<'a>(&'a self, _events: &'a mut [ConnectorEvent]) -> BoxFuture<'a, ()> {
        todo!()
    }
}
