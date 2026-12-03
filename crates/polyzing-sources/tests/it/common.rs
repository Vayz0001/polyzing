//! Helpers the integration test modules share, so none is copied between them (BUILD-PLAN 0.1).

use std::sync::Arc;

use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::envelope::Envelope;
use polyzing_core::event::fact::FactKey;
use polyzing_core::seams::{EngineStopped, FactSink, FactsItem, GammaOrder, SourceCursor};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store_sqlite::store::SqliteStore;
use tokio::sync::watch;

/// A facts lane that commits each cursor as the engine would once the facts before it are
/// committed, and keeps every item, in order.
#[derive(Debug)]
pub(crate) struct Lane {
    store: Arc<SqliteStore>,
    /// Every item sent, in order.
    pub(crate) items: watch::Sender<Vec<FactsItem>>,
}

impl Lane {
    pub(crate) fn new(store: Arc<SqliteStore>) -> Arc<Self> {
        Arc::new(Self {
            store,
            items: watch::channel(Vec::new()).0,
        })
    }

    /// The facts sent.
    pub(crate) fn facts(&self) -> Vec<Envelope> {
        self.items
            .borrow()
            .iter()
            .filter_map(|item| match item {
                FactsItem::Fact(envelope) => Some((**envelope).clone()),
                _ => None,
            })
            .collect()
    }

    /// The fact keys of the facts sent.
    pub(crate) fn fact_keys(&self) -> Vec<FactKey> {
        self.items
            .borrow()
            .iter()
            .filter_map(|item| match item {
                FactsItem::Fact(envelope) => Some(envelope.fact_key.clone()),
                _ => None,
            })
            .collect()
    }

    /// The Gamma watermarks sent.
    pub(crate) fn watermarks(&self) -> Vec<(GammaOrder, UtcMillis)> {
        self.items
            .borrow()
            .iter()
            .filter_map(|item| match item {
                FactsItem::Cursor(SourceCursor::GammaWatermark { order, newest }) => {
                    Some((*order, *newest))
                }
                _ => None,
            })
            .collect()
    }

    /// The resolution stage cursors sent.
    pub(crate) fn stage_cursors(&self) -> Vec<SourceCursor> {
        self.items
            .borrow()
            .iter()
            .filter_map(|item| match item {
                FactsItem::Cursor(cursor @ SourceCursor::ResolutionStage { .. }) => Some(*cursor),
                _ => None,
            })
            .collect()
    }
}

impl FactSink for Lane {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            if let FactsItem::Cursor(cursor) = &item {
                let batch = Batch {
                    items: vec![BatchItem::SourceCursor(*cursor)],
                    lane: BatchLane::Facts,
                };
                self.store
                    .commit_batch(batch)
                    .await
                    .map_err(|_| EngineStopped)?;
            }
            self.items.send_modify(|items| items.push(item));
            Ok(())
        })
    }
}
