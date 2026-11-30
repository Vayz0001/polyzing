//! The engine task and its handle (A §2, §6.7).
//!
//! Stub: U13 fills `Engine`, `EngineHandle` and the engine loop: lanes control, edges and facts
//! drained in that order, batches of 256 items or 5 ms, the batch sequence of A §6.7 on the
//! engine's own reader, activation, edges with incident numbers, system events and exit on fatal
//! commit errors. Frozen by U00b3: the names, `Engine::new` and `Engine::run`, `EngineDeps`,
//! `EngineStore`, `EngineHandle::source_interest`, and `EngineHandle` implementing every engine
//! seam of `polyzing_core::seams`.

use std::sync::Arc;

use futures_util::future::BoxFuture;
use polyzing_core::clock::Clock;
use polyzing_core::entitlements::Entitlements;
use polyzing_core::event::kinds::SignalEdge;
use polyzing_core::ids::{AlertId, ConfigRevision, RuleId, TenantId};
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::seams::{
    Activation, EdgeRefused, EdgeSink, EngineControl, EngineStopped, EngineUnavailable, FactSink,
    FactsItem, IngestBatch, IngestSink, RuleTest, StopSignal, SubmitOutcome,
};
use polyzing_store::alerts::AlertStore;
use polyzing_store::batch::BatchCommitter;
use polyzing_store::error::StoreError;
use polyzing_store::events::EventStore;
use polyzing_store::rules::{RuleStateStore, RuleStore};
use polyzing_store::seen::SeenFacts;
use polyzing_store::tenancy::TenantStore;
use tokio::sync::watch;

/// The store traits the engine uses. Blanket-implemented: any store that implements them all is
/// an `EngineStore`.
pub trait EngineStore:
    BatchCommitter
    + AlertStore
    + EventStore
    + SeenFacts
    + RuleStore
    + RuleStateStore
    + TenantStore
    + 'static
{
}

impl<T> EngineStore for T where
    T: BatchCommitter
        + AlertStore
        + EventStore
        + SeenFacts
        + RuleStore
        + RuleStateStore
        + TenantStore
        + 'static
{
}

/// The engine before it runs: the receiving ends of its lanes. Made together with its
/// [`EngineHandle`], so every component can hold a handle before the engine task starts; items
/// sent meanwhile wait in the lanes. Fields: U13.
#[derive(Debug)]
pub struct Engine {}

/// What the engine runs with.
pub struct EngineDeps<S> {
    /// The store it reads through its own connection and commits batches to.
    pub store: S,
    /// Its clock: batch timers, the 2 s activation wait, flood windows and `max_age`.
    pub clock: Arc<dyn Clock>,
    /// The limits rules compile under (A §6.5).
    pub entitlements: Arc<dyn Entitlements>,
    /// Its turn in the shutdown order: it stops taking items, drains the lanes and commits what
    /// it holds.
    pub stop: StopSignal,
}

/// Why the engine stopped other than by its stop signal.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// A commit failed with an I/O, full-disk or corruption error, and only then. The process
    /// exits with code 75 so its supervisor restarts it, and the engine rebuilds from the
    /// database (A §6.7).
    #[error("fatal storage failure: {0}")]
    Fatal(#[source] StoreError),
    /// Storage failed in a way that is not a fatal commit error, such as a read the engine
    /// cannot do without, and the engine could not carry on. Non-fatal: the app maps it to
    /// `TaskError::Failed`, stops and exits 1, not 75. A failure the engine can retry, such as a
    /// full writer queue, never ends it; requests in flight get `EngineUnavailable::Failed` or
    /// `Saturated`.
    #[error("storage failure: {0}")]
    Failed(#[source] StoreError),
}

/// Sends to the engine: implements [`IngestSink`], [`EngineControl`], [`FactSink`] and
/// [`EdgeSink`]. Cheap to clone. Fields: U13.
#[derive(Clone, Debug)]
pub struct EngineHandle {}

impl Engine {
    /// A new engine and the first handle to it, with the lanes of A §2: control 1,024, edges 256,
    /// facts 4,096.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U13")]
    pub fn new() -> (Self, EngineHandle) {
        todo!()
    }

    /// Runs the engine until `deps.stop` fires, then drains its lanes and returns.
    ///
    /// At start it activates every tenant's rule set, rebuilds flood holds from
    /// `AlertStore::flood_trips_since` and clears open detector alerts with reason `restart`
    /// (A §6.4).
    ///
    /// # Errors
    ///
    /// [`EngineError::Fatal`] after a fatal commit error, which the app turns into exit code 75.
    #[expect(clippy::todo, reason = "stub: U13")]
    pub async fn run<S: EngineStore>(self, _deps: EngineDeps<S>) -> Result<(), EngineError> {
        todo!()
    }
}

impl EngineHandle {
    /// The instance-wide source interest: the union of every tenant's active and shadow rule
    /// sets, updated after each activation (A §3.12). The demand-driven controller (U45) starts
    /// and stops source parts from it.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U13")]
    pub fn source_interest(&self) -> watch::Receiver<Arc<SourceInterest>> {
        todo!()
    }
}

impl IngestSink for EngineHandle {
    #[expect(clippy::todo, reason = "stub: U13")]
    fn submit(
        &self,
        _batch: IngestBatch,
    ) -> BoxFuture<'_, Result<SubmitOutcome, EngineUnavailable>> {
        todo!()
    }
}

impl EngineControl for EngineHandle {
    #[expect(clippy::todo, reason = "stub: U13")]
    fn activate(
        &self,
        _tenant: TenantId,
        _saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        todo!()
    }

    #[expect(clippy::todo, reason = "stub: U13")]
    fn test_rule(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        todo!()
    }

    #[expect(clippy::todo, reason = "stub: U13")]
    fn acknowledge_flood(
        &self,
        _tenant: TenantId,
        _alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        todo!()
    }
}

impl FactSink for EngineHandle {
    #[expect(clippy::todo, reason = "stub: U13")]
    fn send(&self, _item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        todo!()
    }
}

impl EdgeSink for EngineHandle {
    #[expect(clippy::todo, reason = "stub: U13")]
    fn try_send(&self, _edge: SignalEdge) -> Result<(), EdgeRefused> {
        todo!()
    }

    #[expect(clippy::todo, reason = "stub: U13")]
    fn ready(&self) -> BoxFuture<'_, Result<(), EngineStopped>> {
        todo!()
    }
}
