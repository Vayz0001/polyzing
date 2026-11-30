//! Connector and system events, connector dedup, and the retention marks of the two streams
//! (A §3.7, §7.6, §8.1).
//!
//! Stub: U08 fills the types and the SQLite implementation. Events are written only by
//! `commit_batch` (`BatchItem::Event`).

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{EventId, Seq, TenantId};

use crate::error::StoreResult;

/// An event to record in a batch: a tenant's connector or system event (`events`, with a
/// `seq`), or a public fact an alert references or a followed wallet is part of
/// (`public_events`). Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewEvent {}

/// A stored connector or system event as pull, SSE, explain and the inbox read it: id, `seq`,
/// fact key, kind, severity, times, payload and content hash. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEvent {}

/// One connector dedup key to look up: tenant, source and `dedup_key`. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DedupLookup {}

/// A retained event found under a looked-up dedup key: the key, the event's id and its content
/// hash, from which the engine tells a duplicate from a conflict. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DedupHit {}

/// Filters of the event pull and stream: kinds (exact or trailing glob) and sources (A §8.1).
/// Fields: U08.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventFilter {}

/// The two streams a cursor reads (A §7.6). Each has its own retention mark per tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamTopic {
    /// Alert transitions.
    Alerts,
    /// Connector and system events.
    Events,
}

/// Reads of connector and system events.
pub trait EventStore: Send + Sync {
    /// The retained events under `keys`, across tenants, in one query on the engine's reader
    /// (A §6.7 step 1). A key with no retained event has no hit; an event older than the
    /// retention period is not retained, so its key is free again (A §8.2).
    fn lookup_dedup(
        &self,
        keys: &[DedupLookup],
    ) -> impl Future<Output = StoreResult<Vec<DedupHit>>> + Send;

    /// The tenant's events with `seq` greater than `after` that pass `filter`, in `seq` order,
    /// at most `limit`. A cursor never skips a row however control and facts commits interleave
    /// (A §7.6).
    ///
    /// A caller that merges both topics into one cursor (SSE, U18) must not skip a row committed
    /// between its reads of the two topics: it reads the writer's high-water `seq` first, drops
    /// rows above it, and advances the cursor only to the lowest of that high-water mark and the
    /// last `seq` of any topic that returned a full page. U18's acceptance covers event 11 and
    /// transition 12 committing between the two reads while one topic returns a full page.
    fn events_after(
        &self,
        tenant: TenantId,
        after: Seq,
        filter: &EventFilter,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<StoredEvent>>> + Send;

    /// The tenant's events that occurred in `[from, to)`, oldest first, at most `limit`. Dry runs
    /// read stored events through this (A §6.8, U48).
    fn events_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<StoredEvent>>> + Send;

    /// One event of the tenant.
    fn event(
        &self,
        tenant: TenantId,
        id: EventId,
    ) -> impl Future<Output = StoreResult<Option<StoredEvent>>> + Send;

    /// The highest `seq` the pruner has removed from the tenant's `topic`, or `None` before
    /// its first prune. A cursor below it gets a `gap` event with a restart cursor (A §7.6).
    fn pruned_through(
        &self,
        tenant: TenantId,
        topic: StreamTopic,
    ) -> impl Future<Output = StoreResult<Option<Seq>>> + Send;
}
