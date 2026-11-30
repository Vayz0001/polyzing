//! Connector events (A §4, §8.2).
//!
//! Stub: U05 fills parsing with every cap and default and the content hash over client-supplied
//! fields only. `ItemOutcome`'s variants are frozen (BUILD-PLAN 0.1).

use crate::ids::EventId;

/// A connector event body as received: deserialised with unknown fields rejected, not yet
/// validated. Fields: U05.
#[derive(Debug)]
pub struct ConnectorEventIn {}

/// A validated connector event: kind, title, optional dedup key, severity, occurred_at, body,
/// subject (market, wallet, url), tags, amounts and forwarded `data` (A §4). Fields: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorEvent {}

/// A client's `dedup_key`: 1 to 128 characters, unique per tenant and source while the event
/// is retained (A §3.7). Representation: U05.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DedupKey {}

/// What ingest did with one connector event: the per-item `status` of the ingest reply
/// (A §8.2). Variants frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemOutcome {
    /// New: stored, evaluated and committed. Carries the new event's id.
    Created(EventId),
    /// The same `dedup_key` and content hash as a retained event: nothing is stored or
    /// evaluated again. Carries the retained event's id.
    Duplicate(EventId),
    /// The same `dedup_key` as a retained event with different content: nothing is stored.
    /// Carries the retained event's id.
    Conflict(EventId),
}
