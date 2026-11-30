//! `CommittedReader`: committed rows after a `seq` cursor, wakes coalesced to one read per stream
//! per 100 ms, and `gap` events with a restart cursor below a topic's `pruned_through_seq`
//! (A §7.6), behind `crate::ctx::CommittedRead`.
//!
//! Stub: U18 fills the types below and the reader. Frozen by U00b3: their names, which
//! `CommittedRead`'s signature uses.

/// What a stream or pull reads: the topics (alerts, events or both) and the filters by kind,
/// source, rule and minimum severity (A §7.6). Fields: U18.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamQuery {}

/// An opaque cursor: the SSE `id:`, `Last-Event-ID` and `?after=`, encoding a `seq` (A §7.6).
/// Representation: U18.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamCursor {}

/// One read: the rows in `seq` order with the cursor after the last, or a gap with a restart
/// cursor. Fields: U18.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamPage {}
