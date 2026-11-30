//! The envelope every event travels in (A §4).
//!
//! Stub: U05. `SourceKind`'s variants are frozen by U00b2.

use serde::{Deserialize, Serialize};

/// One event: schema version, id, fact key and revision, scope, source, occurred and observed
/// times, finality, the `delayed` flag and the kind (A §4). Late fills and re-inclusion bump
/// the revision. Fields: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {}

/// The schema version an envelope was written under. Representation: U05.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchemaVersion {}

/// Where an event came from: a chain provider, the Data API, Gamma, the CLOB, a connector
/// source or PolyZing itself (A §4). Its kind is a [`SourceKind`]. Representation: U05.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SourceRef {}

/// The kind of source an event came from: the kind of a [`SourceRef`], and what a
/// `MuteSubject::SourceKind` mute selects. Variants and serde names frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Polygon chain logs, from any provider.
    Chain,
    /// The Polymarket Data API.
    DataApi,
    /// The Gamma market catalogue.
    Gamma,
    /// The CLOB market WebSocket and its REST books.
    Clob,
    /// A connector source sending through `POST /v1/events`.
    Connector,
    /// PolyZing itself.
    System,
}

/// How settled a fact is (A §4). The content hash excludes it, so a confirmation updates the
/// alert row without a transition (A §6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Finality {
    /// Seen at `latest` on chain, not yet finalized.
    Pending,
    /// Inferred during a failover from the Data API; confirmed or retracted on recovery.
    Provisional,
    /// Finalized on chain.
    Final,
    /// Not a chain fact: connector, system and market metadata events.
    NotApplicable,
}
