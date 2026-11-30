//! The envelope every event travels in (A §4).
//!
//! `SourceKind`'s variants and serde names are frozen by U00b2.

use serde::{Deserialize, Serialize};

use crate::clock::UtcMillis;
use crate::event::connector::ConnectorEvent;
use crate::event::fact::FactKey;
use crate::event::kinds::EventKind;
use crate::ids::{EventId, SourceId, TenantId};
use crate::severity::Scope;

/// One event: schema version, id, fact key and revision, scope, source, occurred and observed
/// times, finality, the `delayed` flag and the kind (A §4). Late fills and re-inclusion bump
/// the revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The schema the event was written under.
    pub schema: SchemaVersion,
    /// The event's id.
    pub id: EventId,
    /// The fact this event reports, shared by every source and revision of it (A §3.7).
    pub fact_key: FactKey,
    /// The fact's revision: 0 first, bumped by late fills and re-inclusion.
    pub revision: u16,
    /// Public market data or one tenant's own event.
    pub scope: Scope,
    /// Where the event came from.
    pub source: SourceRef,
    /// When it happened: block time, the connector's `occurred_at`, or the receive time.
    pub occurred_at: UtcMillis,
    /// When PolyZing received it.
    pub observed_at: UtcMillis,
    /// How settled the fact is.
    pub finality: Finality,
    /// Seen late, after a source's freshness limit (A §3.9).
    pub delayed: bool,
    /// What happened.
    pub kind: EventKind,
}

impl Envelope {
    /// The envelope of a connector event accepted as `id` from `source` at `received_at`:
    /// fact key `evt:<id>`, revision 0, scoped to `tenant`, not a chain fact, never delayed.
    #[must_use]
    pub fn connector(
        id: EventId,
        tenant: TenantId,
        source: SourceId,
        received_at: UtcMillis,
        event: ConnectorEvent,
    ) -> Self {
        Self {
            schema: SchemaVersion::V1,
            id,
            fact_key: FactKey::event(id),
            revision: 0,
            scope: Scope::Tenant(tenant),
            source: SourceRef::Connector(source),
            occurred_at: event.occurred_at(),
            observed_at: received_at,
            finality: Finality::NotApplicable,
            delayed: false,
            kind: EventKind::Connector(Box::new(event)),
        }
    }
}

/// The schema version an envelope was written under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemaVersion {
    /// `polyzing.event/v1`.
    V1,
}

impl SchemaVersion {
    /// The schema's name in JSON payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "polyzing.event/v1",
        }
    }
}

/// Where an event came from: a chain provider, the Data API, Gamma, the CLOB, a connector
/// source or PolyZing itself (A §4). Its kind is a [`SourceKind`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SourceRef {
    /// Polygon chain logs from one RPC provider.
    Chain {
        /// The provider's configured name, such as `publicnode`.
        provider: String,
    },
    /// The Polymarket Data API.
    DataApi,
    /// The Gamma market catalogue.
    Gamma,
    /// The CLOB market WebSocket and its REST books.
    Clob,
    /// A connector source, named by the API key that sent the event.
    Connector(SourceId),
    /// PolyZing itself.
    System,
}

impl SourceRef {
    /// The kind of source, which mutes and rule subjects select by.
    #[must_use]
    pub const fn kind(&self) -> SourceKind {
        match self {
            Self::Chain { .. } => SourceKind::Chain,
            Self::DataApi => SourceKind::DataApi,
            Self::Gamma => SourceKind::Gamma,
            Self::Clob => SourceKind::Clob,
            Self::Connector(_) => SourceKind::Connector,
            Self::System => SourceKind::System,
        }
    }
}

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

impl SourceKind {
    /// The API name, the same as the serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::DataApi => "data_api",
            Self::Gamma => "gamma",
            Self::Clob => "clob",
            Self::Connector => "connector",
            Self::System => "system",
        }
    }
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

impl Finality {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Provisional => "provisional",
            Self::Final => "final",
            Self::NotApplicable => "not_applicable",
        }
    }
}
