//! Event kinds and their payloads (A §4).
//!
//! Stub: U05 fills the payloads. `MarketLink`'s variants are frozen (BUILD-PLAN 0.1);
//! `EventKind`'s follow A §4.

use crate::event::connector::ConnectorEvent;
use crate::event::fact::FactKey;
use crate::ids::ConditionId;

/// What happened (A §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// One wallet's side of a matched trade.
    TradeLeg(TradeLeg),
    /// A followed wallet's position changed.
    PositionChanged(PositionChange),
    /// A new market was listed.
    MarketListed(MarketRef),
    /// A market reached a lifecycle or resolution stage.
    MarketLifecycle(MarketStage),
    /// A book detector crossed or cleared its threshold.
    SignalEdge(SignalEdge),
    /// An event a connector source sent.
    Connector(ConnectorEvent),
    /// An event PolyZing raised about itself: feed stale, destination disabled, flood, ...
    System(SystemEvent),
    /// A fact turned out not to have happened.
    Retraction {
        /// The retracted fact.
        of: FactKey,
        /// Why it was retracted.
        reason: RetractReason,
    },
}

/// A trade leg: protocol, exchange, transaction, block, wallet, role, side, token, shares,
/// notional, price, fill count and market (A §4). Fields: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradeLeg {}

/// A position change of a followed wallet: open, add, reduce, close, redeem, merge, split,
/// convert, transfer in or out, with the sizes before and after (A §4, §5). Fields: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionChange {}

/// A resolved market: condition, outcome, question, tags, end date and protocol. Fields: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketRef {}

/// A market lifecycle or resolution stage (A §3.4, U36). Representation: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketStage {}

/// A detector edge with its facts snapshot and incident number (A §3.6, §6.4). Fields: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalEdge {}

/// An event PolyZing raises about itself, with its `system.*` kind and severity (A §7.3).
/// Fields: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemEvent {}

/// Why a fact was retracted: a reorg, a failover leg whose chain role differs, a coalesced
/// detector edge, ... Representation: U05.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetractReason {}

/// A market tag slug from the Gamma catalogue. Representation: U05.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Tag {}

/// The market a trade leg or connector event belongs to. Variants frozen (BUILD-PLAN 0.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarketLink {
    /// Resolved through `/v2/tokens`, Gamma or the catalogue.
    Known(MarketRef),
    /// A PositionManager combo leg (module 3, A §3.3): known by its condition only, never looked
    /// up, and never matched by `markets` or `tags` subjects in v1.
    Combo {
        /// The combo's condition.
        condition_id: ConditionId,
    },
    /// Not resolved: the lookup missed, ran out of its 2 s, or was never made. Rules see the
    /// market's fields as `Unknown`.
    Unknown,
}
