//! Event kinds and their payloads (A §4).
//!
//! `MarketLink`'s variants are frozen (BUILD-PLAN 0.1); `EventKind`'s follow A §4.

use std::fmt;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::clock::UtcMillis;
use crate::event::connector::ConnectorEvent;
use crate::event::fact::{ChainId, FactKey};
use crate::ids::{
    BlockHash, BlockNumber, ConditionId, ProtocolVersion, RuleId, RuleVersion, TokenId, TxHash,
    Wallet,
};
use crate::money::{FillAmounts, Price, Shares, Side, Usdc};
use crate::severity::Severity;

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
    /// An event a connector source sent, boxed because it is several times larger than the
    /// other kinds.
    Connector(Box<ConnectorEvent>),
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

impl EventKind {
    /// The kind's name, the `type` of a `polyzing.event/v1` payload.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::TradeLeg(_) => "trade_leg",
            Self::PositionChanged(_) => "position_changed",
            Self::MarketListed(_) => "market_listed",
            Self::MarketLifecycle(_) => "market_lifecycle",
            Self::SignalEdge(_) => "signal_edge",
            Self::Connector(_) => "connector",
            Self::System(_) => "system",
            Self::Retraction { .. } => "retraction",
        }
    }
}

/// The API name of an order side: `buy` or `sell`.
#[must_use]
pub const fn side_name(side: Side) -> &'static str {
    match side {
        Side::Buy => "buy",
        Side::Sell => "sell",
    }
}

/// A wallet's role in a matched trade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The wallet's order took liquidity.
    Taker,
    /// The wallet's order rested on the book.
    Maker,
}

impl Role {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Taker => "taker",
            Self::Maker => "maker",
        }
    }
}

/// A trade leg: protocol, exchange, transaction, block, wallet, role, side, token, shares,
/// notional, price, fill count and market (A §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradeLeg {
    /// The exchange generation.
    pub protocol: ProtocolVersion,
    /// The exchange contract that emitted the fills.
    pub exchange: Wallet,
    /// The transaction.
    pub tx: TxHash,
    /// The block the transaction was included in.
    pub block: BlockNumber,
    /// The block's hash; `None` for a provisional leg from the Data API.
    pub block_hash: Option<BlockHash>,
    /// The wallet whose side this is.
    pub wallet: Wallet,
    /// Taker or maker.
    pub role: Role,
    /// Buy or sell, from the wallet's own order.
    pub side: Side,
    /// The outcome token traded.
    pub token: TokenId,
    /// Shares traded, summed over the leg's fills.
    pub shares: Shares,
    /// Collateral paid or received, summed over the leg's fills.
    pub notional: Usdc,
    /// `notional / shares`, rounded half-even once.
    pub price: Price,
    /// The number of `OrderFilled` logs aggregated into the leg; a late fill bumps it.
    pub fills: u16,
    /// The market the token belongs to.
    pub market: MarketLink,
}

impl TradeLeg {
    /// The leg's fact key on `chain`: `leg:<chain>:<tx>:<wallet>:<token>:<side>:<role>`.
    #[must_use]
    pub fn fact_key(&self, chain: ChainId) -> FactKey {
        FactKey::trade_leg(
            chain,
            self.tx,
            self.wallet,
            self.token,
            self.side,
            self.role,
        )
    }
}

/// How a followed wallet's position changed (A §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PositionChangeKind {
    /// From zero to positive by a trade.
    Open,
    /// Larger by a trade.
    Add,
    /// Smaller by a trade, still positive.
    Reduce,
    /// To zero by a trade.
    Close,
    /// Redeemed after resolution.
    Redeem,
    /// Merged into collateral with the complementary tokens.
    Merge,
    /// Split from collateral.
    Split,
    /// Converted through the Neg Risk Adapter.
    Convert,
    /// Received from another wallet outside a trade.
    TransferIn,
    /// Sent to another wallet outside a trade.
    TransferOut,
}

impl PositionChangeKind {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Add => "add",
            Self::Reduce => "reduce",
            Self::Close => "close",
            Self::Redeem => "redeem",
            Self::Merge => "merge",
            Self::Split => "split",
            Self::Convert => "convert",
            Self::TransferIn => "transfer_in",
            Self::TransferOut => "transfer_out",
        }
    }
}

/// A position change of a followed wallet: open, add, reduce, close, redeem, merge, split,
/// convert, transfer in or out, with the sizes before and after (A §4, §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionChange {
    /// The followed wallet.
    pub wallet: Wallet,
    /// The outcome token.
    pub token: TokenId,
    /// The transaction that changed it.
    pub tx: TxHash,
    /// The transaction's block.
    pub block: BlockNumber,
    /// What happened.
    pub change: PositionChangeKind,
    /// The size before the transaction.
    pub size_before: Shares,
    /// The size after the transaction.
    pub size_after: Shares,
    /// The wallet's own fills of the token in the transaction, when it traded.
    pub fill: Option<PositionFill>,
    /// What the shares held before the transaction cost, from the notional of the wallet's own
    /// fills less the part sold or sent since; `None` while some of them came another way (held
    /// before the wallet was followed, or moved in outside a trade), at no known cost.
    pub cost_before: Option<Usdc>,
    /// What the shares held after the transaction cost, as `cost_before`.
    pub cost_after: Option<Usdc>,
    /// The market the token belongs to.
    pub market: MarketLink,
}

/// A followed wallet's own fills of one token in one transaction, summed: the `fill.*` fields
/// of its position change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionFill {
    /// Buy or sell, from the wallet's own orders.
    pub side: Side,
    /// Shares, notional and price: the notional over the shares, rounded half-even once.
    pub amounts: FillAmounts,
}

impl PositionChange {
    /// The change's fact key: `pos:<wallet>:<token>:<tx>`.
    #[must_use]
    pub fn fact_key(&self) -> FactKey {
        FactKey::position_change(self.wallet, self.token, self.tx)
    }
}

/// A resolved market: condition, outcome, question, tags, end date and protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketRef {
    /// The market's condition.
    pub condition_id: ConditionId,
    /// The market's question.
    pub question: String,
    /// The outcome of the token in question, such as `Yes`; `None` for the market as a whole.
    pub outcome: Option<String>,
    /// The market's tags from Gamma.
    pub tags: Vec<Tag>,
    /// The scheduled end date, when Gamma has one.
    pub end_date: Option<UtcMillis>,
    /// The exchange generation the market trades on.
    pub protocol: ProtocolVersion,
}

/// The stages of a market's life after listing (A §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MarketStageKind {
    /// Trading closed.
    Closed,
    /// An outcome was proposed to the oracle.
    ResolutionProposed,
    /// The proposal was disputed.
    ResolutionDisputed,
    /// The market resolved.
    Resolved,
}

impl MarketStageKind {
    /// The API name, also the stage part of its fact key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::ResolutionProposed => "resolution_proposed",
            Self::ResolutionDisputed => "resolution_disputed",
            Self::Resolved => "resolved",
        }
    }
}

/// A market lifecycle or resolution stage (A §3.4, U36).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketStage {
    /// The market's condition.
    pub condition_id: ConditionId,
    /// The stage reached.
    pub stage: MarketStageKind,
    /// 0 the first time the market reaches this stage, then 1, 2, ... (a second proposal
    /// after a dispute).
    pub revision: u16,
    /// The proposed or winning outcome, for the resolution stages.
    pub outcome: Option<String>,
    /// The market's tags from the Gamma catalogue, so rules that select by tag see the stage;
    /// empty when the catalogue does not hold the market.
    pub tags: Vec<Tag>,
}

impl MarketStage {
    /// The stage's fact key: `mkt:<condition_id>:<stage>:<revision>`.
    #[must_use]
    pub fn fact_key(&self) -> FactKey {
        FactKey::market_stage(self.condition_id, self.stage, self.revision)
    }
}

/// Which way a detector edge went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Edge {
    /// The condition became true while armed: the alert fires.
    Crossed,
    /// The condition stayed below `clear_ratio x threshold` for `clear_after`.
    Cleared,
}

impl Edge {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crossed => "crossed",
            Self::Cleared => "cleared",
        }
    }
}

/// A detector edge with its facts snapshot and incident number (A §3.6, §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalEdge {
    /// The rule whose detector moved.
    pub rule_id: RuleId,
    /// The rule version whose condition state moved.
    pub rule_version: RuleVersion,
    /// The rule's group the edge belongs to.
    pub group: GroupKey,
    /// The token the detector watches.
    pub token: TokenId,
    /// Crossed or cleared.
    pub edge: Edge,
    /// The edge's time, from the frame's server timestamp (A §3.6).
    pub at: UtcMillis,
    /// The group's incident number, so a coalesced open, clear, open still clears the old
    /// alert before firing the new one (A §3.6).
    pub incident: u32,
    /// The detector's facts at the edge, keyed by the catalog's field names (A §7.5).
    pub facts: Map<String, Value>,
}

impl SignalEdge {
    /// The edge's fact key: `sig:<rule_id>:<group>:<edge_ts_ms>`.
    #[must_use]
    pub fn fact_key(&self) -> FactKey {
        FactKey::signal_edge(self.rule_id, &self.group, self.at)
    }
}

/// The `system.*` kinds PolyZing raises about itself (A §3.9, §6.5, §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SystemKind {
    /// A source stopped delivering.
    FeedStale,
    /// A source is behind or partly failing.
    FeedDegraded,
    /// Sources that were stale or degraded serve again.
    FeedRecovered,
    /// The host clock is more than 5 s off the chain head.
    ClockSkew,
    /// A destination was disabled after permanent failures.
    DestinationDisabled,
    /// Deliveries were older than `max_delivery_delay` and dropped.
    DeliveriesExpired,
    /// A destination's flood guard tripped.
    Flood,
    /// A tenant reached a plan or instance limit.
    LimitReached,
    /// The installed version of a rule lost a route at activation: its destination was deleted
    /// or no longer accepts the route. Raised once per rule version and destination.
    RuleRouteDropped,
}

impl SystemKind {
    /// The kind's name, such as `system.feed_stale`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FeedStale => "system.feed_stale",
            Self::FeedDegraded => "system.feed_degraded",
            Self::FeedRecovered => "system.feed_recovered",
            Self::ClockSkew => "system.clock_skew",
            Self::DestinationDisabled => "system.destination_disabled",
            Self::DeliveriesExpired => "system.deliveries_expired",
            Self::Flood => "system.flood",
            Self::LimitReached => "system.limit_reached",
            Self::RuleRouteDropped => "system.rule_route_dropped",
        }
    }
}

/// An event PolyZing raises about itself, with its `system.*` kind and severity (A §7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemEvent {
    /// What happened.
    pub kind: SystemKind,
    /// How urgent it is; `warn` and above become system alerts.
    pub severity: Severity,
    /// A one-line description for people.
    pub title: String,
    /// What it concerns, such as `destination_id` or `source`, by snake_case name.
    pub details: Map<String, Value>,
}

/// Why a fact was retracted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetractReason {
    /// Its block was reorganised away and the log was not re-included.
    Reorg,
    /// A provisional failover leg was not found on chain after recovery.
    NotOnChain,
    /// A provisional failover leg's chain role differs from the inferred one (A §3.4).
    RoleMismatch,
    /// A detector edge was coalesced away by a newer one (A §3.6).
    Coalesced,
}

impl RetractReason {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reorg => "reorg",
            Self::NotOnChain => "not_on_chain",
            Self::RoleMismatch => "role_mismatch",
            Self::Coalesced => "coalesced",
        }
    }
}

/// Why a tag or group key was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum TextError {
    /// The text is empty.
    #[error("must not be empty")]
    Empty,
    /// The text is longer than its type allows.
    #[error("longer than {max} characters")]
    TooLong {
        /// The most characters allowed.
        max: usize,
    },
    /// The text holds a control character.
    #[error("must not contain control characters")]
    ControlCharacter,
}

/// `text` if it has 1 to `max` characters and no control character.
fn plain_text(text: &str, max: usize) -> Result<&str, TextError> {
    if text.is_empty() {
        return Err(TextError::Empty);
    }
    if text.chars().count() > max {
        return Err(TextError::TooLong { max });
    }
    if text.chars().any(char::is_control) {
        return Err(TextError::ControlCharacter);
    }
    Ok(text)
}

/// A market tag slug from the Gamma catalogue, or a tag a connector event carries: 1 to 64
/// characters, no control characters. Compared exactly.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag(String);

impl Tag {
    /// The most characters a tag has.
    pub const MAX_CHARS: usize = 64;

    /// The tag's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Tag {
    type Err = TextError;

    fn from_str(text: &str) -> Result<Self, TextError> {
        plain_text(text, Self::MAX_CHARS).map(|text| Self(text.to_owned()))
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Tag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Tag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(D::Error::custom)
    }
}

/// The group a rule's detector or frequency state is kept per, such as a wallet or a token:
/// 1 to 256 characters, no control characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupKey(String);

impl GroupKey {
    /// The most characters a group key has.
    pub const MAX_CHARS: usize = 256;

    /// The key's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for GroupKey {
    type Err = TextError;

    fn from_str(text: &str) -> Result<Self, TextError> {
        plain_text(text, Self::MAX_CHARS).map(|text| Self(text.to_owned()))
    }
}

impl fmt::Display for GroupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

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
