//! The typed field catalog per trigger kind, the connector fields, the Machine `facts` schema
//! per trigger kind and example values for `/test` (A §6.1, §7.5).
//!
//! A [`FieldId`] names one value of an event that a `where` leaf, a severity tier or a route
//! format can use; its [`FieldType`] decides the operators and how the operand parses. The
//! same names key the facts: [`facts`] snapshots an event into the stable, flat object that
//! Machine payloads carry (snake_case keys, money as decimal strings, prefixed ids, `null`
//! for `Unknown`), and [`facts_schema`] lists its keys per trigger kind. Additive changes keep
//! v1.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::clock::UtcMillis;
use crate::event::connector::{AmountName, ConnectorEventIn};
use crate::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use crate::event::fact::{ChainId, FactKey};
use crate::event::kinds::{
    Edge, EventKind, MarketLink, MarketRef, MarketStage, MarketStageKind, PositionChange,
    PositionChangeKind, Role, SignalEdge, SystemEvent, SystemKind, TradeLeg, side_name,
};
use crate::ids::{
    BlockHash, BlockNumber, ConditionId, DestinationId, EventId, ProtocolVersion, RuleId,
    RuleVersion, SourceId, TenantId, TokenId, TxHash, Wallet,
};
use crate::money::{Price, Shares, Side, Usdc};
use crate::rules::ast::GroupBy;
use crate::rules::eval::change_pct;
use crate::severity::{Scope, Severity};
use crate::time::format_rfc3339;

/// The kind of event a rule watches (A §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TriggerKind {
    /// Trade legs.
    #[serde(rename = "trade")]
    Trade,
    /// Followed wallets' position changes.
    #[serde(rename = "position.changed")]
    PositionChanged,
    /// A best price moved within a window (a detector).
    #[serde(rename = "book.price_move")]
    BookPriceMove,
    /// The depth near the best price changed within a window (a detector).
    #[serde(rename = "book.depth_change")]
    BookDepthChange,
    /// A market was listed.
    #[serde(rename = "market.created")]
    MarketCreated,
    /// A market reached a resolution stage.
    #[serde(rename = "market.resolution")]
    MarketResolution,
    /// A connector source's events.
    #[serde(rename = "connector")]
    Connector,
    /// PolyZing's own `system.*` events.
    #[serde(rename = "system")]
    System,
}

impl TriggerKind {
    /// Every kind.
    pub const ALL: [Self; 8] = [
        Self::Trade,
        Self::PositionChanged,
        Self::BookPriceMove,
        Self::BookDepthChange,
        Self::MarketCreated,
        Self::MarketResolution,
        Self::Connector,
        Self::System,
    ];

    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trade => "trade",
            Self::PositionChanged => "position.changed",
            Self::BookPriceMove => "book.price_move",
            Self::BookDepthChange => "book.depth_change",
            Self::MarketCreated => "market.created",
            Self::MarketResolution => "market.resolution",
            Self::Connector => "connector",
            Self::System => "system",
        }
    }

    /// Whether a book detector produces its events, which then carry edges (A §6.4).
    #[must_use]
    pub const fn is_detector(self) -> bool {
        matches!(self, Self::BookPriceMove | Self::BookDepthChange)
    }

    /// The keys a cooldown of this kind may group by.
    #[must_use]
    pub const fn group_keys(self) -> &'static [GroupBy] {
        match self {
            Self::Trade => &[
                GroupBy::Wallet,
                GroupBy::Market,
                GroupBy::Token,
                GroupBy::Side,
            ],
            Self::PositionChanged => &[GroupBy::Wallet, GroupBy::Market, GroupBy::Token],
            Self::BookPriceMove | Self::BookDepthChange => &[GroupBy::Token],
            Self::MarketCreated | Self::MarketResolution => &[GroupBy::Market],
            Self::Connector => &[
                GroupBy::EventKind,
                GroupBy::Source,
                GroupBy::Wallet,
                GroupBy::Market,
            ],
            Self::System => &[GroupBy::EventKind],
        }
    }
}

impl fmt::Display for TriggerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every position change, in the order of [`PositionChangeKind`].
pub const POSITION_ACTIONS: [PositionChangeKind; 10] = [
    PositionChangeKind::Open,
    PositionChangeKind::Add,
    PositionChangeKind::Reduce,
    PositionChangeKind::Close,
    PositionChangeKind::Redeem,
    PositionChangeKind::Merge,
    PositionChangeKind::Split,
    PositionChangeKind::Convert,
    PositionChangeKind::TransferIn,
    PositionChangeKind::TransferOut,
];

/// Every `system.*` kind, in the order of [`SystemKind`].
pub const SYSTEM_KINDS: [SystemKind; 9] = [
    SystemKind::FeedStale,
    SystemKind::FeedDegraded,
    SystemKind::FeedRecovered,
    SystemKind::ClockSkew,
    SystemKind::DestinationDisabled,
    SystemKind::DeliveriesExpired,
    SystemKind::Flood,
    SystemKind::LimitReached,
    SystemKind::RuleRouteDropped,
];

const ROLES: &[&str] = &["taker", "maker"];
const SIDES: &[&str] = &["buy", "sell"];
const ACTIONS: &[&str] = &[
    "open",
    "add",
    "reduce",
    "close",
    "redeem",
    "merge",
    "split",
    "convert",
    "transfer_in",
    "transfer_out",
];
const STAGES: &[&str] = &["proposed", "disputed", "resolved", "closed"];
const SEVERITIES: &[&str] = &["info", "warn", "error", "critical"];

/// A field of the catalog: `trade.notional_usd`, `market.tags`, `event.amount.<name>` and so
/// on. Which trigger kinds produce it is [`applies_to`](Self::applies_to).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldId {
    /// `wallet`: the trading wallet, the followed wallet, or a connector event's
    /// `subject.wallet`.
    Wallet,
    /// `market`: the market's condition id.
    Market,
    /// `token`: the outcome token.
    Token,
    /// `source`: the connector source.
    Source,
    /// `trade.role`: `taker` or `maker`.
    TradeRole,
    /// `trade.side`: `buy` or `sell`.
    TradeSide,
    /// `trade.price`.
    TradePrice,
    /// `trade.size`: shares.
    TradeSize,
    /// `trade.notional_usd`.
    TradeNotionalUsd,
    /// `fill.notional_usd`: the coalesced fill behind a position change.
    FillNotionalUsd,
    /// `fill.price`.
    FillPrice,
    /// `fill.size`.
    FillSize,
    /// `fill.side`.
    FillSide,
    /// `position.action`: open, add, reduce, close and so on.
    PositionAction,
    /// `position.size`: shares after the change; `crosses_above` and `crosses_below` compare
    /// it with the size before.
    PositionSize,
    /// `position.cost_usd`: cost after the change, crossable like `position.size`.
    PositionCostUsd,
    /// `position.change_pct`: the size change as a signed percentage of the size before.
    PositionChangePct,
    /// `wallet.is_new`: the wallet was first seen with this event.
    WalletIsNew,
    /// `market.neg_risk`: the market is a neg-risk market.
    MarketNegRisk,
    /// `market.question`.
    MarketQuestion,
    /// `market.outcome`: the traded outcome, or the proposed or winning one.
    MarketOutcome,
    /// `market.tags`.
    MarketTags,
    /// `market.end_date`.
    MarketEndDate,
    /// `market.stage`: `proposed`, `disputed`, `resolved` or `closed`.
    MarketStage,
    /// `event.kind`: a connector or system event's kind.
    EventKind,
    /// `event.severity`, ordered from info to critical.
    EventSeverity,
    /// `event.title`.
    EventTitle,
    /// `event.body`.
    EventBody,
    /// `event.tags`.
    EventTags,
    /// `event.amount.<name>`: a connector amount; a missing name is `Unknown`.
    EventAmount(AmountName),
}

/// The fields with a fixed name: all but `event.amount.<name>`.
const NAMED_FIELDS: [FieldId; 29] = [
    FieldId::Wallet,
    FieldId::Market,
    FieldId::Token,
    FieldId::Source,
    FieldId::TradeRole,
    FieldId::TradeSide,
    FieldId::TradePrice,
    FieldId::TradeSize,
    FieldId::TradeNotionalUsd,
    FieldId::FillNotionalUsd,
    FieldId::FillPrice,
    FieldId::FillSize,
    FieldId::FillSide,
    FieldId::PositionAction,
    FieldId::PositionSize,
    FieldId::PositionCostUsd,
    FieldId::PositionChangePct,
    FieldId::WalletIsNew,
    FieldId::MarketNegRisk,
    FieldId::MarketQuestion,
    FieldId::MarketOutcome,
    FieldId::MarketTags,
    FieldId::MarketEndDate,
    FieldId::MarketStage,
    FieldId::EventKind,
    FieldId::EventSeverity,
    FieldId::EventTitle,
    FieldId::EventBody,
    FieldId::EventTags,
];

const AMOUNT_PREFIX: &str = "event.amount.";

impl FieldId {
    /// The name of a field with a fixed name.
    const fn fixed_name(&self) -> Option<&'static str> {
        Some(match self {
            Self::Wallet => "wallet",
            Self::Market => "market",
            Self::Token => "token",
            Self::Source => "source",
            Self::TradeRole => "trade.role",
            Self::TradeSide => "trade.side",
            Self::TradePrice => "trade.price",
            Self::TradeSize => "trade.size",
            Self::TradeNotionalUsd => "trade.notional_usd",
            Self::FillNotionalUsd => "fill.notional_usd",
            Self::FillPrice => "fill.price",
            Self::FillSize => "fill.size",
            Self::FillSide => "fill.side",
            Self::PositionAction => "position.action",
            Self::PositionSize => "position.size",
            Self::PositionCostUsd => "position.cost_usd",
            Self::PositionChangePct => "position.change_pct",
            Self::WalletIsNew => "wallet.is_new",
            Self::MarketNegRisk => "market.neg_risk",
            Self::MarketQuestion => "market.question",
            Self::MarketOutcome => "market.outcome",
            Self::MarketTags => "market.tags",
            Self::MarketEndDate => "market.end_date",
            Self::MarketStage => "market.stage",
            Self::EventKind => "event.kind",
            Self::EventSeverity => "event.severity",
            Self::EventTitle => "event.title",
            Self::EventBody => "event.body",
            Self::EventTags => "event.tags",
            Self::EventAmount(_) => return None,
        })
    }

    /// The field's type, which decides its operators and operand.
    #[must_use]
    pub const fn field_type(&self) -> FieldType {
        match self {
            Self::Wallet => FieldType::Id(IdKind::Wallet),
            Self::Market => FieldType::Id(IdKind::Market),
            Self::Token => FieldType::Id(IdKind::Token),
            Self::Source => FieldType::Id(IdKind::Source),
            Self::TradeRole => FieldType::Enum(EnumValues::unordered(ROLES)),
            Self::TradeSide | Self::FillSide => FieldType::Enum(EnumValues::unordered(SIDES)),
            Self::PositionAction => FieldType::Enum(EnumValues::unordered(ACTIONS)),
            Self::MarketStage => FieldType::Enum(EnumValues::unordered(STAGES)),
            Self::EventSeverity => FieldType::Enum(EnumValues {
                names: SEVERITIES,
                ordered: true,
            }),
            Self::TradePrice | Self::FillPrice => FieldType::Price,
            Self::TradeSize | Self::FillSize | Self::PositionSize => FieldType::Shares,
            Self::TradeNotionalUsd | Self::FillNotionalUsd | Self::PositionCostUsd => {
                FieldType::Usd
            }
            Self::EventAmount(_) => FieldType::SignedUsd,
            Self::MarketQuestion
            | Self::MarketOutcome
            | Self::EventKind
            | Self::EventTitle
            | Self::EventBody => FieldType::Text,
            Self::MarketTags | Self::EventTags => FieldType::TagSet,
            Self::MarketEndDate => FieldType::Time,
            Self::PositionChangePct => FieldType::Pct,
            Self::WalletIsNew | Self::MarketNegRisk => FieldType::Bool,
        }
    }

    /// Whether `crosses_above` and `crosses_below` apply: the event carries the value before
    /// it as well as after.
    #[must_use]
    pub const fn crossable(&self) -> bool {
        matches!(self, Self::PositionSize | Self::PositionCostUsd)
    }

    /// Whether `eq` and `in` apply to this text field, comparing exactly: names such as an
    /// outcome, where "Yes" must not match "Yes, conditionally".
    #[must_use]
    pub const fn exact(&self) -> bool {
        matches!(self, Self::MarketOutcome)
    }

    /// Whether `op` applies to the field: its type's operators, plus the crossing ones for
    /// [`crossable`](Self::crossable) fields and `eq` and `in` for [`exact`](Self::exact) ones.
    #[must_use]
    pub const fn allows(&self, op: Op) -> bool {
        match self.field_type() {
            FieldType::Usd
            | FieldType::SignedUsd
            | FieldType::Price
            | FieldType::Shares
            | FieldType::Pct => match op {
                Op::Eq | Op::Gt | Op::Gte | Op::Lt | Op::Lte | Op::Between => true,
                Op::CrossesAbove | Op::CrossesBelow => self.crossable(),
                _ => false,
            },
            FieldType::Enum(values) => match op {
                Op::Eq | Op::Ne | Op::In | Op::NotIn => true,
                Op::Gt | Op::Gte | Op::Lt | Op::Lte => values.ordered,
                _ => false,
            },
            FieldType::Id(_) => matches!(op, Op::Eq | Op::In | Op::NotIn),
            FieldType::TagSet => {
                matches!(op, Op::ContainsAny | Op::ContainsAll | Op::ContainsNone)
            }
            FieldType::Text => match op {
                Op::ContainsText | Op::StartsWith | Op::Glob => true,
                Op::Eq | Op::In => self.exact(),
                _ => false,
            },
            FieldType::Time => matches!(op, Op::Before | Op::After | Op::Within),
            FieldType::Bool => matches!(op, Op::IsTrue | Op::IsFalse),
        }
    }

    /// Whether events of `kind` produce the field.
    #[must_use]
    pub const fn applies_to(&self, kind: TriggerKind) -> bool {
        use TriggerKind as K;
        match self {
            Self::Wallet => matches!(kind, K::Trade | K::PositionChanged | K::Connector),
            Self::Market => !matches!(kind, K::BookPriceMove | K::BookDepthChange | K::System),
            Self::Token => matches!(
                kind,
                K::Trade
                    | K::PositionChanged
                    | K::BookPriceMove
                    | K::BookDepthChange
                    | K::Connector
            ),
            Self::Source | Self::EventBody | Self::EventTags | Self::EventAmount(_) => {
                matches!(kind, K::Connector)
            }
            Self::TradeRole
            | Self::TradeSide
            | Self::TradePrice
            | Self::TradeSize
            | Self::TradeNotionalUsd => matches!(kind, K::Trade),
            Self::FillNotionalUsd
            | Self::FillPrice
            | Self::FillSize
            | Self::FillSide
            | Self::PositionAction
            | Self::PositionSize
            | Self::PositionCostUsd
            | Self::PositionChangePct => matches!(kind, K::PositionChanged),
            Self::WalletIsNew => matches!(kind, K::Trade | K::PositionChanged),
            Self::MarketQuestion | Self::MarketTags | Self::MarketEndDate | Self::MarketNegRisk => {
                matches!(
                    kind,
                    K::Trade | K::PositionChanged | K::MarketCreated | K::Connector
                )
            }
            Self::MarketOutcome => matches!(
                kind,
                K::Trade | K::PositionChanged | K::MarketResolution | K::Connector
            ),
            Self::MarketStage => matches!(kind, K::MarketResolution),
            Self::EventKind | Self::EventSeverity | Self::EventTitle => {
                matches!(kind, K::Connector | K::System)
            }
        }
    }

    /// The key of the facts object that holds the field's value. `event.amount.<name>` is
    /// `<name>` inside `amounts`.
    #[must_use]
    pub const fn facts_key(&self) -> &'static str {
        match self {
            Self::Wallet => "wallet",
            Self::Market => "market",
            Self::Token => "token",
            Self::Source => "source",
            Self::TradeRole => "role",
            Self::TradeSide => "side",
            Self::TradePrice => "price",
            Self::TradeSize | Self::PositionSize => "size",
            Self::TradeNotionalUsd => "notional_usd",
            Self::FillNotionalUsd => "fill_notional_usd",
            Self::FillPrice => "fill_price",
            Self::FillSize => "fill_size",
            Self::FillSide => "fill_side",
            Self::PositionAction => "action",
            Self::PositionCostUsd => "cost_usd",
            Self::PositionChangePct => "change_pct",
            Self::WalletIsNew => "wallet_is_new",
            Self::MarketNegRisk => "market_neg_risk",
            Self::MarketQuestion => "market_question",
            Self::MarketOutcome => "market_outcome",
            Self::MarketTags => "market_tags",
            Self::MarketEndDate => "market_end_date",
            Self::MarketStage => "stage",
            Self::EventKind => "kind",
            Self::EventSeverity => "severity",
            Self::EventTitle => "title",
            Self::EventBody => "body",
            Self::EventTags => "tags",
            Self::EventAmount(_) => "amounts",
        }
    }
}

impl fmt::Display for FieldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.fixed_name(), self) {
            (Some(name), _) => f.write_str(name),
            (None, Self::EventAmount(name)) => write!(f, "{AMOUNT_PREFIX}{name}"),
            (None, _) => Err(fmt::Error),
        }
    }
}

impl FromStr for FieldId {
    type Err = UnknownField;

    fn from_str(text: &str) -> Result<Self, UnknownField> {
        if let Some(name) = text.strip_prefix(AMOUNT_PREFIX) {
            return name
                .parse()
                .map(Self::EventAmount)
                .map_err(|_| UnknownField);
        }
        NAMED_FIELDS
            .into_iter()
            .find(|field| field.fixed_name() == Some(text))
            .ok_or(UnknownField)
    }
}

impl Serialize for FieldId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FieldId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse()
            .map_err(|error| de::Error::custom(format_args!("{text:?}: {error}")))
    }
}

/// A name that is not a catalog field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("not a catalog field")]
pub struct UnknownField;

/// The type of a field (A §6.1). Money and quantities are compared as micro-units.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldType {
    /// Dollars, never negative.
    Usd,
    /// A signed amount: connector amounts.
    SignedUsd,
    /// A price in [0, 1].
    Price,
    /// Shares, never negative.
    Shares,
    /// One of a fixed set of names.
    Enum(EnumValues),
    /// An id of one kind.
    Id(IdKind),
    /// A set of tags.
    TagSet,
    /// Free text without regular expressions: `contains_text`, `starts_with` and `glob`
    /// compare case-insensitively, and [`exact`](FieldId::exact) fields also take `eq` and
    /// `in`, which compare exactly.
    Text,
    /// A point in time.
    Time,
    /// A signed percentage with up to 2 decimal places, compared in basis points.
    Pct,
    /// A flag, tested with `is_true` and `is_false` and no operand.
    Bool,
}

/// The names an enum field takes, and whether their order means something (severity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnumValues {
    /// The names, lowest first when ordered.
    pub names: &'static [&'static str],
    /// Whether `gt`, `gte`, `lt` and `lte` apply.
    pub ordered: bool,
}

impl EnumValues {
    const fn unordered(names: &'static [&'static str]) -> Self {
        Self {
            names,
            ordered: false,
        }
    }

    /// The position of `name`, the value compiled tests compare.
    #[must_use]
    pub fn index(&self, name: &str) -> Option<u8> {
        self.names
            .iter()
            .position(|candidate| *candidate == name)
            .and_then(|index| u8::try_from(index).ok())
    }
}

/// The kind of an id field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdKind {
    /// A wallet address.
    Wallet,
    /// A market condition id.
    Market,
    /// An outcome token id.
    Token,
    /// A connector source id.
    Source,
}

/// A `where` operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Equal.
    Eq,
    /// Not equal (enums).
    Ne,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Gte,
    /// Less than.
    Lt,
    /// Less than or equal.
    Lte,
    /// Within `[lo, hi]`, inclusive.
    Between,
    /// Was below the value before this event and is at or above it after.
    CrossesAbove,
    /// Was at or above the value before this event and is below it after.
    CrossesBelow,
    /// One of the values.
    In,
    /// None of the values.
    NotIn,
    /// The set holds at least one of the values.
    ContainsAny,
    /// The set holds every value.
    ContainsAll,
    /// The set holds none of the values.
    ContainsNone,
    /// Holds the text, case-insensitively.
    ContainsText,
    /// Starts with the text, case-insensitively.
    StartsWith,
    /// Matches a pattern whose only wildcard is a trailing `*`, case-insensitively.
    Glob,
    /// Before a time.
    Before,
    /// After a time.
    After,
    /// Within a duration from the event's time.
    Within,
    /// The flag is set; takes no value.
    IsTrue,
    /// The flag is clear; takes no value.
    IsFalse,
}

impl Op {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Between => "between",
            Self::CrossesAbove => "crosses_above",
            Self::CrossesBelow => "crosses_below",
            Self::In => "in",
            Self::NotIn => "not_in",
            Self::ContainsAny => "contains_any",
            Self::ContainsAll => "contains_all",
            Self::ContainsNone => "contains_none",
            Self::ContainsText => "contains_text",
            Self::StartsWith => "starts_with",
            Self::Glob => "glob",
            Self::Before => "before",
            Self::After => "after",
            Self::Within => "within",
            Self::IsTrue => "is_true",
            Self::IsFalse => "is_false",
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The JSON type of a facts value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FactType {
    /// A decimal string with every place: `12.500000`.
    Decimal,
    /// A prefixed id, `0x` hex or a token's decimal digits.
    Id,
    /// A lowercase name such as `taker` or `warn`.
    Name,
    /// Free text.
    Text,
    /// An array of tag strings.
    Tags,
    /// An RFC 3339 time in UTC with milliseconds.
    Time,
    /// A JSON integer.
    Integer,
    /// An object of decimal strings by amount name.
    Amounts,
    /// An object of details by snake_case name.
    Details,
    /// A percentage string with 2 decimal places: `-12.50`.
    Pct,
    /// A JSON boolean.
    Bool,
}

/// One key of a trigger kind's facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FactSpec {
    /// The snake_case key.
    pub key: &'static str,
    /// Its JSON type.
    pub ty: FactType,
    /// Whether it is `null` when `Unknown` or absent.
    pub nullable: bool,
}

const fn fact(key: &'static str, ty: FactType) -> FactSpec {
    FactSpec {
        key,
        ty,
        nullable: false,
    }
}

const fn maybe(key: &'static str, ty: FactType) -> FactSpec {
    FactSpec {
        key,
        ty,
        nullable: true,
    }
}

const TRADE_FACTS: &[FactSpec] = &[
    fact("wallet", FactType::Id),
    fact("role", FactType::Name),
    fact("side", FactType::Name),
    fact("token", FactType::Id),
    fact("price", FactType::Decimal),
    fact("size", FactType::Decimal),
    fact("notional_usd", FactType::Decimal),
    fact("fills", FactType::Integer),
    fact("tx", FactType::Id),
    fact("block", FactType::Integer),
    maybe("wallet_is_new", FactType::Bool),
    maybe("market", FactType::Id),
    maybe("market_question", FactType::Text),
    maybe("market_outcome", FactType::Text),
    maybe("market_tags", FactType::Tags),
    maybe("market_end_date", FactType::Time),
    maybe("market_neg_risk", FactType::Bool),
];

const POSITION_FACTS: &[FactSpec] = &[
    fact("wallet", FactType::Id),
    fact("token", FactType::Id),
    fact("tx", FactType::Id),
    fact("block", FactType::Integer),
    fact("action", FactType::Name),
    fact("size_before", FactType::Decimal),
    fact("size", FactType::Decimal),
    maybe("fill_notional_usd", FactType::Decimal),
    maybe("fill_price", FactType::Decimal),
    maybe("fill_size", FactType::Decimal),
    maybe("fill_side", FactType::Name),
    maybe("cost_usd", FactType::Decimal),
    maybe("change_pct", FactType::Pct),
    maybe("wallet_is_new", FactType::Bool),
    maybe("market", FactType::Id),
    maybe("market_question", FactType::Text),
    maybe("market_outcome", FactType::Text),
    maybe("market_tags", FactType::Tags),
    maybe("market_end_date", FactType::Time),
    maybe("market_neg_risk", FactType::Bool),
];

const PRICE_MOVE_FACTS: &[FactSpec] = &[
    fact("token", FactType::Id),
    fact("edge", FactType::Name),
    fact("incident", FactType::Integer),
    fact("price", FactType::Decimal),
    fact("reference_price", FactType::Decimal),
    fact("move", FactType::Decimal),
    fact("window", FactType::Name),
];

const DEPTH_FACTS: &[FactSpec] = &[
    fact("token", FactType::Id),
    fact("edge", FactType::Name),
    fact("incident", FactType::Integer),
    fact("side", FactType::Name),
    fact("depth_usd", FactType::Decimal),
    fact("reference_depth_usd", FactType::Decimal),
    fact("change_usd", FactType::Decimal),
    fact("window", FactType::Name),
];

const MARKET_CREATED_FACTS: &[FactSpec] = &[
    fact("market", FactType::Id),
    fact("market_question", FactType::Text),
    fact("market_tags", FactType::Tags),
    maybe("market_end_date", FactType::Time),
    maybe("market_neg_risk", FactType::Bool),
];

const RESOLUTION_FACTS: &[FactSpec] = &[
    fact("market", FactType::Id),
    fact("stage", FactType::Name),
    fact("revision", FactType::Integer),
    maybe("market_outcome", FactType::Text),
];

const CONNECTOR_FACTS: &[FactSpec] = &[
    maybe("source", FactType::Id),
    fact("kind", FactType::Name),
    fact("severity", FactType::Name),
    fact("title", FactType::Text),
    maybe("body", FactType::Text),
    fact("tags", FactType::Tags),
    fact("amounts", FactType::Amounts),
    maybe("wallet", FactType::Id),
    maybe("market", FactType::Id),
    maybe("token", FactType::Id),
    maybe("url", FactType::Text),
    fact("occurred_at", FactType::Time),
    maybe("market_question", FactType::Text),
    maybe("market_outcome", FactType::Text),
    maybe("market_tags", FactType::Tags),
    maybe("market_end_date", FactType::Time),
    maybe("market_neg_risk", FactType::Bool),
];

const SYSTEM_FACTS: &[FactSpec] = &[
    fact("kind", FactType::Name),
    fact("severity", FactType::Name),
    fact("title", FactType::Text),
    fact("details", FactType::Details),
];

/// The keys of the facts that alerts of `kind` carry (A §7.5).
#[must_use]
pub const fn facts_schema(kind: TriggerKind) -> &'static [FactSpec] {
    match kind {
        TriggerKind::Trade => TRADE_FACTS,
        TriggerKind::PositionChanged => POSITION_FACTS,
        TriggerKind::BookPriceMove => PRICE_MOVE_FACTS,
        TriggerKind::BookDepthChange => DEPTH_FACTS,
        TriggerKind::MarketCreated => MARKET_CREATED_FACTS,
        TriggerKind::MarketResolution => RESOLUTION_FACTS,
        TriggerKind::Connector => CONNECTOR_FACTS,
        TriggerKind::System => SYSTEM_FACTS,
    }
}

/// Why facts could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum FactsError {
    /// A retraction: its alert keeps the facts of the fact it retracts.
    #[error("a retraction has no facts of its own")]
    Retraction,
    /// A time outside the years 0000 to 9999, which RFC 3339 cannot write.
    #[error("a time is outside the years 0000 to 9999")]
    TimeOutOfRange,
    /// A built-in example value is invalid: a bug.
    #[error("a built-in example is invalid")]
    Example,
}

/// The facts of `envelope`'s event, keyed as in [`facts_schema`] for its trigger kind
/// (A §6.3 step 6, §7.5). A detector edge's own facts are added as the detector wrote them.
///
/// # Errors
///
/// [`FactsError::Retraction`] for a retraction and [`FactsError::TimeOutOfRange`] for a time
/// RFC 3339 cannot write.
pub fn facts(envelope: &Envelope) -> Result<Map<String, Value>, FactsError> {
    let mut facts = Map::new();
    match &envelope.kind {
        EventKind::TradeLeg(leg) => {
            put(&mut facts, "wallet", leg.wallet.to_string());
            put(&mut facts, "role", leg.role.as_str());
            put(&mut facts, "side", side_name(leg.side));
            put(&mut facts, "token", leg.token.to_string());
            put(&mut facts, "price", leg.price.to_string());
            put(&mut facts, "size", leg.shares.to_string());
            put(&mut facts, "notional_usd", leg.notional.to_string());
            put(&mut facts, "fills", leg.fills);
            put(&mut facts, "tx", leg.tx.to_string());
            put(&mut facts, "block", leg.block.get());
            // No source tracks first-seen wallets yet: Unknown.
            put(&mut facts, "wallet_is_new", Value::Null);
            market_facts(&mut facts, &leg.market, None, true)?;
        }
        EventKind::PositionChanged(change) => {
            put(&mut facts, "wallet", change.wallet.to_string());
            put(&mut facts, "token", change.token.to_string());
            put(&mut facts, "tx", change.tx.to_string());
            put(&mut facts, "block", change.block.get());
            put(&mut facts, "action", change.change.as_str());
            put(&mut facts, "size_before", change.size_before.to_string());
            put(&mut facts, "size", change.size_after.to_string());
            let fill = change.fill.as_ref();
            put(
                &mut facts,
                "fill_notional_usd",
                fill.map(|fill| fill.amounts.notional.to_string()),
            );
            put(
                &mut facts,
                "fill_price",
                fill.map(|fill| fill.amounts.price.to_string()),
            );
            put(
                &mut facts,
                "fill_size",
                fill.map(|fill| fill.amounts.shares.to_string()),
            );
            put(
                &mut facts,
                "fill_side",
                fill.map(|fill| side_name(fill.side)),
            );
            put(
                &mut facts,
                "cost_usd",
                change.cost_after.map(|cost| cost.to_string()),
            );
            let pct = change_pct(
                change.size_before.as_micros(),
                change.size_after.as_micros(),
            );
            put(&mut facts, "change_pct", pct.map(|pct| pct.to_string()));
            // No source tracks first-seen wallets yet: Unknown.
            put(&mut facts, "wallet_is_new", Value::Null);
            market_facts(&mut facts, &change.market, None, true)?;
        }
        EventKind::SignalEdge(edge) => {
            put(&mut facts, "token", edge.token.to_string());
            put(&mut facts, "edge", edge.edge.as_str());
            put(&mut facts, "incident", edge.incident);
            facts.extend(
                edge.facts
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
        }
        EventKind::MarketListed(market) => {
            put(&mut facts, "market", market.condition_id.to_string());
            put(&mut facts, "market_question", market.question.as_str());
            put(&mut facts, "market_tags", tags(&market.tags));
            put(
                &mut facts,
                "market_end_date",
                optional_time(market.end_date)?,
            );
            put(&mut facts, "market_neg_risk", Value::Null);
        }
        EventKind::MarketLifecycle(stage) => {
            put(&mut facts, "market", stage.condition_id.to_string());
            put(&mut facts, "stage", stage_name(stage.stage));
            put(&mut facts, "revision", stage.revision);
            put(&mut facts, "market_outcome", text(stage.outcome.as_deref()));
        }
        EventKind::Connector(event) => {
            let source = match &envelope.source {
                SourceRef::Connector(id) => Value::from(id.to_string()),
                _ => Value::Null,
            };
            let subject = event.subject();
            let amounts = event
                .amounts()
                .iter()
                .map(|(name, amount)| (name.as_str().to_owned(), amount.to_string().into()))
                .collect::<Map<_, _>>();
            put(&mut facts, "source", source);
            put(&mut facts, "kind", event.kind().as_str());
            put(&mut facts, "severity", event.severity().as_str());
            put(&mut facts, "title", event.title());
            put(&mut facts, "body", text(event.body()));
            put(&mut facts, "tags", tags(event.tags()));
            put(&mut facts, "amounts", amounts);
            put(&mut facts, "wallet", text(subject.wallet));
            put(
                &mut facts,
                "token",
                text(subject.market.and_then(|m| m.token_id())),
            );
            put(&mut facts, "url", text(subject.url.as_ref()));
            put(&mut facts, "occurred_at", time(event.occurred_at())?);
            let named = subject.market.and_then(|market| market.condition_id());
            market_facts(&mut facts, event.market(), named, false)?;
            put(&mut facts, "market_outcome", outcome(event.market()));
        }
        EventKind::System(event) => {
            put(&mut facts, "kind", event.kind.as_str());
            put(&mut facts, "severity", event.severity.as_str());
            put(&mut facts, "title", event.title.as_str());
            put(&mut facts, "details", event.details.clone());
        }
        EventKind::Retraction { .. } => return Err(FactsError::Retraction),
    }
    Ok(facts)
}

fn put(facts: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    facts.insert(key.to_owned(), value.into());
}

/// The market keys of a fact: `market` (the link's condition, else `named`), its question,
/// tags and end date, and with `with_outcome` the traded outcome.
fn market_facts(
    facts: &mut Map<String, Value>,
    link: &MarketLink,
    named: Option<ConditionId>,
    with_outcome: bool,
) -> Result<(), FactsError> {
    let (condition, known) = match link {
        MarketLink::Known(market) => (Some(market.condition_id), Some(market)),
        MarketLink::Combo { condition_id } => (Some(*condition_id), None),
        MarketLink::Unknown => (named, None),
    };
    put(facts, "market", text(condition));
    put(
        facts,
        "market_question",
        text(known.map(|market| market.question.as_str())),
    );
    if with_outcome {
        put(facts, "market_outcome", outcome(link));
    }
    put(
        facts,
        "market_tags",
        known.map_or(Value::Null, |market| tags(&market.tags)),
    );
    let end_date = known.and_then(|market| market.end_date);
    put(facts, "market_end_date", optional_time(end_date)?);
    // Market metadata carries no neg-risk flag yet: Unknown.
    put(facts, "market_neg_risk", Value::Null);
    Ok(())
}

fn outcome(link: &MarketLink) -> Value {
    match link {
        MarketLink::Known(market) => text(market.outcome.as_deref()),
        MarketLink::Combo { .. } | MarketLink::Unknown => Value::Null,
    }
}

fn tags<T: fmt::Display>(tags: &[T]) -> Value {
    Value::Array(tags.iter().map(|tag| tag.to_string().into()).collect())
}

fn text<T: ToString>(value: Option<T>) -> Value {
    value.map_or(Value::Null, |value| value.to_string().into())
}

fn time(at: UtcMillis) -> Result<Value, FactsError> {
    format_rfc3339(at)
        .map(Value::from)
        .map_err(|_| FactsError::TimeOutOfRange)
}

fn optional_time(at: Option<UtcMillis>) -> Result<Value, FactsError> {
    at.map_or(Ok(Value::Null), time)
}

/// The rule-language name of a market stage, as `market.stage` and trigger `stages` use it.
#[must_use]
pub const fn stage_name(stage: MarketStageKind) -> &'static str {
    match stage {
        MarketStageKind::Closed => "closed",
        MarketStageKind::ResolutionProposed => "proposed",
        MarketStageKind::ResolutionDisputed => "disputed",
        MarketStageKind::Resolved => "resolved",
    }
}

/// An example event of `kind`, the synthetic event behind `POST /v1/rules/{id}/test` and the
/// facts goldens in `docs/openapi/examples/facts_*.json`.
///
/// # Errors
///
/// [`FactsError::Example`] if a built-in example value is invalid, a bug.
pub fn example_envelope(kind: TriggerKind) -> Result<Envelope, FactsError> {
    let event = match kind {
        TriggerKind::Trade => EventKind::TradeLeg(example_leg()?),
        TriggerKind::PositionChanged => EventKind::PositionChanged(example_position()?),
        TriggerKind::BookPriceMove => EventKind::SignalEdge(example_edge(json!({
            "price": "0.420000",
            "reference_price": "0.480000",
            "move": "0.060000",
            "window": "1m",
        }))?),
        TriggerKind::BookDepthChange => EventKind::SignalEdge(example_edge(json!({
            "side": "bid",
            "depth_usd": "52000.000000",
            "reference_depth_usd": "30000.000000",
            "change_usd": "22000.000000",
            "window": "10s",
        }))?),
        TriggerKind::MarketCreated => EventKind::MarketListed(example_market(None)),
        TriggerKind::MarketResolution => EventKind::MarketLifecycle(MarketStage {
            condition_id: example_condition(),
            stage: MarketStageKind::ResolutionProposed,
            revision: 0,
            outcome: Some("Yes".to_owned()),
            tags: Vec::new(),
        }),
        TriggerKind::Connector => return example_connector(),
        TriggerKind::System => EventKind::System(SystemEvent {
            kind: SystemKind::DestinationDisabled,
            severity: Severity::Warn,
            title: "Destination disabled after repeated failures".to_owned(),
            details: object(
                json!({ "destination_id": DestinationId::from_uuid(EXAMPLE_UUID).to_string() }),
            ),
        }),
    };
    let (fact_key, source, finality, scope) = match &event {
        EventKind::TradeLeg(leg) => (
            leg.fact_key(ChainId::POLYGON),
            chain_source(),
            Finality::Pending,
            Scope::Public,
        ),
        EventKind::PositionChanged(change) => (
            change.fact_key(),
            chain_source(),
            Finality::Pending,
            Scope::Public,
        ),
        EventKind::SignalEdge(edge) => (
            edge.fact_key(),
            SourceRef::Clob,
            Finality::NotApplicable,
            Scope::Public,
        ),
        EventKind::MarketListed(market) => (
            FactKey::market_listed(market.condition_id),
            SourceRef::Gamma,
            Finality::NotApplicable,
            Scope::Public,
        ),
        EventKind::MarketLifecycle(stage) => (
            stage.fact_key(),
            SourceRef::DataApi,
            Finality::NotApplicable,
            Scope::Public,
        ),
        _ => (
            FactKey::event(example_event_id()),
            SourceRef::System,
            Finality::NotApplicable,
            Scope::Tenant(TenantId::from_uuid(EXAMPLE_UUID)),
        ),
    };
    Ok(Envelope {
        schema: SchemaVersion::V1,
        id: example_event_id(),
        fact_key,
        revision: 0,
        scope,
        source,
        occurred_at: EXAMPLE_TIME,
        observed_at: EXAMPLE_TIME,
        finality,
        delayed: false,
        kind: event,
    })
}

/// The facts of [`example_envelope`]: example values for a TEST alert of `kind`.
///
/// # Errors
///
/// As [`example_envelope`].
pub fn example_facts(kind: TriggerKind) -> Result<Map<String, Value>, FactsError> {
    facts(&example_envelope(kind)?)
}

/// 2025-11-30T12:00:00.000Z.
const EXAMPLE_TIME: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
const EXAMPLE_UUID: Uuid = Uuid::from_u128(0x0190_f0e4_b9a8_7c3d_8e2f_1a2b_3c4d_5e6f);
const EXAMPLE_TOKEN: [u8; 32] = [0x9d; 32];

fn example_event_id() -> EventId {
    EventId::from_uuid(EXAMPLE_UUID)
}

fn example_condition() -> ConditionId {
    ConditionId::from_bytes([0xcc; 32])
}

fn example_wallet() -> Wallet {
    Wallet::from_bytes([0x11; 20])
}

fn example_token() -> TokenId {
    TokenId::from_be_bytes(EXAMPLE_TOKEN)
}

fn chain_source() -> SourceRef {
    SourceRef::Chain {
        provider: "publicnode".to_owned(),
    }
}

fn example_market(outcome: Option<&str>) -> MarketRef {
    MarketRef {
        condition_id: example_condition(),
        question: "Will it rain in Lisbon on 1 December?".to_owned(),
        outcome: outcome.map(str::to_owned),
        tags: ["weather", "europe"]
            .into_iter()
            .filter_map(|tag| tag.parse().ok())
            .collect(),
        end_date: Some(UtcMillis::from_millis(1_764_633_600_000)),
        protocol: ProtocolVersion::PmV2,
    }
}

fn example_leg() -> Result<TradeLeg, FactsError> {
    Ok(TradeLeg {
        protocol: ProtocolVersion::PmV2,
        exchange: Wallet::from_bytes([0xe0; 20]),
        tx: TxHash::from_bytes([0xaa; 32]),
        block: BlockNumber::new(79_000_123),
        block_hash: Some(BlockHash::from_bytes([0xbb; 32])),
        wallet: example_wallet(),
        role: Role::Taker,
        side: Side::Buy,
        token: example_token(),
        shares: Shares::from_micros(125_000_000_000).ok_or(FactsError::Example)?,
        notional: Usdc::from_micros(62_500_000_000).ok_or(FactsError::Example)?,
        price: Price::from_micros(500_000).ok_or(FactsError::Example)?,
        fills: 2,
        market: MarketLink::Known(example_market(Some("Yes"))),
    })
}

fn example_position() -> Result<PositionChange, FactsError> {
    Ok(PositionChange {
        wallet: example_wallet(),
        token: example_token(),
        tx: TxHash::from_bytes([0xaa; 32]),
        block: BlockNumber::new(79_000_123),
        change: PositionChangeKind::Open,
        size_before: Shares::ZERO,
        size_after: Shares::from_micros(12_500_000_000).ok_or(FactsError::Example)?,
        fill: None,
        cost_before: None,
        cost_after: None,
        market: MarketLink::Known(example_market(Some("Yes"))),
    })
}

fn example_edge(facts: Value) -> Result<SignalEdge, FactsError> {
    Ok(SignalEdge {
        rule_id: RuleId::from_uuid(EXAMPLE_UUID),
        rule_version: RuleVersion::FIRST,
        group: example_token()
            .to_string()
            .parse()
            .map_err(|_| FactsError::Example)?,
        token: example_token(),
        edge: Edge::Crossed,
        at: EXAMPLE_TIME,
        incident: 1,
        facts: object(facts),
    })
}

fn example_connector() -> Result<Envelope, FactsError> {
    let body = json!({
        "kind": "app.fill",
        "title": "Filled 12,000 YES",
        "severity": "warn",
        "occurred_at": "2025-11-30T11:59:58.250Z",
        "subject": {
            "market": { "condition_id": example_condition().to_string() },
            "wallet": example_wallet().to_string(),
            "url": "https://app.example.com/fills/42",
        },
        "tags": ["prod"],
        "amounts": { "notional": "12000" },
    });
    let event = ConnectorEventIn::deserialize(body)
        .map_err(|_| FactsError::Example)?
        .parse(example_event_id(), EXAMPLE_TIME)
        .map_err(|_| FactsError::Example)?;
    let tenant = TenantId::from_uuid(EXAMPLE_UUID);
    let source = SourceId::from_uuid(EXAMPLE_UUID);
    Ok(Envelope::connector(
        example_event_id(),
        tenant,
        source,
        EXAMPLE_TIME,
        event,
    ))
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        _ => Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn every_system_kind_is_listed_once_with_feed_recovered() {
        let names: BTreeSet<&str> = SYSTEM_KINDS.iter().map(|kind| kind.as_str()).collect();
        assert_eq!(names.len(), SYSTEM_KINDS.len());
        assert!(names.contains("system.feed_recovered"), "{names:?}");
    }
}
