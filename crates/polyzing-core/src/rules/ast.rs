//! The rule language's types (A §6.1): rules, lists and mutes as the API and the store carry
//! them.
//!
//! Frozen by U00b2: the names below, `RuleStatus`'s variants (BUILD-PLAN 0.1), and the mute
//! subject, target and `spare_at` (`MuteSubject`, `MuteTarget`, `MuteBody`).
//!
//! Every serde form refuses unknown fields, reads a named object only from a JSON object
//! (never a positional array), and refuses an explicit `null`: an optional field is omitted,
//! never `null`. These types check each value's own form (ids,
//! severities, decimals, durations, kind patterns); [`compile`] checks the rest: which
//! parameters a trigger kind takes, field types and operators, references, limits and
//! destination classes. The normative grammar is `docs/openapi/rule.schema.json`. API input
//! goes through [`parse_json`], which names the JSON pointer of the first error.
//!
//! [`compile`]: crate::rules::compile::compile
//! [`parse_json`]: crate::rules::compile::parse_json

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;
use std::time::Duration;

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clock::UtcMillis;
use crate::event::connector::ConnectorKind;
use crate::event::envelope::SourceKind;
use crate::event::kinds::{PositionChangeKind, Tag, TextError};
use crate::ids::{ConditionId, DestinationId, ListId, RuleId, SourceId, TokenId, Wallet};
use crate::money::{FixedPoint, Price, Usdc, parse_strict};
use crate::rules::catalog::{FieldId, Op, POSITION_ACTIONS, TriggerKind};
use crate::severity::Severity;
use crate::time::{format_rfc3339, parse_rfc3339};

/// A rule document, `polyzing.rule/v1`: name, enabled, labels, trigger, where, frequency,
/// severity, on_unknown, expires_at and routes (A §6.1). Each saved version stores one,
/// immutably.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct RuleBody {
    /// Always `polyzing.rule/v1`.
    pub schema: RuleSchema,
    /// What the rule is called: 1 to 100 characters.
    pub name: RuleName,
    /// Whether the rule is saved active; `false` saves it paused. Default `true`.
    #[serde(default = "yes", deserialize_with = "not_null")]
    pub enabled: bool,
    /// At most 10 labels; mutes and filters select rules by them.
    #[serde(
        default,
        deserialize_with = "not_null",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub labels: Vec<Label>,
    /// What the rule watches.
    pub trigger: Trigger,
    /// The condition a matching event must meet; absent, every event of the trigger matches.
    #[serde(
        default,
        rename = "where",
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub condition: Option<Condition>,
    /// When a match fires; absent is `every_time`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub frequency: Option<Frequency>,
    /// The alert's severity; absent is `from_event` for connector and system triggers and
    /// `info` for the others.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub severity: Option<SeveritySpec>,
    /// What a match evaluating to `Unknown` does; absent is `skip`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub on_unknown: Option<OnUnknown>,
    /// When the rule stops firing.
    #[serde(default, with = "rfc3339_opt", skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<UtcMillis>,
    /// Where alerts go: 0 to 10 routes. Absent means the tenant's `auto_route` destinations
    /// (A §7.1); `[]` means the inbox, SSE and pull only.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub routes: Option<Vec<Route>>,
}

const fn yes() -> bool {
    true
}

/// The `schema` of a rule document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleSchema {
    /// `polyzing.rule/v1`, the only version so far (A §6.6).
    #[serde(rename = "polyzing.rule/v1")]
    V1,
}

/// Text of 1 to `MAX` characters with no control character.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedText<const MAX: usize>(String);

impl<const MAX: usize> BoundedText<MAX> {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const MAX: usize> FromStr for BoundedText<MAX> {
    type Err = TextError;

    fn from_str(text: &str) -> Result<Self, TextError> {
        if text.is_empty() {
            return Err(TextError::Empty);
        }
        if text.chars().count() > MAX {
            return Err(TextError::TooLong { max: MAX });
        }
        if text.chars().any(char::is_control) {
            return Err(TextError::ControlCharacter);
        }
        Ok(Self(text.to_owned()))
    }
}

impl<const MAX: usize> fmt::Display for BoundedText<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A rule's name: 1 to 100 characters.
pub type RuleName = BoundedText<100>;
/// A list's name: 1 to 100 characters.
pub type ListName = BoundedText<100>;
/// A list member's label, such as a wallet's nickname: 1 to 64 characters.
pub type MemberLabel = BoundedText<64>;

/// Serializes and deserializes a type through its `Display` and `FromStr` forms.
macro_rules! serde_as_text {
    ($name:ty $(, $generic:ident)?) => {
        impl$(<const $generic: usize>)? Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de $(, const $generic: usize)?> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                text.parse()
                    .map_err(|error| de::Error::custom(format_args!("{text:?}: {error}")))
            }
        }
    };
}

serde_as_text!(BoundedText<MAX>, MAX);

/// The indexable part of a rule: the trigger kind, its subjects and the kind's parameters
/// (A §6.1).
///
/// One shape for every kind, so a parameter a kind does not take is an error with its own
/// pointer at compile. Subjects are ANDed: a trade rule with `wallets` and `markets` matches
/// those wallets' trades in those markets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct Trigger {
    /// Which events the rule watches.
    pub kind: TriggerKind,
    /// Wallets: trade, position.changed and connector triggers.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub wallets: Option<Subjects>,
    /// Markets by condition id: trade, market.resolution and connector triggers.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub markets: Option<Subjects>,
    /// Outcome tokens: trade and the book triggers, which need ids or a list.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tokens: Option<Subjects>,
    /// Market tags: trade, market.created and market.resolution triggers.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tags: Option<Subjects>,
    /// Connector sources, required by connector triggers: ids or `"any"`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sources: Option<Subjects>,
    /// Event kinds: exact kinds or trailing `.*` globs for connector triggers, exact
    /// `system.*` kinds for system triggers. Absent matches every kind.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub event_kinds: Option<Vec<KindPattern>>,
    /// Trade: `buy`, `sell` or `either` (default). Depth change: `bid` or `ask`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub side: Option<TriggerSide>,
    /// Trade: `taker`, `maker` or `either` (default).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub role: Option<RoleParam>,
    /// Position changed: the changes that match; absent matches every change.
    #[serde(default, with = "actions_opt", skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<PositionChangeKind>>,
    /// Price move: `best_bid` or `best_ask`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub price: Option<BookPrice>,
    /// Price move: `up`, `down` or `either`. Depth change: `grow` or `shrink`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub direction: Option<Direction>,
    /// Price move: the move in price units, such as `0.05`.
    #[serde(default, with = "decimal_opt", skip_serializing_if = "Option::is_none")]
    pub delta: Option<Price>,
    /// Depth change: the price band summed, from the best price.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub band: Option<Band>,
    /// Depth change: the change in dollars.
    #[serde(default, with = "decimal_opt", skip_serializing_if = "Option::is_none")]
    pub delta_usd: Option<Usdc>,
    /// The book triggers: the detector window, one of a fixed set per kind (A §6.5).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub window: Option<RuleDuration>,
    /// Market resolution: the stages that match; absent matches every stage.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub stages: Option<Vec<ResolutionStage>>,
}

impl Trigger {
    /// Each optional parameter's name and whether it is set.
    #[must_use]
    pub(crate) const fn params(&self) -> [(&'static str, bool); 16] {
        [
            ("wallets", self.wallets.is_some()),
            ("markets", self.markets.is_some()),
            ("tokens", self.tokens.is_some()),
            ("tags", self.tags.is_some()),
            ("sources", self.sources.is_some()),
            ("event_kinds", self.event_kinds.is_some()),
            ("side", self.side.is_some()),
            ("role", self.role.is_some()),
            ("actions", self.actions.is_some()),
            ("price", self.price.is_some()),
            ("direction", self.direction.is_some()),
            ("delta", self.delta.is_some()),
            ("band", self.band.is_some()),
            ("delta_usd", self.delta_usd.is_some()),
            ("window", self.window.is_some()),
            ("stages", self.stages.is_some()),
        ]
    }
}

/// A subject selector: explicit ids, a list, or `"any"`. Ids are kept as written; compile
/// parses them for the selector they sit in (wallets, markets, tokens, tags or sources).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subjects {
    /// Every subject: `"any"`.
    Any,
    /// These ids: `{"ids": [...]}`.
    Ids(Vec<String>),
    /// The members of this list: `{"list": "lst_..."}`.
    List(ListId),
}

impl Serialize for Subjects {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Any => serializer.serialize_str("any"),
            Self::Ids(ids) => single_entry(serializer, "ids", ids),
            Self::List(list) => single_entry(serializer, "list", list),
        }
    }
}

impl<'de> Deserialize<'de> for Subjects {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SubjectsVisitor)
    }
}

struct SubjectsVisitor;

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum SubjectsKey {
    Ids,
    List,
}

impl<'de> Visitor<'de> for SubjectsVisitor {
    type Value = Subjects;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(r#""any", {"ids": [...]} or {"list": "lst_..."}"#)
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Subjects, E> {
        if text == "any" {
            Ok(Subjects::Any)
        } else {
            Err(E::invalid_value(de::Unexpected::Str(text), &self))
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Subjects, A::Error> {
        let subjects = match map.next_key()? {
            Some(SubjectsKey::Ids) => Subjects::Ids(map.next_value()?),
            Some(SubjectsKey::List) => Subjects::List(map.next_value()?),
            None => return Err(de::Error::invalid_length(0, &self)),
        };
        no_more_keys(&mut map, "a selector has exactly one of ids and list")?;
        Ok(subjects)
    }
}

/// An event kind a trigger matches: exact, or every kind under a prefix (`app.*`). Only
/// trailing globs exist, so matching never needs an automaton (A §6.3).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KindPattern {
    /// This kind.
    Exact(ConnectorKind),
    /// Every kind that starts with this kind and a dot: `app` for `app.*`.
    Prefix(ConnectorKind),
}

impl KindPattern {
    /// Whether `kind` matches.
    #[must_use]
    pub fn matches(&self, kind: &str) -> bool {
        match self {
            Self::Exact(exact) => exact.as_str() == kind,
            Self::Prefix(prefix) => kind
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with('.')),
        }
    }
}

impl FromStr for KindPattern {
    type Err = BadKindPattern;

    fn from_str(text: &str) -> Result<Self, BadKindPattern> {
        match text.strip_suffix(".*") {
            Some(prefix) => prefix.parse().map(Self::Prefix),
            None => text.parse().map(Self::Exact),
        }
        .map_err(|_| BadKindPattern)
    }
}

impl fmt::Display for KindPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(kind) => write!(f, "{kind}"),
            Self::Prefix(prefix) => write!(f, "{prefix}.*"),
        }
    }
}

serde_as_text!(KindPattern);

/// A kind pattern that is neither an event kind nor one followed by `.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("expected an event kind such as app.deploy, or one followed by .* such as app.*")]
pub struct BadKindPattern;

/// The trigger's `side`: `buy`, `sell` or `either` for trades, `bid` or `ask` for
/// depth changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerSide {
    /// Trades buying shares.
    Buy,
    /// Trades selling shares.
    Sell,
    /// Both trade sides.
    Either,
    /// The bid side of a book.
    Bid,
    /// The ask side of a book.
    Ask,
}

/// The trade trigger's `role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleParam {
    /// Taker legs: one per matched trade, so a trade alerts once.
    Taker,
    /// Maker legs.
    Maker,
    /// Both.
    Either,
}

/// The price a price-move detector watches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BookPrice {
    /// The best bid.
    BestBid,
    /// The best ask.
    BestAsk,
}

/// The trigger's `direction`: `up`, `down` or `either` for price moves, `grow` or
/// `shrink` for depth changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// The price rose by `delta`.
    Up,
    /// The price fell by `delta`.
    Down,
    /// Either way.
    Either,
    /// The depth grew by `delta_usd`.
    Grow,
    /// The depth shrank by `delta_usd`.
    Shrink,
}

/// The price band a depth detector sums: `width` from the best price.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct Band {
    /// Where the band starts: the best price.
    pub from: BandFrom,
    /// How far the band reaches from it, in price units, such as `0.02`.
    #[serde(with = "decimal")]
    pub width: Price,
}

/// Where a depth band starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BandFrom {
    /// The best price of the side, per observation (A §6.4).
    Best,
}

/// A stage of a market's resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionStage {
    /// An outcome was proposed: the challenge window is open.
    Proposed,
    /// The proposal was disputed.
    Disputed,
    /// The market resolved.
    Resolved,
}

impl ResolutionStage {
    /// Every stage, in order.
    pub const ALL: [Self; 3] = [Self::Proposed, Self::Disputed, Self::Resolved];

    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Disputed => "disputed",
            Self::Resolved => "resolved",
        }
    }
}

/// A `where` tree of `all`, `any`, `not` and `{field, op, value}` leaves over the trigger's
/// field catalog, evaluated in three-valued logic. Compile checks fields, operators, values
/// and the limits of A §6.5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// True when every child is; `{"all": [...]}`.
    All(Vec<Condition>),
    /// True when a child is; `{"any": [...]}`.
    Any(Vec<Condition>),
    /// The negation; `{"not": {...}}`.
    Not(Box<Condition>),
    /// A comparison of one field.
    Leaf(Leaf),
}

/// A `{field, op, value}` comparison. The value stays raw JSON until compile parses it for the
/// field's type; `is_true` and `is_false` take none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Leaf {
    /// The catalog field.
    pub field: FieldId,
    /// The operator.
    pub op: Op,
    /// The operand as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

impl Serialize for Condition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All(children) => single_entry(serializer, "all", children),
            Self::Any(children) => single_entry(serializer, "any", children),
            Self::Not(child) => single_entry(serializer, "not", child),
            Self::Leaf(leaf) => leaf.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Condition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ConditionVisitor)
    }
}

struct ConditionVisitor;

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ConditionKey {
    All,
    Any,
    Not,
    Field,
    Op,
    Value,
}

impl<'de> Visitor<'de> for ConditionVisitor {
    type Value = Condition;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an all, any or not group, or a {field, op, value} leaf")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Condition, A::Error> {
        let Some(first) = map.next_key()? else {
            return Err(de::Error::invalid_length(0, &self));
        };
        let group = match first {
            ConditionKey::All => Some(Condition::All(map.next_value()?)),
            ConditionKey::Any => Some(Condition::Any(map.next_value()?)),
            ConditionKey::Not => Some(Condition::Not(map.next_value()?)),
            ConditionKey::Field | ConditionKey::Op | ConditionKey::Value => None,
        };
        if let Some(group) = group {
            no_more_keys(&mut map, "a group has exactly one key")?;
            return Ok(group);
        }
        let (mut field, mut op, mut value) = (None, None, None);
        let mut key = Some(first);
        while let Some(current) = key {
            match current {
                ConditionKey::Field if field.is_none() => field = Some(map.next_value()?),
                ConditionKey::Op if op.is_none() => op = Some(map.next_value()?),
                ConditionKey::Value if value.is_none() => value = Some(map.next_value()?),
                ConditionKey::Field | ConditionKey::Op | ConditionKey::Value => {
                    return Err(de::Error::custom(
                        "a leaf names each of field, op and value once",
                    ));
                }
                ConditionKey::All | ConditionKey::Any | ConditionKey::Not => {
                    return Err(de::Error::custom("a leaf cannot hold all, any or not"));
                }
            }
            key = map.next_key()?;
        }
        Ok(Condition::Leaf(Leaf {
            field: field.ok_or_else(|| de::Error::missing_field("field"))?,
            op: op.ok_or_else(|| de::Error::missing_field("op"))?,
            value,
        }))
    }
}

/// When a matching rule fires: `every_time`, `once` or `cooldown` with `group_by`, plus
/// `max_fires` and `max_age`; detector triggers add `clear_after` and `clear_ratio`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct Frequency {
    /// The firing mode.
    pub mode: FrequencyMode,
    /// Cooldown only: at most one fire per group per window, 1 s to 7 d.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub window: Option<RuleDuration>,
    /// Cooldown only: the keys a group is made of; absent, the rule is one group.
    #[serde(
        default,
        deserialize_with = "not_null",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub group_by: Vec<GroupBy>,
    /// Fires in total, at least 1; the rule pauses at the cap.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_fires: Option<u32>,
    /// Events older than this, by event time, are recorded and not delivered: 10 s to 1 h.
    /// Absent is 2 min for trade and position triggers and none for the others; connector
    /// events count from their `occurred_at` (A §6.5).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_age: Option<RuleDuration>,
    /// Detector triggers: how long the signal must stay cleared before the rule re-arms;
    /// absent is the detector window.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub clear_after: Option<RuleDuration>,
    /// Detector triggers: the fraction of the threshold the signal must fall below to clear;
    /// absent is 0.8.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub clear_ratio: Option<Ratio>,
}

impl Frequency {
    /// `every_time` with nothing else: what an absent `frequency` means.
    pub const EVERY_TIME: Self = Self {
        mode: FrequencyMode::EveryTime,
        window: None,
        group_by: Vec::new(),
        max_fires: None,
        max_age: None,
        clear_after: None,
        clear_ratio: None,
    };
}

/// A frequency mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrequencyMode {
    /// Every match fires; for detector triggers, every edge.
    EveryTime,
    /// The first fire pauses the rule.
    Once,
    /// At most one fire per group per window.
    Cooldown,
}

/// A key of a cooldown group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GroupBy {
    /// The wallet.
    #[serde(rename = "wallet")]
    Wallet,
    /// The market.
    #[serde(rename = "market")]
    Market,
    /// The outcome token.
    #[serde(rename = "token")]
    Token,
    /// The trade side.
    #[serde(rename = "side")]
    Side,
    /// The connector or system event kind.
    #[serde(rename = "event.kind")]
    EventKind,
    /// The connector source.
    #[serde(rename = "source")]
    Source,
}

impl GroupBy {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wallet => "wallet",
            Self::Market => "market",
            Self::Token => "token",
            Self::Side => "side",
            Self::EventKind => "event.kind",
            Self::Source => "source",
        }
    }
}

/// How a rule's alerts get their severity: a fixed level, `from_event`, or a default with up
/// to 5 tiers where the first matching tier wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeveritySpec {
    /// This level.
    Fixed(Severity),
    /// The event's own severity: connector and system triggers.
    FromEvent,
    /// The level of the first tier whose `when` holds, else the default.
    Tiered(SeverityTiers),
}

/// `{default, tiers}`: a default level and up to 5 tiers, first match wins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct SeverityTiers {
    /// The level when no tier matches.
    pub default: Severity,
    /// The tiers, in order.
    pub tiers: Vec<SeverityTier>,
}

/// One severity tier: a condition compiled like `where` and its level.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct SeverityTier {
    /// When the tier applies.
    pub when: Condition,
    /// The level it gives.
    pub level: Severity,
}

const FROM_EVENT: &str = "from_event";

impl Serialize for SeveritySpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Fixed(level) => level.serialize(serializer),
            Self::FromEvent => serializer.serialize_str(FROM_EVENT),
            Self::Tiered(tiers) => tiers.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SeveritySpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SeverityVisitor)
    }
}

struct SeverityVisitor;

impl<'de> Visitor<'de> for SeverityVisitor {
    type Value = SeveritySpec;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("info, warn, error, critical, from_event or {default, tiers}")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<SeveritySpec, E> {
        if text == FROM_EVENT {
            return Ok(SeveritySpec::FromEvent);
        }
        text.parse()
            .map(SeveritySpec::Fixed)
            .map_err(|_| E::invalid_value(de::Unexpected::Str(text), &self))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<SeveritySpec, A::Error> {
        SeverityTiers::deserialize(MapAccessDeserializer::new(map)).map(SeveritySpec::Tiered)
    }
}

/// What a match evaluating to `Unknown` does (A §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnUnknown {
    /// Record it as an `Unknown` suppression.
    Skip,
    /// Fire, marked as incomplete data.
    Fire,
}

/// One route of a rule: destination, `min_severity`, delivery (immediate or digest), quiet,
/// `silent_below`, `notify_clear`, mention and format (A §6.1). No throttle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct Route {
    /// The destination, one of the tenant's.
    pub destination: DestinationId,
    /// Alerts below this are `filtered`; absent is `info`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub min_severity: Option<Severity>,
    /// Immediate (default) or into the destination's digest; Machine destinations refuse
    /// digest.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub delivery: Option<Delivery>,
    /// Quiet hours for this route; absent is `inherit` for Human destinations and `ignore`
    /// for Machine ones, which refuse any setting that resolves to `digest`, `inherit`
    /// included.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub quiet: Option<RouteQuiet>,
    /// Alerts below this level are sent without a push notification, unless they carry a
    /// mention (A §7.4). Human destinations only.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub silent_below: Option<Severity>,
    /// Whether a detector alert's `cleared` transition is sent too; absent is `true`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub notify_clear: Option<bool>,
    /// Roles and users to ping, from the destination's allowed list.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mention: Option<Mention>,
    /// How Human renderers lay the alert out; Machine payloads take only `include_event`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub format: Option<RouteFormat>,
}

impl Route {
    /// A route to `destination` with every setting at its default.
    #[must_use]
    pub const fn to(destination: DestinationId) -> Self {
        Self {
            destination,
            min_severity: None,
            delivery: None,
            quiet: None,
            silent_below: None,
            notify_clear: None,
            mention: None,
            format: None,
        }
    }
}

/// A route's delivery: `{"mode": "immediate"}` or `{"mode": "digest"}`. The digest cadence
/// belongs to the destination (A §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct Delivery {
    /// The mode.
    pub mode: DeliveryMode,
}

/// A delivery mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    /// Sent as the alert commits.
    Immediate,
    /// Joins the destination's next digest.
    Digest,
}

/// A route's quiet-hours setting (A §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteQuiet {
    /// The destination's schedule, else the tenant default.
    Inherit,
    /// No quiet hours.
    Ignore,
    /// Quiet hours with behaviour `skip`.
    Skip,
    /// Quiet hours with behaviour `digest`; Machine destinations refuse it.
    Digest,
    /// Quiet hours with behaviour `silent`.
    Silent,
}

/// Who a route pings: role and user ids, each on the destination's allowed list, and the
/// lowest severity that pings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct Mention {
    /// Discord role ids.
    #[serde(
        default,
        deserialize_with = "not_null",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub roles: Vec<MentionId>,
    /// Discord user ids.
    #[serde(
        default,
        deserialize_with = "not_null",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub users: Vec<MentionId>,
    /// Alerts below this level do not ping; absent, every alert pings.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub min_severity: Option<Severity>,
}

/// A Discord role or user id: a snowflake, written as a decimal string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MentionId(u64);

impl MentionId {
    /// The id of snowflake `id`.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The snowflake.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl FromStr for MentionId {
    type Err = BadMentionId;

    /// A canonical unsigned decimal up to 2^64 - 1, not zero.
    fn from_str(text: &str) -> Result<Self, BadMentionId> {
        let canonical = !text.is_empty()
            && text.bytes().all(|byte| byte.is_ascii_digit())
            && !text.starts_with('0');
        canonical
            .then(|| text.parse().ok())
            .flatten()
            .map(Self)
            .ok_or(BadMentionId)
    }
}

impl fmt::Display for MentionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

serde_as_text!(MentionId);

/// A mention id that is not a Discord snowflake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("expected a Discord id: digits with no leading zero")]
pub struct BadMentionId;

/// A route's format for Human renderers: style and which catalog fields appear in what
/// order; absent parts take the destination's default (A §7.9). Machine payloads always
/// carry the full facts and read only `include_event` (A §7.5), so routes to Machine
/// destinations refuse `style` and `fields`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct RouteFormat {
    /// Compact or detailed.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub style: Option<FormatStyle>,
    /// The fields shown, in order; each must be in the trigger's catalog.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub fields: Option<Vec<FieldId>>,
    /// Whether Machine payloads carry the `polyzing.event/v1` event too.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub include_event: Option<bool>,
}

/// A Human message style.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatStyle {
    /// A short message.
    Compact,
    /// Every field.
    Detailed,
}

/// A rule label (at most 10 per rule): 1 to 32 of `a-z`, `0-9`, `_` and `-`. Mutes and
/// filters select rules by it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(String);

impl Label {
    /// The most characters in a label.
    pub const MAX_CHARS: usize = 32;

    /// The label's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Label {
    type Err = BadLabel;

    fn from_str(text: &str) -> Result<Self, BadLabel> {
        let valid = (1..=Self::MAX_CHARS).contains(&text.len())
            && text.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
            });
        valid.then(|| Self(text.to_owned())).ok_or(BadLabel)
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

serde_as_text!(Label);

/// A label that is not 1 to 32 of `a-z`, `0-9`, `_` and `-`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("a label is 1 to 32 of a-z, 0-9, _ and -")]
pub struct BadLabel;

/// A duration as rules write it: 1 to 6 digits and a unit, `s`, `m`, `h` or `d`, such as
/// `10s` or `5m`. Kept as written, so `60s` and `1m` are equal only as durations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RuleDuration {
    amount: u32,
    unit: DurationUnit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum DurationUnit {
    Seconds,
    Minutes,
    Hours,
    Days,
}

impl DurationUnit {
    const fn seconds(self) -> u64 {
        match self {
            Self::Seconds => 1,
            Self::Minutes => 60,
            Self::Hours => 3_600,
            Self::Days => 86_400,
        }
    }

    const fn suffix(self) -> char {
        match self {
            Self::Seconds => 's',
            Self::Minutes => 'm',
            Self::Hours => 'h',
            Self::Days => 'd',
        }
    }
}

impl RuleDuration {
    /// The span. At most 999,999 days, far inside `u64` seconds.
    #[must_use]
    pub fn as_duration(self) -> Duration {
        Duration::from_secs(u64::from(self.amount).saturating_mul(self.unit.seconds()))
    }
}

impl FromStr for RuleDuration {
    type Err = BadDuration;

    fn from_str(text: &str) -> Result<Self, BadDuration> {
        let mut chars = text.chars();
        let unit = match chars.next_back() {
            Some('s') => DurationUnit::Seconds,
            Some('m') => DurationUnit::Minutes,
            Some('h') => DurationUnit::Hours,
            Some('d') => DurationUnit::Days,
            _ => return Err(BadDuration),
        };
        let digits = chars.as_str();
        if !(1..=6).contains(&digits.len()) || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(BadDuration);
        }
        let amount = digits.parse().map_err(|_| BadDuration)?;
        Ok(Self { amount, unit })
    }
}

impl fmt::Display for RuleDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.amount, self.unit.suffix())
    }
}

serde_as_text!(RuleDuration);

/// A duration that is not 1 to 6 digits followed by `s`, `m`, `h` or `d`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("expected a duration such as 10s, 5m, 1h or 7d")]
pub struct BadDuration;

/// A ratio strictly between 0 and 1 with up to 6 decimal places, such as `0.8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ratio(u32);

impl Ratio {
    /// The default `clear_ratio`, 0.8.
    pub const DEFAULT_CLEAR: Self = Self(800_000);

    /// The ratio in millionths, from 1 to 999,999.
    #[must_use]
    pub const fn as_micros(self) -> u32 {
        self.0
    }
}

impl FromStr for Ratio {
    type Err = BadRatio;

    /// Parsed like a price, then held to the open interval.
    fn from_str(text: &str) -> Result<Self, BadRatio> {
        let micros = parse_strict::<Price>(text)
            .map_err(|_| BadRatio)?
            .as_micros();
        (0 < micros && micros < 1_000_000)
            .then_some(Self(micros))
            .ok_or(BadRatio)
    }
}

impl fmt::Display for Ratio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0.{:06}", self.0)
    }
}

serde_as_text!(Ratio);

/// A ratio that is not a decimal strictly between 0 and 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("expected a decimal strictly between 0 and 1, such as 0.8")]
pub struct BadRatio;

/// A list as created and renamed through `/v1/lists`: name and kind (wallets, markets, tokens
/// or tags).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct ListBody {
    /// What the list is called.
    pub name: ListName,
    /// What it holds; it never changes.
    pub kind: ListKind,
}

/// What a list holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// Wallets.
    Wallets,
    /// Markets, by condition id.
    Markets,
    /// Outcome tokens.
    Tokens,
    /// Market tags.
    Tags,
}

impl ListKind {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wallets => "wallets",
            Self::Markets => "markets",
            Self::Tokens => "tokens",
            Self::Tags => "tags",
        }
    }
}

impl fmt::Display for ListKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One list member, a wallet, market, token or tag, with an optional label:
/// `{"item": {"wallet": "0x..."}, "label": "Whale A"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct ListMember {
    /// The member.
    pub item: ListItem,
    /// A label shown with it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub label: Option<MemberLabel>,
}

/// A list member's value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListItem {
    /// A wallet.
    Wallet(Wallet),
    /// A market.
    Market(ConditionId),
    /// An outcome token.
    Token(TokenId),
    /// A market tag.
    Tag(Tag),
}

impl ListItem {
    /// The kind of list that holds it.
    #[must_use]
    pub const fn kind(&self) -> ListKind {
        match self {
            Self::Wallet(_) => ListKind::Wallets,
            Self::Market(_) => ListKind::Markets,
            Self::Token(_) => ListKind::Tokens,
            Self::Tag(_) => ListKind::Tags,
        }
    }
}

/// A rule's status (A §6.1, §6.3). Variants frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    /// Evaluated; passing fires create alerts.
    Active,
    /// Not evaluated. Stopping a rule everywhere is pause, never a mute.
    Paused,
    /// Evaluated without firing: matches are recorded as `shadow` suppressions, counted before
    /// frequency limits (A §6.3).
    Shadow,
    /// Not evaluated because the tenant's plan no longer allows it; kept, never deleted (A §11).
    Suspended,
}

impl RuleStatus {
    /// The API and storage name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Shadow => "shadow",
            Self::Suspended => "suspended",
        }
    }
}

/// What a mute applies to (A §6.1). Variants frozen. Serde: `{"wallet": "0x..."}`,
/// `{"below_usd": "1000"}` and so on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuteSubject {
    /// Alerts whose fact involves this wallet.
    Wallet(Wallet),
    /// Alerts on this market.
    Market(ConditionId),
    /// Alerts of this rule. "Snooze rule" is a rule mute targeting `Human` with an expiry.
    Rule(RuleId),
    /// Alerts on markets carrying this tag.
    Tag(Tag),
    /// Alerts of rules carrying this label.
    Label(Label),
    /// Alerts on events from this one connector source.
    Source(SourceId),
    /// Alerts on events from every source of this kind, such as all chain facts.
    SourceKind(SourceKind),
    /// Alerts whose notional is below this amount.
    #[serde(with = "decimal")]
    BelowUsd(Usdc),
}

/// Which routes a mute silences (A §6.1). Variants frozen. There is no "everywhere": a mute is
/// a route outcome, so Machine routes, SSE and pull keep receiving. Serde: `"human"` or
/// `{"destination": "dst_..."}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuteTarget {
    /// Every route to a Human-class destination.
    Human,
    /// The routes to this one destination.
    Destination(DestinationId),
}

/// A mute as created through `/v1/mutes`, a one-click mute or a Discord button. It never stops
/// a fire: a covered route below `spare_at` gets `RouteOutcome::Muted` (A §7.1). Fields frozen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct MuteBody {
    /// What it applies to.
    pub subject: MuteSubject,
    /// Which routes it silences.
    pub target: MuteTarget,
    /// Alerts at or above this severity still deliver. The API defaults it to the tenant's
    /// quiet `bypass_at`, critical.
    pub spare_at: Severity,
    /// When it stops applying; `None` is forever.
    #[serde(default, with = "rfc3339_opt", skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<UtcMillis>,
}

/// What an explicit `null` gets on the plain serde path; `parse_json` reports
/// `RuleProblem::Null` at its pointer instead.
const NULL: &str = "null is not a value here: omit the field instead";

/// A field that may be omitted, which is `None`, but is never `null`: a client that sends
/// `null` meaning "absent" gets an error rather than a default (A §6.1).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    not_null(deserializer).map(Some)
}

/// A field with a default when omitted that is never `null`.
fn not_null<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Option::<T>::deserialize(deserializer)?.ok_or_else(|| de::Error::custom(NULL))
}

/// A type whose serde form is a JSON object and nothing else. Derived structs also accept a
/// positional array; these types derive with `remote = "Self"`, which makes the derived code
/// inherent functions, and [`object_form!`] implements the traits on top, requiring a map.
trait ObjectForm: Sized {
    /// The value read from the entries of an object.
    fn from_map<'de, A: MapAccess<'de>>(map: A) -> Result<Self, A::Error>;
}

/// Reads an [`ObjectForm`] type, refusing every JSON type but an object.
struct ObjectVisitor<T>(PhantomData<T>);

impl<'de, T: ObjectForm> Visitor<'de> for ObjectVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
        T::from_map(map)
    }
}

/// Implements `Serialize`, `Deserialize` and [`ObjectForm`] for structs derived with
/// `remote = "Self"`, whose derived functions are inherent and take precedence in `$name::`.
macro_rules! object_form {
    ($($name:ident),+ $(,)?) => {$(
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                $name::serialize(self, serializer)
            }
        }

        impl ObjectForm for $name {
            fn from_map<'de, A: MapAccess<'de>>(map: A) -> Result<Self, A::Error> {
                $name::deserialize(MapAccessDeserializer::new(map))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserializer.deserialize_map(ObjectVisitor(PhantomData))
            }
        }
    )+};
}

object_form!(
    RuleBody,
    Trigger,
    Band,
    Frequency,
    SeverityTiers,
    SeverityTier,
    Route,
    Delivery,
    Mention,
    RouteFormat,
    ListBody,
    ListMember,
    MuteBody,
);

/// Writes a one-entry map.
fn single_entry<S: Serializer, T: Serialize + ?Sized>(
    serializer: S,
    key: &str,
    value: &T,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(1))?;
    map.serialize_entry(key, value)?;
    map.end()
}

/// Refuses any further key of `map`, as an error at that key.
fn no_more_keys<'de, A: MapAccess<'de>>(map: &mut A, why: &'static str) -> Result<(), A::Error> {
    map.next_key_seed(NoMoreKeys(why)).map(|_| ())
}

struct NoMoreKeys(&'static str);

impl<'de> DeserializeSeed<'de> for NoMoreKeys {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        let key = String::deserialize(deserializer)?;
        Err(de::Error::custom(format_args!(
            "unexpected key {key:?}: {}",
            self.0
        )))
    }
}

/// Serde for the decimal text of a money type, parsed strictly: money values are decimal
/// strings parsed at save (A §6.1).
mod decimal {
    use super::{Deserialize, Deserializer, FixedPoint, Serializer, de, parse_strict};

    pub fn serialize<T: FixedPoint, S: Serializer>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, T: FixedPoint, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_strict(&text).map_err(|error| de::Error::custom(format_args!("{text:?}: {error}")))
    }
}

/// [`decimal`] for an optional field.
mod decimal_opt {
    use super::{Deserializer, FixedPoint, Serializer, de, parse_strict, present};

    pub fn serialize<T: FixedPoint, S: Serializer>(
        value: &Option<T>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => serializer.collect_str(value),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, T: FixedPoint, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<T>, D::Error> {
        present::<D, String>(deserializer)?
            .map(|text| {
                parse_strict(&text)
                    .map_err(|error| de::Error::custom(format_args!("{text:?}: {error}")))
            })
            .transpose()
    }
}

/// Serde for an optional RFC 3339 time, written in UTC with milliseconds.
mod rfc3339_opt {
    use super::{Deserializer, Serializer, UtcMillis, de, format_rfc3339, parse_rfc3339, present};

    pub fn serialize<S: Serializer>(
        at: &Option<UtcMillis>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match at {
            Some(at) => {
                let text = format_rfc3339(*at).map_err(serde::ser::Error::custom)?;
                serializer.serialize_str(&text)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<UtcMillis>, D::Error> {
        present::<D, String>(deserializer)?
            .map(|text| {
                parse_rfc3339(&text)
                    .map_err(|error| de::Error::custom(format_args!("{text:?}: {error}")))
            })
            .transpose()
    }
}

/// Serde for the position trigger's `actions`, by their API names.
mod actions_opt {
    use super::{
        Deserialize, Deserializer, POSITION_ACTIONS, PositionChangeKind, Serializer, de, present,
    };

    pub fn serialize<S: Serializer>(
        actions: &Option<Vec<PositionChangeKind>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match actions {
            Some(actions) => serializer.collect_seq(actions.iter().map(|action| action.as_str())),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<PositionChangeKind>>, D::Error> {
        let actions = present::<D, Vec<Action>>(deserializer)?;
        Ok(actions.map(|actions| actions.into_iter().map(|Action(action)| action).collect()))
    }

    /// One action, so an unknown name is an error at its own pointer.
    struct Action(PositionChangeKind);

    impl<'de> Deserialize<'de> for Action {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let name = String::deserialize(deserializer)?;
            POSITION_ACTIONS
                .into_iter()
                .find(|action| action.as_str() == name)
                .map(Self)
                .ok_or_else(|| de::Error::custom(format_args!("unknown position action {name:?}")))
        }
    }
}
