//! Compiling a rule body against the tenant's references and limits, with JSON-pointer errors,
//! and `state_generation_changes` (A §6.3, §6.6).
//!
//! [`parse_json`] reads API input into the AST and names the JSON pointer of the first error
//! (serde stops at one). [`compile`] then checks what the AST's types cannot and reports every
//! problem it finds: which parameters a trigger kind takes, catalog fields, operators and
//! operands, references to the tenant's destinations, lists and sources (another tenant's id is
//! not found), the limits of A §6.5 and each destination's class rules. The result is typed:
//! money as micro-units, ids parsed, texts lowercased.

use std::fmt;
use std::num::NonZeroU32;
use std::time::Duration;

use serde::Deserialize;
use serde::de::value::{BorrowedStrDeserializer, MapAccessDeserializer};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::clock::UtcMillis;
use crate::destination::DestinationClass;
use crate::entitlements::{Action, Cap, Growth, LimitExceeded, LimitKind, Limits, check};
use crate::event::kinds::{PositionChangeKind, Role, SystemKind, Tag};
use crate::ids::{ConditionId, DestinationId, ListId, SourceId, TokenId, Wallet};
use crate::money::{Bps, FixedPoint, Price, Shares, Side, SignedUsdc, Usdc, parse_strict};
use crate::rules::ast::{
    BookPrice, Condition, DeliveryMode, Direction, Frequency, FrequencyMode, GroupBy, KindPattern,
    Label, Leaf, ListKind, Mention, MentionId, OnUnknown, Ratio, ResolutionStage, RoleParam, Route,
    RouteFormat, RouteQuiet, RuleBody, RuleDuration, SeveritySpec, Subjects, Trigger, TriggerSide,
};
use crate::rules::catalog::{
    EnumValues, FieldId, FieldType, IdKind, Op, POSITION_ACTIONS, SYSTEM_KINDS, TriggerKind,
};
use crate::schedule::QuietBehaviour;
use crate::severity::Severity;
use crate::time::parse_rfc3339;

/// The deepest a condition nests; a leaf alone is depth 1 (A §6.5).
pub const MAX_DEPTH: usize = 4;
/// The most leaves in one condition tree: `where` or one tier's `when`.
pub const MAX_LEAVES: usize = 32;
/// The most children of one `all` or `any`.
pub const MAX_CHILDREN: usize = 16;
/// The most values in one list: an operand, subject ids or event kinds.
pub const MAX_LIST_VALUES: usize = 500;
/// The most characters in one string operand.
pub const MAX_STRING_CHARS: usize = 200;
/// The most routes of a rule.
pub const MAX_ROUTES: usize = 10;
/// The most labels of a rule.
pub const MAX_LABELS: usize = 10;
/// The most severity tiers of a rule.
pub const MAX_TIERS: usize = 5;

const SECOND: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(3_600);
const WEEK: Duration = Duration::from_secs(7 * 86_400);
/// `max_age` of trade and position rules that set none (A §6.5).
const DEFAULT_MAX_AGE: Duration = Duration::from_secs(120);
/// The fixed windows of both detectors, in seconds, so rules share observations (A §5, §6.5).
const DETECTOR_WINDOWS: [u64; 6] = [10, 30, 60, 300, 900, 3_600];
/// [`DETECTOR_WINDOWS`] as rules write them.
const DETECTOR_WINDOW_NAMES: &str = "10s, 30s, 1m, 5m, 15m, 1h";

/// One problem with a rule document: the JSON pointer (RFC 6901) of the value at fault and
/// what is wrong there.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{pointer}: {problem}")]
pub struct RuleError {
    /// The pointer into the document, such as `/routes/0/delivery/mode`; empty for the root.
    pub pointer: String,
    /// What is wrong.
    pub problem: RuleProblem,
}

/// What is wrong with one value of a rule document.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RuleProblem {
    /// A key the grammar does not have, such as a route's `silent` or `throttle`.
    #[error("unknown field {0:?}")]
    UnknownField(String),
    /// A required key is missing from this object.
    #[error("missing field {0:?}")]
    MissingField(String),
    /// The value does not parse; the text says how.
    #[error("{0}")]
    Invalid(String),
    /// A trigger parameter, field or group key that this trigger kind does not have.
    #[error("not available for {0} triggers")]
    NotForTrigger(TriggerKind),
    /// Required here.
    #[error("required here")]
    Required,
    /// Not allowed here, for the reason given.
    #[error("not allowed: {0}")]
    NotAllowed(&'static str),
    /// The operator does not apply to the field's type.
    #[error("operator {0} does not apply to this field")]
    WrongOp(Op),
    /// No such destination, list or source in this tenant.
    #[error("not found")]
    NotFound,
    /// A list of the wrong kind.
    #[error("a list of {found}, expected {expected}")]
    WrongListKind {
        /// The kind the selector takes.
        expected: ListKind,
        /// The list's kind.
        found: ListKind,
    },
    /// A trade rule with no narrowing subject and no notional floor: every trade.
    #[error("a trade rule needs wallets, markets, tokens or tags, or a trade.notional_usd floor")]
    EveryTrade,
    /// More items than the limit.
    #[error("more than {max}")]
    TooMany {
        /// The limit.
        max: usize,
    },
    /// Nested deeper than the limit.
    #[error("nested deeper than {max}")]
    TooDeep {
        /// The limit.
        max: usize,
    },
    /// A string longer than the limit.
    #[error("longer than {max} characters")]
    TooLong {
        /// The limit.
        max: usize,
    },
    /// An empty list or group.
    #[error("must not be empty")]
    Empty,
    /// Must be above zero.
    #[error("must be above zero")]
    NotPositive,
    /// A duration or count outside its range.
    #[error("outside {min} to {max}")]
    OutOfRange {
        /// The lowest allowed value.
        min: &'static str,
        /// The highest allowed value.
        max: &'static str,
    },
    /// A detector window outside the fixed set.
    #[error("not one of the windows {0}")]
    Window(&'static str),
    /// Digest delivery or quiet digest on a route to a Machine-class destination (A §6.1).
    #[error("Machine-class destinations take no digest")]
    DigestOnMachine,
    /// A mention id the destination does not allow.
    #[error("not on the destination's allowed mention list")]
    MentionNotAllowed,
    /// `from_event` on a trigger whose events carry no severity.
    #[error("from_event needs a connector or system trigger")]
    NoEventSeverity,
    /// A plan or instance limit: `limit-exceeded` (A §8.4).
    #[error("limit exceeded: at most {}", .0.max)]
    Limit(LimitExceeded),
    /// An explicit `null`, which never means absent.
    #[error("null is not a value here: omit the field instead")]
    Null,
    /// A route setting only Human-class destinations take: Machine payloads read only
    /// `format.include_event` (A §6.1, §7.5).
    #[error("only routes to Human-class destinations take this")]
    HumanOnly,
}

/// Reads `json` as a rule document, mute, list or member with serde, naming the JSON pointer
/// of the first problem.
///
/// # Errors
///
/// The first problem serde met: an unknown or missing field, a wrong type or a value that does
/// not parse.
pub fn parse_json<'a, T: Deserialize<'a>>(json: &'a Value) -> Result<T, RuleError> {
    T::deserialize(At {
        value: json,
        path: &Path::Root,
    })
    .map_err(|error| RuleError {
        pointer: error.pointer.unwrap_or_default(),
        problem: error.problem,
    })
}

/// A path into the document, kept on the stack while deserializing.
#[derive(Clone, Copy)]
enum Path<'a> {
    Root,
    Key(&'a Path<'a>, &'a str),
    Index(&'a Path<'a>, usize),
}

impl Path<'_> {
    fn pointer(&self) -> String {
        match self {
            Path::Root => String::new(),
            Path::Key(parent, key) => {
                format!(
                    "{}/{}",
                    parent.pointer(),
                    key.replace('~', "~0").replace('/', "~1")
                )
            }
            Path::Index(parent, index) => format!("{}/{index}", parent.pointer()),
        }
    }
}

/// A serde error that records the pointer of the innermost value it passed through.
#[derive(Debug)]
struct DeError {
    pointer: Option<String>,
    problem: RuleProblem,
}

impl DeError {
    fn at(mut self, path: &Path<'_>) -> Self {
        if self.pointer.is_none() {
            self.pointer = Some(path.pointer());
        }
        self
    }
}

impl fmt::Display for DeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.problem.fmt(f)
    }
}

impl std::error::Error for DeError {}

impl de::Error for DeError {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self {
            pointer: None,
            problem: RuleProblem::Invalid(message.to_string()),
        }
    }

    fn unknown_field(field: &str, _expected: &'static [&'static str]) -> Self {
        Self {
            pointer: None,
            problem: RuleProblem::UnknownField(field.to_owned()),
        }
    }

    fn missing_field(field: &'static str) -> Self {
        Self {
            pointer: None,
            problem: RuleProblem::MissingField(field.to_owned()),
        }
    }
}

/// A serde deserializer over one JSON value that knows where it is in the document.
struct At<'de, 'p> {
    value: &'de Value,
    path: &'p Path<'p>,
}

impl<'de> de::Deserializer<'de> for At<'de, '_> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        let path = self.path;
        match self.value {
            Value::Null => visitor.visit_unit(),
            Value::Bool(flag) => visitor.visit_bool(*flag),
            Value::Number(number) => match (number.as_u64(), number.as_i64(), number.as_f64()) {
                (Some(unsigned), _, _) => visitor.visit_u64(unsigned),
                (None, Some(signed), _) => visitor.visit_i64(signed),
                (None, None, Some(float)) => visitor.visit_f64(float),
                (None, None, None) => Err(de::Error::custom("a number out of range")),
            },
            Value::String(text) => visitor.visit_borrowed_str(text),
            Value::Array(items) => {
                let mut access = Items {
                    iter: items.iter().enumerate(),
                    path,
                };
                let value = visitor.visit_seq(&mut access)?;
                match access.iter.next() {
                    None => Ok(value),
                    Some(_) => Err(de::Error::invalid_length(items.len(), &"fewer items")),
                }
            }
            Value::Object(fields) => visitor.visit_map(Fields::new(fields, path)),
        }
        .map_err(|error| error.at(path))
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        let path = self.path;
        match self.value {
            // An explicit null never stands for an omitted field.
            Value::Null => Err(DeError {
                pointer: None,
                problem: RuleProblem::Null,
            }),
            _ => visitor.visit_some(self),
        }
        .map_err(|error| error.at(path))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, DeError> {
        let path = self.path;
        match self.value {
            Value::String(variant) => {
                visitor.visit_enum(BorrowedStrDeserializer::<DeError>::new(variant))
            }
            Value::Object(fields) if fields.len() == 1 => {
                visitor.visit_enum(MapAccessDeserializer::new(Fields::new(fields, path)))
            }
            _ => Err(de::Error::custom(
                "expected a name or an object with one key",
            )),
        }
        .map_err(|error| error.at(path))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, DeError> {
        let path = self.path;
        visitor
            .visit_newtype_struct(self)
            .map_err(|error| error.at(path))
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        unit unit_struct seq tuple tuple_struct map struct identifier
    }
}

/// The entries of an object: an unknown key is an error at that key.
struct Fields<'de, 'p> {
    iter: serde_json::map::Iter<'de>,
    pending: Option<(&'de str, &'de Value)>,
    path: &'p Path<'p>,
}

impl<'de, 'p> Fields<'de, 'p> {
    fn new(fields: &'de serde_json::Map<String, Value>, path: &'p Path<'p>) -> Self {
        Self {
            iter: fields.iter(),
            pending: None,
            path,
        }
    }
}

impl<'de> MapAccess<'de> for Fields<'de, '_> {
    type Error = DeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, DeError> {
        let Some((key, value)) = self.iter.next() else {
            return Ok(None);
        };
        self.pending = Some((key, value));
        let path = Path::Key(self.path, key);
        seed.deserialize(BorrowedStrDeserializer::<DeError>::new(key))
            .map(Some)
            .map_err(|error| error.at(&path))
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, DeError> {
        let Some((key, value)) = self.pending.take() else {
            return Err(de::Error::custom("a value was read before its key"));
        };
        let path = Path::Key(self.path, key);
        seed.deserialize(At { value, path: &path })
            .map_err(|error| error.at(&path))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

/// The items of an array.
struct Items<'de, 'p> {
    iter: std::iter::Enumerate<std::slice::Iter<'de, Value>>,
    path: &'p Path<'p>,
}

impl<'de> SeqAccess<'de> for Items<'de, '_> {
    type Error = DeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, DeError> {
        let Some((index, value)) = self.iter.next() else {
            return Ok(None);
        };
        let path = Path::Index(self.path, index);
        seed.deserialize(At { value, path: &path })
            .map(Some)
            .map_err(|error| error.at(&path))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.iter.len())
    }
}

/// What compile needs from the tenant's saved config, read in the save transaction (A §6.3).
/// Every lookup is scoped to the tenant: another tenant's id is `None` or `false`.
pub trait RefResolver {
    /// The tenant's destination `id`.
    fn destination(&self, id: DestinationId) -> Option<DestinationRef<'_>>;

    /// The kind of the tenant's list `id`.
    fn list(&self, id: ListId) -> Option<ListKind>;

    /// Whether `id` is one of the tenant's connector sources.
    fn has_source(&self, id: SourceId) -> bool;

    /// The tenant's destinations flagged `auto_route`, which a rule without `routes` gets
    /// (A §7.1).
    fn auto_route(&self) -> &[DestinationId];

    /// The rules with an `any` subject besides the one being compiled.
    fn any_rules(&self) -> AnyRules;
}

/// What compile reads of a destination: its class and the mention ids it allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestinationRef<'a> {
    /// Human or Machine; class rules follow it (A §6.1).
    pub class: DestinationClass,
    /// The role ids routes may mention.
    pub mention_roles: &'a [MentionId],
    /// The user ids routes may mention.
    pub mention_users: &'a [MentionId],
    /// What quiet hours do to a route with `quiet: inherit`: the behaviour of the
    /// destination's schedule, else of the tenant's default one; `None` when neither is set
    /// (A §7.7).
    pub inherited_quiet: Option<QuietBehaviour>,
}

/// The `any` rules that exist besides the one being compiled (A §6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnyRules {
    /// The tenant's, checked against `Limits::any_rules`.
    pub tenant: u32,
    /// The whole instance's.
    pub instance: u32,
    /// The operator's instance-wide cap; past it the save fails with
    /// `LimitKind::InstanceCapacity`, which never names other tenants.
    pub instance_cap: Cap,
}

/// A rule checked against its tenant's config: typed, with every default applied. The engine
/// indexes its trigger and evaluates its predicates (U10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRule {
    /// What it watches.
    pub trigger: CompiledTrigger,
    /// Its `where`; `None` matches every event of the trigger.
    pub condition: Option<Predicate>,
    /// A trade rule's lowest notional, lifted from a top-level `trade.notional_usd` `gt`,
    /// `gte`, `eq` or `between` leaf, for the `any` floor scan (A §6.3).
    pub notional_floor: Option<Usdc>,
    /// When matches fire.
    pub frequency: CompiledFrequency,
    /// How alerts get their severity.
    pub severity: CompiledSeverity,
    /// What an `Unknown` result does.
    pub on_unknown: OnUnknown,
    /// When it stops firing.
    pub expires_at: Option<UtcMillis>,
    /// Its routes, in order; empty is inbox, SSE and pull only.
    pub routes: Vec<CompiledRoute>,
    /// Its labels, sorted, without duplicates.
    pub labels: Vec<Label>,
    /// Whether it counts against `Limits::any_rules`: no subject narrows it to ids or a list.
    pub any_subject: bool,
}

/// A trigger with its subjects and parameters parsed for its kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledTrigger {
    /// Trade legs; every given selector must match.
    Trade {
        /// Wallets.
        wallets: Option<Selector<Wallet>>,
        /// Markets.
        markets: Option<Selector<ConditionId>>,
        /// Tokens.
        tokens: Option<Selector<TokenId>>,
        /// Market tags.
        tags: Option<Selector<Tag>>,
        /// The side, or both.
        side: Option<Side>,
        /// The role, or both.
        role: Option<Role>,
    },
    /// Followed wallets' position changes.
    PositionChanged {
        /// Wallets: ids or a list.
        wallets: Selector<Wallet>,
        /// The changes that match.
        actions: Vec<PositionChangeKind>,
    },
    /// A best price moved by `delta` within `window`.
    BookPriceMove {
        /// Tokens: ids or a list.
        tokens: Selector<TokenId>,
        /// Which price.
        price: BookPrice,
        /// Which way.
        direction: MoveDirection,
        /// The move, above zero.
        delta: Price,
        /// One of the fixed windows.
        window: Duration,
    },
    /// The depth within `band_width` of the best price changed by `delta_usd` within
    /// `window`.
    BookDepthChange {
        /// Tokens: ids or a list.
        tokens: Selector<TokenId>,
        /// Which side of the book.
        side: BookSide,
        /// The band, from the best price.
        band_width: Price,
        /// Which way.
        direction: DepthDirection,
        /// The change, above zero.
        delta_usd: Usdc,
        /// One of the fixed windows.
        window: Duration,
    },
    /// New markets.
    MarketCreated {
        /// Market tags; `None` is every market.
        tags: Option<Selector<Tag>>,
    },
    /// Resolution stages.
    MarketResolution {
        /// Markets.
        markets: Option<Selector<ConditionId>>,
        /// Market tags.
        tags: Option<Selector<Tag>>,
        /// The stages that match, sorted.
        stages: Vec<ResolutionStage>,
    },
    /// A connector source's events.
    Connector {
        /// Sources: ids or any.
        sources: Selector<SourceId>,
        /// The kinds that match; empty is every kind.
        event_kinds: Vec<KindPattern>,
        /// `subject.wallet`.
        wallets: Option<Selector<Wallet>>,
        /// `subject.market`.
        markets: Option<Selector<ConditionId>>,
    },
    /// PolyZing's own events.
    System {
        /// The kinds that match; empty is every kind.
        kinds: Vec<SystemKind>,
    },
}

impl CompiledTrigger {
    /// The trigger's kind.
    #[must_use]
    pub const fn kind(&self) -> TriggerKind {
        match self {
            Self::Trade { .. } => TriggerKind::Trade,
            Self::PositionChanged { .. } => TriggerKind::PositionChanged,
            Self::BookPriceMove { .. } => TriggerKind::BookPriceMove,
            Self::BookDepthChange { .. } => TriggerKind::BookDepthChange,
            Self::MarketCreated { .. } => TriggerKind::MarketCreated,
            Self::MarketResolution { .. } => TriggerKind::MarketResolution,
            Self::Connector { .. } => TriggerKind::Connector,
            Self::System { .. } => TriggerKind::System,
        }
    }

    /// Whether no subject narrows the rule to ids or a list, so it is scanned for every event
    /// of its kind and counts against `Limits::any_rules` (A §6.5).
    #[must_use]
    pub fn any_subject(&self) -> bool {
        match self {
            Self::Trade {
                wallets,
                markets,
                tokens,
                tags,
                ..
            } => {
                !(narrows(wallets.as_ref())
                    || narrows(markets.as_ref())
                    || narrows(tokens.as_ref())
                    || narrows(tags.as_ref()))
            }
            Self::MarketCreated { tags } => !narrows(tags.as_ref()),
            Self::MarketResolution { markets, tags, .. } => {
                !(narrows(markets.as_ref()) || narrows(tags.as_ref()))
            }
            Self::Connector {
                sources,
                wallets,
                markets,
                ..
            } => {
                matches!(sources, Selector::Any)
                    && !(narrows(wallets.as_ref()) || narrows(markets.as_ref()))
            }
            Self::PositionChanged { .. }
            | Self::BookPriceMove { .. }
            | Self::BookDepthChange { .. }
            | Self::System { .. } => false,
        }
    }
}

fn narrows<T>(selector: Option<&Selector<T>>) -> bool {
    matches!(selector, Some(Selector::Ids(_) | Selector::List(_)))
}

/// A parsed subject selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector<T> {
    /// Every subject.
    Any,
    /// These, sorted, without duplicates.
    Ids(Vec<T>),
    /// The members of this list of the right kind.
    List(ListId),
}

/// Which way a price move goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MoveDirection {
    /// Rising: compared with the window's minimum.
    Up,
    /// Falling: compared with the window's maximum.
    Down,
    /// Either way.
    Either,
}

/// Which way a depth change goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DepthDirection {
    /// The depth grew.
    Grow,
    /// The depth shrank.
    Shrink,
}

/// A side of the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BookSide {
    /// Bids.
    Bid,
    /// Asks.
    Ask,
}

/// A compiled condition, evaluated in three-valued logic (U10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    /// Every child.
    All(Vec<Predicate>),
    /// Some child.
    Any(Vec<Predicate>),
    /// The negation.
    Not(Box<Predicate>),
    /// One field's test.
    Test(FieldTest),
}

/// A test of one catalog field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldTest {
    /// The field.
    pub field: FieldId,
    /// The test, typed for the field.
    pub test: Test,
}

/// A typed test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Test {
    /// Money, prices and shares in micro-units; percentages in basis points.
    Number(NumberTest),
    /// An enum, by its index in the field's [`EnumValues`].
    Enum(EnumTest),
    /// An id.
    Id(IdTest),
    /// A tag set.
    Tags(TagTest),
    /// Text.
    Text(TextTest),
    /// A time.
    Time(TimeTest),
    /// A boolean: `true` for `is_true`, `false` for `is_false`.
    Bool(bool),
}

/// A numeric test: money, prices and shares in micro-units, percentages in basis points.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NumberTest {
    /// Equal.
    Eq(i64),
    /// Greater.
    Gt(i64),
    /// Greater or equal.
    Gte(i64),
    /// Less.
    Lt(i64),
    /// Less or equal.
    Lte(i64),
    /// Within `[lo, hi]`, `lo <= hi`.
    Between(i64, i64),
    /// Below before the event, at or above after it.
    CrossesAbove(i64),
    /// At or above before the event, below after it.
    CrossesBelow(i64),
}

/// An enum test by index.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnumTest {
    /// Equal.
    Eq(u8),
    /// Not equal.
    Ne(u8),
    /// One of, sorted.
    In(Vec<u8>),
    /// None of, sorted.
    NotIn(Vec<u8>),
    /// Above, for ordered enums.
    Gt(u8),
    /// At or above.
    Gte(u8),
    /// Below.
    Lt(u8),
    /// At or below.
    Lte(u8),
}

/// An id test.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IdTest {
    /// Equal.
    Eq(IdValue),
    /// One of, sorted.
    In(Vec<IdValue>),
    /// None of, sorted.
    NotIn(Vec<IdValue>),
}

/// An id of one of the id field kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdValue {
    /// A wallet.
    Wallet(Wallet),
    /// A market.
    Market(ConditionId),
    /// A token.
    Token(TokenId),
    /// A connector source of the tenant.
    Source(SourceId),
}

/// A tag-set test; the tags are sorted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TagTest {
    /// At least one.
    ContainsAny(Vec<Tag>),
    /// Every one.
    ContainsAll(Vec<Tag>),
    /// None.
    ContainsNone(Vec<Tag>),
}

/// A text test. `Contains`, `StartsWith` and `Glob` hold lowercased text and compare the
/// field's text lowercased; `Equals` and `In` compare exactly, as outcome names need.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TextTest {
    /// Holds the text.
    Contains(String),
    /// Starts with the text.
    StartsWith(String),
    /// Equals the text, or starts with the part before a trailing `*`.
    Glob(TextPattern),
    /// Exactly this text.
    Equals(String),
    /// Exactly one of these, sorted.
    In(Vec<String>),
}

impl TextTest {
    /// Whether `text` passes.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        match self {
            Self::Equals(exact) => exact == text,
            Self::In(values) => values
                .binary_search_by(|value| value.as_str().cmp(text))
                .is_ok(),
            Self::Contains(part) => text.to_lowercase().contains(part.as_str()),
            Self::StartsWith(prefix) => text.to_lowercase().starts_with(prefix.as_str()),
            Self::Glob(TextPattern::Exact(exact)) => text.to_lowercase() == *exact,
            Self::Glob(TextPattern::Prefix(prefix)) => {
                text.to_lowercase().starts_with(prefix.as_str())
            }
        }
    }
}

/// A glob with at most a trailing `*`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TextPattern {
    /// No wildcard: equal.
    Exact(String),
    /// A trailing `*`: starts with this.
    Prefix(String),
}

/// A time test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeTest {
    /// Before this time.
    Before(UtcMillis),
    /// After this time.
    After(UtcMillis),
    /// No later than this long after the event's time.
    Within(Duration),
}

/// When a compiled rule fires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledFrequency {
    /// The mode.
    pub mode: FireMode,
    /// The cap on fires in total.
    pub max_fires: Option<NonZeroU32>,
    /// Events older than this, by `occurred_at`, are recorded and not delivered.
    pub max_age: Option<Duration>,
    /// Detector triggers: how an open condition re-arms.
    pub rearm: Option<Rearm>,
}

/// A firing mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FireMode {
    /// Every match.
    EveryTime,
    /// The first match, then the rule pauses.
    Once,
    /// At most one fire per group per window.
    Cooldown {
        /// 1 s to 7 d.
        window: Duration,
        /// The group's keys, sorted; empty is one group for the rule.
        group_by: Vec<GroupBy>,
    },
}

/// How a detector rule re-arms (A §6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rearm {
    /// How long the signal must stay below `clear_ratio` of the threshold.
    pub clear_after: Duration,
    /// The fraction of the threshold.
    pub clear_ratio: Ratio,
}

/// How a compiled rule's alerts get their severity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledSeverity {
    /// Always this level.
    Fixed(Severity),
    /// The event's own.
    FromEvent,
    /// The first matching tier's level, else the default.
    Tiered {
        /// The level when no tier matches.
        default: Severity,
        /// The tiers in order.
        tiers: Vec<(Predicate, Severity)>,
    },
}

/// A route with its destination's class and every default applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRoute {
    /// The destination.
    pub destination: DestinationId,
    /// Its class at compile time.
    pub class: DestinationClass,
    /// Below this, `filtered`.
    pub min_severity: Severity,
    /// Immediate or digest; never digest for Machine destinations.
    pub delivery: DeliveryMode,
    /// The quiet-hours setting; never `digest` for Machine destinations.
    pub quiet: RouteQuiet,
    /// Below this, sent without a push notification unless it carries a mention.
    pub silent_below: Option<Severity>,
    /// Whether `cleared` transitions are sent.
    pub notify_clear: bool,
    /// Who it pings; every id is on the destination's allowed list.
    pub mention: Option<Mention>,
    /// The Human format; every field is in the trigger's catalog.
    pub format: Option<RouteFormat>,
}

/// Checks `body` against the tenant's references and `limits` and compiles it (A §6.3).
///
/// A rule without `routes` gets the tenant's `auto_route` destinations; the API stores the
/// body with them filled in.
///
/// # Errors
///
/// Every problem found, each with the JSON pointer of the value at fault.
pub fn compile(
    body: &RuleBody,
    refs: &dyn RefResolver,
    limits: &Limits,
) -> Result<CompiledRule, Vec<RuleError>> {
    let mut cx = Cx {
        refs,
        errors: Vec::new(),
        any_at: None,
    };
    let kind = body.trigger.kind;
    let trigger = cx.trigger(&body.trigger);
    let condition = body.condition.as_ref().map(|condition| {
        let mut leaves = 0;
        cx.condition(condition, kind, "/where", 1, &mut leaves)
    });
    let detector_window = body.trigger.window.map(RuleDuration::as_duration);
    let frequency = cx.frequency(body.frequency.as_ref(), kind, detector_window);
    let severity = cx.severity(body.severity.as_ref(), kind);
    let routes = cx.routes(body.routes.as_deref(), kind);
    let labels = cx.labels(&body.labels);

    let (Some(trigger), Some(condition), Some(frequency), Some(severity), Some(routes)) = (
        trigger,
        condition.map_or(Some(None), |condition| condition.map(Some)),
        frequency,
        severity,
        routes,
    ) else {
        return Err(cx.errors);
    };
    let notional_floor = match &trigger {
        CompiledTrigger::Trade { .. } => condition
            .as_ref()
            .and_then(floor)
            .filter(|floor| floor.as_micros() > 0),
        _ => None,
    };
    let any_subject = trigger.any_subject();
    if matches!(trigger, CompiledTrigger::Trade { .. }) && any_subject && notional_floor.is_none() {
        cx.error("/trigger", RuleProblem::EveryTrade);
    }
    if any_subject {
        cx.check_any_cap(limits);
    }
    if !cx.errors.is_empty() {
        return Err(cx.errors);
    }
    Ok(CompiledRule {
        trigger,
        condition,
        notional_floor,
        frequency,
        severity,
        on_unknown: body.on_unknown.unwrap_or(OnUnknown::Skip),
        expires_at: body.expires_at,
        routes,
        labels,
        any_subject,
    })
}

/// Whether saving `new` over `old` starts a new state generation: a change of trigger, where
/// or frequency does; routes, name, labels, severity, format and the rest keep rule state
/// (A §6.6). An absent `frequency` equals `{"mode": "every_time"}`.
#[must_use]
pub fn state_generation_changes(old: &RuleBody, new: &RuleBody) -> bool {
    let frequency = |body: &RuleBody| {
        body.frequency
            .as_ref()
            .map_or(Frequency::EVERY_TIME, Clone::clone)
    };
    old.trigger != new.trigger || old.condition != new.condition || frequency(old) != frequency(new)
}

/// The lowest notional a top-level `trade.notional_usd` leaf, or one directly under a
/// top-level `all`, lets through.
fn floor(condition: &Predicate) -> Option<Usdc> {
    match condition {
        Predicate::Test(FieldTest {
            field: FieldId::TradeNotionalUsd,
            test:
                Test::Number(
                    NumberTest::Gt(low)
                    | NumberTest::Gte(low)
                    | NumberTest::Eq(low)
                    | NumberTest::Between(low, _),
                ),
        }) => Usdc::from_micros(*low),
        Predicate::All(children) => children
            .iter()
            .filter(|child| matches!(child, Predicate::Test(_)))
            .filter_map(floor)
            .max(),
        _ => None,
    }
}

/// The parameters each trigger kind takes.
const fn params_of(kind: TriggerKind) -> &'static [&'static str] {
    match kind {
        TriggerKind::Trade => &["wallets", "markets", "tokens", "tags", "side", "role"],
        TriggerKind::PositionChanged => &["wallets", "actions"],
        TriggerKind::BookPriceMove => &["tokens", "price", "direction", "delta", "window"],
        TriggerKind::BookDepthChange => {
            &["tokens", "side", "band", "direction", "delta_usd", "window"]
        }
        TriggerKind::MarketCreated => &["tags"],
        TriggerKind::MarketResolution => &["markets", "tags", "stages"],
        TriggerKind::Connector => &["sources", "event_kinds", "wallets", "markets"],
        TriggerKind::System => &["event_kinds"],
    }
}

fn parse_id<T: std::str::FromStr>(text: &str) -> Result<T, RuleProblem>
where
    T::Err: fmt::Display,
{
    text.parse()
        .map_err(|error| RuleProblem::Invalid(format!("{text:?}: {error}")))
}

/// The state of one compile: the tenant's references and the problems found so far.
struct Cx<'r> {
    refs: &'r dyn RefResolver,
    errors: Vec<RuleError>,
    /// The pointer of the first `"any"` subject, where the `any`-rule cap reports.
    any_at: Option<String>,
}

impl Cx<'_> {
    fn error(&mut self, pointer: impl Into<String>, problem: RuleProblem) {
        self.errors.push(RuleError {
            pointer: pointer.into(),
            problem,
        });
    }

    /// `value`, or `None` after reporting the trigger parameter `name` as required.
    fn required<T>(&mut self, value: Option<T>, name: &str) -> Option<T> {
        if value.is_none() {
            self.error(format!("/trigger/{name}"), RuleProblem::Required);
        }
        value
    }

    fn check_any_cap(&mut self, limits: &Limits) {
        let at = self.any_at.clone().unwrap_or_else(|| "/trigger".to_owned());
        let counts = self.refs.any_rules();
        let growth = Growth {
            existing: counts.tenant,
            adding: 1,
        };
        if let Err(exceeded) = check(limits, Action::AddAnyRules(growth)) {
            self.error(at, RuleProblem::Limit(exceeded));
        } else if let Cap::AtMost(max) = counts.instance_cap
            && counts.instance >= max
        {
            let exceeded = LimitExceeded {
                kind: LimitKind::InstanceCapacity,
                max,
            };
            self.error(at, RuleProblem::Limit(exceeded));
        }
    }

    fn trigger(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let kind = trigger.kind;
        let takes = params_of(kind);
        let mut valid = true;
        for (name, set) in trigger.params() {
            if set && !takes.contains(&name) {
                self.error(format!("/trigger/{name}"), RuleProblem::NotForTrigger(kind));
                valid = false;
            }
        }
        let compiled = match kind {
            TriggerKind::Trade => self.trade(trigger),
            TriggerKind::PositionChanged => self.position(trigger),
            TriggerKind::BookPriceMove => self.price_move(trigger),
            TriggerKind::BookDepthChange => self.depth_change(trigger),
            TriggerKind::MarketCreated => {
                let tags = self.selector(
                    trigger.tags.as_ref(),
                    "tags",
                    Some(ListKind::Tags),
                    true,
                    parse_id,
                );
                Some(CompiledTrigger::MarketCreated { tags: tags? })
            }
            TriggerKind::MarketResolution => self.resolution(trigger),
            TriggerKind::Connector => self.connector(trigger),
            TriggerKind::System => self.system(trigger),
        };
        compiled.filter(|_| valid)
    }

    fn trade(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let wallets = self.selector(
            trigger.wallets.as_ref(),
            "wallets",
            Some(ListKind::Wallets),
            true,
            parse_id,
        );
        let markets = self.selector(
            trigger.markets.as_ref(),
            "markets",
            Some(ListKind::Markets),
            true,
            parse_id,
        );
        let tokens = self.selector(
            trigger.tokens.as_ref(),
            "tokens",
            Some(ListKind::Tokens),
            true,
            parse_id,
        );
        let tags = self.selector(
            trigger.tags.as_ref(),
            "tags",
            Some(ListKind::Tags),
            true,
            parse_id,
        );
        let side = match trigger.side {
            None | Some(TriggerSide::Either) => Some(None),
            Some(TriggerSide::Buy) => Some(Some(Side::Buy)),
            Some(TriggerSide::Sell) => Some(Some(Side::Sell)),
            Some(TriggerSide::Bid | TriggerSide::Ask) => {
                let problem = RuleProblem::Invalid("trades take buy, sell or either".to_owned());
                self.error("/trigger/side", problem);
                None
            }
        };
        let role = match trigger.role {
            None | Some(RoleParam::Either) => None,
            Some(RoleParam::Taker) => Some(Role::Taker),
            Some(RoleParam::Maker) => Some(Role::Maker),
        };
        Some(CompiledTrigger::Trade {
            wallets: wallets?,
            markets: markets?,
            tokens: tokens?,
            tags: tags?,
            side: side?,
            role,
        })
    }

    fn position(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let wallets =
            self.required_selector(trigger.wallets.as_ref(), "wallets", ListKind::Wallets);
        let actions = match &trigger.actions {
            None => Some(POSITION_ACTIONS.to_vec()),
            Some(actions) if actions.is_empty() => {
                self.error("/trigger/actions", RuleProblem::Empty);
                None
            }
            Some(actions) => Some(
                POSITION_ACTIONS
                    .into_iter()
                    .filter(|action| actions.contains(action))
                    .collect(),
            ),
        };
        Some(CompiledTrigger::PositionChanged {
            wallets: wallets?,
            actions: actions?,
        })
    }

    fn price_move(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let tokens = self.required_selector(trigger.tokens.as_ref(), "tokens", ListKind::Tokens);
        let price = self.required(trigger.price, "price");
        let direction = match self.required(trigger.direction, "direction") {
            Some(Direction::Up) => Some(MoveDirection::Up),
            Some(Direction::Down) => Some(MoveDirection::Down),
            Some(Direction::Either) => Some(MoveDirection::Either),
            Some(Direction::Grow | Direction::Shrink) => {
                let problem = RuleProblem::Invalid("price moves go up, down or either".to_owned());
                self.error("/trigger/direction", problem);
                None
            }
            None => None,
        };
        let delta = self.required(trigger.delta, "delta").and_then(|delta| {
            self.positive(i64::from(delta.as_micros()), "/trigger/delta")
                .then_some(delta)
        });
        let window = self.window(trigger.window);
        Some(CompiledTrigger::BookPriceMove {
            tokens: tokens?,
            price: price?,
            direction: direction?,
            delta: delta?,
            window: window?,
        })
    }

    fn depth_change(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let tokens = self.required_selector(trigger.tokens.as_ref(), "tokens", ListKind::Tokens);
        let side = match self.required(trigger.side, "side") {
            Some(TriggerSide::Bid) => Some(BookSide::Bid),
            Some(TriggerSide::Ask) => Some(BookSide::Ask),
            Some(TriggerSide::Buy | TriggerSide::Sell | TriggerSide::Either) => {
                let problem = RuleProblem::Invalid("depth changes take bid or ask".to_owned());
                self.error("/trigger/side", problem);
                None
            }
            None => None,
        };
        let band = self.required(trigger.band, "band");
        let direction = match self.required(trigger.direction, "direction") {
            Some(Direction::Grow) => Some(DepthDirection::Grow),
            Some(Direction::Shrink) => Some(DepthDirection::Shrink),
            Some(Direction::Up | Direction::Down | Direction::Either) => {
                let problem = RuleProblem::Invalid("depth changes grow or shrink".to_owned());
                self.error("/trigger/direction", problem);
                None
            }
            None => None,
        };
        let delta_usd = self
            .required(trigger.delta_usd, "delta_usd")
            .and_then(|delta| {
                self.positive(delta.as_micros(), "/trigger/delta_usd")
                    .then_some(delta)
            });
        let window = self.window(trigger.window);
        Some(CompiledTrigger::BookDepthChange {
            tokens: tokens?,
            side: side?,
            band_width: band?.width,
            direction: direction?,
            delta_usd: delta_usd?,
            window: window?,
        })
    }

    fn resolution(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let markets = self.selector(
            trigger.markets.as_ref(),
            "markets",
            Some(ListKind::Markets),
            true,
            parse_id,
        );
        let tags = self.selector(
            trigger.tags.as_ref(),
            "tags",
            Some(ListKind::Tags),
            true,
            parse_id,
        );
        let stages = match &trigger.stages {
            None => Some(ResolutionStage::ALL.to_vec()),
            Some(stages) if stages.is_empty() => {
                self.error("/trigger/stages", RuleProblem::Empty);
                None
            }
            Some(stages) => {
                let mut stages = stages.clone();
                stages.sort_unstable();
                stages.dedup();
                Some(stages)
            }
        };
        Some(CompiledTrigger::MarketResolution {
            markets: markets?,
            tags: tags?,
            stages: stages?,
        })
    }

    fn connector(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let refs = self.refs;
        let sources = self
            .required(trigger.sources.as_ref(), "sources")
            .and_then(|sources| {
                self.selector(Some(sources), "sources", None, true, |text| {
                    let id = parse_id::<SourceId>(text)?;
                    if refs.has_source(id) {
                        Ok(id)
                    } else {
                        Err(RuleProblem::NotFound)
                    }
                })
                .flatten()
            });
        let event_kinds = match &trigger.event_kinds {
            None => Some(Vec::new()),
            Some(kinds) => self.kind_list(kinds).map(|kinds| {
                let mut kinds = kinds.to_vec();
                kinds.sort_unstable();
                kinds.dedup();
                kinds
            }),
        };
        let wallets = self.selector(
            trigger.wallets.as_ref(),
            "wallets",
            Some(ListKind::Wallets),
            true,
            parse_id,
        );
        let markets = self.selector(
            trigger.markets.as_ref(),
            "markets",
            Some(ListKind::Markets),
            true,
            parse_id,
        );
        Some(CompiledTrigger::Connector {
            sources: sources?,
            event_kinds: event_kinds?,
            wallets: wallets?,
            markets: markets?,
        })
    }

    fn system(&mut self, trigger: &Trigger) -> Option<CompiledTrigger> {
        let Some(patterns) = &trigger.event_kinds else {
            return Some(CompiledTrigger::System { kinds: Vec::new() });
        };
        let patterns = self.kind_list(patterns)?;
        let mut kinds = Vec::with_capacity(patterns.len());
        let mut valid = true;
        for (index, pattern) in patterns.iter().enumerate() {
            let known = SYSTEM_KINDS
                .into_iter()
                .find(|kind| matches!(pattern, KindPattern::Exact(exact) if exact.as_str() == kind.as_str()));
            match known {
                Some(kind) if !kinds.contains(&kind) => kinds.push(kind),
                Some(_) => {}
                None => {
                    let problem = RuleProblem::Invalid(
                        "expected a system kind such as system.flood".to_owned(),
                    );
                    self.error(format!("/trigger/event_kinds/{index}"), problem);
                    valid = false;
                }
            }
        }
        valid.then_some(CompiledTrigger::System { kinds })
    }

    /// `kinds` if it holds 1 to 500 patterns.
    fn kind_list<'k>(&mut self, kinds: &'k [KindPattern]) -> Option<&'k [KindPattern]> {
        if kinds.is_empty() {
            self.error("/trigger/event_kinds", RuleProblem::Empty);
            return None;
        }
        if kinds.len() > MAX_LIST_VALUES {
            let problem = RuleProblem::TooMany {
                max: MAX_LIST_VALUES,
            };
            self.error("/trigger/event_kinds", problem);
            return None;
        }
        Some(kinds)
    }

    /// Whether `micros` is above zero, reporting it at `at` when not.
    fn positive(&mut self, micros: i64, at: &str) -> bool {
        if micros <= 0 {
            self.error(at, RuleProblem::NotPositive);
        }
        micros > 0
    }

    /// A required detector window from the fixed set.
    fn window(&mut self, window: Option<RuleDuration>) -> Option<Duration> {
        let window = self.required(window, "window")?.as_duration();
        if DETECTOR_WINDOWS.contains(&window.as_secs()) {
            Some(window)
        } else {
            let problem = RuleProblem::Window(DETECTOR_WINDOW_NAMES);
            self.error("/trigger/window", problem);
            None
        }
    }

    /// A subject that must be ids or a list.
    fn required_selector<T: Ord + std::str::FromStr>(
        &mut self,
        subjects: Option<&Subjects>,
        name: &str,
        list: ListKind,
    ) -> Option<Selector<T>>
    where
        T::Err: fmt::Display,
    {
        let subjects = self.required(subjects, name)?;
        self.selector(Some(subjects), name, Some(list), false, parse_id)
            .flatten()
    }

    /// The selector `name`: `Some(None)` when absent, `None` after reporting a problem.
    /// `list` is the list kind it takes, if any; `any` whether `"any"` is allowed.
    fn selector<T: Ord>(
        &mut self,
        subjects: Option<&Subjects>,
        name: &str,
        list: Option<ListKind>,
        any: bool,
        parse: impl Fn(&str) -> Result<T, RuleProblem>,
    ) -> Option<Option<Selector<T>>> {
        let at = format!("/trigger/{name}");
        let Some(subjects) = subjects else {
            return Some(None);
        };
        match subjects {
            Subjects::Any if any => {
                if self.any_at.is_none() {
                    self.any_at = Some(at);
                }
                Some(Some(Selector::Any))
            }
            Subjects::Any => {
                self.error(
                    at,
                    RuleProblem::NotAllowed("this trigger needs ids or a list"),
                );
                None
            }
            Subjects::List(id) => {
                let at = format!("{at}/list");
                let found = self.refs.list(*id);
                match (list, found) {
                    (None, _) => self.error(at, RuleProblem::NotAllowed("takes ids or \"any\"")),
                    (Some(_), None) => self.error(at, RuleProblem::NotFound),
                    (Some(expected), Some(found)) if expected != found => {
                        self.error(at, RuleProblem::WrongListKind { expected, found });
                    }
                    (Some(_), Some(_)) => return Some(Some(Selector::List(*id))),
                }
                None
            }
            Subjects::Ids(ids) => {
                let at = format!("{at}/ids");
                if ids.is_empty() {
                    self.error(at, RuleProblem::Empty);
                    return None;
                }
                if ids.len() > MAX_LIST_VALUES {
                    self.error(
                        at,
                        RuleProblem::TooMany {
                            max: MAX_LIST_VALUES,
                        },
                    );
                    return None;
                }
                let mut parsed = Vec::with_capacity(ids.len());
                let mut valid = true;
                for (index, text) in ids.iter().enumerate() {
                    match parse(text) {
                        Ok(id) => parsed.push(id),
                        Err(problem) => {
                            self.error(format!("{at}/{index}"), problem);
                            valid = false;
                        }
                    }
                }
                parsed.sort_unstable();
                parsed.dedup();
                valid.then_some(Some(Selector::Ids(parsed)))
            }
        }
    }

    /// A condition tree at pointer `at`, its root at `depth`; `leaves` counts the tree's
    /// leaves so far.
    fn condition(
        &mut self,
        condition: &Condition,
        kind: TriggerKind,
        at: &str,
        depth: usize,
        leaves: &mut usize,
    ) -> Option<Predicate> {
        if depth > MAX_DEPTH {
            self.error(at, RuleProblem::TooDeep { max: MAX_DEPTH });
            return None;
        }
        match condition {
            Condition::All(children) => self
                .children(children, kind, &format!("{at}/all"), depth, leaves)
                .map(Predicate::All),
            Condition::Any(children) => self
                .children(children, kind, &format!("{at}/any"), depth, leaves)
                .map(Predicate::Any),
            Condition::Not(child) => self
                .condition(child, kind, &format!("{at}/not"), depth + 1, leaves)
                .map(|child| Predicate::Not(Box::new(child))),
            Condition::Leaf(leaf) => {
                *leaves += 1;
                if *leaves == MAX_LEAVES + 1 {
                    self.error(at, RuleProblem::TooMany { max: MAX_LEAVES });
                }
                self.leaf(leaf, kind, at)
            }
        }
    }

    fn children(
        &mut self,
        children: &[Condition],
        kind: TriggerKind,
        at: &str,
        depth: usize,
        leaves: &mut usize,
    ) -> Option<Vec<Predicate>> {
        if children.is_empty() {
            self.error(at, RuleProblem::Empty);
            return None;
        }
        if children.len() > MAX_CHILDREN {
            self.error(at, RuleProblem::TooMany { max: MAX_CHILDREN });
        }
        let compiled: Vec<_> = children
            .iter()
            .enumerate()
            .map(|(index, child)| {
                self.condition(child, kind, &format!("{at}/{index}"), depth + 1, leaves)
            })
            .collect();
        compiled.into_iter().collect()
    }

    fn leaf(&mut self, leaf: &Leaf, kind: TriggerKind, at: &str) -> Option<Predicate> {
        if !leaf.field.applies_to(kind) {
            self.error(format!("{at}/field"), RuleProblem::NotForTrigger(kind));
            return None;
        }
        if !leaf.field.allows(leaf.op) {
            self.error(format!("{at}/op"), RuleProblem::WrongOp(leaf.op));
            return None;
        }
        let at = format!("{at}/value");
        let field_type = leaf.field.field_type();
        let value = match (&leaf.value, field_type) {
            (Some(_), FieldType::Bool) => {
                let problem = RuleProblem::NotAllowed("is_true and is_false take no value");
                self.error(at, problem);
                return None;
            }
            (None, FieldType::Bool) => {
                let test = Test::Bool(leaf.op == Op::IsTrue);
                return Some(Predicate::Test(FieldTest {
                    field: leaf.field.clone(),
                    test,
                }));
            }
            (Some(Value::Null), _) => {
                self.error(at, RuleProblem::Null);
                return None;
            }
            (Some(value), _) => value,
            (None, _) => {
                self.error(at, RuleProblem::Required);
                return None;
            }
        };
        let test = match field_type {
            FieldType::Usd => self.number::<Usdc>(leaf.op, value, &at, Usdc::as_micros),
            FieldType::SignedUsd => {
                self.number::<SignedUsdc>(leaf.op, value, &at, SignedUsdc::as_micros)
            }
            FieldType::Price => {
                self.number::<Price>(leaf.op, value, &at, |price| i64::from(price.as_micros()))
            }
            FieldType::Shares => self.number::<Shares>(leaf.op, value, &at, Shares::as_micros),
            FieldType::Enum(values) => self.enumeration(values, leaf.op, value, &at),
            FieldType::Id(id_kind) => self.id_test(id_kind, leaf.op, value, &at),
            FieldType::TagSet => self.tags(leaf.op, value, &at),
            FieldType::Text => self.text(leaf.op, value, &at),
            FieldType::Time => self.time(leaf.op, value, &at),
            FieldType::Pct => {
                self.number::<Bps>(leaf.op, value, &at, |pct| i64::from(pct.as_bps()))
            }
            FieldType::Bool => None,
        }?;
        Some(Predicate::Test(FieldTest {
            field: leaf.field.clone(),
            test,
        }))
    }

    /// A string operand of at most 200 characters.
    fn string<'v>(&mut self, value: &'v Value, at: &str) -> Option<&'v str> {
        let Some(text) = value.as_str() else {
            self.error(at, RuleProblem::Invalid("expected a string".to_owned()));
            return None;
        };
        if text.chars().count() > MAX_STRING_CHARS {
            self.error(
                at,
                RuleProblem::TooLong {
                    max: MAX_STRING_CHARS,
                },
            );
            return None;
        }
        Some(text)
    }

    /// A list operand of 1 to 500 values.
    fn list<'v>(&mut self, value: &'v Value, at: &str) -> Option<&'v [Value]> {
        let Some(items) = value.as_array() else {
            self.error(at, RuleProblem::Invalid("expected a list".to_owned()));
            return None;
        };
        if items.is_empty() {
            self.error(at, RuleProblem::Empty);
            return None;
        }
        if items.len() > MAX_LIST_VALUES {
            self.error(
                at,
                RuleProblem::TooMany {
                    max: MAX_LIST_VALUES,
                },
            );
            return None;
        }
        Some(items)
    }

    /// Each item of a list operand parsed by `one`, sorted and without duplicates.
    fn each<T: Ord>(
        &mut self,
        value: &Value,
        at: &str,
        mut one: impl FnMut(&mut Self, &Value, &str) -> Option<T>,
    ) -> Option<Vec<T>> {
        let items = self.list(value, at)?;
        let parsed: Vec<_> = items
            .iter()
            .enumerate()
            .map(|(index, item)| one(self, item, &format!("{at}/{index}")))
            .collect();
        let mut parsed: Vec<T> = parsed.into_iter().collect::<Option<_>>()?;
        parsed.sort_unstable();
        parsed.dedup();
        Some(parsed)
    }

    fn decimal<T: FixedPoint>(
        &mut self,
        value: &Value,
        at: &str,
        micros: fn(T) -> i64,
    ) -> Option<i64> {
        let text = self.string(value, at)?;
        match parse_strict::<T>(text) {
            Ok(parsed) => Some(micros(parsed)),
            Err(error) => {
                self.error(at, RuleProblem::Invalid(format!("{text:?}: {error}")));
                None
            }
        }
    }

    fn number<T: FixedPoint>(
        &mut self,
        op: Op,
        value: &Value,
        at: &str,
        micros: fn(T) -> i64,
    ) -> Option<Test> {
        if op == Op::Between {
            let items = self.list(value, at)?;
            let [low, high] = items else {
                self.error(
                    at,
                    RuleProblem::Invalid("between takes [low, high]".to_owned()),
                );
                return None;
            };
            let low = self.decimal(low, &format!("{at}/0"), micros);
            let high = self.decimal(high, &format!("{at}/1"), micros);
            let (low, high) = (low?, high?);
            if low > high {
                self.error(at, RuleProblem::Invalid("low is above high".to_owned()));
                return None;
            }
            return Some(Test::Number(NumberTest::Between(low, high)));
        }
        let operand = self.decimal(value, at, micros)?;
        Some(Test::Number(match op {
            Op::Gt => NumberTest::Gt(operand),
            Op::Gte => NumberTest::Gte(operand),
            Op::Lt => NumberTest::Lt(operand),
            Op::Lte => NumberTest::Lte(operand),
            Op::CrossesAbove => NumberTest::CrossesAbove(operand),
            Op::CrossesBelow => NumberTest::CrossesBelow(operand),
            _ => NumberTest::Eq(operand),
        }))
    }

    fn enumeration(&mut self, values: EnumValues, op: Op, value: &Value, at: &str) -> Option<Test> {
        let one = |cx: &mut Self, value: &Value, at: &str| {
            let name = cx.string(value, at)?;
            let index = values.index(name);
            if index.is_none() {
                let expected = format!("expected one of {}", values.names.join(", "));
                cx.error(at, RuleProblem::Invalid(expected));
            }
            index
        };
        Some(Test::Enum(match op {
            Op::In => EnumTest::In(self.each(value, at, one)?),
            Op::NotIn => EnumTest::NotIn(self.each(value, at, one)?),
            Op::Ne => EnumTest::Ne(one(self, value, at)?),
            Op::Gt => EnumTest::Gt(one(self, value, at)?),
            Op::Gte => EnumTest::Gte(one(self, value, at)?),
            Op::Lt => EnumTest::Lt(one(self, value, at)?),
            Op::Lte => EnumTest::Lte(one(self, value, at)?),
            _ => EnumTest::Eq(one(self, value, at)?),
        }))
    }

    fn id_test(&mut self, kind: IdKind, op: Op, value: &Value, at: &str) -> Option<Test> {
        let refs = self.refs;
        let one = |cx: &mut Self, value: &Value, at: &str| {
            let text = cx.string(value, at)?;
            let parsed = match kind {
                IdKind::Wallet => parse_id(text).map(IdValue::Wallet),
                IdKind::Market => parse_id(text).map(IdValue::Market),
                IdKind::Token => parse_id(text).map(IdValue::Token),
                IdKind::Source => parse_id(text).and_then(|id| {
                    refs.has_source(id)
                        .then_some(IdValue::Source(id))
                        .ok_or(RuleProblem::NotFound)
                }),
            };
            parsed.map_err(|problem| cx.error(at, problem)).ok()
        };
        Some(Test::Id(match op {
            Op::In => IdTest::In(self.each(value, at, one)?),
            Op::NotIn => IdTest::NotIn(self.each(value, at, one)?),
            _ => IdTest::Eq(one(self, value, at)?),
        }))
    }

    fn tags(&mut self, op: Op, value: &Value, at: &str) -> Option<Test> {
        let tags = self.each(value, at, |cx, value, at| {
            let text = cx.string(value, at)?;
            parse_id::<Tag>(text)
                .map_err(|problem| cx.error(at, problem))
                .ok()
        })?;
        Some(Test::Tags(match op {
            Op::ContainsAll => TagTest::ContainsAll(tags),
            Op::ContainsNone => TagTest::ContainsNone(tags),
            _ => TagTest::ContainsAny(tags),
        }))
    }

    fn text(&mut self, op: Op, value: &Value, at: &str) -> Option<Test> {
        let nonempty = |cx: &mut Self, value: &Value, at: &str| {
            let text = cx.string(value, at)?;
            if text.is_empty() {
                cx.error(at, RuleProblem::Empty);
                return None;
            }
            Some(text.to_owned())
        };
        if op == Op::In {
            return Some(Test::Text(TextTest::In(self.each(value, at, nonempty)?)));
        }
        let text = nonempty(self, value, at)?;
        let lower = text.to_lowercase();
        Some(Test::Text(match op {
            Op::Eq => TextTest::Equals(text),
            Op::StartsWith => TextTest::StartsWith(lower),
            Op::Glob => {
                let (fixed, pattern) = match lower.strip_suffix('*') {
                    Some(prefix) => (prefix, TextPattern::Prefix(prefix.to_owned())),
                    None => (lower.as_str(), TextPattern::Exact(lower.clone())),
                };
                if fixed.contains('*') {
                    let problem = RuleProblem::Invalid("only a trailing * is allowed".to_owned());
                    self.error(at, problem);
                    return None;
                }
                TextTest::Glob(pattern)
            }
            _ => TextTest::Contains(lower),
        }))
    }

    fn time(&mut self, op: Op, value: &Value, at: &str) -> Option<Test> {
        let text = self.string(value, at)?;
        let test = match op {
            Op::Within => text
                .parse::<RuleDuration>()
                .map(|within| TimeTest::Within(within.as_duration()))
                .map_err(|error| error.to_string()),
            Op::Before => parse_rfc3339(text)
                .map(TimeTest::Before)
                .map_err(|error| error.to_string()),
            _ => parse_rfc3339(text)
                .map(TimeTest::After)
                .map_err(|error| error.to_string()),
        };
        match test {
            Ok(test) => Some(Test::Time(test)),
            Err(error) => {
                self.error(at, RuleProblem::Invalid(format!("{text:?}: {error}")));
                None
            }
        }
    }

    fn frequency(
        &mut self,
        frequency: Option<&Frequency>,
        kind: TriggerKind,
        detector_window: Option<Duration>,
    ) -> Option<CompiledFrequency> {
        let every_time = Frequency::EVERY_TIME;
        let frequency = frequency.unwrap_or(&every_time);
        let mut valid = true;
        let mode = match frequency.mode {
            FrequencyMode::EveryTime | FrequencyMode::Once => Some({
                if frequency.window.is_some() {
                    self.error(
                        "/frequency/window",
                        RuleProblem::NotAllowed("window is for cooldown"),
                    );
                    valid = false;
                }
                if !frequency.group_by.is_empty() {
                    let problem = RuleProblem::NotAllowed("group_by is for cooldown");
                    self.error("/frequency/group_by", problem);
                    valid = false;
                }
                if frequency.mode == FrequencyMode::Once {
                    FireMode::Once
                } else {
                    FireMode::EveryTime
                }
            }),
            FrequencyMode::Cooldown => {
                let window = match frequency.window {
                    None => {
                        self.error("/frequency/window", RuleProblem::Required);
                        None
                    }
                    Some(window) => {
                        self.within(window, (SECOND, WEEK), ("1s", "7d"), "/frequency/window")
                    }
                };
                let mut group_by = Vec::with_capacity(frequency.group_by.len());
                for (index, key) in frequency.group_by.iter().enumerate() {
                    if kind.group_keys().contains(key) {
                        group_by.push(*key);
                    } else {
                        self.error(
                            format!("/frequency/group_by/{index}"),
                            RuleProblem::NotForTrigger(kind),
                        );
                        valid = false;
                    }
                }
                group_by.sort_unstable();
                group_by.dedup();
                window.map(|window| FireMode::Cooldown { window, group_by })
            }
        };
        let max_fires = match frequency.max_fires.map(NonZeroU32::new) {
            None => None,
            Some(Some(max)) => Some(max),
            Some(None) => {
                let problem = RuleProblem::OutOfRange {
                    min: "1",
                    max: "4294967295",
                };
                self.error("/frequency/max_fires", problem);
                valid = false;
                None
            }
        };
        let max_age = match frequency.max_age {
            Some(age) => {
                let age = self.within(
                    age,
                    (10 * SECOND, HOUR),
                    ("10s", "1h"),
                    "/frequency/max_age",
                );
                valid &= age.is_some();
                age
            }
            None if matches!(kind, TriggerKind::Trade | TriggerKind::PositionChanged) => {
                Some(DEFAULT_MAX_AGE)
            }
            None => None,
        };
        let rearm = if kind.is_detector() {
            let clear_after = match frequency.clear_after {
                Some(after) => self.within(
                    after,
                    (SECOND, HOUR),
                    ("1s", "1h"),
                    "/frequency/clear_after",
                ),
                None => detector_window,
            };
            valid &= clear_after.is_some() || detector_window.is_none();
            clear_after.map(|clear_after| Rearm {
                clear_after,
                clear_ratio: frequency.clear_ratio.unwrap_or(Ratio::DEFAULT_CLEAR),
            })
        } else {
            for (name, set) in [
                ("clear_after", frequency.clear_after.is_some()),
                ("clear_ratio", frequency.clear_ratio.is_some()),
            ] {
                if set {
                    self.error(
                        format!("/frequency/{name}"),
                        RuleProblem::NotForTrigger(kind),
                    );
                    valid = false;
                }
            }
            None
        };
        valid.then_some(CompiledFrequency {
            mode: mode?,
            max_fires,
            max_age,
            rearm,
        })
    }

    /// `duration` if it is within `bounds`, else `None` after reporting it at `at`.
    fn within(
        &mut self,
        duration: RuleDuration,
        (low, high): (Duration, Duration),
        (min, max): (&'static str, &'static str),
        at: &str,
    ) -> Option<Duration> {
        let duration = duration.as_duration();
        if (low..=high).contains(&duration) {
            Some(duration)
        } else {
            self.error(at, RuleProblem::OutOfRange { min, max });
            None
        }
    }

    fn severity(
        &mut self,
        spec: Option<&SeveritySpec>,
        kind: TriggerKind,
    ) -> Option<CompiledSeverity> {
        let event_severity = matches!(kind, TriggerKind::Connector | TriggerKind::System);
        match spec {
            None if event_severity => Some(CompiledSeverity::FromEvent),
            None => Some(CompiledSeverity::Fixed(Severity::Info)),
            Some(SeveritySpec::Fixed(level)) => Some(CompiledSeverity::Fixed(*level)),
            Some(SeveritySpec::FromEvent) if event_severity => Some(CompiledSeverity::FromEvent),
            Some(SeveritySpec::FromEvent) => {
                self.error("/severity", RuleProblem::NoEventSeverity);
                None
            }
            Some(SeveritySpec::Tiered(tiered)) => {
                if tiered.tiers.len() > MAX_TIERS {
                    self.error("/severity/tiers", RuleProblem::TooMany { max: MAX_TIERS });
                }
                let tiers: Vec<_> = tiered
                    .tiers
                    .iter()
                    .enumerate()
                    .map(|(index, tier)| {
                        let mut leaves = 0;
                        let at = format!("/severity/tiers/{index}/when");
                        self.condition(&tier.when, kind, &at, 1, &mut leaves)
                            .map(|when| (when, tier.level))
                    })
                    .collect();
                Some(CompiledSeverity::Tiered {
                    default: tiered.default,
                    tiers: tiers.into_iter().collect::<Option<_>>()?,
                })
            }
        }
    }

    fn routes(
        &mut self,
        routes: Option<&[Route]>,
        kind: TriggerKind,
    ) -> Option<Vec<CompiledRoute>> {
        // The cap counts the routes the rule ends up with, auto_route ones included.
        let auto: Vec<Route>;
        let (routes, written) = match routes {
            Some(routes) => (routes, true),
            None => {
                auto = self
                    .refs
                    .auto_route()
                    .iter()
                    .copied()
                    .map(Route::to)
                    .collect();
                (auto.as_slice(), false)
            }
        };
        if routes.len() > MAX_ROUTES {
            self.error("/routes", RuleProblem::TooMany { max: MAX_ROUTES });
        }
        let compiled: Vec<_> = routes
            .iter()
            .enumerate()
            .map(|(index, route)| {
                let at = if written {
                    format!("/routes/{index}")
                } else {
                    "/routes".to_owned()
                };
                self.route(route, kind, &at)
            })
            .collect();
        compiled.into_iter().collect()
    }

    fn route(&mut self, route: &Route, kind: TriggerKind, at: &str) -> Option<CompiledRoute> {
        let refs = self.refs;
        let Some(destination) = refs.destination(route.destination) else {
            self.error(format!("{at}/destination"), RuleProblem::NotFound);
            return None;
        };
        let class = destination.class;
        let machine = class == DestinationClass::Machine;
        let mut valid = true;
        let delivery = route
            .delivery
            .map_or(DeliveryMode::Immediate, |delivery| delivery.mode);
        if machine && delivery == DeliveryMode::Digest {
            self.error(format!("{at}/delivery/mode"), RuleProblem::DigestOnMachine);
            valid = false;
        }
        let quiet = route.quiet.unwrap_or(if machine {
            RouteQuiet::Ignore
        } else {
            RouteQuiet::Inherit
        });
        let behaviour = match quiet {
            RouteQuiet::Inherit => destination.inherited_quiet,
            RouteQuiet::Ignore => None,
            RouteQuiet::Skip => Some(QuietBehaviour::Skip),
            RouteQuiet::Digest => Some(QuietBehaviour::Digest),
            RouteQuiet::Silent => Some(QuietBehaviour::Silent),
        };
        if machine && behaviour == Some(QuietBehaviour::Digest) {
            self.error(format!("{at}/quiet"), RuleProblem::DigestOnMachine);
            valid = false;
        }
        if machine {
            // Machine payloads carry the full facts and read only include_event (A §7.5).
            let style = route.format.as_ref().and_then(|format| format.style);
            let fields = route
                .format
                .as_ref()
                .and_then(|format| format.fields.as_ref());
            for (set, pointer) in [
                (route.silent_below.is_some(), format!("{at}/silent_below")),
                (style.is_some(), format!("{at}/format/style")),
                (fields.is_some(), format!("{at}/format/fields")),
            ] {
                if set {
                    self.error(pointer, RuleProblem::HumanOnly);
                    valid = false;
                }
            }
        }
        if let Some(mention) = &route.mention {
            if mention.roles.is_empty() && mention.users.is_empty() {
                self.error(format!("{at}/mention"), RuleProblem::Empty);
                valid = false;
            }
            for (name, ids, allowed) in [
                ("roles", &mention.roles, destination.mention_roles),
                ("users", &mention.users, destination.mention_users),
            ] {
                for (index, id) in ids.iter().enumerate() {
                    if !allowed.contains(id) {
                        self.error(
                            format!("{at}/mention/{name}/{index}"),
                            RuleProblem::MentionNotAllowed,
                        );
                        valid = false;
                    }
                }
            }
        }
        let fields = route
            .format
            .as_ref()
            .and_then(|format| format.fields.as_ref());
        for (index, field) in fields.into_iter().flatten().enumerate() {
            if !field.applies_to(kind) {
                self.error(
                    format!("{at}/format/fields/{index}"),
                    RuleProblem::NotForTrigger(kind),
                );
                valid = false;
            }
        }
        valid.then(|| CompiledRoute {
            destination: route.destination,
            class,
            min_severity: route.min_severity.unwrap_or(Severity::Info),
            delivery,
            quiet,
            silent_below: route.silent_below,
            notify_clear: route.notify_clear.unwrap_or(true),
            mention: route.mention.clone(),
            format: route.format.clone(),
        })
    }

    fn labels(&mut self, labels: &[Label]) -> Vec<Label> {
        if labels.len() > MAX_LABELS {
            self.error("/labels", RuleProblem::TooMany { max: MAX_LABELS });
        }
        let mut labels = labels.to_vec();
        labels.sort_unstable();
        labels.dedup();
        labels
    }
}
