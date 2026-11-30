//! Connector events (A §4, §8.2).
//!
//! A body is read in two steps. Deserialising gives a [`ConnectorEventIn`]: any JSON object,
//! with duplicate keys refused at every depth. [`ConnectorEventIn::parse`] then checks every
//! field and cap and returns a [`ConnectorEvent`] or every problem it found, each with the JSON
//! pointer of its field, so one 422 names them all (A §8.2). Only `kind` and `title` are
//! required. `ItemOutcome`'s variants are frozen (BUILD-PLAN 0.1).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Number, Value};
use url::Url;

use crate::clock::UtcMillis;
use crate::event::fact::ContentHash;
use crate::event::json::canonical_object;
use crate::event::kinds::{MarketLink, Tag, TextError};
use crate::ids::{ConditionId, EventId, IdError, TokenId, Wallet};
use crate::money::{ParseMoneyError, SignedUsdc, parse_strict};
use crate::severity::Severity;
use crate::time::parse_rfc3339;

/// The most characters in `kind`.
pub const KIND_MAX_CHARS: usize = 64;
/// The most characters in `title`.
pub const TITLE_MAX_CHARS: usize = 200;
/// The most characters in `body`.
pub const BODY_MAX_CHARS: usize = 2_000;
/// The most entries in `tags`.
pub const TAGS_MAX: usize = 10;
/// The most characters in one tag.
pub const TAG_MAX_CHARS: usize = 32;
/// The most entries in `amounts`.
pub const AMOUNTS_MAX: usize = 8;
/// The most characters in `subject.url`.
pub const URL_MAX_CHARS: usize = 2_048;
/// The most bytes of `data`, measured as canonical JSON.
pub const DATA_MAX_BYTES: usize = 4_096;

/// The top-level fields of a connector event.
const FIELDS: [&str; 10] = [
    "kind",
    "title",
    "dedup_key",
    "severity",
    "occurred_at",
    "body",
    "subject",
    "tags",
    "amounts",
    "data",
];

/// A connector event body as received: a JSON object with no duplicate key at any depth, not
/// yet validated. [`parse`](Self::parse) rejects unknown fields along with every other problem.
#[derive(Debug)]
pub struct ConnectorEventIn(Map<String, Value>);

impl<'de> Deserialize<'de> for ConnectorEventIn {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.deserialize_any(StrictVisitor)? {
            Value::Object(fields) => Ok(Self(fields)),
            _ => Err(de::Error::custom("an event must be a JSON object")),
        }
    }
}

/// What is wrong with one field of a connector event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// A required field is missing.
    #[error("required")]
    Required,
    /// Not a field of this object.
    #[error("unknown field")]
    UnknownField,
    /// Not a JSON string (`null` included).
    #[error("must be a string")]
    NotAString,
    /// Not a JSON object.
    #[error("must be an object")]
    NotAnObject,
    /// Not a JSON array.
    #[error("must be an array")]
    NotAnArray,
    /// An empty string where text is required.
    #[error("must not be empty")]
    Empty,
    /// More characters than the field allows.
    #[error("longer than {max} characters")]
    TooLong {
        /// The most characters allowed.
        max: usize,
    },
    /// More entries than the field allows.
    #[error("more than {max} entries")]
    TooMany {
        /// The most entries allowed.
        max: usize,
    },
    /// More bytes than the field allows.
    #[error("larger than {max} bytes")]
    TooLarge {
        /// The most bytes allowed.
        max: usize,
    },
    /// The same value twice.
    #[error("duplicate")]
    Duplicate,
    /// A control character in text that must have none.
    #[error("must not contain control characters")]
    ControlCharacter,
    /// Not a kind: dot-separated segments of `a-z`, `0-9`, `_` and `-`.
    #[error("must be dot-separated segments of a-z, 0-9, _ and -")]
    BadKind,
    /// Not an amount name: 1 to 32 of `a-z`, `0-9` and `_`.
    #[error("must be 1 to 32 of a-z, 0-9 and _")]
    BadAmountName,
    /// Not one of `info`, `warn`, `error` or `critical`.
    #[error("must be info, warn, error or critical")]
    BadSeverity,
    /// Not an RFC 3339 timestamp with an offset within the years 0000 to 9999.
    #[error("must be an RFC 3339 timestamp with an offset")]
    BadTime,
    /// Not a plain decimal with at most 6 places.
    #[error("not a decimal amount: {0}")]
    BadAmount(ParseMoneyError),
    /// Not a wallet, condition or token id.
    #[error("not a valid id: {0}")]
    BadId(IdError),
    /// Not an absolute URL.
    #[error("not a valid URL")]
    BadUrl,
    /// A URL whose scheme is not `https`.
    #[error("must be an https URL")]
    NotHttps,
    /// A `subject.market` naming neither a condition nor a token.
    #[error("needs a condition_id or a token_id")]
    MarketWithoutId,
}

/// One problem of a connector event: the JSON pointer of its field within the event, such as
/// `/amounts/fee`, and what is wrong there. A batch prefixes `/events/<index>`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{pointer}: {problem}")]
pub struct FieldError {
    /// The field's JSON pointer (RFC 6901).
    pub pointer: String,
    /// What is wrong with it.
    pub problem: Problem,
}

impl ConnectorEventIn {
    /// Checks every field and cap of A §4 and applies the defaults: severity `info`,
    /// `occurred_at` the receive time, and for an absent `dedup_key` a server-assigned key of
    /// `id`, so the event is never deduplicated. The content hash covers what the client sent
    /// and nothing defaulted here, so a retried keyed event hashes the same whenever it arrives.
    ///
    /// # Errors
    ///
    /// Every problem found, unknown fields included, each with its field's JSON pointer.
    pub fn parse(
        self,
        id: EventId,
        received_at: UtcMillis,
    ) -> Result<ConnectorEvent, Vec<FieldError>> {
        let fields = &self.0;
        let mut errors = Vec::new();
        reject_unknown(fields, "", &FIELDS, &mut errors);

        let kind = required(fields, "kind", &mut errors, |value| {
            string(value)?.parse::<ConnectorKind>()
        });
        let title = required(fields, "title", &mut errors, |value| {
            text(value, TITLE_MAX_CHARS).map(str::to_owned)
        });
        let dedup_key = optional(fields, "", "dedup_key", &mut errors, |value| {
            string(value)?.parse::<DedupKey>()
        })
        .map(|key| key.unwrap_or(DedupKey(DedupRepr::Assigned(id))));
        let severity = optional(fields, "", "severity", &mut errors, |value| {
            string(value)?
                .parse::<Severity>()
                .map_err(|_| Problem::BadSeverity)
        })
        .map(|severity| severity.unwrap_or(Severity::Info));
        let occurred_at = optional(fields, "", "occurred_at", &mut errors, |value| {
            parse_rfc3339(string(value)?).map_err(|_| Problem::BadTime)
        })
        .map(|at| at.unwrap_or(received_at));
        let body = optional(fields, "", "body", &mut errors, |value| {
            let body = string(value)?;
            if body.chars().count() > BODY_MAX_CHARS {
                return Err(Problem::TooLong {
                    max: BODY_MAX_CHARS,
                });
            }
            Ok(body.to_owned())
        });
        let subject = fields
            .get("subject")
            .map_or(Some(Subject::default()), |value| {
                parse_subject(value, &mut errors)
            });
        let tags = fields
            .get("tags")
            .map_or(Some(Vec::new()), |value| parse_tags(value, &mut errors));
        let amounts = fields
            .get("amounts")
            .map_or(Some(BTreeMap::new()), |value| {
                parse_amounts(value, &mut errors)
            });
        let data =
            optional(fields, "", "data", &mut errors, parse_data).map(Option::unwrap_or_default);

        let (
            Some(kind),
            Some(title),
            Some(dedup_key),
            Some(severity),
            Some(occurred_at),
            Some(body),
            Some(subject),
            Some(tags),
            Some(amounts),
            Some(data),
        ) = (
            kind,
            title,
            dedup_key,
            severity,
            occurred_at,
            body,
            subject,
            tags,
            amounts,
            data,
        )
        else {
            return Err(errors);
        };
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(ConnectorEvent {
            kind,
            title,
            dedup_key,
            severity,
            occurred_at,
            body,
            subject,
            market: MarketLink::Unknown,
            tags,
            amounts,
            data,
            content_hash: ContentHash::of_object(fields),
        })
    }
}

/// `base` followed by the reference token `name`, escaped per RFC 6901.
fn pointer(base: &str, name: &str) -> String {
    format!("{base}/{}", name.replace('~', "~0").replace('/', "~1"))
}

/// Records every key of `fields` not in `allowed`.
fn reject_unknown(
    fields: &Map<String, Value>,
    base: &str,
    allowed: &[&str],
    errors: &mut Vec<FieldError>,
) {
    for name in fields
        .keys()
        .filter(|name| !allowed.contains(&name.as_str()))
    {
        errors.push(FieldError {
            pointer: pointer(base, name),
            problem: Problem::UnknownField,
        });
    }
}

/// The top-level field `name` parsed by `parse`, or `None` after recording why not.
fn required<'a, T>(
    fields: &'a Map<String, Value>,
    name: &str,
    errors: &mut Vec<FieldError>,
    parse: impl FnOnce(&'a Value) -> Result<T, Problem>,
) -> Option<T> {
    let result = fields.get(name).ok_or(Problem::Required).and_then(parse);
    record(errors, || pointer("", name), result)
}

/// The field `name` under `base` parsed by `parse`: `Some(None)` when absent, `None` after
/// recording why it is invalid.
fn optional<'a, T>(
    fields: &'a Map<String, Value>,
    base: &str,
    name: &str,
    errors: &mut Vec<FieldError>,
    parse: impl FnOnce(&'a Value) -> Result<T, Problem>,
) -> Option<Option<T>> {
    match fields.get(name) {
        None => Some(None),
        Some(value) => record(errors, || pointer(base, name), parse(value)).map(Some),
    }
}

/// `result`'s value, or `None` after recording its problem at `at()`.
fn record<T>(
    errors: &mut Vec<FieldError>,
    at: impl FnOnce() -> String,
    result: Result<T, Problem>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(problem) => {
            errors.push(FieldError {
                pointer: at(),
                problem,
            });
            None
        }
    }
}

fn string(value: &Value) -> Result<&str, Problem> {
    value.as_str().ok_or(Problem::NotAString)
}

/// A string of 1 to `max` characters.
fn text(value: &Value, max: usize) -> Result<&str, Problem> {
    let text = string(value)?;
    if text.is_empty() {
        return Err(Problem::Empty);
    }
    if text.chars().count() > max {
        return Err(Problem::TooLong { max });
    }
    Ok(text)
}

fn parse_subject(value: &Value, errors: &mut Vec<FieldError>) -> Option<Subject> {
    let base = "/subject";
    let Some(fields) = value.as_object() else {
        return record(errors, || base.to_owned(), Err(Problem::NotAnObject));
    };
    reject_unknown(fields, base, &["market", "wallet", "url"], errors);
    let market = match fields.get("market") {
        None => Some(None),
        Some(value) => parse_market(value, errors).map(Some),
    };
    let wallet = optional(fields, base, "wallet", errors, |value| {
        string(value)?.parse::<Wallet>().map_err(Problem::BadId)
    });
    let url = optional(fields, base, "url", errors, |value| {
        let url = Url::parse(text(value, URL_MAX_CHARS)?).map_err(|_| Problem::BadUrl)?;
        if url.scheme() == "https" {
            Ok(url)
        } else {
            Err(Problem::NotHttps)
        }
    });
    Some(Subject {
        market: market?,
        wallet: wallet?,
        url: url?,
    })
}

fn parse_market(value: &Value, errors: &mut Vec<FieldError>) -> Option<MarketSubject> {
    let base = "/subject/market";
    let Some(fields) = value.as_object() else {
        return record(errors, || base.to_owned(), Err(Problem::NotAnObject));
    };
    reject_unknown(fields, base, &["condition_id", "token_id"], errors);
    let condition = optional(fields, base, "condition_id", errors, |value| {
        string(value)?
            .parse::<ConditionId>()
            .map_err(Problem::BadId)
    });
    let token = optional(fields, base, "token_id", errors, |value| {
        string(value)?.parse::<TokenId>().map_err(Problem::BadId)
    });
    let market = match (condition?, token?) {
        (Some(condition_id), Some(token_id)) => Ok(MarketSubject::ConditionAndToken {
            condition_id,
            token_id,
        }),
        (Some(condition_id), None) => Ok(MarketSubject::Condition(condition_id)),
        (None, Some(token_id)) => Ok(MarketSubject::Token(token_id)),
        (None, None) => Err(Problem::MarketWithoutId),
    };
    record(errors, || base.to_owned(), market)
}

fn parse_tags(value: &Value, errors: &mut Vec<FieldError>) -> Option<Vec<Tag>> {
    let base = "/tags";
    let items = match value.as_array() {
        None => Err(Problem::NotAnArray),
        Some(items) if items.len() > TAGS_MAX => Err(Problem::TooMany { max: TAGS_MAX }),
        Some(items) => Ok(items),
    };
    let items = record(errors, || base.to_owned(), items)?;
    let mut tags: Vec<Tag> = Vec::with_capacity(items.len());
    let mut valid = true;
    for (index, item) in items.iter().enumerate() {
        let tag = text(item, TAG_MAX_CHARS)
            .and_then(|tag| tag.parse::<Tag>().map_err(text_problem))
            .and_then(|tag| {
                if tags.contains(&tag) {
                    Err(Problem::Duplicate)
                } else {
                    Ok(tag)
                }
            });
        match record(errors, || format!("{base}/{index}"), tag) {
            Some(tag) => tags.push(tag),
            None => valid = false,
        }
    }
    valid.then_some(tags)
}

fn text_problem(error: TextError) -> Problem {
    match error {
        TextError::Empty => Problem::Empty,
        TextError::TooLong { max } => Problem::TooLong { max },
        TextError::ControlCharacter => Problem::ControlCharacter,
    }
}

fn parse_amounts(
    value: &Value,
    errors: &mut Vec<FieldError>,
) -> Option<BTreeMap<AmountName, Amount>> {
    let base = "/amounts";
    let entries = match value.as_object() {
        None => Err(Problem::NotAnObject),
        Some(entries) if entries.len() > AMOUNTS_MAX => Err(Problem::TooMany { max: AMOUNTS_MAX }),
        Some(entries) => Ok(entries),
    };
    let entries = record(errors, || base.to_owned(), entries)?;
    let mut amounts = BTreeMap::new();
    let mut valid = true;
    for (name, amount) in entries {
        let entry = name.parse::<AmountName>().and_then(|name| {
            let amount = string(amount)?.parse::<Amount>()?;
            Ok((name, amount))
        });
        match record(errors, || pointer(base, name), entry) {
            Some((name, amount)) => {
                amounts.insert(name, amount);
            }
            None => valid = false,
        }
    }
    valid.then_some(amounts)
}

fn parse_data(value: &Value) -> Result<Map<String, Value>, Problem> {
    let fields = value.as_object().ok_or(Problem::NotAnObject)?;
    if canonical_object(fields).len() > DATA_MAX_BYTES {
        return Err(Problem::TooLarge {
            max: DATA_MAX_BYTES,
        });
    }
    Ok(fields.clone())
}

/// A validated connector event: kind, title, optional dedup key, severity, occurred_at, body,
/// subject (market, wallet, url), tags, amounts and forwarded `data` (A §4), with the market
/// enrichment resolved and the content hash of what the client sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorEvent {
    kind: ConnectorKind,
    title: String,
    dedup_key: DedupKey,
    severity: Severity,
    occurred_at: UtcMillis,
    body: Option<String>,
    subject: Subject,
    market: MarketLink,
    tags: Vec<Tag>,
    amounts: BTreeMap<AmountName, Amount>,
    data: Map<String, Value>,
    content_hash: ContentHash,
}

impl ConnectorEvent {
    /// The event's kind, such as `app.deploy`.
    #[must_use]
    pub const fn kind(&self) -> &ConnectorKind {
        &self.kind
    }

    /// The title: 1 to 200 characters.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The client's dedup key, or the server-assigned one.
    #[must_use]
    pub const fn dedup_key(&self) -> &DedupKey {
        &self.dedup_key
    }

    /// The severity, `info` unless the client set one.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// When it happened: the client's `occurred_at`, else the receive time.
    #[must_use]
    pub const fn occurred_at(&self) -> UtcMillis {
        self.occurred_at
    }

    /// The body: at most 2,000 characters.
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }

    /// What the event is about.
    #[must_use]
    pub const fn subject(&self) -> &Subject {
        &self.subject
    }

    /// The market of `subject.market` once enriched; `Unknown` until then, or when there is
    /// none.
    #[must_use]
    pub const fn market(&self) -> &MarketLink {
        &self.market
    }

    /// Records the market enrichment resolved for `subject.market` (A §3.3). The content hash
    /// does not change: it covers what the client sent.
    pub fn set_market(&mut self, market: MarketLink) {
        self.market = market;
    }

    /// The tags: at most 10, no duplicates.
    #[must_use]
    pub fn tags(&self) -> &[Tag] {
        &self.tags
    }

    /// The named amounts: at most 8.
    #[must_use]
    pub const fn amounts(&self) -> &BTreeMap<AmountName, Amount> {
        &self.amounts
    }

    /// The forwarded `data` object, never matched by rules in v1.
    #[must_use]
    pub const fn data(&self) -> &Map<String, Value> {
        &self.data
    }

    /// The hash of the client-supplied fields, for dedup (A §3.7).
    #[must_use]
    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }
}

/// A connector event kind: 1 to 64 characters of dot-separated, non-empty segments of `a-z`,
/// `0-9`, `_` and `-`, such as `app.deploy` or `ci.build-failed`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectorKind(String);

impl ConnectorKind {
    /// The kind's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ConnectorKind {
    type Err = Problem;

    fn from_str(text: &str) -> Result<Self, Problem> {
        if text.is_empty() {
            return Err(Problem::Empty);
        }
        if text.chars().count() > KIND_MAX_CHARS {
            return Err(Problem::TooLong {
                max: KIND_MAX_CHARS,
            });
        }
        let segment_ok = |segment: &str| {
            !segment.is_empty()
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'_'
                        || byte == b'-'
                })
        };
        if text.split('.').all(segment_ok) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Problem::BadKind)
        }
    }
}

impl fmt::Display for ConnectorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ConnectorKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ConnectorKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(de::Error::custom)
    }
}

/// What a connector event is about. Every part is optional.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Subject {
    /// The market, resolved by enrichment into the event's market.
    pub market: Option<MarketSubject>,
    /// A wallet.
    pub wallet: Option<Wallet>,
    /// An https link.
    pub url: Option<Url>,
}

/// The market a connector event names: a condition, a token or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MarketSubject {
    /// Only the condition.
    Condition(ConditionId),
    /// Only the outcome token.
    Token(TokenId),
    /// Both.
    ConditionAndToken {
        /// The condition.
        condition_id: ConditionId,
        /// The outcome token.
        token_id: TokenId,
    },
}

impl MarketSubject {
    /// The condition, when named.
    #[must_use]
    pub const fn condition_id(&self) -> Option<ConditionId> {
        match self {
            Self::Condition(condition_id) | Self::ConditionAndToken { condition_id, .. } => {
                Some(*condition_id)
            }
            Self::Token(_) => None,
        }
    }

    /// The token, when named.
    #[must_use]
    pub const fn token_id(&self) -> Option<TokenId> {
        match self {
            Self::Token(token_id) | Self::ConditionAndToken { token_id, .. } => Some(*token_id),
            Self::Condition(_) => None,
        }
    }
}

/// The name of a connector amount: 1 to 32 of `a-z`, `0-9` and `_`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AmountName(String);

impl AmountName {
    /// The most characters in a name.
    pub const MAX_CHARS: usize = 32;

    /// The name's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for AmountName {
    type Err = Problem;

    fn from_str(text: &str) -> Result<Self, Problem> {
        let valid = (1..=Self::MAX_CHARS).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(Problem::BadAmountName)
        }
    }
}

impl fmt::Display for AmountName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A connector amount: a signed decimal with up to 6 places, in micro-units. It has no unit;
/// the event's kind gives it meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(i64);

impl Amount {
    /// The amount of `micros` millionths.
    #[must_use]
    pub const fn from_micros(micros: i64) -> Self {
        Self(micros)
    }

    /// The amount in millionths.
    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }
}

impl FromStr for Amount {
    type Err = Problem;

    /// A plain decimal as in [`parse_strict`]: an optional `-`, at most 6 places, no exponent.
    fn from_str(text: &str) -> Result<Self, Problem> {
        parse_strict::<SignedUsdc>(text)
            .map(|amount| Self(amount.as_micros()))
            .map_err(Problem::BadAmount)
    }
}

impl fmt::Display for Amount {
    /// Every decimal place: `-1.500000`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        SignedUsdc::from_micros(self.0).fmt(f)
    }
}

/// A connector event's dedup key: the client's `dedup_key` (1 to 128 characters), unique per
/// tenant and source while the event is retained (A §3.7), or for an event sent without one a
/// key the server assigns from its event id, which never matches another event.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DedupKey(DedupRepr);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum DedupRepr {
    Client(String),
    Assigned(EventId),
}

impl DedupKey {
    /// The most characters in a client's key.
    pub const MAX_CHARS: usize = 128;

    /// The server-assigned key of the event `id`.
    #[must_use]
    pub const fn assigned(id: EventId) -> Self {
        Self(DedupRepr::Assigned(id))
    }

    /// The client's key; `None` for a server-assigned one.
    #[must_use]
    pub fn client(&self) -> Option<&str> {
        match &self.0 {
            DedupRepr::Client(key) => Some(key),
            DedupRepr::Assigned(_) => None,
        }
    }
}

impl FromStr for DedupKey {
    type Err = Problem;

    /// A client's key: 1 to 128 characters.
    fn from_str(text: &str) -> Result<Self, Problem> {
        if text.is_empty() {
            return Err(Problem::Empty);
        }
        if text.chars().count() > Self::MAX_CHARS {
            return Err(Problem::TooLong {
                max: Self::MAX_CHARS,
            });
        }
        Ok(Self(DedupRepr::Client(text.to_owned())))
    }
}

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

/// A JSON value with no duplicate object key at any depth. serde_json keeps the last of two
/// equal keys, which would let a body say one thing to the content hash and another to a reader.
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Self)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("a number must be finite"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if fields.contains_key(&key) {
                return Err(de::Error::custom(format_args!("duplicate key {key:?}")));
            }
            let StrictValue(value) = map.next_value()?;
            fields.insert(key, value);
        }
        Ok(Value::Object(fields))
    }
}
