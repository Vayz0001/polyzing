//! Data API rows parsed at the boundary: numbers read as raw text into fixed point with a `rounded`
//! flag, rows attributed by `proxy_wallet`, missing fields missing rather than zero (A §3.4).
//!
//! A page parses row by row: a row that does not parse is reported in [`Rows::rejected`] with its
//! reason and the page's other rows are kept, so one odd row never hides a page of trades. Only
//! an envelope that is not the documented `{data, pagination}` fails the whole page
//! ([`ParseError`]).
//!
//! Fields the client does not use are ignored rather than rejected: the Data API adds fields to
//! its rows over time (its OpenAPI is version 0.1.0 and its changelog adds fields), and refusing a
//! new field would stop the reconciler and the failover poller. Every field a row keeps is
//! validated into its typed value here. Ignored is not unseen: each parser lists the fields the
//! API is known to send, and notes any other field's name in [`ParseNotes`], which the clients
//! count and log and the recorded-fixture test requires to be empty.
//!
//! The fields that identify a row and its amounts (wallet, side, token, condition, size, price,
//! time, transaction) are required: a row without one is rejected. Descriptive fields (title,
//! outcome, slug) are optional; an empty one is missing, and so is a slug that is not a valid
//! [`MarketSlug`], since nothing could look a market up by it. `outcome_index` 999 is the API's
//! "unlabelled" sentinel and reads as missing, never as an index.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConditionId, IdError, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{FixedPoint, Price, Rounded, Shares, Side, parse_lenient_round};
use polyzing_core::seams::MarketSlug;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use crate::gamma::types::parse_gamma_time;

/// A number read from its JSON text into fixed point, rounded half-even to the type's scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lenient<T> {
    /// The value.
    pub value: T,
    /// Whether rounding dropped digits, as in `0.9599999999`.
    pub rounded: Rounded,
}

/// An opaque Data API page cursor (`pagination.next_cursor`), sent back as `cursor=`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DataCursor(String);

impl DataCursor {
    /// The cursor `text`, or `None` when it is empty.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        (!text.is_empty()).then(|| Self(text.to_owned()))
    }

    /// The cursor's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DataCursor {
    /// Only the length: a cursor is an opaque, signed token that can be long.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DataCursor({} chars)", self.0.len())
    }
}

/// The rows of one response that parsed, and those that did not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rows<T> {
    /// The rows that parsed, in the response's order.
    pub parsed: Vec<T>,
    /// The rows that did not, with their reasons.
    pub rejected: Vec<RejectedRow>,
}

impl<T> Rows<T> {
    /// No rows.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            parsed: Vec::new(),
            rejected: Vec::new(),
        }
    }

    /// Appends `other`'s rows; its rejected rows' indices move up by `offset`.
    pub fn extend(&mut self, other: Self, offset: usize) {
        self.parsed.extend(other.parsed);
        self.rejected
            .extend(other.rejected.into_iter().map(|rejected| RejectedRow {
                index: rejected.index.saturating_add(offset),
                error: rejected.error,
            }));
    }
}

impl<T> Default for Rows<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// One page of a paged listing and the cursor of the next page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T> {
    /// The page's rows.
    pub rows: Rows<T>,
    /// The next page's cursor; `None` on the last page.
    pub next: Option<DataCursor>,
}

/// A row that did not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedRow {
    /// Its position among the rows of the response (or of the walk, for a multi-page walk).
    pub index: usize,
    /// Why.
    pub error: RowError,
}

/// Why a row did not parse. The reasons can quote upstream values: log [`RowError::field`], not
/// the error itself.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RowError {
    /// Not an object with the fields the row needs, as the JSON parser reported it.
    #[error("unexpected row shape: {0}")]
    Shape(String),
    /// A field held a value the row cannot take.
    #[error("{field}: {reason}")]
    Invalid {
        /// The field, as the API names it.
        field: &'static str,
        /// What was wrong with it.
        reason: String,
    },
}

impl RowError {
    /// The field the error is about, or `row` for a row of the wrong shape: a fixed name, safe
    /// to log.
    #[must_use]
    pub const fn field(&self) -> &'static str {
        match self {
            Self::Shape(_) => "row",
            Self::Invalid { field, .. } => field,
        }
    }

    pub(crate) fn invalid(field: &'static str, reason: impl fmt::Display) -> Self {
        Self::Invalid {
            field,
            reason: reason.to_string(),
        }
    }
}

/// Why a whole response did not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The body is not UTF-8.
    #[error("the body is not UTF-8")]
    NotUtf8,
    /// The body is not the documented envelope, as the JSON parser reported it.
    #[error("unexpected response envelope: {0}")]
    Envelope(String),
    /// A paged listing came without its `pagination`, so whether the walk is complete is
    /// unknown.
    #[error("a paged response without pagination")]
    MissingPagination,
    /// `pagination.has_more` is true but there is no `next_cursor` to follow.
    #[error("has_more without a next_cursor")]
    MissingCursor,
    /// A value of a non-row response (such as `/v2/status`) is invalid.
    #[error(transparent)]
    Invalid(#[from] RowError),
}

/// The field name noted for a field past [`ParseNotes`]' bound, or one whose name is not a plain
/// identifier of at most [`MAX_FIELD_NAME`] bytes.
pub const OTHER_FIELD: &str = "_other";

/// The most unknown field names one response notes; further ones are noted as [`OTHER_FIELD`].
pub const MAX_UNKNOWN_PER_RESPONSE: usize = 32;

/// The longest field name noted as itself.
const MAX_FIELD_NAME: usize = 64;

/// What parsing a response noticed without rejecting anything: the names of fields the parser
/// does not know, and how many values of each field it dropped as invalid (such as a slug that
/// is not a slug). Names only, never values. Unknown names are bounded per response so a hostile
/// upstream cannot grow them: past [`MAX_UNKNOWN_PER_RESPONSE`] they are noted as
/// [`OTHER_FIELD`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParseNotes {
    unknown: BTreeSet<String>,
    dropped: BTreeMap<&'static str, u64>,
}

impl ParseNotes {
    /// The unknown field names, sorted; a nested one is prefixed with its object, as in
    /// `pagination.total`, and an envelope's own with `envelope.`.
    pub fn unknown_fields(&self) -> impl Iterator<Item = &str> {
        self.unknown.iter().map(String::as_str)
    }

    /// Each field with dropped values, and how many.
    pub fn dropped(&self) -> impl Iterator<Item = (&'static str, u64)> {
        self.dropped.iter().map(|(field, count)| (*field, *count))
    }

    fn note_unknown(&mut self, prefix: &str, name: &str) {
        let plain = !name.is_empty()
            && name.len() <= MAX_FIELD_NAME
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
        let noted = if plain {
            format!("{prefix}{name}")
        } else {
            OTHER_FIELD.to_owned()
        };
        if self.unknown.contains(&noted) {
            return;
        }
        if self.unknown.len() < MAX_UNKNOWN_PER_RESPONSE {
            self.unknown.insert(noted);
        } else {
            self.unknown.insert(OTHER_FIELD.to_owned());
        }
    }

    pub(crate) fn note_dropped(&mut self, field: &'static str) {
        let count = self.dropped.entry(field).or_default();
        *count = count.saturating_add(1);
    }
}

/// A decimal number as the API wrote it, from a JSON number or a string holding one, in JSON's
/// number form: `69`, `0.5`, `-1`, `1e18`. Kept as text because its scale is not documented;
/// no range is imposed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DecimalText(String);

impl DecimalText {
    /// The number's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `/v2/trades` row: one fill of one wallet, as the Data API aggregates it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradeRow {
    /// The wallet the row belongs to: its `proxy_wallet`, never the query's `user`.
    pub wallet: Wallet,
    /// The wallet's side.
    pub side: Side,
    /// The outcome token.
    pub token: TokenId,
    /// The market's condition; a 62-digit (`bytes31`) id is right-padded with a zero byte.
    pub condition: ConditionId,
    /// The shares traded.
    pub size: Lenient<Shares>,
    /// The price.
    pub price: Lenient<Price>,
    /// The block time, from `timestamp` in seconds.
    pub at: UtcMillis,
    /// The transaction.
    pub tx: TxHash,
    /// The outcome's label; missing when empty, as for combo legs.
    pub outcome: Option<String>,
    /// The outcome's index; missing for the unlabelled sentinel 999.
    pub outcome_index: Option<u32>,
    /// The market's slug; missing when empty or not a slug.
    pub slug: Option<MarketSlug>,
    /// The market's title; missing when empty.
    pub title: Option<String>,
}

/// A `/v2/positions` row: one wallet's holding of one outcome token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionRow {
    /// The wallet the row belongs to: its `proxy_wallet`.
    pub wallet: Wallet,
    /// The outcome token.
    pub token: TokenId,
    /// The market's condition.
    pub condition: ConditionId,
    /// The shares held now, from `current_size`.
    pub size: Lenient<Shares>,
    /// The time of the wallet's last change to the position, when the API has one.
    pub last_event_at: Option<UtcMillis>,
    /// The outcome's label; missing when empty.
    pub outcome: Option<String>,
    /// The outcome's index; missing for 999.
    pub outcome_index: Option<u32>,
    /// The market's slug; missing when empty or not a slug.
    pub slug: Option<MarketSlug>,
    /// The market's title; missing when empty.
    pub title: Option<String>,
}

/// The module that issued an outcome token, from `/v2/tokens`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenModule {
    /// The CTF (v1) exchanges: `v1_ctf`.
    V1Ctf,
    /// PositionManager binary markets: `binary`.
    Binary,
    /// PositionManager neg-risk markets: `neg_risk`.
    NegRisk,
    /// PositionManager combos: `combo`.
    Combo,
    /// PositionManager directional markets: `directional`.
    Directional,
}

impl TokenModule {
    /// The exchange generation the module belongs to.
    #[must_use]
    pub const fn protocol(self) -> ProtocolVersion {
        match self {
            Self::V1Ctf => ProtocolVersion::CtfV1,
            Self::Binary | Self::NegRisk | Self::Combo | Self::Directional => ProtocolVersion::PmV2,
        }
    }
}

impl FromStr for TokenModule {
    type Err = RowError;

    fn from_str(text: &str) -> Result<Self, RowError> {
        match text {
            "v1_ctf" => Ok(Self::V1Ctf),
            "binary" => Ok(Self::Binary),
            "neg_risk" => Ok(Self::NegRisk),
            "combo" => Ok(Self::Combo),
            "directional" => Ok(Self::Directional),
            other => Err(RowError::invalid(
                "module",
                format!("unknown module {other:?}"),
            )),
        }
    }
}

/// A `/v2/tokens` row: what one outcome token belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRow {
    /// The token.
    pub token: TokenId,
    /// Its market's condition.
    pub condition: ConditionId,
    /// The module that issued it.
    pub module: TokenModule,
    /// The outcome's label; missing when empty.
    pub outcome: Option<String>,
    /// The outcome's index; missing for 999.
    pub outcome_index: Option<u32>,
    /// The market's title; missing when empty.
    pub title: Option<String>,
    /// The market's slug (`market_slug`); missing when empty or not a slug.
    pub slug: Option<MarketSlug>,
}

/// A resolution status as `/v2/resolutions` writes it. The API documents no closed list, so an
/// unknown status is kept as text for the caller to count, never refused.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ResolutionStatus {
    /// `initialized`: the question exists, nothing proposed.
    Initialized,
    /// `posed`: the question was asked of the oracle.
    Posed,
    /// `proposed`: an outcome was proposed.
    Proposed,
    /// `disputed`: the proposal was disputed.
    Disputed,
    /// `resolved`: settled.
    Resolved,
    /// Any other status, as written.
    Unrecognized(String),
}

impl ResolutionStatus {
    fn parse(text: &str) -> Self {
        match text {
            "initialized" => Self::Initialized,
            "posed" => Self::Posed,
            "proposed" => Self::Proposed,
            "disputed" => Self::Disputed,
            "resolved" => Self::Resolved,
            other => Self::Unrecognized(other.to_owned()),
        }
    }
}

/// A `/v2/resolutions` row: the oracle state of one market's question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionRow {
    /// The market's condition.
    pub condition: ConditionId,
    /// The oracle status.
    pub status: ResolutionStatus,
    /// Whether a proposal was disputed, when the API says.
    pub was_disputed: Option<bool>,
    /// The proposed price (the API writes a number or a decimal string).
    pub proposed_price: Option<DecimalText>,
    /// The settled price.
    pub price: Option<DecimalText>,
    /// The payout of each outcome; empty when the API gives none.
    pub payouts: Vec<DecimalText>,
    /// When it resolved (`resolved_at`); missing when the API gives none or one that reads as
    /// no time.
    pub resolved_at: Option<UtcMillis>,
    /// When the row last changed (`last_update_timestamp`), likewise.
    pub updated_at: Option<UtcMillis>,
}

/// `/v2/status`: how far the Data API's serving lags the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataApiStatus {
    /// How old the status snapshot is (`age_seconds`), to the millisecond.
    pub age: Duration,
    /// How far serving lags (`serving.lag_seconds`), to the millisecond.
    pub lag: Duration,
}

/// The outcome index the API writes for an unlabelled outcome.
const UNLABELLED_OUTCOME: u32 = 999;

// The fields each object is known to have: those of the recorded fixtures and those the parsers
// read. Sorted, for a binary search.
const ENVELOPE_FIELDS: &[&str] = &["data", "pagination"];
const PAGINATION_FIELDS: &[&str] = &["has_more", "limit", "next_cursor", "offset"];
const TRADE_FIELDS: &[&str] = &[
    "bio",
    "condition_id",
    "event_slug",
    "icon",
    "name",
    "outcome",
    "outcome_index",
    "price",
    "profile_image",
    "profile_image_optimized",
    "proxy_wallet",
    "pseudonym",
    "side",
    "size",
    "slug",
    "timestamp",
    "title",
    "token_id",
    "transaction_hash",
];
const POSITION_FIELDS: &[&str] = &[
    "archived",
    "avg_price",
    "condition_id",
    "current_price",
    "current_size",
    "current_value",
    "end_date",
    "entry_cost_usdc",
    "entry_fees_usdc",
    "event_id",
    "event_slug",
    "event_title",
    "first_entry_at",
    "group_item_title",
    "icon",
    "last_event_at",
    "mergeable",
    "name",
    "negative_risk",
    "opposite_outcome",
    "opposite_token_id",
    "outcome",
    "outcome_index",
    "percent_pnl",
    "percent_realized_pnl",
    "profile_image",
    "proxy_wallet",
    "realized_pnl",
    "redeemable",
    "slug",
    "status",
    "title",
    "token_id",
    "total_cost_usdc",
    "total_pnl",
    "total_size",
    "unrealized_pnl",
    "verified",
];
const TOKEN_FIELDS: &[&str] = &[
    "condition_id",
    "market_slug",
    "module",
    "outcome",
    "outcome_index",
    "title",
    "token_id",
];
const RESOLUTION_FIELDS: &[&str] = &[
    "condition_id",
    "last_update_timestamp",
    "payouts",
    "price",
    "proposed_price",
    "resolved_at",
    "status",
    "was_disputed",
];
const STATUS_ENVELOPE_FIELDS: &[&str] = &["data"];
const STATUS_FIELDS: &[&str] = &["age_seconds", "serving"];
const SERVING_FIELDS: &[&str] = &["lag_seconds"];

#[derive(Clone, Copy)]
enum Paging {
    /// A listing walked by cursor: `pagination` is required.
    Paged,
    /// One response: `pagination`, if any, is not read.
    Unpaged,
}

#[derive(Deserialize)]
struct Envelope<'a> {
    // `data: null` is how the API answers a lookup that matched nothing ([dg] §1).
    #[serde(borrow, deserialize_with = "nullable_rows")]
    data: Vec<&'a RawValue>,
    #[serde(default, borrow)]
    pagination: Option<&'a RawValue>,
}

fn nullable_rows<'de, D: Deserializer<'de>>(rows: D) -> Result<Vec<&'de RawValue>, D::Error> {
    Option::<Vec<&'de RawValue>>::deserialize(rows).map(Option::unwrap_or_default)
}

#[derive(Deserialize)]
struct Pagination {
    has_more: bool,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct TradeWire<'a> {
    proxy_wallet: &'a str,
    side: &'a str,
    token_id: &'a str,
    condition_id: &'a str,
    #[serde(borrow)]
    size: &'a RawValue,
    #[serde(borrow)]
    price: &'a RawValue,
    timestamp: i64,
    transaction_hash: &'a str,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    outcome_index: Option<u32>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

#[derive(Deserialize)]
struct PositionWire<'a> {
    proxy_wallet: &'a str,
    token_id: &'a str,
    condition_id: &'a str,
    #[serde(borrow)]
    current_size: &'a RawValue,
    #[serde(default)]
    last_event_at: Option<i64>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    outcome_index: Option<u32>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

#[derive(Deserialize)]
struct TokenWire<'a> {
    token_id: &'a str,
    condition_id: &'a str,
    module: &'a str,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    outcome_index: Option<u32>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    market_slug: Option<String>,
}

#[derive(Deserialize)]
struct ResolutionWire<'a> {
    condition_id: &'a str,
    status: String,
    #[serde(default)]
    was_disputed: Option<bool>,
    #[serde(default, borrow)]
    proposed_price: Option<&'a RawValue>,
    #[serde(default, borrow)]
    price: Option<&'a RawValue>,
    #[serde(default, borrow)]
    payouts: Option<Vec<&'a RawValue>>,
    #[serde(default, borrow)]
    resolved_at: Option<&'a RawValue>,
    #[serde(default, borrow)]
    last_update_timestamp: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct StatusEnvelope<'a> {
    #[serde(borrow)]
    data: &'a RawValue,
}

#[derive(Deserialize)]
struct StatusWire<'a> {
    #[serde(borrow)]
    age_seconds: &'a RawValue,
    #[serde(borrow)]
    serving: &'a RawValue,
}

#[derive(Deserialize)]
struct ServingWire<'a> {
    #[serde(borrow)]
    lag_seconds: &'a RawValue,
}

/// Parses a `/v2/trades` page.
///
/// # Errors
///
/// [`ParseError`] when the body is not a paged envelope with its pagination.
pub fn parse_trades(body: &[u8], notes: &mut ParseNotes) -> Result<Page<TradeRow>, ParseError> {
    parse_page(body, Paging::Paged, TRADE_FIELDS, notes, trade_row)
}

/// Parses a `/v2/positions` page.
///
/// # Errors
///
/// [`ParseError`] when the body is not a paged envelope with its pagination.
pub fn parse_positions(
    body: &[u8],
    notes: &mut ParseNotes,
) -> Result<Page<PositionRow>, ParseError> {
    parse_page(body, Paging::Paged, POSITION_FIELDS, notes, position_row)
}

/// Parses a `/v2/tokens` response. Unknown tokens are absent from it; `data: null` is none.
///
/// # Errors
///
/// [`ParseError`] when the body is not a `{data}` envelope.
pub fn parse_tokens(body: &[u8], notes: &mut ParseNotes) -> Result<Rows<TokenRow>, ParseError> {
    parse_page(body, Paging::Unpaged, TOKEN_FIELDS, notes, token_row).map(|page| page.rows)
}

/// Parses a `/v2/resolutions` response; `data: null` is none.
///
/// # Errors
///
/// [`ParseError`] when the body is not a `{data}` envelope.
pub fn parse_resolutions(
    body: &[u8],
    notes: &mut ParseNotes,
) -> Result<Rows<ResolutionRow>, ParseError> {
    parse_page(
        body,
        Paging::Unpaged,
        RESOLUTION_FIELDS,
        notes,
        resolution_row,
    )
    .map(|page| page.rows)
}

/// Parses a `/v2/status` response.
///
/// # Errors
///
/// [`ParseError`] when the body is not the status envelope or its seconds are not numbers.
pub fn parse_status(body: &[u8], notes: &mut ParseNotes) -> Result<DataApiStatus, ParseError> {
    let text = std::str::from_utf8(body).map_err(|_| ParseError::NotUtf8)?;
    let envelope: StatusEnvelope<'_> =
        object(text, STATUS_ENVELOPE_FIELDS, "envelope.", notes).map_err(envelope_error)?;
    let status: StatusWire<'_> =
        object(envelope.data.get(), STATUS_FIELDS, "data.", notes).map_err(envelope_error)?;
    let serving: ServingWire<'_> =
        object(status.serving.get(), SERVING_FIELDS, "data.serving.", notes)
            .map_err(envelope_error)?;
    Ok(DataApiStatus {
        age: seconds(status.age_seconds, "age_seconds")?,
        lag: seconds(serving.lag_seconds, "serving.lag_seconds")?,
    })
}

/// Parses a `{data, pagination}` envelope, each row with `row`, whose fields are `known`.
fn parse_page<T>(
    body: &[u8],
    paging: Paging,
    known: &'static [&'static str],
    notes: &mut ParseNotes,
    row: impl Fn(&str, &'static [&'static str], &mut ParseNotes) -> Result<T, RowError>,
) -> Result<Page<T>, ParseError> {
    let text = std::str::from_utf8(body).map_err(|_| ParseError::NotUtf8)?;
    let envelope: Envelope<'_> =
        object(text, ENVELOPE_FIELDS, "envelope.", notes).map_err(envelope_error)?;
    let next = match paging {
        Paging::Unpaged => None,
        Paging::Paged => {
            // Without pagination a truncated response would read as the end of the walk.
            let raw = envelope.pagination.ok_or(ParseError::MissingPagination)?;
            let pagination: Pagination = object(raw.get(), PAGINATION_FIELDS, "pagination.", notes)
                .map_err(envelope_error)?;
            // `has_more` is exact: a cursor beside `has_more: false` leads nowhere.
            if pagination.has_more {
                Some(
                    pagination
                        .next_cursor
                        .as_deref()
                        .and_then(DataCursor::new)
                        .ok_or(ParseError::MissingCursor)?,
                )
            } else {
                None
            }
        }
    };
    let mut rows = Rows::new();
    for (index, raw) in envelope.data.into_iter().enumerate() {
        match row(raw.get(), known, notes) {
            Ok(parsed) => rows.parsed.push(parsed),
            Err(error) => rows.rejected.push(RejectedRow { index, error }),
        }
    }
    Ok(Page { rows, next })
}

fn envelope_error(err: serde_json::Error) -> ParseError {
    ParseError::Envelope(err.to_string())
}

fn wire<'a, W: Deserialize<'a>>(
    raw: &'a str,
    known: &'static [&'static str],
    notes: &mut ParseNotes,
) -> Result<W, RowError> {
    object(raw, known, "", notes).map_err(|err| RowError::Shape(err.to_string()))
}

/// Notes the names of the JSON object `raw`'s fields that `known` (sorted) does not list, each
/// prefixed with `prefix`, then parses it as `W`. The names are noted first so that a renamed
/// field which makes `W` fail is still seen. Serde's `flatten` would collect them in one pass,
/// but it cannot hold the borrowed raw values these wires use.
pub(crate) fn object<'a, W: Deserialize<'a>>(
    raw: &'a str,
    known: &'static [&'static str],
    prefix: &'static str,
    notes: &mut ParseNotes,
) -> Result<W, serde_json::Error> {
    let mut fields = serde_json::Deserializer::from_str(raw);
    fields.deserialize_map(FieldScan {
        known,
        prefix,
        notes,
    })?;
    fields.end()?;
    serde_json::from_str(raw)
}

/// Visits an object's field names, skipping their values.
struct FieldScan<'n> {
    known: &'static [&'static str],
    prefix: &'static str,
    notes: &'n mut ParseNotes,
}

impl<'de> Visitor<'de> for FieldScan<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Self {
            known,
            prefix,
            notes,
        } = self;
        while map
            .next_key_seed(FieldName {
                known,
                prefix,
                notes: &mut *notes,
            })?
            .is_some()
        {
            map.next_value::<IgnoredAny>()?;
        }
        Ok(())
    }
}

/// Notes one field name when it is not known.
struct FieldName<'n> {
    known: &'static [&'static str],
    prefix: &'static str,
    notes: &'n mut ParseNotes,
}

impl<'de> DeserializeSeed<'de> for FieldName<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, name: D) -> Result<(), D::Error> {
        name.deserialize_str(self)
    }
}

impl Visitor<'_> for FieldName<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a field name")
    }

    fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<(), E> {
        if self.known.binary_search(&name).is_err() {
            self.notes.note_unknown(self.prefix, name);
        }
        Ok(())
    }
}

fn trade_row(
    raw: &str,
    known: &'static [&'static str],
    notes: &mut ParseNotes,
) -> Result<TradeRow, RowError> {
    let wire: TradeWire<'_> = wire(raw, known, notes)?;
    Ok(TradeRow {
        wallet: id("proxy_wallet", wire.proxy_wallet)?,
        side: side(wire.side)?,
        token: id("token_id", wire.token_id)?,
        condition: condition_id(wire.condition_id)?,
        size: lenient("size", wire.size)?,
        price: lenient("price", wire.price)?,
        at: epoch_seconds("timestamp", wire.timestamp)?,
        tx: id("transaction_hash", wire.transaction_hash)?,
        outcome: non_empty(wire.outcome),
        outcome_index: outcome_index(wire.outcome_index),
        slug: slug(wire.slug, notes),
        title: non_empty(wire.title),
    })
}

fn position_row(
    raw: &str,
    known: &'static [&'static str],
    notes: &mut ParseNotes,
) -> Result<PositionRow, RowError> {
    let wire: PositionWire<'_> = wire(raw, known, notes)?;
    Ok(PositionRow {
        wallet: id("proxy_wallet", wire.proxy_wallet)?,
        token: id("token_id", wire.token_id)?,
        condition: condition_id(wire.condition_id)?,
        size: lenient("current_size", wire.current_size)?,
        last_event_at: wire
            .last_event_at
            .map(|at| epoch_seconds("last_event_at", at))
            .transpose()?,
        outcome: non_empty(wire.outcome),
        outcome_index: outcome_index(wire.outcome_index),
        slug: slug(wire.slug, notes),
        title: non_empty(wire.title),
    })
}

fn token_row(
    raw: &str,
    known: &'static [&'static str],
    notes: &mut ParseNotes,
) -> Result<TokenRow, RowError> {
    let wire: TokenWire<'_> = wire(raw, known, notes)?;
    Ok(TokenRow {
        token: id("token_id", wire.token_id)?,
        condition: condition_id(wire.condition_id)?,
        module: wire.module.parse()?,
        outcome: non_empty(wire.outcome),
        outcome_index: outcome_index(wire.outcome_index),
        title: non_empty(wire.title),
        slug: slug(wire.market_slug, notes),
    })
}

fn resolution_row(
    raw: &str,
    known: &'static [&'static str],
    notes: &mut ParseNotes,
) -> Result<ResolutionRow, RowError> {
    let wire: ResolutionWire<'_> = wire(raw, known, notes)?;
    Ok(ResolutionRow {
        condition: condition_id(wire.condition_id)?,
        status: ResolutionStatus::parse(&wire.status),
        was_disputed: wire.was_disputed,
        proposed_price: wire
            .proposed_price
            .map(|raw| decimal("proposed_price", raw))
            .transpose()?,
        price: wire.price.map(|raw| decimal("price", raw)).transpose()?,
        payouts: wire
            .payouts
            .unwrap_or_default()
            .into_iter()
            .map(|raw| decimal("payouts", raw))
            .collect::<Result<_, _>>()?,
        resolved_at: wire
            .resolved_at
            .and_then(|raw| api_time("resolved_at", raw, notes)),
        updated_at: wire
            .last_update_timestamp
            .and_then(|raw| api_time("last_update_timestamp", raw, notes)),
    })
}

/// The latest time an epoch-seconds value may name: the end of year 9999. A larger one is
/// more likely milliseconds or garbage than a time.
const MAX_EPOCH_SECONDS: i64 = 253_402_300_799;

/// A time the API documents no form for: epoch seconds as a number or digits, or text as Gamma
/// writes times. Null and empty text are no time. Anything else is noted as dropped and read as
/// no time, since a row's stage matters more than its time.
fn api_time(field: &'static str, raw: &RawValue, notes: &mut ParseNotes) -> Option<UtcMillis> {
    let seconds = |digits: &str| {
        digits
            .parse::<i64>()
            .ok()
            .filter(|seconds| (0..=MAX_EPOCH_SECONDS).contains(seconds))
            .and_then(|seconds| seconds.checked_mul(1_000))
            .map(UtcMillis::from_millis)
    };
    let text = raw.get();
    let read = if text.bytes().all(|byte| byte.is_ascii_digit()) {
        seconds(text)
    } else {
        match serde_json::from_str::<Option<&str>>(text) {
            Ok(None | Some("")) => return None,
            Ok(Some(digits)) if digits.bytes().all(|byte| byte.is_ascii_digit()) => seconds(digits),
            Ok(Some(text)) => parse_gamma_time(text).ok(),
            Err(_) => None,
        }
    };
    if read.is_none() {
        notes.note_dropped(field);
    }
    read
}

fn id<T: FromStr<Err = IdError>>(field: &'static str, text: &str) -> Result<T, RowError> {
    text.parse().map_err(|err| RowError::invalid(field, err))
}

/// A condition id of 64 hex digits, or of 62 (a V2 `bytes31` id), right-padded with a zero
/// byte as A §4 stores it.
pub(crate) fn condition_id(text: &str) -> Result<ConditionId, RowError> {
    const BYTES31_LEN: usize = 2 + 62;
    let parsed = if text.len() == BYTES31_LEN {
        format!("{text}00").parse()
    } else {
        text.parse()
    };
    parsed.map_err(|err| RowError::invalid("condition_id", err))
}

fn side(text: &str) -> Result<Side, RowError> {
    match text {
        "BUY" => Ok(Side::Buy),
        "SELL" => Ok(Side::Sell),
        other => Err(RowError::invalid("side", format!("unknown side {other:?}"))),
    }
}

fn lenient<T: FixedPoint>(field: &'static str, raw: &RawValue) -> Result<Lenient<T>, RowError> {
    parse_lenient_round(raw.get())
        .map(|(value, rounded)| Lenient { value, rounded })
        .map_err(|err| RowError::invalid(field, err))
}

fn epoch_seconds(field: &'static str, seconds: i64) -> Result<UtcMillis, RowError> {
    seconds
        .checked_mul(1_000)
        .map(UtcMillis::from_millis)
        .ok_or_else(|| RowError::invalid(field, "out of range"))
}

fn non_empty(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.is_empty())
}

fn outcome_index(index: Option<u32>) -> Option<u32> {
    index.filter(|index| *index != UNLABELLED_OUTCOME)
}

/// The slug of `text`; an empty one is missing, and one that is not a slug is missing and noted
/// as dropped.
pub(crate) fn slug(text: Option<String>, notes: &mut ParseNotes) -> Option<MarketSlug> {
    let text = text.filter(|text| !text.is_empty())?;
    let slug = MarketSlug::new(&text).ok();
    if slug.is_none() {
        notes.note_dropped("slug");
    }
    slug
}

/// Non-negative decimal seconds such as `2` or `0.25` as a duration, to the millisecond
/// (further digits are dropped).
fn seconds(raw: &RawValue, field: &'static str) -> Result<Duration, RowError> {
    let invalid = || RowError::invalid(field, "not a non-negative decimal number of seconds");
    let text = raw.get();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(fraction) || text.ends_with('.') {
        return Err(invalid());
    }
    let whole: u64 = whole.parse().map_err(|_| invalid())?;
    let millis = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0_u64, |millis, digit| {
            millis * 10 + u64::from(digit.saturating_sub(b'0'))
        });
    Ok(Duration::from_secs(whole).saturating_add(Duration::from_millis(millis)))
}

/// A JSON number, or a JSON string holding one; the API writes prices both ways.
fn decimal(field: &'static str, raw: &RawValue) -> Result<DecimalText, RowError> {
    let text = raw.get();
    let text = if text.starts_with('"') {
        serde_json::from_str::<String>(text).map_err(|err| RowError::invalid(field, err))?
    } else {
        text.to_owned()
    };
    if is_json_number(&text) {
        Ok(DecimalText(text))
    } else {
        Err(RowError::invalid(field, "not a decimal number"))
    }
}

/// Whether `text` is a number in JSON's grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
fn is_json_number(text: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, Some(exponent)),
        None => (unsigned, None),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (mantissa, None),
    };
    digits(whole)
        && (whole == "0" || !whole.starts_with('0'))
        && fraction.is_none_or(digits)
        && exponent
            .is_none_or(|exponent| digits(exponent.strip_prefix(['+', '-']).unwrap_or(exponent)))
}

#[cfg(test)]
mod tests {
    use super::{
        ENVELOPE_FIELDS, PAGINATION_FIELDS, POSITION_FIELDS, RESOLUTION_FIELDS, SERVING_FIELDS,
        STATUS_ENVELOPE_FIELDS, STATUS_FIELDS, TOKEN_FIELDS, TRADE_FIELDS,
    };

    #[test]
    fn known_field_lists_are_sorted_for_their_binary_search() {
        for list in [
            ENVELOPE_FIELDS,
            PAGINATION_FIELDS,
            TRADE_FIELDS,
            POSITION_FIELDS,
            TOKEN_FIELDS,
            RESOLUTION_FIELDS,
            STATUS_ENVELOPE_FIELDS,
            STATUS_FIELDS,
            SERVING_FIELDS,
        ] {
            assert!(list.is_sorted_by(|a, b| a < b), "{list:?}");
        }
    }
}
