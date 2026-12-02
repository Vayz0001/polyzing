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
//! validated into its typed value here.
//!
//! The fields that identify a row and its amounts (wallet, side, token, condition, size, price,
//! time, transaction) are required: a row without one is rejected. Descriptive fields (title,
//! outcome, slug) are optional; an empty one is missing, and so is a slug that is not a valid
//! [`MarketSlug`], since nothing could look a market up by it. `outcome_index` 999 is the API's
//! "unlabelled" sentinel and reads as missing, never as an index.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConditionId, IdError, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{FixedPoint, Price, Rounded, Shares, Side, parse_lenient_round};
use polyzing_core::seams::MarketSlug;
use serde::Deserialize;
use serde_json::value::RawValue;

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

/// Why a row did not parse.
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
    fn invalid(field: &'static str, reason: impl fmt::Display) -> Self {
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
    /// `pagination.has_more` is true but there is no `next_cursor` to follow.
    #[error("has_more without a next_cursor")]
    MissingCursor,
    /// A value of a non-row response (such as `/v2/status`) is invalid.
    #[error(transparent)]
    Invalid(#[from] RowError),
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
    /// The proposed price, as the API writes it (a number or a decimal string).
    pub proposed_price: Option<String>,
    /// The settled price, as the API writes it.
    pub price: Option<String>,
    /// The payout of each outcome, as the API writes them; empty when it gives none.
    pub payouts: Vec<String>,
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

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(borrow)]
    data: Vec<&'a RawValue>,
    #[serde(default)]
    pagination: Option<Pagination>,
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
}

#[derive(Deserialize)]
struct StatusEnvelope<'a> {
    #[serde(borrow)]
    data: StatusWire<'a>,
}

#[derive(Deserialize)]
struct StatusWire<'a> {
    #[serde(borrow)]
    age_seconds: &'a RawValue,
    #[serde(borrow)]
    serving: ServingWire<'a>,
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
/// [`ParseError`] when the body is not a paged envelope.
pub fn parse_trades(body: &[u8]) -> Result<Page<TradeRow>, ParseError> {
    parse_page(body, trade_row)
}

/// Parses a `/v2/positions` page.
///
/// # Errors
///
/// [`ParseError`] when the body is not a paged envelope.
pub fn parse_positions(body: &[u8]) -> Result<Page<PositionRow>, ParseError> {
    parse_page(body, position_row)
}

/// Parses a `/v2/tokens` response. Unknown tokens are absent from it.
///
/// # Errors
///
/// [`ParseError`] when the body is not a `{data}` envelope.
pub fn parse_tokens(body: &[u8]) -> Result<Rows<TokenRow>, ParseError> {
    parse_page(body, token_row).map(|page| page.rows)
}

/// Parses a `/v2/resolutions` response.
///
/// # Errors
///
/// [`ParseError`] when the body is not a `{data}` envelope.
pub fn parse_resolutions(body: &[u8]) -> Result<Rows<ResolutionRow>, ParseError> {
    parse_page(body, resolution_row).map(|page| page.rows)
}

/// Parses a `/v2/status` response.
///
/// # Errors
///
/// [`ParseError`] when the body is not the status envelope or its seconds are not numbers.
pub fn parse_status(body: &[u8]) -> Result<DataApiStatus, ParseError> {
    let text = std::str::from_utf8(body).map_err(|_| ParseError::NotUtf8)?;
    let status: StatusEnvelope<'_> =
        serde_json::from_str(text).map_err(|err| ParseError::Envelope(err.to_string()))?;
    Ok(DataApiStatus {
        age: seconds(status.data.age_seconds, "age_seconds")?,
        lag: seconds(status.data.serving.lag_seconds, "serving.lag_seconds")?,
    })
}

/// Parses a `{data, pagination}` envelope, each row with `row`.
fn parse_page<T>(
    body: &[u8],
    row: impl Fn(&str) -> Result<T, RowError>,
) -> Result<Page<T>, ParseError> {
    let text = std::str::from_utf8(body).map_err(|_| ParseError::NotUtf8)?;
    let envelope: Envelope<'_> =
        serde_json::from_str(text).map_err(|err| ParseError::Envelope(err.to_string()))?;
    let next = match envelope.pagination {
        Some(Pagination {
            has_more: true,
            next_cursor,
        }) => Some(
            next_cursor
                .as_deref()
                .and_then(DataCursor::new)
                .ok_or(ParseError::MissingCursor)?,
        ),
        // `has_more` is exact: a cursor beside `has_more: false` leads nowhere.
        Some(Pagination {
            has_more: false, ..
        })
        | None => None,
    };
    let mut rows = Rows::new();
    for (index, raw) in envelope.data.into_iter().enumerate() {
        match row(raw.get()) {
            Ok(parsed) => rows.parsed.push(parsed),
            Err(error) => rows.rejected.push(RejectedRow { index, error }),
        }
    }
    Ok(Page { rows, next })
}

fn wire<'a, W: Deserialize<'a>>(raw: &'a str) -> Result<W, RowError> {
    serde_json::from_str(raw).map_err(|err| RowError::Shape(err.to_string()))
}

fn trade_row(raw: &str) -> Result<TradeRow, RowError> {
    let wire: TradeWire<'_> = wire(raw)?;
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
        slug: slug(wire.slug),
        title: non_empty(wire.title),
    })
}

fn position_row(raw: &str) -> Result<PositionRow, RowError> {
    let wire: PositionWire<'_> = wire(raw)?;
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
        slug: slug(wire.slug),
        title: non_empty(wire.title),
    })
}

fn token_row(raw: &str) -> Result<TokenRow, RowError> {
    let wire: TokenWire<'_> = wire(raw)?;
    Ok(TokenRow {
        token: id("token_id", wire.token_id)?,
        condition: condition_id(wire.condition_id)?,
        module: wire.module.parse()?,
        outcome: non_empty(wire.outcome),
        outcome_index: outcome_index(wire.outcome_index),
        title: non_empty(wire.title),
        slug: slug(wire.market_slug),
    })
}

fn resolution_row(raw: &str) -> Result<ResolutionRow, RowError> {
    let wire: ResolutionWire<'_> = wire(raw)?;
    Ok(ResolutionRow {
        condition: condition_id(wire.condition_id)?,
        status: ResolutionStatus::parse(&wire.status),
        was_disputed: wire.was_disputed,
        proposed_price: wire
            .proposed_price
            .map(|raw| number_text("proposed_price", raw))
            .transpose()?,
        price: wire
            .price
            .map(|raw| number_text("price", raw))
            .transpose()?,
        payouts: wire
            .payouts
            .unwrap_or_default()
            .into_iter()
            .map(|raw| number_text("payouts", raw))
            .collect::<Result<_, _>>()?,
    })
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

fn slug(text: Option<String>) -> Option<MarketSlug> {
    text.and_then(|text| MarketSlug::new(&text).ok())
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

/// A JSON number's text, or the content of a JSON string; the API writes prices both ways.
fn number_text(field: &'static str, raw: &RawValue) -> Result<String, RowError> {
    let text = raw.get();
    match text.bytes().next() {
        Some(b'"') => serde_json::from_str(text).map_err(|err| RowError::invalid(field, err)),
        Some(b'-' | b'0'..=b'9') => Ok(text.to_owned()),
        _ => Err(RowError::invalid(field, "not a number or a string")),
    }
}
