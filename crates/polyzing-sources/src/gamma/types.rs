//! Gamma markets parsed at the boundary: JSON-encoded string fields parsed twice, ids chosen by
//! `version` (v2: `positionIds`), two timestamp formats, empty slugs missing (A §3.5).
//!
//! As with the Data API, a market that does not parse is reported with its reason and the page's
//! other markets are kept, and fields the client does not use are ignored: a Gamma market has
//! about a hundred fields, many of them missing from Gamma's own OpenAPI file, and new ones appear
//! without notice. A market is rejected when its condition, question, version, outcomes or token
//! ids cannot be read, or when it has a different number of outcomes and ids, since its tokens
//! could not be mapped. A tag whose slug is not a valid [`Tag`] is left out: no rule can name
//! it.

use std::fmt;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::kinds::Tag;
use polyzing_core::ids::{ConditionId, ProtocolVersion, TokenId};
use polyzing_core::seams::MarketSlug;
use polyzing_core::time::{TimeError, parse_rfc3339};
use serde::Deserialize;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;

use crate::data_api::types::{ParseError, RejectedRow, RowError, Rows, condition_id};

/// An opaque `/markets/keyset` cursor (`next_cursor`), sent back as `after_cursor=`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct GammaCursor(String);

impl GammaCursor {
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

impl fmt::Debug for GammaCursor {
    /// Only the length: a cursor is an opaque, signed token that can be long.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GammaCursor({} chars)", self.0.len())
    }
}

/// One outcome of a market and its token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GammaOutcome {
    /// The outcome's label, such as `Yes`.
    pub label: String,
    /// Its token: from `clobTokenIds` for a v1 market, `positionIds` for a v2 one.
    pub token: TokenId,
}

/// A Gamma market.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GammaMarket {
    /// Gamma's own market id.
    pub id: String,
    /// The market's condition; a V2 id is zero-padded.
    pub condition: ConditionId,
    /// The question.
    pub question: String,
    /// The slug; missing when empty or not a slug.
    pub slug: Option<MarketSlug>,
    /// The exchange generation, from `version`.
    pub protocol: ProtocolVersion,
    /// The outcomes in index order, each with its token.
    pub outcomes: Vec<GammaOutcome>,
    /// The tags (`include_tag=true`); empty when Gamma sends none.
    pub tags: Vec<Tag>,
    /// The scheduled end, when Gamma has one.
    pub end_date: Option<UtcMillis>,
    /// Whether trading has closed.
    pub closed: bool,
    /// When Gamma created the market.
    pub created_at: Option<UtcMillis>,
    /// When Gamma last changed the market: the incremental reads' watermark.
    pub updated_at: UtcMillis,
    /// When the market closed, for a closed market.
    pub closed_time: Option<UtcMillis>,
}

/// One `/markets/keyset` page and the cursor of the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GammaPage {
    /// The page's markets.
    pub markets: Rows<GammaMarket>,
    /// The next page's cursor; `None` on the last page.
    pub next: Option<GammaCursor>,
}

/// Gamma's second timestamp form, Postgres style: `2026-11-30 07:45:57.452947+00`.
const POSTGRES_TIME: &[BorrowedFormatItem<'_>] = format_description!(
    "[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]][offset_hour sign:mandatory][optional [:[offset_minute]]]"
);

const NANOS_PER_MILLI: i128 = 1_000_000;

/// Parses a Gamma timestamp in either of its forms: RFC 3339 (`2026-11-30T07:45:27.059086Z`)
/// or Postgres style (`2026-11-30 07:45:57.452947+00`). Sub-millisecond parts are dropped,
/// rounding towards the past.
///
/// # Errors
///
/// [`TimeError`] for text in neither form.
pub fn parse_gamma_time(text: &str) -> Result<UtcMillis, TimeError> {
    if let Ok(at) = parse_rfc3339(text) {
        return Ok(at);
    }
    let parsed = OffsetDateTime::parse(text, POSTGRES_TIME).map_err(|_| TimeError::Invalid)?;
    let millis = parsed.unix_timestamp_nanos().div_euclid(NANOS_PER_MILLI);
    i64::try_from(millis)
        .map(UtcMillis::from_millis)
        .map_err(|_| TimeError::OutOfRange)
}

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(borrow)]
    markets: Vec<&'a RawValue>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MarketWire<'a> {
    id: String,
    question: String,
    condition_id: &'a str,
    version: &'a str,
    closed: bool,
    updated_at: &'a str,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    outcomes: Option<String>,
    #[serde(default)]
    clob_token_ids: Option<String>,
    #[serde(default)]
    position_ids: Option<Vec<String>>,
    #[serde(default)]
    end_date: Option<&'a str>,
    #[serde(default)]
    created_at: Option<&'a str>,
    #[serde(default)]
    closed_time: Option<&'a str>,
    #[serde(default)]
    tags: Option<Vec<TagWire>>,
}

#[derive(Deserialize)]
struct TagWire {
    #[serde(default)]
    slug: Option<String>,
}

/// Parses a `/markets/keyset` page.
///
/// # Errors
///
/// [`ParseError`] when the body is not a `{markets, next_cursor}` envelope.
pub fn parse_markets(body: &[u8]) -> Result<GammaPage, ParseError> {
    let text = std::str::from_utf8(body).map_err(|_| ParseError::NotUtf8)?;
    let envelope: Envelope<'_> =
        serde_json::from_str(text).map_err(|err| ParseError::Envelope(err.to_string()))?;
    let mut markets = Rows::new();
    for (index, raw) in envelope.markets.into_iter().enumerate() {
        match market(raw.get()) {
            Ok(parsed) => markets.parsed.push(parsed),
            Err(error) => markets.rejected.push(RejectedRow { index, error }),
        }
    }
    let next = envelope.next_cursor.as_deref().and_then(GammaCursor::new);
    Ok(GammaPage { markets, next })
}

fn market(raw: &str) -> Result<GammaMarket, RowError> {
    let wire: MarketWire<'_> =
        serde_json::from_str(raw).map_err(|err| RowError::Shape(err.to_string()))?;
    let (protocol, ids) = match wire.version {
        "v1" => (
            ProtocolVersion::CtfV1,
            decode_list("clobTokenIds", wire.clob_token_ids.as_deref())?,
        ),
        "v2" => (
            ProtocolVersion::PmV2,
            wire.position_ids
                .ok_or_else(|| invalid("positionIds", "missing on a v2 market"))?,
        ),
        other => return Err(invalid("version", format!("unsupported version {other:?}"))),
    };
    let labels = decode_list("outcomes", wire.outcomes.as_deref())?;
    if labels.is_empty() || labels.len() != ids.len() {
        return Err(invalid(
            "outcomes",
            format!("{} outcomes for {} token ids", labels.len(), ids.len()),
        ));
    }
    let outcomes = labels
        .into_iter()
        .zip(ids)
        .map(|(label, id)| {
            id.parse()
                .map(|token| GammaOutcome { label, token })
                .map_err(|err| invalid("token id", err))
        })
        .collect::<Result<_, _>>()?;
    Ok(GammaMarket {
        id: wire.id,
        condition: condition_id(wire.condition_id)?,
        question: wire.question,
        slug: wire.slug.and_then(|slug| MarketSlug::new(&slug).ok()),
        protocol,
        outcomes,
        tags: wire
            .tags
            .unwrap_or_default()
            .into_iter()
            .filter_map(|tag| tag.slug?.parse().ok())
            .collect(),
        end_date: optional_time("endDate", wire.end_date)?,
        closed: wire.closed,
        created_at: optional_time("createdAt", wire.created_at)?,
        updated_at: time_field("updatedAt", wire.updated_at)?,
        closed_time: optional_time("closedTime", wire.closed_time)?,
    })
}

fn invalid(field: &'static str, reason: impl fmt::Display) -> RowError {
    RowError::Invalid {
        field,
        reason: reason.to_string(),
    }
}

/// A JSON array of strings encoded inside a JSON string, as Gamma writes `outcomes` and
/// `clobTokenIds`.
fn decode_list(field: &'static str, encoded: Option<&str>) -> Result<Vec<String>, RowError> {
    let encoded = encoded.ok_or_else(|| invalid(field, "missing"))?;
    serde_json::from_str(encoded).map_err(|err| invalid(field, err))
}

fn time_field(field: &'static str, text: &str) -> Result<UtcMillis, RowError> {
    parse_gamma_time(text).map_err(|err| invalid(field, err))
}

/// A timestamp that may be absent; an empty one is absent too.
fn optional_time(field: &'static str, text: Option<&str>) -> Result<Option<UtcMillis>, RowError> {
    text.filter(|text| !text.is_empty())
        .map(|text| time_field(field, text))
        .transpose()
}
