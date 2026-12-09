//! Gamma markets parsed at the boundary: JSON-encoded string fields parsed twice, ids chosen by
//! `version` (v2: `positionIds`), two timestamp formats, empty slugs missing (A §3.5).
//!
//! As with the Data API, a market that does not parse is reported with its reason and the page's
//! other markets are kept, and fields the client does not use are ignored: a Gamma market has
//! about a hundred fields, many of them missing from Gamma's own OpenAPI file, and new ones appear
//! without notice. A market is rejected when its condition, question, version, outcomes or token
//! ids cannot be read, or when it has a different number of outcomes and ids, since its tokens
//! could not be mapped. A tag whose slug is not a valid [`Tag`] is left out, since no rule can name
//! it, and counted as dropped in [`ParseNotes`], as are invalid slugs. Market and envelope field
//! names that Gamma is not known to send are noted there too, as are a tag's (as `tags.<name>`).
//! The market objects the client neither reads nor checks are `events`, `feeSchedule` and
//! `cryptoMarketConfig`: a new field inside them goes unnoticed. The recorded-fixture test fails
//! when a market gains another such object.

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

use crate::data_api::types::{
    ParseError, ParseNotes, RejectedRow, RowError, Rows, condition_id, object, slug,
};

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
    /// Markets left out, neither parsed nor rejected, because they have no condition and no
    /// token ids: listed by Gamma but never deployed, so nothing trades on them.
    pub untradeable: usize,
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

// The fields of the envelope and of a market that Gamma is known to send: those of the recorded
// fixtures and `tags`. Sorted, for a binary search.
const ENVELOPE_FIELDS: &[&str] = &["markets", "next_cursor"];
/// A tag's fields, as Gamma documents its tag object.
const TAG_FIELDS: &[&str] = &[
    "createdAt",
    "createdBy",
    "forceHide",
    "forceShow",
    "id",
    "isCarousel",
    "label",
    "publishedAt",
    "requiresTranslation",
    "slug",
    "updatedAt",
    "updatedBy",
];
const MARKET_FIELDS: &[&str] = &[
    "acceptingOrders",
    "acceptingOrdersTimestamp",
    "active",
    "approved",
    "archived",
    "automaticallyActive",
    "bestAsk",
    "bestBid",
    "clearBookOnStart",
    "clobTokenIds",
    "closed",
    "comboStatus",
    "competitive",
    "conditionId",
    "createdAt",
    "cryptoMarketConfig",
    "cryptoMarketConfigId",
    "customLiveness",
    "cyom",
    "deploying",
    "deployingTimestamp",
    "description",
    "enableOrderBook",
    "endDate",
    "endDateIso",
    "eventStartTime",
    "events",
    "fallbackResolutionType",
    "featured",
    "feeSchedule",
    "feeType",
    "feesEnabled",
    "funded",
    "gameStartTime",
    "groupItemThreshold",
    "groupItemTitle",
    "hasReviewedDates",
    "holdingRewardsEnabled",
    "icon",
    "id",
    "image",
    "lastTradePrice",
    "line",
    "liquidity",
    "liquidityAmm",
    "liquidityClob",
    "liquidityNum",
    "makerBaseFee",
    "makerRebatesFeeShareBps",
    "manualActivation",
    "negRisk",
    "negRiskOther",
    "new",
    "onchainEventId",
    "oneDayPriceChange",
    "oneHourPriceChange",
    "oneMonthPriceChange",
    "oneWeekPriceChange",
    "oneYearPriceChange",
    "orderMinSize",
    "orderPriceMinTickSize",
    "outcomePrices",
    "outcomes",
    "pendingDeployment",
    "positionIds",
    "question",
    "questionID",
    "ready",
    "requestId",
    "resolutionMechanism",
    "resolutionSource",
    "resolutionStatus",
    "resolvedBy",
    "restricted",
    "rewardsMaxSpread",
    "rewardsMinSize",
    "rfqEnabled",
    "secondsDelay",
    "slug",
    "sportsMarketType",
    "spread",
    "startDate",
    "startDateIso",
    "submitted_by",
    "tags",
    "takerBaseFee",
    "tradingEligible",
    "umaBond",
    "umaResolutionStatus",
    "umaResolutionStatuses",
    "umaReward",
    "updatedAt",
    "version",
    "volume",
    "volume1mo",
    "volume1moAmm",
    "volume1moClob",
    "volume1wk",
    "volume1wkAmm",
    "volume1wkClob",
    "volume1yr",
    "volume1yrAmm",
    "volume1yrClob",
    "volume24hr",
    "volume24hrAmm",
    "volume24hrClob",
    "volumeAmm",
    "volumeClob",
    "volumeNum",
];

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
}

#[derive(Deserialize)]
struct TagsWire<'a> {
    #[serde(default, borrow)]
    tags: Option<Vec<&'a RawValue>>,
}

#[derive(Deserialize)]
struct TagWire {
    // The other tag fields are known only to be ignored.
    #[serde(default)]
    slug: Option<String>,
}

/// Parses a `/markets/keyset` page.
///
/// # Errors
///
/// [`ParseError`] when the body is not a `{markets, next_cursor}` envelope.
pub fn parse_markets(body: &[u8], notes: &mut ParseNotes) -> Result<GammaPage, ParseError> {
    let text = std::str::from_utf8(body).map_err(|_| ParseError::NotUtf8)?;
    let envelope: Envelope<'_> = object(text, ENVELOPE_FIELDS, "envelope.", notes)
        .map_err(|err| ParseError::Envelope(err.to_string()))?;
    let mut markets = Rows::new();
    let mut untradeable = 0_usize;
    for (index, raw) in envelope.markets.into_iter().enumerate() {
        match market(raw.get(), notes) {
            Ok(parsed) => markets.parsed.push(parsed),
            // Checked only once a market failed, so valid markets are not read twice.
            Err(_) if undeployed(raw.get()) => untradeable = untradeable.saturating_add(1),
            Err(error) => markets.rejected.push(RejectedRow { index, error }),
        }
    }
    let next = envelope.next_cursor.as_deref().and_then(GammaCursor::new);
    Ok(GammaPage {
        markets,
        untradeable,
        next,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentWire {
    #[serde(default)]
    condition_id: Option<String>,
    #[serde(default)]
    clob_token_ids: Option<String>,
    #[serde(default)]
    position_ids: Option<Vec<String>>,
}

/// Whether `raw` is a market Gamma lists that was never deployed: an empty `conditionId`, and
/// no token ids in either field. A market missing `conditionId` altogether is malformed, not
/// undeployed, and stays rejected. Live Gamma lists such markets as open (in live-1, 44 neg-risk weather
/// markets with `ready` and `funded` false, long past their end dates).
fn undeployed(raw: &str) -> bool {
    let Ok(wire) = serde_json::from_str::<DeploymentWire>(raw) else {
        return false;
    };
    let no_condition = wire
        .condition_id
        .is_some_and(|condition| condition.is_empty());
    let no_clob_ids = wire.clob_token_ids.is_none_or(|encoded| {
        encoded.is_empty()
            || serde_json::from_str::<Vec<String>>(&encoded).is_ok_and(|ids| ids.is_empty())
    });
    let no_position_ids = wire.position_ids.is_none_or(|ids| ids.is_empty());
    no_condition && no_clob_ids && no_position_ids
}

fn market(raw: &str, notes: &mut ParseNotes) -> Result<GammaMarket, RowError> {
    let tags = tags(raw, notes);
    let wire: MarketWire<'_> =
        object(raw, MARKET_FIELDS, "", notes).map_err(|err| RowError::Shape(err.to_string()))?;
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
        slug: slug(wire.slug, notes),
        protocol,
        outcomes,
        tags: tags?,
        end_date: optional_time("endDate", wire.end_date)?,
        closed: wire.closed,
        created_at: optional_time("createdAt", wire.created_at)?,
        updated_at: time_field("updatedAt", wire.updated_at)?,
        closed_time: optional_time("closedTime", wire.closed_time)?,
    })
}

fn invalid(field: &'static str, reason: impl fmt::Display) -> RowError {
    RowError::invalid(field, reason)
}

/// The tags of `market` whose slugs are valid; the others, and anything that is not a tag
/// object, are noted as dropped. Read apart from the market's own validation, so that the tags'
/// unknown fields are noted even on a market that is rejected.
fn tags(market: &str, notes: &mut ParseNotes) -> Result<Vec<Tag>, RowError> {
    let wire: TagsWire<'_> =
        serde_json::from_str(market).map_err(|err| RowError::Shape(err.to_string()))?;
    let tags = wire
        .tags
        .unwrap_or_default()
        .into_iter()
        .filter_map(|raw| {
            let parsed = object::<TagWire>(raw.get(), TAG_FIELDS, "tags.", notes)
                .ok()
                .and_then(|tag| tag.slug)
                .and_then(|slug| slug.parse().ok());
            if parsed.is_none() {
                notes.note_dropped("tags.slug");
            }
            parsed
        })
        .collect();
    Ok(tags)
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

#[cfg(test)]
mod tests {
    use super::{ENVELOPE_FIELDS, MARKET_FIELDS, TAG_FIELDS, parse_markets};
    use crate::data_api::types::ParseNotes;

    /// A market as live Gamma listed it among the open ones (live-1, 2026-12-09): no
    /// `conditionId`, no `clobTokenIds`, `ready` and `funded` false.
    const UNDEPLOYED: &str = include_str!("fixtures/undeployed_market.json");

    fn page_of(markets: &[&str]) -> Vec<u8> {
        format!(
            r#"{{"markets":[{}],"next_cursor":null}}"#,
            markets.join(",")
        )
        .into_bytes()
    }

    #[test]
    fn a_market_never_deployed_is_counted_apart_and_not_rejected() {
        let page = parse_markets(&page_of(&[UNDEPLOYED]), &mut ParseNotes::default()).unwrap();
        assert!(page.markets.parsed.is_empty());
        assert!(
            page.markets.rejected.is_empty(),
            "{:?}",
            page.markets.rejected
        );
        assert_eq!(page.untradeable, 1);
    }

    #[test]
    fn a_market_with_a_condition_or_token_ids_but_no_tokens_is_still_rejected() {
        let with_condition = UNDEPLOYED.replacen(
            r#""conditionId": """#,
            r#""conditionId": "0x0101010101010101010101010101010101010101010101010101010101010101""#,
            1,
        );
        let with_ids = UNDEPLOYED.replacen(
            r#""conditionId": "","#,
            r#""conditionId": "", "clobTokenIds": "[\"1\", \"2\"]","#,
            1,
        );
        for market in [with_condition, with_ids] {
            assert_ne!(market, UNDEPLOYED);
            let page = parse_markets(&page_of(&[&market]), &mut ParseNotes::default()).unwrap();
            assert_eq!(page.untradeable, 0);
            assert_eq!(page.markets.rejected.len(), 1);
        }
    }

    #[test]
    fn known_field_lists_are_sorted_for_their_binary_search() {
        for list in [ENVELOPE_FIELDS, MARKET_FIELDS, TAG_FIELDS] {
            assert!(list.is_sorted_by(|a, b| a < b), "{list:?}");
        }
    }
}
