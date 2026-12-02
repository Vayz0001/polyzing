//! Market channel frames parsed at the boundary (`book`, `price_change`, `tick_size_change`,
//! `best_bid_ask`, `new_market`, `market_resolved`); PING every 10 s, PONG within 5 s as liveness;
//! close 1013 handled like 1006 (A §3.6, §3.11).
//!
//! A frame is the text `PONG`, one event object, or an array of them: the first frame after a
//! subscribe is one array of every subscribed token's `book` (about 2 MB for 640 tokens). Each
//! event parses on its own, so one odd event never costs the rest of its frame: it comes back in
//! [`Parsed::rejected`] with the field at fault, safe to log.
//!
//! Upstream fields this parser does not know are ignored, but their names are noted in
//! [`ParseNotes`], which the shards count and log under the process-wide label bound the Data API
//! client keeps (A §3.4); the recorded fixtures parse with no unknown field. Every field used is
//! strictly typed: prices and sizes are exact fixed point, timestamps whole milliseconds, ids
//! canonical. An empty or null `best_bid` or `best_ask` is an empty side; a change that omits
//! either reports no best levels.

use std::time::Duration;

use polyzing_core::book::{Best, Level, LevelChange, PriceChange, Snapshot, Tick};
use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConditionId, TokenId};
use polyzing_core::money::{FixedPoint, Price, Shares, parse_strict};
use polyzing_core::rules::compile::BookSide;
use serde::{Deserialize, Deserializer};
use serde_json::json;
use serde_json::value::RawValue;

use super::MarketHint;
use crate::data_api::types::{ParseNotes, RowError, condition_id, object};

/// How often a socket sends `PING` (A §3.6).
pub const PING_EVERY: Duration = Duration::from_secs(10);

/// How soon a `PONG` must follow a `PING` for the socket to count as alive (A §3.6).
pub const PONG_WITHIN: Duration = Duration::from_secs(5);

/// The liveness probe a socket sends.
pub const PING: &str = "PING";

/// The server's answer to [`PING`].
pub const PONG: &str = "PONG";

/// The endpoint name unknown socket fields are counted under.
pub const ENDPOINT: &str = "clob_ws";

/// One parsed market-channel event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarketEvent {
    /// A `book` snapshot of one token.
    Book {
        /// The token.
        token: TokenId,
        /// Its market.
        market: ConditionId,
        /// The whole book.
        snapshot: Snapshot,
    },
    /// The changes a `price_change` frame makes to one token; a frame covering two tokens
    /// gives two of these, in the order the tokens first appear.
    PriceChange {
        /// The token.
        token: TokenId,
        /// Its changes and reported best levels.
        change: PriceChange,
    },
    /// A `tick_size_change`.
    TickSize {
        /// The token.
        token: TokenId,
        /// The new tick.
        tick: Tick,
        /// The frame's server time.
        timestamp: UtcMillis,
    },
    /// A `new_market` or `market_resolved` hint.
    Hint(MarketHint),
    /// A known event this task does not use: `last_trade_price`, `best_bid_ask` (the
    /// `price_change` frames already report best levels).
    Ignored,
    /// An `event_type` this parser does not know; counted, never an error.
    Unknown,
}

/// What one frame held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// The answer to a [`PING`].
    Pong,
    /// Events, and the ones that did not parse.
    Events {
        /// The events that parsed, in frame order.
        events: Vec<MarketEvent>,
        /// Why each other event did not.
        rejected: Vec<RowError>,
    },
}

/// Why a whole frame did not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a frame that is neither PONG, an event nor an array of events: {0}")]
pub struct FrameError(String);

/// Parses one text frame, noting unknown field names in `notes`.
///
/// # Errors
///
/// [`FrameError`] when the frame is not JSON, or neither an object nor an array.
pub fn parse_frame(text: &str, notes: &mut ParseNotes) -> Result<Parsed, FrameError> {
    let text = text.trim();
    if text == PONG {
        return Ok(Parsed::Pong);
    }
    let raws: Vec<&RawValue> = if text.starts_with('[') {
        serde_json::from_str(text).map_err(|err| FrameError(err.to_string()))?
    } else if text.starts_with('{') {
        vec![serde_json::from_str(text).map_err(|err| FrameError(err.to_string()))?]
    } else {
        return Err(FrameError("not JSON".to_owned()));
    };
    let mut events = Vec::with_capacity(raws.len());
    let mut rejected = Vec::new();
    for raw in raws {
        match event(raw.get(), &mut events, notes) {
            Ok(()) => {}
            Err(error) => rejected.push(error),
        }
    }
    Ok(Parsed::Events { events, rejected })
}

/// The first message of a socket: `tokens` with their initial books, and the lifecycle events
/// when `custom_features` is set. A lifecycle socket subscribes no token.
#[must_use]
pub fn initial(tokens: &[TokenId], custom_features: bool) -> String {
    json!({
        "type": "market",
        "assets_ids": ids(tokens),
        "initial_dump": true,
        "custom_feature_enabled": custom_features,
    })
    .to_string()
}

/// Adds `tokens` to an open socket; the server sends their books.
#[must_use]
pub fn subscribe(tokens: &[TokenId]) -> String {
    json!({ "operation": "subscribe", "assets_ids": ids(tokens) }).to_string()
}

/// Removes `tokens` from an open socket.
#[must_use]
pub fn unsubscribe(tokens: &[TokenId]) -> String {
    json!({ "operation": "unsubscribe", "assets_ids": ids(tokens) }).to_string()
}

fn ids(tokens: &[TokenId]) -> Vec<String> {
    tokens.iter().map(ToString::to_string).collect()
}

/// Every field name a `book` event or a REST `/books` entry is known to carry, sorted.
const BOOK_FIELDS: &[&str] = &[
    "asks",
    "asset_id",
    "bids",
    "event_type",
    "hash",
    "last_trade_price",
    "market",
    "min_order_size",
    "neg_risk",
    "tick_size",
    "timestamp",
    "version",
];
const LEVEL_FIELDS: &[&str] = &["price", "size"];
const PRICE_CHANGE_FIELDS: &[&str] = &["event_type", "market", "price_changes", "timestamp"];
const CHANGE_FIELDS: &[&str] = &[
    "asset_id", "best_ask", "best_bid", "hash", "price", "side", "size",
];
const TICK_FIELDS: &[&str] = &[
    "asset_id",
    "event_type",
    "market",
    "new_tick_size",
    "old_tick_size",
    "timestamp",
];
const LAST_TRADE_FIELDS: &[&str] = &[
    "asset_id",
    "event_type",
    "fee_rate_bps",
    "market",
    "price",
    "side",
    "size",
    "timestamp",
    "transaction_hash",
];
const BEST_BID_ASK_FIELDS: &[&str] = &[
    "asset_id",
    "best_ask",
    "best_bid",
    "event_type",
    "market",
    "spread",
    "timestamp",
];
const MARKET_FIELDS: &[&str] = &[
    "assets_ids",
    "description",
    "event_message",
    "event_type",
    "id",
    "market",
    "outcomes",
    "question",
    "slug",
    "tags",
    "timestamp",
    "winning_asset_id",
    "winning_outcome",
];

#[derive(Deserialize)]
struct KindWire<'a> {
    #[serde(borrow, default)]
    event_type: Option<&'a str>,
}

#[derive(Deserialize)]
struct BookWire<'a> {
    #[serde(borrow)]
    market: &'a str,
    asset_id: &'a str,
    timestamp: &'a str,
    #[serde(borrow)]
    bids: Vec<&'a RawValue>,
    #[serde(borrow)]
    asks: Vec<&'a RawValue>,
    #[serde(default)]
    tick_size: Option<&'a str>,
}

#[derive(Deserialize)]
struct LevelWire<'a> {
    #[serde(borrow)]
    price: &'a str,
    size: &'a str,
}

#[derive(Deserialize)]
struct PriceChangeWire<'a> {
    #[serde(borrow)]
    timestamp: &'a str,
    #[serde(borrow)]
    price_changes: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct ChangeWire<'a> {
    #[serde(borrow)]
    asset_id: &'a str,
    price: &'a str,
    size: &'a str,
    side: &'a str,
    /// Absent: no report; null or empty: an empty side.
    #[serde(default, deserialize_with = "present")]
    best_bid: Option<Option<&'a str>>,
    #[serde(default, deserialize_with = "present")]
    best_ask: Option<Option<&'a str>>,
}

/// Wraps a field that is present, null or not, in `Some`, so that an absent one (left to
/// `default`) is told apart from null.
fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<&'de str>>, D::Error> {
    Option::<&'de str>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct TickWire<'a> {
    #[serde(borrow)]
    asset_id: &'a str,
    new_tick_size: &'a str,
    timestamp: &'a str,
}

#[derive(Deserialize)]
struct MarketWire<'a> {
    #[serde(borrow)]
    market: &'a str,
    #[serde(borrow, default)]
    assets_ids: Option<Vec<&'a str>>,
    timestamp: &'a str,
    #[serde(default)]
    winning_asset_id: Option<&'a str>,
}

/// Parses one event object into `events`.
fn event(raw: &str, events: &mut Vec<MarketEvent>, notes: &mut ParseNotes) -> Result<(), RowError> {
    let kind: KindWire<'_> =
        serde_json::from_str(raw).map_err(|err| RowError::Shape(err.to_string()))?;
    match kind.event_type {
        Some("book") => {
            let (token, market, snapshot) = book(raw, "book.", notes)?;
            events.push(MarketEvent::Book {
                token,
                market,
                snapshot,
            });
        }
        Some("price_change") => price_change(raw, events, notes)?,
        Some("tick_size_change") => {
            let wire: TickWire<'_> = fields(raw, TICK_FIELDS, "tick_size_change.", notes)?;
            let tick = Tick::new(amount("new_tick_size", wire.new_tick_size)?)
                .ok_or_else(|| RowError::invalid("new_tick_size", "zero"))?;
            events.push(MarketEvent::TickSize {
                token: token("asset_id", wire.asset_id)?,
                tick,
                timestamp: millis(wire.timestamp)?,
            });
        }
        Some(kind @ ("new_market" | "market_resolved")) => {
            let wire: MarketWire<'_> = fields(raw, MARKET_FIELDS, "market_event.", notes)?;
            let condition_id = condition_id(wire.market)?;
            let at = millis(wire.timestamp)?;
            let hint = if kind == "new_market" {
                MarketHint::Listed {
                    condition_id,
                    tokens: wire
                        .assets_ids
                        .ok_or_else(|| RowError::invalid("assets_ids", "missing"))?
                        .iter()
                        .map(|id| token("assets_ids", id))
                        .collect::<Result<_, _>>()?,
                    at,
                }
            } else {
                MarketHint::Resolved {
                    condition_id,
                    winner: wire
                        .winning_asset_id
                        .filter(|id| !id.is_empty())
                        .map(|id| token("winning_asset_id", id))
                        .transpose()?,
                    at,
                }
            };
            events.push(MarketEvent::Hint(hint));
        }
        Some("last_trade_price") => {
            note_fields(raw, LAST_TRADE_FIELDS, "last_trade_price.", notes)?;
            events.push(MarketEvent::Ignored);
        }
        Some("best_bid_ask") => {
            note_fields(raw, BEST_BID_ASK_FIELDS, "best_bid_ask.", notes)?;
            events.push(MarketEvent::Ignored);
        }
        Some(_) => events.push(MarketEvent::Unknown),
        None => return Err(RowError::invalid("event_type", "missing")),
    }
    Ok(())
}

/// Parses a `book` event or a REST `/books` entry, noting unknown names under `prefix`.
pub(crate) fn book(
    raw: &str,
    prefix: &'static str,
    notes: &mut ParseNotes,
) -> Result<(TokenId, ConditionId, Snapshot), RowError> {
    let wire: BookWire<'_> = fields(raw, BOOK_FIELDS, prefix, notes)?;
    let snapshot = Snapshot {
        timestamp: millis(wire.timestamp)?,
        bids: levels(&wire.bids, notes)?,
        asks: levels(&wire.asks, notes)?,
        tick: wire
            .tick_size
            .map(|tick| {
                Tick::new(amount("tick_size", tick)?)
                    .ok_or_else(|| RowError::invalid("tick_size", "zero"))
            })
            .transpose()?,
    };
    Ok((
        token("asset_id", wire.asset_id)?,
        condition_id(wire.market)?,
        snapshot,
    ))
}

fn levels(raws: &[&RawValue], notes: &mut ParseNotes) -> Result<Vec<Level>, RowError> {
    raws.iter()
        .map(|raw| {
            let level: LevelWire<'_> = fields(raw.get(), LEVEL_FIELDS, "book.level.", notes)?;
            Ok(Level {
                price: amount("price", level.price)?,
                size: amount::<Shares>("size", level.size)?,
            })
        })
        .collect()
}

/// Splits a `price_change` frame by token, keeping each token's changes in frame order; its
/// reported best levels are those of its last change, when that change reports both.
fn price_change(
    raw: &str,
    events: &mut Vec<MarketEvent>,
    notes: &mut ParseNotes,
) -> Result<(), RowError> {
    let frame: PriceChangeWire<'_> = fields(raw, PRICE_CHANGE_FIELDS, "price_change.", notes)?;
    let timestamp = millis(frame.timestamp)?;
    let mut tokens: Vec<(TokenId, PriceChange)> = Vec::new();
    for raw in frame.price_changes {
        let change: ChangeWire<'_> =
            fields(raw.get(), CHANGE_FIELDS, "price_change.change.", notes)?;
        let token = token("asset_id", change.asset_id)?;
        let level = LevelChange {
            side: match change.side {
                "BUY" => BookSide::Bid,
                "SELL" => BookSide::Ask,
                other => return Err(RowError::invalid("side", format!("unknown side {other:?}"))),
            },
            price: amount("price", change.price)?,
            size: amount("size", change.size)?,
        };
        let reported = match (change.best_bid, change.best_ask) {
            (Some(bid), Some(ask)) => Some(Best {
                bid: best("best_bid", bid)?,
                ask: best("best_ask", ask)?,
            }),
            _ => None,
        };
        match tokens.iter_mut().find(|(seen, _)| *seen == token) {
            Some((_, entry)) => {
                entry.changes.push(level);
                entry.reported = reported;
            }
            None => tokens.push((
                token,
                PriceChange {
                    timestamp,
                    changes: vec![level],
                    reported,
                },
            )),
        }
    }
    events.extend(
        tokens
            .into_iter()
            .map(|(token, change)| MarketEvent::PriceChange { token, change }),
    );
    Ok(())
}

fn fields<'a, W: Deserialize<'a>>(
    raw: &'a str,
    known: &'static [&'static str],
    prefix: &'static str,
    notes: &mut ParseNotes,
) -> Result<W, RowError> {
    object(raw, known, prefix, notes).map_err(|err| RowError::Shape(err.to_string()))
}

/// Notes the unknown names of an event whose values are not used.
fn note_fields(
    raw: &str,
    known: &'static [&'static str],
    prefix: &'static str,
    notes: &mut ParseNotes,
) -> Result<(), RowError> {
    fields::<serde::de::IgnoredAny>(raw, known, prefix, notes).map(|_| ())
}

fn token(field: &'static str, text: &str) -> Result<TokenId, RowError> {
    text.parse().map_err(|err| RowError::invalid(field, err))
}

fn amount<T: FixedPoint>(field: &'static str, text: &str) -> Result<T, RowError> {
    parse_strict(text).map_err(|err| RowError::invalid(field, err))
}

/// A reported best price; null or empty is an empty side.
fn best(field: &'static str, text: Option<&str>) -> Result<Option<Price>, RowError> {
    match text {
        None | Some("") => Ok(None),
        Some(text) => amount(field, text).map(Some),
    }
}

/// Whole milliseconds since the Unix epoch, as digits.
fn millis(text: &str) -> Result<UtcMillis, RowError> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let millis = if digits {
        text.parse::<i64>().ok()
    } else {
        None
    };
    millis
        .map(UtcMillis::from_millis)
        .ok_or_else(|| RowError::invalid("timestamp", "not whole milliseconds"))
}
