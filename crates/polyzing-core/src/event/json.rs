//! The versioned JSON forms `polyzing.event/v1` and `polyzing.alert/v1` (A §4, §7.5), and
//! the canonical JSON that content hashes are taken over.
//!
//! Payloads use stable snake_case keys, prefixed ids, `0x` hex for chain values, decimal
//! strings for token ids and money (every decimal place: `12.500000`), RFC 3339 times with
//! three fraction digits, and `null` for an absent or unknown value. Additive changes keep v1.

use serde_json::{Map, Value};

use crate::clock::UtcMillis;
use crate::event::alert::AlertTransition;
use crate::event::connector::{ConnectorEvent, MarketSubject};
use crate::event::envelope::{Envelope, SourceRef};
use crate::event::kinds::{
    EventKind, MarketLink, MarketRef, MarketStage, PositionChange, SignalEdge, SystemEvent,
    TradeLeg, side_name,
};
use crate::ids::ProtocolVersion;
use crate::time::{TimeError, format_rfc3339};

/// The schema name of alert payloads.
pub const ALERT_SCHEMA: &str = "polyzing.alert/v1";

/// Why a payload could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum JsonError {
    /// A time outside the years 0000 to 9999, which RFC 3339 cannot write.
    #[error("a time is outside the years 0000 to 9999")]
    TimeOutOfRange,
}

impl From<TimeError> for JsonError {
    fn from(_: TimeError) -> Self {
        Self::TimeOutOfRange
    }
}

/// The `polyzing.event/v1` payload of `envelope`: its envelope fields, `type` (the kind's
/// name) and `payload` (the kind's fields). The scope is left out: a payload only ever reaches
/// its own tenant.
///
/// # Errors
///
/// [`JsonError::TimeOutOfRange`] for a time RFC 3339 cannot write.
pub fn event_v1(envelope: &Envelope) -> Result<Value, JsonError> {
    Ok(object([
        ("schema", envelope.schema.as_str().into()),
        ("id", envelope.id.to_string().into()),
        ("fact_key", envelope.fact_key.as_str().into()),
        ("revision", envelope.revision.into()),
        ("source", source(&envelope.source)),
        ("occurred_at", time(envelope.occurred_at)?),
        ("observed_at", time(envelope.observed_at)?),
        ("finality", envelope.finality.as_str().into()),
        ("delayed", envelope.delayed.into()),
        ("type", envelope.kind.type_name().into()),
        ("payload", kind(&envelope.kind)?),
    ]))
}

/// The `polyzing.alert/v1` payload of `transition` (A §7.5): `type`, `alert_id`,
/// `transition`, `rule`, `severity` and `facts`, plus `event` when the route includes the
/// event and `corrects` when the transition corrects one never sent.
///
/// # Errors
///
/// [`JsonError::TimeOutOfRange`] for a time RFC 3339 cannot write.
pub fn alert_v1(
    transition: &AlertTransition,
    event: Option<&Envelope>,
) -> Result<Value, JsonError> {
    let mut payload = Map::new();
    payload.insert("schema".to_owned(), ALERT_SCHEMA.into());
    payload.insert("type".to_owned(), transition.kind.type_name().into());
    payload.insert(
        "alert_id".to_owned(),
        transition.alert_id.to_string().into(),
    );
    payload.insert(
        "transition".to_owned(),
        object([
            ("id", transition.id.to_string().into()),
            ("n", transition.n.get().into()),
            ("at", time(transition.at)?),
        ]),
    );
    payload.insert(
        "rule".to_owned(),
        object([
            ("id", transition.rule_id.to_string().into()),
            ("version", transition.rule_version.get().into()),
        ]),
    );
    payload.insert("severity".to_owned(), transition.severity.as_str().into());
    payload.insert("facts".to_owned(), Value::Object(transition.facts.clone()));
    if let Some(envelope) = event {
        payload.insert("event".to_owned(), event_v1(envelope)?);
    }
    if let Some(corrected) = transition.corrects {
        payload.insert("corrects".to_owned(), corrected.to_string().into());
    }
    Ok(Value::Object(payload))
}

/// The canonical JSON of `value`: no whitespace, object keys sorted by code point at every
/// depth, strings escaped minimally, numbers as serde_json writes them. Equal values give equal
/// bytes whatever their key order.
#[must_use]
pub fn canonical(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, value);
    out
}

/// The canonical JSON of the object `fields`, as [`canonical`].
#[must_use]
pub fn canonical_object(fields: &Map<String, Value>) -> Vec<u8> {
    let mut out = Vec::new();
    write_object(&mut out, fields);
    out
}

fn write_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => out.extend_from_slice(number.to_string().as_bytes()),
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_value(out, item);
            }
            out.push(b']');
        }
        Value::Object(fields) => write_object(out, fields),
    }
}

fn write_object(out: &mut Vec<u8>, fields: &Map<String, Value>) {
    // Sorted here rather than trusting the map's order, which serde_json's `preserve_order`
    // feature would change.
    let mut entries: Vec<_> = fields.iter().collect();
    entries.sort_unstable_by_key(|(key, _)| *key);
    out.push(b'{');
    for (index, (key, value)) in entries.into_iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        write_string(out, key);
        out.push(b':');
        write_value(out, value);
    }
    out.push(b'}');
}

fn write_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for character in text.chars() {
        match character {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            control if control < ' ' => {
                out.extend_from_slice(format!("\\u{:04x}", u32::from(control)).as_bytes());
            }
            other => {
                let mut buffer = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// An object of `entries`, in any order: serde_json sorts keys when it writes.
fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn time(at: UtcMillis) -> Result<Value, JsonError> {
    Ok(format_rfc3339(at)?.into())
}

fn optional_time(at: Option<UtcMillis>) -> Result<Value, JsonError> {
    at.map_or(Ok(Value::Null), time)
}

fn text<T: ToString>(value: Option<T>) -> Value {
    value.map_or(Value::Null, |value| value.to_string().into())
}

const fn protocol(version: ProtocolVersion) -> &'static str {
    match version {
        ProtocolVersion::CtfV1 => "ctf_v1",
        ProtocolVersion::PmV2 => "pm_v2",
    }
}

fn source(source: &SourceRef) -> Value {
    let kind = ("kind", source.kind().as_str().into());
    match source {
        SourceRef::Chain { provider } => object([kind, ("provider", provider.as_str().into())]),
        SourceRef::Connector(id) => object([kind, ("source_id", id.to_string().into())]),
        SourceRef::DataApi | SourceRef::Gamma | SourceRef::Clob | SourceRef::System => {
            object([kind])
        }
    }
}

fn kind(kind: &EventKind) -> Result<Value, JsonError> {
    match kind {
        EventKind::TradeLeg(leg) => trade_leg(leg),
        EventKind::PositionChanged(change) => position_change(change),
        EventKind::MarketListed(market) => market_ref(market).map(Value::Object),
        EventKind::MarketLifecycle(stage) => Ok(market_stage(stage)),
        EventKind::SignalEdge(edge) => signal_edge(edge),
        EventKind::Connector(event) => connector(event),
        EventKind::System(event) => Ok(system(event)),
        EventKind::Retraction { of, reason } => Ok(object([
            ("of", of.as_str().into()),
            ("reason", reason.as_str().into()),
        ])),
    }
}

fn trade_leg(leg: &TradeLeg) -> Result<Value, JsonError> {
    Ok(object([
        ("protocol", protocol(leg.protocol).into()),
        ("exchange", leg.exchange.to_string().into()),
        ("tx", leg.tx.to_string().into()),
        ("block", leg.block.get().into()),
        ("block_hash", text(leg.block_hash)),
        ("wallet", leg.wallet.to_string().into()),
        ("role", leg.role.as_str().into()),
        ("side", side_name(leg.side).into()),
        ("token", leg.token.to_string().into()),
        ("shares", leg.shares.to_string().into()),
        ("notional", leg.notional.to_string().into()),
        ("price", leg.price.to_string().into()),
        ("fills", leg.fills.into()),
        ("market", market_link(&leg.market)?),
    ]))
}

fn position_change(change: &PositionChange) -> Result<Value, JsonError> {
    Ok(object([
        ("wallet", change.wallet.to_string().into()),
        ("token", change.token.to_string().into()),
        ("tx", change.tx.to_string().into()),
        ("block", change.block.get().into()),
        ("change", change.change.as_str().into()),
        ("size_before", change.size_before.to_string().into()),
        ("size_after", change.size_after.to_string().into()),
        ("market", market_link(&change.market)?),
    ]))
}

fn market_ref(market: &MarketRef) -> Result<Map<String, Value>, JsonError> {
    let tags = market.tags.iter().map(|tag| tag.as_str().into()).collect();
    let fields = [
        ("condition_id", market.condition_id.to_string().into()),
        ("question", market.question.as_str().into()),
        ("outcome", text(market.outcome.as_deref())),
        ("tags", Value::Array(tags)),
        ("end_date", optional_time(market.end_date)?),
        ("protocol", protocol(market.protocol).into()),
    ];
    Ok(fields
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect())
}

/// A market link: an object whose `link` is `known` or `combo`, or `null` when unknown.
fn market_link(link: &MarketLink) -> Result<Value, JsonError> {
    Ok(match link {
        MarketLink::Known(market) => {
            let mut fields = market_ref(market)?;
            fields.insert("link".to_owned(), "known".into());
            Value::Object(fields)
        }
        MarketLink::Combo { condition_id } => object([
            ("link", "combo".into()),
            ("condition_id", condition_id.to_string().into()),
        ]),
        MarketLink::Unknown => Value::Null,
    })
}

fn market_stage(stage: &MarketStage) -> Value {
    object([
        ("condition_id", stage.condition_id.to_string().into()),
        ("stage", stage.stage.as_str().into()),
        ("revision", stage.revision.into()),
        ("outcome", text(stage.outcome.as_deref())),
    ])
}

fn signal_edge(edge: &SignalEdge) -> Result<Value, JsonError> {
    Ok(object([
        ("rule_id", edge.rule_id.to_string().into()),
        ("rule_version", edge.rule_version.get().into()),
        ("group", edge.group.as_str().into()),
        ("token", edge.token.to_string().into()),
        ("edge", edge.edge.as_str().into()),
        ("at", time(edge.at)?),
        ("incident", edge.incident.into()),
        ("facts", Value::Object(edge.facts.clone())),
    ]))
}

fn connector(event: &ConnectorEvent) -> Result<Value, JsonError> {
    let subject = event.subject();
    let market = subject.market.as_ref().map_or(Value::Null, |market| {
        object([
            ("condition_id", text(MarketSubject::condition_id(market))),
            ("token_id", text(MarketSubject::token_id(market))),
        ])
    });
    let tags = event.tags().iter().map(|tag| tag.as_str().into()).collect();
    let amounts = event
        .amounts()
        .iter()
        .map(|(name, amount)| (name.as_str().to_owned(), amount.to_string().into()))
        .collect();
    Ok(object([
        ("kind", event.kind().as_str().into()),
        ("title", event.title().into()),
        ("dedup_key", text(event.dedup_key().client())),
        ("severity", event.severity().as_str().into()),
        ("occurred_at", time(event.occurred_at())?),
        ("body", text(event.body())),
        (
            "subject",
            object([
                ("market", market),
                ("wallet", text(subject.wallet)),
                ("url", text(subject.url.as_ref())),
            ]),
        ),
        ("market", market_link(event.market())?),
        ("tags", Value::Array(tags)),
        ("amounts", Value::Object(amounts)),
        ("data", Value::Object(event.data().clone())),
    ]))
}

fn system(event: &SystemEvent) -> Value {
    object([
        ("kind", event.kind.as_str().into()),
        ("severity", event.severity.as_str().into()),
        ("title", event.title.as_str().into()),
        ("details", Value::Object(event.details.clone())),
    ])
}
