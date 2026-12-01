//! `POST /v1/events`: connector ingest (A §8.2), and the request-body and answer helpers the
//! session-only `sources` and `keys` endpoints share.
//!
//! An ingest request goes through these steps, each answering before the next starts:
//! 1. The key is checked from `Authorization` before the body is read: [`Principal`] runs before
//!    the handler, which reads the body itself, so a bad key is 401 however large the body.
//! 2. Only an API key with `events:write` ingests. Its grant names the source the events are
//!    written to; the body never does. Anything else is `/forbidden-scope`.
//! 3. The key's token bucket gives the request a token, or it is `/rate-limited` with
//!    `Retry-After` (`Limits::api_rate`, A §8.4).
//! 4. The source must be active: a paused source's key is `/forbidden-scope`, and a key whose
//!    source was deleted meanwhile is 401.
//! 5. The body, capped at 256 KiB by the server, is read and the whole batch validated first: one
//!    invalid event makes the batch 422, with a JSON pointer per error, and nothing is submitted.
//! 6. The events' markets are enriched and the batch is submitted to the engine, which decides
//!    duplicates and conflicts and answers after COMMIT; the handler checks no dedup of its own.
//!    A full lane or writer queue is 503 with `Retry-After`; clients retry with the same
//!    `dedup_key`.
//!
//! The reply's shape follows the body's: `{"events":[...]}` is `200 {"results":[...]}`, one result
//! per event in request order, even for one event, while a bare event is 201 (created), 200
//! (duplicate) or 409 `/conflict`.
//!
//! Numbers in `data` are kept as serde_json reads them: an integer beyond 64 bits becomes a
//! floating-point number and loses precision, so clients send such values as strings.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{FromRequest, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::ApiRate;
use polyzing_core::event::connector::{ConnectorEvent, ConnectorEventIn, ItemOutcome};
use polyzing_core::ids::{ApiKeyId, EventId, SourceId, TenantId};
use polyzing_core::seams::{EngineUnavailable, IngestBatch, IngestEvent};
use polyzing_core::time::format_rfc3339;
use polyzing_store::auth::{ApiScope, SourceStatus};
use polyzing_store::error::StoreError;
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Value, json};

use crate::ctx::{AppCtx, WebStore};
use crate::principal::{Actor, AuthRejection, Principal};
use crate::problem::{FieldError, Problem, about_blank};
use crate::server::API_BODY_LIMIT;

/// The deepest nesting of arrays and objects a request body may have (A §13).
pub(crate) const MAX_DEPTH: usize = 32;

/// How long a client waits before retrying when the engine or the writer is full.
const RETRY_AFTER: Duration = Duration::from_secs(1);

/// The answer a request gets instead of the one it asked for. Boxed, so the `Result`s that carry
/// it stay small.
#[derive(Debug)]
pub(crate) struct Refusal(Box<Response>);

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        *self.0
    }
}

impl From<Response> for Refusal {
    fn from(response: Response) -> Self {
        Self(Box::new(response))
    }
}

impl From<Problem> for Refusal {
    fn from(problem: Problem) -> Self {
        problem.into_response().into()
    }
}

/// Validated events, each with the id it is stored under.
type Events = Vec<(EventId, ConnectorEvent)>;

/// This module's route: `POST /v1/events`, with the per-key token buckets of this process.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    let buckets = Arc::new(KeyBuckets::default());
    Router::new().route("/v1/events", post(ingest::<S>).layer(Extension(buckets)))
}

/// `POST /v1/events`.
async fn ingest<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Extension(buckets): Extension<Arc<KeyBuckets>>,
    request: Request,
) -> Result<Response, Refusal> {
    let received_at = ctx.clock.now();
    let tenant = principal.tenant();
    let (key, source) = writer(&principal).ok_or_else(|| {
        Refusal::from(
            Problem::ForbiddenScope
                .response(Some("Ingest needs an API key with the events:write scope.")),
        )
    })?;
    let rate = ctx.entitlements.limits(tenant).api_rate;
    buckets.take(key, &rate, received_at).map_err(|wait| {
        let detail = format!(
            "The key is over its rate of {} requests a second, burst {}.",
            rate.per_second, rate.burst
        );
        Refusal::from(Problem::RateLimited { retry_after: wait }.response(Some(&detail)))
    })?;
    match ctx.store.source(tenant, source).await {
        Ok(Some(stored)) => match stored.status {
            SourceStatus::Active => {}
            SourceStatus::Paused => {
                let detail = "The key's source is paused.";
                return Err(Problem::ForbiddenScope.response(Some(detail)).into());
            }
        },
        // Deleted since the key was checked: its keys stop working with it.
        Ok(None) => return Err(AuthRejection::Unauthenticated.into_response().into()),
        Err(error) => return Err(store_problem(error)),
    }
    let body = read_body(request).await?;
    let (shape, events) = parse_events(&body, received_at).map_err(Problem::Validation)?;
    let results = commit(&ctx, tenant, source, received_at, events).await?;
    Ok(match shape {
        Shape::Bare => bare_reply(&results),
        Shape::Batch => {
            let results: Vec<Value> = results.iter().map(IngestResult::to_json).collect();
            Json(json!({ "results": results })).into_response()
        }
    })
}

/// The key and its source, when `principal` is an API key that may ingest.
fn writer(principal: &Principal) -> Option<(ApiKeyId, SourceId)> {
    match principal.actor() {
        Actor::ApiKey(key) if key.grant().scopes().contains(ApiScope::EventsWrite) => {
            Some((key.key(), key.grant().source()?))
        }
        Actor::ApiKey(_) | Actor::User(_) => None,
    }
}

// --- The body ---------------------------------------------------------------------------------

/// Whether a body was one bare event or a batch under `events`; the reply's shape follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// One event object.
    Bare,
    /// `{"events":[...]}`.
    Batch,
}

/// Reads an ingest body received at `received_at`: every event validated, each with the id it
/// is stored under, or every problem found, each at its JSON pointer within the body.
fn parse_events(body: &[u8], received_at: UtcMillis) -> Result<(Shape, Events), Vec<FieldError>> {
    let members = members(body).map_err(|error| vec![error])?;
    if !members.iter().any(|(name, _)| name == "events") {
        // An event has no `events` field, so this is a bare event. Its own parse refuses
        // duplicate keys at every depth, which the members above checked only at the top.
        let event = serde_json::from_slice::<ConnectorEventIn>(body)
            .map_err(|error| vec![field_error("", error.to_string())])?;
        return parse_event(event, "", received_at).map(|event| (Shape::Bare, vec![event]));
    }
    let mut errors = Vec::new();
    let mut items = None;
    for (name, value) in &members {
        if name == "events" {
            items = Some(value);
        } else {
            errors.push(field_error(&pointer(name), "unknown field"));
        }
    }
    let items: Vec<Box<RawValue>> = match items.map(|raw| serde_json::from_str(raw.get())) {
        Some(Ok(items)) => items,
        _ => {
            errors.push(field_error("/events", "must be an array of events"));
            return Err(errors);
        }
    };
    if !(1..=IngestBatch::MAX_EVENTS).contains(&items.len()) {
        let detail = format!("must hold 1 to {} events", IngestBatch::MAX_EVENTS);
        errors.push(field_error("/events", detail));
        return Err(errors);
    }
    let mut events = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let at = format!("/events/{index}");
        match serde_json::from_str::<ConnectorEventIn>(item.get()) {
            Ok(event) => match parse_event(event, &at, received_at) {
                Ok(event) => events.push(event),
                Err(mut found) => errors.append(&mut found),
            },
            Err(error) => errors.push(field_error(&at, message(&error))),
        }
    }
    if errors.is_empty() {
        Ok((Shape::Batch, events))
    } else {
        Err(errors)
    }
}

/// Validates one event found at `base`, received at `received_at`. The id it gets keys an event
/// without a `dedup_key` and is the id it is stored under, so the two always match.
pub(crate) fn parse_event(
    event: ConnectorEventIn,
    base: &str,
    received_at: UtcMillis,
) -> Result<(EventId, ConnectorEvent), Vec<FieldError>> {
    let id = EventId::new(received_at);
    event
        .parse(id, received_at)
        .map(|event| (id, event))
        .map_err(|errors| {
            errors
                .into_iter()
                .map(|error| FieldError {
                    pointer: format!("{base}{}", error.pointer),
                    detail: error.problem.to_string(),
                })
                .collect()
        })
}

/// A request body read whole, within the server's cap for its path; past the cap,
/// `/payload-too-large` instead of axum's plain-text 413.
pub(crate) async fn read_body(request: Request) -> Result<Bytes, Refusal> {
    Bytes::from_request(request, &())
        .await
        .map_err(|rejection| {
            Refusal::from(if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                let detail = format!("The body is larger than {} KiB.", API_BODY_LIMIT / 1024);
                Problem::PayloadTooLarge.response(Some(&detail))
            } else {
                about_blank(rejection.status(), Some("The body could not be read."))
            })
        })
}

/// The members of the JSON object `body`, in order, each value left as raw JSON. Refuses a body
/// that is not one JSON object, has a key twice at the top or nests deeper than [`MAX_DEPTH`].
fn members(body: &[u8]) -> Result<Vec<(String, Box<RawValue>)>, FieldError> {
    if nested_deeper_than(body, MAX_DEPTH) {
        return Err(field_error(
            "",
            format!("nested deeper than {MAX_DEPTH} levels"),
        ));
    }
    serde_json::from_slice::<Members>(body)
        .map(|members| members.0)
        .map_err(|error| field_error("", error.to_string()))
}

/// Whether the arrays and objects of the JSON text `json` nest deeper than `max`. Brackets inside
/// strings do not count; the text need not be valid, since parsing it comes next.
fn nested_deeper_than(json: &[u8], max: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in json {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth = depth.saturating_add(1);
                if depth > max {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// A JSON object's members with their values left raw, refusing a key seen twice.
struct Members(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(MembersVisitor)
    }
}

struct MembersVisitor;

impl<'de> Visitor<'de> for MembersVisitor {
    type Value = Members;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
        let mut seen = HashSet::new();
        let mut members = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format_args!("duplicate key {key:?}")));
            }
            let value = map.next_value::<Box<RawValue>>()?;
            members.push((key, value));
        }
        Ok(Members(members))
    }
}

/// A JSON object body read member by member into typed values, collecting a [`FieldError`] for
/// every member at fault so one 422 names them all. Members left unread are unknown fields.
pub(crate) struct ObjectBody {
    members: Vec<(String, Box<RawValue>)>,
    errors: Vec<FieldError>,
}

impl ObjectBody {
    /// The members of `body`.
    ///
    /// # Errors
    ///
    /// `/validation` when `body` is not one JSON object with unique keys, at most [`MAX_DEPTH`]
    /// deep.
    pub(crate) fn parse(body: &[u8]) -> Result<Self, Refusal> {
        let members = members(body).map_err(|error| Problem::Validation(vec![error]))?;
        Ok(Self {
            members,
            errors: Vec::new(),
        })
    }

    /// The member `name` read by `read`: `Some(None)` when it is absent or `null`, `None` once its
    /// problem is recorded. `read` reports its problem with a pointer relative to the member.
    pub(crate) fn optional<T>(
        &mut self,
        name: &str,
        read: impl FnOnce(Value) -> Result<T, FieldError>,
    ) -> Option<Option<T>> {
        let index = self.members.iter().position(|(key, _)| key == name);
        let Some((_, raw)) = index.map(|index| self.members.remove(index)) else {
            return Some(None);
        };
        let value = match serde_json::from_str::<Value>(raw.get()) {
            Ok(Value::Null) => return Some(None),
            Ok(value) => read(value),
            Err(error) => Err(field_error("", message(&error))),
        };
        match value {
            Ok(value) => Some(Some(value)),
            Err(error) => {
                self.errors.push(FieldError {
                    pointer: format!("{}{}", pointer(name), error.pointer),
                    detail: error.detail,
                });
                None
            }
        }
    }

    /// The member `name` of a change read by `read`: `None` when it is absent, `Some(None)` when
    /// it is `null` (clear it), and `None` once its problem is recorded, which `finish` reports.
    pub(crate) fn clearable<T>(
        &mut self,
        name: &str,
        read: impl FnOnce(Value) -> Result<T, FieldError>,
    ) -> Option<Option<T>> {
        if self.members.iter().any(|(key, _)| key == name) {
            self.optional(name, read)
        } else {
            None
        }
    }

    /// The member `name` read by `read`, which must be present and not `null`.
    pub(crate) fn required<T>(
        &mut self,
        name: &str,
        read: impl FnOnce(Value) -> Result<T, FieldError>,
    ) -> Option<T> {
        match self.optional(name, read) {
            Some(Some(value)) => Some(value),
            Some(None) => {
                self.errors.push(field_error(&pointer(name), "required"));
                None
            }
            None => None,
        }
    }

    /// Ends the read with `value`, built from the members read.
    ///
    /// # Errors
    ///
    /// `/validation` naming every problem recorded and every member left unread.
    pub(crate) fn finish<T>(mut self, value: Option<T>) -> Result<T, Refusal> {
        for (name, _) in std::mem::take(&mut self.members) {
            self.errors
                .push(field_error(&pointer(&name), "unknown field"));
        }
        match value {
            Some(value) if self.errors.is_empty() => Ok(value),
            _ => Err(Problem::Validation(self.errors).into()),
        }
    }
}

/// A problem at `pointer`.
pub(crate) fn field_error(pointer: &str, detail: impl Into<String>) -> FieldError {
    FieldError {
        pointer: pointer.to_owned(),
        detail: detail.into(),
    }
}

/// The JSON pointer of the top-level member `name` (RFC 6901).
fn pointer(name: &str) -> String {
    format!("/{}", name.replace('~', "~0").replace('/', "~1"))
}

/// A serde_json error's message without its position: once a pointer names the value, a line
/// and column within that value mean nothing to the client.
fn message(error: &serde_json::Error) -> String {
    let mut text = error.to_string();
    let position = format!(" at line {} column {}", error.line(), error.column());
    if text.ends_with(&position) {
        text.truncate(text.len().saturating_sub(position.len()));
    }
    text
}

// --- Submitting and answering -------------------------------------------------------------------

/// What ingest did with one event: its client `dedup_key`, if it had one, and the engine's
/// outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IngestResult {
    dedup_key: Option<String>,
    outcome: ItemOutcome,
}

impl IngestResult {
    /// The result as the API writes it: `{dedup_key, status, id}`.
    fn to_json(&self) -> Value {
        let (status, id) = match self.outcome {
            ItemOutcome::Created(id) => ("created", id),
            ItemOutcome::Duplicate(id) => ("duplicate", id),
            ItemOutcome::Conflict(id) => ("conflict", id),
        };
        json!({ "dedup_key": self.dedup_key, "status": status, "id": id.to_string() })
    }
}

/// Enriches the markets of `events`, which `source` of `tenant` sent at `received_at`, submits
/// them as one batch and waits for COMMIT: a result per event, in order.
///
/// # Errors
///
/// 503 `/unavailable` when the engine took nothing; a 500 when it answered for a different
/// number of events than it was sent.
pub(crate) async fn commit<S: Send + Sync>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    source: SourceId,
    received_at: UtcMillis,
    events: Events,
) -> Result<Vec<IngestResult>, Refusal> {
    let (ids, mut events): (Vec<EventId>, Vec<ConnectorEvent>) = events.into_iter().unzip();
    ctx.enrich.enrich(&mut events).await;
    let dedup_keys: Vec<Option<String>> = events
        .iter()
        .map(|event| event.dedup_key().client().map(str::to_owned))
        .collect();
    let events = ids
        .into_iter()
        .zip(events)
        .map(|(id, event)| IngestEvent { id, event })
        .collect();
    let batch = IngestBatch::new(tenant, source, received_at, events)
        .map_err(|error| Problem::Validation(vec![field_error("/events", error.to_string())]))?;
    let outcome = ctx.ingest.submit(batch).await.map_err(engine_unavailable)?;
    if outcome.items.len() != dedup_keys.len() {
        tracing::error!(
            sent = dedup_keys.len(),
            answered = outcome.items.len(),
            "ingest: the engine answered for a different number of events than it was sent"
        );
        return Err(internal().into());
    }
    Ok(dedup_keys
        .into_iter()
        .zip(outcome.items)
        .map(|(dedup_key, outcome)| IngestResult { dedup_key, outcome })
        .collect())
}

/// The reply to one bare event: 201 when created, 200 for a duplicate, 409 `/conflict`.
pub(crate) fn bare_reply(results: &[IngestResult]) -> Response {
    let [result] = results else {
        tracing::error!(results = results.len(), "ingest: one event, not one result");
        return internal();
    };
    match result.outcome {
        ItemOutcome::Created(_) => (StatusCode::CREATED, Json(result.to_json())).into_response(),
        ItemOutcome::Duplicate(_) => Json(result.to_json()).into_response(),
        ItemOutcome::Conflict(id) => {
            let detail = format!(
                "The dedup_key belongs to event {id}, which has other content; nothing was stored."
            );
            Problem::Conflict.response(Some(&detail))
        }
    }
}

/// The answer when the engine took none of a request.
fn engine_unavailable(error: EngineUnavailable) -> Refusal {
    let (retry_after, detail) = match error {
        EngineUnavailable::Saturated(_) => (
            Some(RETRY_AFTER),
            "The ingest queue is full; nothing was stored. Retry with the same dedup_key.",
        ),
        EngineUnavailable::Failed => (
            Some(RETRY_AFTER),
            "Storage failed for a moment; nothing was stored. Retry with the same dedup_key.",
        ),
        EngineUnavailable::Stopped => (None, "The engine is not running; nothing was stored."),
    };
    Problem::Unavailable { retry_after }
        .response(Some(detail))
        .into()
}

/// The answer to a store failure the caller has no better answer for.
pub(crate) fn store_problem(error: StoreError) -> Refusal {
    match error {
        StoreError::NotFound => not_found(),
        StoreError::Conflict => Problem::Conflict.into(),
        StoreError::Limit(limit) => Problem::LimitExceeded(limit).into(),
        StoreError::Saturated => Problem::Unavailable {
            retry_after: Some(RETRY_AFTER),
        }
        .response(Some("The writer queue is full."))
        .into(),
        StoreError::Closed
        | StoreError::TimedOut
        | StoreError::Fatal(_)
        | StoreError::Backend(_) => {
            tracing::warn!(%error, "api: a store operation failed");
            Problem::Unavailable { retry_after: None }.into()
        }
    }
}

/// 404 for an id that names nothing of the tenant's, well-formed or not.
pub(crate) fn not_found() -> Refusal {
    about_blank(StatusCode::NOT_FOUND, None).into()
}

/// 500, for a state the code cannot get into; the cause is logged where it is found.
pub(crate) fn internal() -> Response {
    about_blank(StatusCode::INTERNAL_SERVER_ERROR, None)
}

/// `at` as payloads write times: `YYYY-MM-DDTHH:MM:SS.mmmZ`, or `null` for `None`.
pub(crate) fn time_json(at: Option<UtcMillis>) -> Result<Value, Refusal> {
    at.map_or(Ok(Value::Null), |at| {
        format_rfc3339(at).map(Value::from).map_err(|error| {
            tracing::error!(%error, "api: a stored time cannot be written");
            internal().into()
        })
    })
}

// --- Rate ---------------------------------------------------------------------------------------

/// Millionths of a request: a bucket's unit, so refills of a fraction of a request stay exact.
const MICROS: u64 = 1_000_000;

/// The per-key token buckets of ingest (A §8.4): each key's bucket holds at most
/// `ApiRate::burst` requests and refills at `ApiRate::per_second`, read from the tenant's limits
/// on every request. One entry per key that has ingested; only verified keys get one, so the
/// map is bounded by the stored keys.
#[derive(Debug, Default)]
pub(crate) struct KeyBuckets {
    buckets: Mutex<HashMap<ApiKeyId, Bucket>>,
}

/// A key's bucket: how full it was at `at`.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    micros: u64,
    at: UtcMillis,
}

impl KeyBuckets {
    /// Takes one request from `key`'s bucket at `now`.
    ///
    /// # Errors
    ///
    /// How long until the bucket holds a request again, when it holds less than one now.
    fn take(&self, key: ApiKeyId, rate: &ApiRate, now: UtcMillis) -> Result<(), Duration> {
        let capacity = u64::from(rate.burst.get()).saturating_mul(MICROS);
        let per_milli = u64::from(rate.per_second.get()).saturating_mul(MICROS / 1000);
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = buckets.entry(key).or_insert(Bucket {
            micros: capacity,
            at: now,
        });
        // A clock that steps back refills nothing, and the bucket keeps its later time, so the
        // same span is never refilled twice.
        let at = now.max(bucket.at);
        let elapsed =
            u64::try_from(now.saturating_duration_since(bucket.at).as_millis()).unwrap_or(u64::MAX);
        let micros = bucket
            .micros
            .saturating_add(elapsed.saturating_mul(per_milli))
            .min(capacity);
        if let Some(left) = micros.checked_sub(MICROS) {
            *bucket = Bucket { micros: left, at };
            Ok(())
        } else {
            *bucket = Bucket { micros, at };
            let wait = MICROS.saturating_sub(micros).div_ceil(per_milli.max(1));
            Err(Duration::from_millis(wait))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    fn rate(per_second: u32, burst: u32) -> ApiRate {
        ApiRate {
            per_second: NonZeroU32::new(per_second).unwrap(),
            burst: NonZeroU32::new(burst).unwrap(),
        }
    }

    fn later(millis: u64) -> UtcMillis {
        NOW.saturating_add(Duration::from_millis(millis))
    }

    #[test]
    fn a_full_bucket_gives_its_burst_then_waits_for_the_refill() {
        let buckets = KeyBuckets::default();
        let key = ApiKeyId::from_bytes([1; 10]);
        let rate = rate(50, 100);
        for _ in 0..100 {
            assert_eq!(buckets.take(key, &rate, NOW), Ok(()));
        }
        assert_eq!(
            buckets.take(key, &rate, NOW),
            Err(Duration::from_millis(20))
        );
        assert_eq!(
            buckets.take(key, &rate, later(19)),
            Err(Duration::from_millis(1))
        );
        assert_eq!(buckets.take(key, &rate, later(20)), Ok(()));
        assert!(buckets.take(key, &rate, later(20)).is_err());
    }

    #[test]
    fn a_refill_never_passes_the_burst() {
        let buckets = KeyBuckets::default();
        let key = ApiKeyId::from_bytes([1; 10]);
        let rate = rate(1, 2);
        assert_eq!(buckets.take(key, &rate, NOW), Ok(()));
        let idle = later(86_400_000);
        assert_eq!(buckets.take(key, &rate, idle), Ok(()));
        assert_eq!(buckets.take(key, &rate, idle), Ok(()));
        assert_eq!(buckets.take(key, &rate, idle), Err(Duration::from_secs(1)));
    }

    #[test]
    fn keys_have_buckets_of_their_own() {
        let buckets = KeyBuckets::default();
        let rate = rate(1, 1);
        let (one, two) = (ApiKeyId::from_bytes([1; 10]), ApiKeyId::from_bytes([2; 10]));
        assert_eq!(buckets.take(one, &rate, NOW), Ok(()));
        assert!(buckets.take(one, &rate, NOW).is_err());
        assert_eq!(buckets.take(two, &rate, NOW), Ok(()));
    }

    #[test]
    fn a_clock_stepping_back_refills_nothing_twice() {
        let buckets = KeyBuckets::default();
        let key = ApiKeyId::from_bytes([1; 10]);
        let rate = rate(1, 1);
        assert_eq!(buckets.take(key, &rate, later(5_000)), Ok(()));
        assert!(buckets.take(key, &rate, NOW).is_err());
        assert!(buckets.take(key, &rate, later(5_500)).is_err());
        assert_eq!(buckets.take(key, &rate, later(6_000)), Ok(()));
    }

    #[test]
    fn the_largest_rates_do_not_overflow() {
        let buckets = KeyBuckets::default();
        let key = ApiKeyId::from_bytes([1; 10]);
        let rate = rate(u32::MAX, u32::MAX);
        assert_eq!(buckets.take(key, &rate, NOW), Ok(()));
        let far = UtcMillis::from_millis(i64::MAX);
        assert_eq!(buckets.take(key, &rate, far), Ok(()));
    }

    #[test]
    fn depth_counts_brackets_outside_strings_only() {
        assert!(!nested_deeper_than(b"{}", 1));
        assert!(nested_deeper_than(b"{\"a\":[]}", 1));
        assert!(!nested_deeper_than(b"{\"a\":\"[[[[\"}", 1));
        assert!(!nested_deeper_than(b"{\"a\":\"\\\"[[\"}", 1));
        assert!(!nested_deeper_than(b"[[1],[2],[3]]", 2));
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(!nested_deeper_than(deep.as_bytes(), MAX_DEPTH));
        let deeper = format!("[{deep}]");
        assert!(nested_deeper_than(deeper.as_bytes(), MAX_DEPTH));
    }

    #[test]
    fn a_message_loses_its_position_only() {
        let error = serde_json::from_str::<Value>("{").unwrap_err();
        assert_eq!(message(&error), "EOF while parsing an object");
        assert!(error.to_string().ends_with("at line 1 column 1"));
    }
}
