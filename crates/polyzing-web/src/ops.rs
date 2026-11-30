//! Operations endpoints: `/healthz` (alive), `/readyz` (migrations done, writer accepting,
//! needed source parts healthy), `/metrics` (loopback or session), the OpenAPI document and the
//! files under `docs/openapi/` it refers to (A §8.1, §12). The document's relative `$ref`s and
//! `externalValue`s, such as `openapi/rule.schema.json`, resolve against
//! `/v1/openapi.yaml` to `/v1/openapi/...`, which this module serves from the embedded files.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::net::SocketAddr;

use axum::Extension;
use axum::Router;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use polyzing_core::crypto::SessionToken;

use crate::ctx::{AppCtx, WebStore, WriterState};
use crate::openapi::SPEC;
use crate::problem::{Problem, about_blank};

/// This module's routes:
/// - `GET /healthz`
/// - `GET /readyz`
/// - `GET /metrics`
/// - `GET /v1/openapi.yaml`
/// - `GET /v1/openapi/{*file}`: the schemas and examples, `file` spanning segments such as
///   `examples/ping.json`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz::<S>))
        .route("/metrics", get(metrics::<S>))
        .route("/v1/openapi.yaml", get(openapi_yaml))
        .route("/v1/openapi/{*file}", get(openapi_file))
}

/// `Content-Type` of the plain-text answers.
const TEXT: &str = "text/plain; charset=utf-8";

/// Health answers describe this moment; no cache may keep them.
const NO_STORE: &str = "no-store";

/// The session cookie (A §9). U11a's session module owns sessions; `/metrics` only looks one up.
const SESSION_COOKIE: &str = "__Host-pz_session";

/// Headers a reverse proxy adds. A request carrying one came from elsewhere through a proxy on
/// loopback, so it is not a loopback client.
const FORWARDING_HEADERS: [&str; 3] = ["forwarded", "x-forwarded-for", "x-real-ip"];

/// Alive: the process answers.
async fn healthz() -> Response {
    ([(CONTENT_TYPE, TEXT), (CACHE_CONTROL, NO_STORE)], "ok\n").into_response()
}

/// Ready: the writer takes jobs and every source part a rule needs is serving. The web starts
/// after migrations, so answering at all means they are done.
async fn readyz<S: WebStore>(State(ctx): State<AppCtx<S>>) -> Response {
    let writer = ctx.storage.status().writer;
    let writer_ready = matches!(writer, WriterState::Accepting | WriterState::Degraded);
    let sources_ready = ctx.health.source_health().ready();
    let mut waiting = Vec::new();
    if !writer_ready {
        waiting.push(format!("the writer is {}", writer_name(writer)));
    }
    if !sources_ready {
        waiting.push("a source part a rule needs is not serving".to_owned());
    }
    if waiting.is_empty() {
        return ([(CONTENT_TYPE, TEXT), (CACHE_CONTROL, NO_STORE)], "ready\n").into_response();
    }
    let detail = format!("Not ready: {}.", waiting.join("; "));
    let mut response = Problem::Unavailable { retry_after: None }.response(Some(&detail));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
    response
}

const fn writer_name(writer: WriterState) -> &'static str {
    match writer {
        WriterState::Accepting => "accepting",
        WriterState::Degraded => "degraded",
        WriterState::Full => "full",
        WriterState::Stopped => "stopped",
    }
}

/// Prometheus metrics, to a loopback client or a request with a live session (A §12).
async fn metrics<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    let peer = peer.map(|Extension(ConnectInfo(address))| address);
    if !is_loopback_client(peer, &headers) {
        let Some(token) = session_token(&headers) else {
            return Problem::Unauthenticated.into_response();
        };
        match ctx.store.session(&token.hash(), ctx.clock.now()).await {
            Ok(Some(_)) => {}
            Ok(None) => return Problem::Unauthenticated.into_response(),
            Err(error) => {
                tracing::warn!(%error, "metrics: the session could not be checked");
                return Problem::Unavailable { retry_after: None }
                    .response(Some("The session could not be checked."));
            }
        }
    }
    (
        [
            (CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"),
            (CACHE_CONTROL, NO_STORE),
        ],
        ctx.metrics.render(),
    )
        .into_response()
}

/// Whether the request came straight from this host: a loopback peer (IPv4-mapped included)
/// and no proxy forwarding headers. A request without a peer address is not.
fn is_loopback_client(peer: Option<SocketAddr>, headers: &HeaderMap) -> bool {
    let loopback = peer.is_some_and(|address| address.ip().to_canonical().is_loopback());
    loopback
        && !FORWARDING_HEADERS
            .iter()
            .any(|name| headers.contains_key(*name))
}

/// The session token from the `Cookie` headers, when one is present and well-formed.
fn session_token(headers: &HeaderMap) -> Option<SessionToken> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .and_then(|(_, value)| SessionToken::parse(value).ok())
}

/// `docs/openapi.yaml`. Clients revalidate, so a new build's document is seen at once.
async fn openapi_yaml() -> Response {
    (
        [
            (CONTENT_TYPE, "application/yaml"),
            (CACHE_CONTROL, "no-cache"),
        ],
        SPEC,
    )
        .into_response()
}

/// Embeds the listed files under `docs/openapi/` as `(path, contents)` pairs.
macro_rules! openapi_files {
    ($($path:literal,)*) => {
        [$(($path, include_str!(concat!("../../../docs/openapi/", $path))),)*]
    };
}

/// Every file under `docs/openapi/`; a test fails when one on disk is missing here.
const OPENAPI_FILES: &[(&str, &str)] = &openapi_files![
    "examples/alert_cleared_book_price_move.json",
    "examples/alert_fired_book_depth_change.json",
    "examples/alert_fired_book_price_move.json",
    "examples/alert_fired_connector.json",
    "examples/alert_fired_market_created.json",
    "examples/alert_fired_market_resolution.json",
    "examples/alert_fired_position_changed.json",
    "examples/alert_fired_system.json",
    "examples/alert_fired_trade.json",
    "examples/alert_retracted_trade.json",
    "examples/alert_updated_trade.json",
    "examples/event_in_full.json",
    "examples/event_in_minimal.json",
    "examples/event_out_connector.json",
    "examples/event_out_market_lifecycle.json",
    "examples/event_out_market_listed.json",
    "examples/event_out_position_changed.json",
    "examples/event_out_retraction.json",
    "examples/event_out_signal_edge.json",
    "examples/event_out_system.json",
    "examples/event_out_trade_leg.json",
    "examples/event_out_trade_leg_provisional.json",
    "examples/facts_book_depth_change.json",
    "examples/facts_book_price_move.json",
    "examples/facts_connector.json",
    "examples/facts_market_created.json",
    "examples/facts_market_resolution.json",
    "examples/facts_position_changed.json",
    "examples/facts_system.json",
    "examples/facts_trade.json",
    "examples/ping.json",
    "examples/problem_conflict.json",
    "examples/problem_forbidden_scope.json",
    "examples/problem_limit_exceeded.json",
    "examples/problem_payload_too_large.json",
    "examples/problem_rate_limited.json",
    "examples/problem_tenant_suspended.json",
    "examples/problem_unauthenticated.json",
    "examples/problem_unavailable.json",
    "examples/problem_validation.json",
    "examples/rule_a1_big_trades.json",
    "examples/rule_a2_bid_wall.json",
    "examples/rule_a3_app_warnings.json",
    "examples/rule_e1_wallet_opens.json",
    "examples/rule_e2_big_trades.json",
    "examples/rule_e3_bid_falling.json",
    "examples/rule_e4_bid_wall.json",
    "examples/rule_e5_new_markets.json",
    "examples/rule_e6_resolving.json",
    "examples/rule_e7_farm_warnings.json",
    "examples/rule_inbox_only.json",
    "examples/rule_system_warnings.json",
    "payloads.schema.json",
    "rule.schema.json",
];

/// A file under `docs/openapi/`: 404 for a well-formed name that is not embedded, 400 for
/// anything else, such as a `..` segment.
async fn openapi_file(Path(file): Path<String>) -> Response {
    if let Some((_, contents)) = OPENAPI_FILES.iter().find(|(path, _)| *path == file) {
        return (
            [
                (CONTENT_TYPE, "application/json"),
                (CACHE_CONTROL, "no-cache"),
            ],
            *contents,
        )
            .into_response();
    }
    if is_openapi_file_name(&file) {
        about_blank(
            StatusCode::NOT_FOUND,
            Some("No document file has this name."),
        )
    } else {
        about_blank(
            StatusCode::BAD_REQUEST,
            Some("This is not a document file name."),
        )
    }
}

/// Whether `file` has the shape of an embedded file's name: segments of lowercase letters,
/// digits, underscores and inner dots, the last ending in `.json`.
fn is_openapi_file_name(file: &str) -> bool {
    let segment_ok = |segment: &str| {
        !segment.is_empty()
            && !segment.starts_with('.')
            && !segment.ends_with('.')
            && segment.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'.'
            })
    };
    file.ends_with(".json") && file.split('/').all(segment_ok)
}
