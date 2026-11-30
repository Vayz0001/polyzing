//! The answer of every endpoint whose module the unit that builds it has not filled yet: 501 with
//! an RFC 9457 problem that names the unit (BUILD-PLAN 0.1). ./check lists the stubs, and each
//! milestone's acceptance allows no 501 on its paths. Filled by U00b3.

use std::future::{Ready, ready};

use axum::Json;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// The media type of problem details (RFC 9457).
const PROBLEM_JSON: &str = "application/problem+json";

/// A handler that answers [`response`]`(unit)` to every request.
pub fn not_implemented(
    unit: &'static str,
) -> impl Fn() -> Ready<Response> + Clone + Send + Sync + 'static {
    move || ready(response(unit))
}

/// 501 Not Implemented as `application/problem+json`, of type `about:blank` because the status
/// says everything, with a `unit` member naming the unit that builds the endpoint.
#[must_use]
pub fn response(unit: &'static str) -> Response {
    let body = json!({
        "type": "about:blank",
        "title": "Not Implemented",
        "status": StatusCode::NOT_IMPLEMENTED.as_u16(),
        "detail": format!("This endpoint is not built yet; unit {unit} builds it."),
        "unit": unit,
    });
    (
        StatusCode::NOT_IMPLEMENTED,
        [(CONTENT_TYPE, PROBLEM_JSON)],
        Json(body),
    )
        .into_response()
}
