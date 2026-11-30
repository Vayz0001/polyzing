//! RFC 9457 `application/problem+json` responses with the problem types of A §8.4.
//!
//! A problem's `type` is the relative URI reference A §8.4 and the OpenAPI document name, such
//! as `/limit-exceeded`; clients compare it as a string (RFC 9457 §3.1.1). Problems whose status
//! says everything, such as a missing file, use `about:blank` through [`about_blank`].

use std::time::Duration;

use axum::Json;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use polyzing_core::entitlements::{LimitExceeded, LimitKind};
use serde_json::{Map, Value, json};

/// The media type of problem details (RFC 9457 §3).
pub const PROBLEM_JSON: &str = "application/problem+json";

/// The problem types of A §8.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProblemType {
    /// 401: no credential, or one that is not valid.
    Unauthenticated,
    /// 403: the API key lacks the scope the endpoint needs.
    ForbiddenScope,
    /// 403: an entitlement limit, with `kind` and `max` (A §11).
    LimitExceeded,
    /// 403: the tenant is suspended.
    TenantSuspended,
    /// 422: the body is invalid, with a JSON pointer per error.
    Validation,
    /// 409: the request conflicts with stored state, such as a reused `dedup_key`.
    Conflict,
    /// 413: the body is over its cap.
    PayloadTooLarge,
    /// 429: over the key's or the address's rate, with `Retry-After`.
    RateLimited,
    /// 503: the writer queue is full or the service is not ready.
    Unavailable,
}

impl ProblemType {
    /// Every problem type, in the order of A §8.4.
    pub const ALL: [Self; 9] = [
        Self::Unauthenticated,
        Self::ForbiddenScope,
        Self::LimitExceeded,
        Self::TenantSuspended,
        Self::Validation,
        Self::Conflict,
        Self::PayloadTooLarge,
        Self::RateLimited,
        Self::Unavailable,
    ];

    /// The `type` member: a relative URI reference. Part of the API format.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Unauthenticated => "/unauthenticated",
            Self::ForbiddenScope => "/forbidden-scope",
            Self::LimitExceeded => "/limit-exceeded",
            Self::TenantSuspended => "/tenant-suspended",
            Self::Validation => "/validation",
            Self::Conflict => "/conflict",
            Self::PayloadTooLarge => "/payload-too-large",
            Self::RateLimited => "/rate-limited",
            Self::Unavailable => "/unavailable",
        }
    }

    /// The `title` member: the same for every occurrence of the type (RFC 9457 §3.1.3).
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Unauthenticated => "Authentication required",
            Self::ForbiddenScope => "The key lacks the required scope",
            Self::LimitExceeded => "A limit was reached",
            Self::TenantSuspended => "The tenant is suspended",
            Self::Validation => "The request is invalid",
            Self::Conflict => "The request conflicts with stored data",
            Self::PayloadTooLarge => "The request body is too large",
            Self::RateLimited => "Too many requests",
            Self::Unavailable => "The service is unavailable",
        }
    }

    /// The HTTP status the type always answers with.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::ForbiddenScope | Self::LimitExceeded | Self::TenantSuspended => {
                StatusCode::FORBIDDEN
            }
            Self::Validation => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Conflict => StatusCode::CONFLICT,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// One validation error: the JSON pointer (RFC 6901) of the value at fault, empty for the
/// root, and what is wrong there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldError {
    /// The pointer into the request body, such as `/events/0/kind`.
    pub pointer: String,
    /// What is wrong.
    pub detail: String,
}

/// A problem with the members its type carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// See [`ProblemType::Unauthenticated`].
    Unauthenticated,
    /// See [`ProblemType::ForbiddenScope`].
    ForbiddenScope,
    /// See [`ProblemType::LimitExceeded`]; adds `kind` and `max`.
    LimitExceeded(LimitExceeded),
    /// See [`ProblemType::TenantSuspended`].
    TenantSuspended,
    /// See [`ProblemType::Validation`]; adds `errors`.
    Validation(Vec<FieldError>),
    /// See [`ProblemType::Conflict`].
    Conflict,
    /// See [`ProblemType::PayloadTooLarge`].
    PayloadTooLarge,
    /// See [`ProblemType::RateLimited`]; sends `Retry-After`.
    RateLimited {
        /// How long the client should wait.
        retry_after: Duration,
    },
    /// See [`ProblemType::Unavailable`]; sends `Retry-After` when a wait is known.
    Unavailable {
        /// How long the client should wait, when known.
        retry_after: Option<Duration>,
    },
}

impl Problem {
    /// The problem's type.
    #[must_use]
    pub const fn problem_type(&self) -> ProblemType {
        match self {
            Self::Unauthenticated => ProblemType::Unauthenticated,
            Self::ForbiddenScope => ProblemType::ForbiddenScope,
            Self::LimitExceeded(_) => ProblemType::LimitExceeded,
            Self::TenantSuspended => ProblemType::TenantSuspended,
            Self::Validation(_) => ProblemType::Validation,
            Self::Conflict => ProblemType::Conflict,
            Self::PayloadTooLarge => ProblemType::PayloadTooLarge,
            Self::RateLimited { .. } => ProblemType::RateLimited,
            Self::Unavailable { .. } => ProblemType::Unavailable,
        }
    }

    /// The problem as a response, with `detail` explaining this occurrence when given. The
    /// detail is shown to the client, so it never holds a secret or another tenant's data.
    #[must_use]
    pub fn response(&self, detail: Option<&str>) -> Response {
        let problem_type = self.problem_type();
        let mut body = members(
            problem_type.uri(),
            problem_type.title(),
            problem_type.status(),
            detail,
        );
        match self {
            Self::LimitExceeded(limit) => {
                body.insert("kind".to_owned(), Value::from(limit_kind_name(limit.kind)));
                body.insert("max".to_owned(), Value::from(limit.max));
            }
            Self::Validation(errors) => {
                let errors = errors
                    .iter()
                    .map(|error| json!({"pointer": error.pointer, "detail": error.detail}))
                    .collect();
                body.insert("errors".to_owned(), Value::Array(errors));
            }
            _ => {}
        }
        let mut response = problem_response(problem_type.status(), body);
        let retry_after = match self {
            Self::RateLimited { retry_after } => Some(*retry_after),
            Self::Unavailable { retry_after } => *retry_after,
            _ => None,
        };
        if let Some(wait) = retry_after {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(retry_after_seconds(wait)));
        }
        response
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        self.response(None)
    }
}

/// A problem of type `about:blank`, titled with the status's reason phrase (RFC 9457 §4.2.1).
#[must_use]
pub fn about_blank(status: StatusCode, detail: Option<&str>) -> Response {
    let title = status.canonical_reason().unwrap_or("Error");
    problem_response(status, members("about:blank", title, status, detail))
}

/// The members every problem has.
fn members(uri: &str, title: &str, status: StatusCode, detail: Option<&str>) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert("type".to_owned(), Value::from(uri));
    body.insert("title".to_owned(), Value::from(title));
    body.insert("status".to_owned(), Value::from(status.as_u16()));
    if let Some(detail) = detail {
        body.insert("detail".to_owned(), Value::from(detail));
    }
    body
}

fn problem_response(status: StatusCode, body: Map<String, Value>) -> Response {
    (
        status,
        [(CONTENT_TYPE, PROBLEM_JSON)],
        Json(Value::Object(body)),
    )
        .into_response()
}

/// `Retry-After` in whole seconds, rounded up so a client never retries early, and at least 1.
fn retry_after_seconds(wait: Duration) -> u64 {
    let seconds = wait.as_secs();
    let rounded = if wait.subsec_nanos() > 0 {
        seconds.saturating_add(1)
    } else {
        seconds
    };
    rounded.max(1)
}

/// The `kind` member of `/limit-exceeded`: the `Limits` field's name. Part of the API format.
pub(crate) const fn limit_kind_name(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Rules => "rules",
        LimitKind::AnyRules => "any_rules",
        LimitKind::Wallets => "wallets",
        LimitKind::Markets => "markets",
        LimitKind::BookTokens => "book_tokens",
        LimitKind::DetectorsPerToken => "detectors_per_token",
        LimitKind::Destinations => "destinations",
        LimitKind::DestinationKind(_) => "destination_kind",
        LimitKind::Sources => "sources",
        LimitKind::Members => "members",
        LimitKind::DeliveriesPerDay => "deliveries_per_day",
        LimitKind::InstanceCapacity => "instance_capacity",
    }
}
