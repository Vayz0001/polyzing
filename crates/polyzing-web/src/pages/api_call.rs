//! The pages' in-process calls to the API (A §9): a page's write is the API's own handler, called
//! with the page request's session cookie, CSRF token and origin headers, so the API's
//! authentication, checks, locks, audit, activation and refusals apply unchanged, and its answer
//! is read back as JSON for the page to show. Shared by the rule editor and the destination, mutes,
//! connector and Discord bot pages.

use axum::body::{Body, to_bytes};
use axum::http::header::{CONTENT_TYPE, COOKIE, HOST, ORIGIN};
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt as _;

use super::rules::{Applied, Notice, Stop};
use crate::csrf::CSRF_HEADER;
use crate::ctx::{AppCtx, WebStore};
use crate::problem::{FieldError, about_blank};

/// The largest API answer a page reads; these answers are a few KiB.
const API_ANSWER_LIMIT: usize = 1024 * 1024;

/// The fetch metadata header, forwarded so the API's origin check sees the browser's.
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Tells htmx the address of the page it now shows.
pub(super) const HX_PUSH_URL: HeaderName = HeaderName::from_static("hx-push-url");

/// What an API handler answered. Not `Debug`: a body can hold a secret shown once.
pub(super) struct ApiAnswer {
    /// The status.
    pub(super) status: StatusCode,
    /// The JSON body; `Null` when empty.
    pub(super) body: Value,
}

impl ApiAnswer {
    /// Whether the API did what it was asked.
    pub(super) fn is_success(&self) -> bool {
        self.status.is_success()
    }

    /// The text member `name` of the body, empty when it is not text.
    pub(super) fn text(&self, name: &str) -> String {
        text(self.body.get(name))
    }

    /// The `/validation` errors, with their pointers.
    pub(super) fn errors(&self) -> Vec<FieldError> {
        self.body
            .get("errors")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|error| FieldError {
                pointer: text(error.get("pointer")),
                detail: text(error.get("detail")),
            })
            .collect()
    }

    /// The problem's detail, else its title.
    pub(super) fn detail(&self) -> String {
        let detail = self.text("detail");
        if detail.is_empty() {
            self.text("title")
        } else {
            detail
        }
    }

    /// A failure inside the API is the page's failure too; everything else the person can read
    /// and act on, so the page shows it.
    pub(super) fn internal(&self) -> Result<(), Stop> {
        if self.status == StatusCode::INTERNAL_SERVER_ERROR {
            Err(Stop::from(about_blank(self.status, None)))
        } else {
            Ok(())
        }
    }

    /// How far a change got, from the activation members the API adds to a change's answer
    /// (A §6.3).
    pub(super) fn applied(&self) -> Applied {
        let revision = |name: &str| match self.body.get(name) {
            Some(Value::Null) | None => "none".to_owned(),
            Some(value) => value.to_string(),
        };
        match self.body.get("activation").and_then(Value::as_str) {
            Some("active") => Applied::Active,
            Some("pending") => Applied::Pending {
                saved: revision("saved_revision"),
                active: revision("active_revision"),
            },
            _ => Applied::Unavailable,
        }
    }

    /// A refusal as a page shows it: a notice saying what failed, and the API's `/validation`
    /// errors with their pointers.
    pub(super) fn refusal(&self, what: &str) -> Result<(Notice, Vec<FieldError>), Stop> {
        self.internal()?;
        let errors = self.errors();
        let notice = if errors.is_empty() {
            Notice::error(format!("{what}: {}", self.detail()))
        } else {
            Notice::error(format!("{what}: check the fields marked below."))
        };
        Ok((notice, errors))
    }
}

/// The text of a JSON value, empty when it is not text.
fn text(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// 500 for a failure the person cannot fix; the cause is logged, never shown.
pub(super) fn failed(error: &dyn std::fmt::Display) -> Stop {
    tracing::error!(%error, "a page request failed");
    Stop::from(about_blank(StatusCode::INTERNAL_SERVER_ERROR, None))
}

/// Calls the API in process as the page request's own principal: its session cookie, CSRF
/// token and origin headers go along, so the API checks them as its own. Covers the rules,
/// destinations, tenant, mutes, schedules, sources, keys and Discord endpoints.
pub(super) async fn call_api<S: WebStore>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
    method: Method,
    uri: &str,
    body: Option<&Value>,
) -> Result<ApiAnswer, Stop> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    for name in [
        COOKIE,
        HOST,
        ORIGIN,
        SEC_FETCH_SITE,
        HeaderName::from_static(CSRF_HEADER),
    ] {
        for value in headers.get_all(&name) {
            request = request.header(&name, value);
        }
    }
    let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
    let request = request.body(body).map_err(|error| failed(&error))?;
    let api = crate::api::rules::routes::<S>()
        .merge(crate::api::destinations::routes::<S>())
        .merge(crate::api::destinations_webhook::routes())
        .merge(crate::api::tenant::routes())
        .merge(crate::api::mutes::routes())
        .merge(crate::api::schedules::routes())
        .merge(crate::api::sources::routes())
        .merge(crate::api::keys::routes())
        .merge(crate::api::discord_setup::routes())
        .with_state(ctx.clone());
    let response = match api.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let status = response.status();
    let bytes = to_bytes(response.into_body(), API_ANSWER_LIMIT)
        .await
        .map_err(|error| failed(&error))?;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).map_err(|error| failed(&error))?
    };
    Ok(ApiAnswer { status, body })
}
