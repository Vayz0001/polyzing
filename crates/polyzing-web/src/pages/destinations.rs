//! The destination pages (A §9): Discord webhooks and webhooks with class, `auto_route`, digest
//! cadence, default format, quiet schedule, mention ids, verify and status, and the ops
//! destination; U49 adds webhook body presets (milestone 3).
//!
//! Pages read destinations from the store and show each config only as its kind's public view, so
//! a signing secret or a Discord webhook URL never reaches the HTML. Every change is the API's own
//! handler (`/v1/destinations`, `/rotate-secret`, `/verify`, `PATCH /v1/tenant`) called in process
//! with the page request's session cookie, CSRF token and origin headers ([`call_api`]), so the
//! API's checks, the destination lock, activation and refusals apply unchanged. A signing secret
//! the API reveals (a new webhook, a rotation) is shown once, in that answer only, which like
//! every page is `Cache-Control: no-store`; it is never logged or put in a redirect. A pasted URL is
//! never put back into a form, so a refused form does not echo a Discord webhook's token. As on
//! every page, a write needs the CSRF header that htmx sends from `hx-headers`, so a plain form
//! post gets 403, and a refusal is shown on the page with status 200 because htmx does not swap
//! 4xx answers.
//!
//! The helpers the mutes and connector pages share ([`call_api`], [`ApiAnswer`], [`Choice`],
//! [`api_path`], [`time_text`]) are `pub(super)`.

use std::fmt::Display;
use std::str::FromStr;
use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CONTENT_TYPE, COOKIE, HOST, ORIGIN};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::ids::{DestinationId, TenantId};
use polyzing_core::rules::ast::FormatStyle;
use polyzing_core::time::format_rfc3339;
use polyzing_delivery::kinds::ConfigUnreadable;
use polyzing_store::rules::{StoredDestination, StoredSchedule};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use super::login::page;
use super::rules::{Applied, Notice, PageReply, Stop, page_csrf, store_failure, unreadable_form};
use crate::csrf::CSRF_HEADER;
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, about_blank};

/// The largest API answer a page reads; these answers are a few KiB.
const API_ANSWER_LIMIT: usize = 1024 * 1024;

/// The fetch metadata header, forwarded so the API's origin check sees the browser's.
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Tells htmx the address of the page it now shows.
const HX_PUSH_URL: HeaderName = HeaderName::from_static("hx-push-url");

/// Tells htmx to load another page.
const HX_REDIRECT: HeaderName = HeaderName::from_static("hx-redirect");

/// This module's routes:
/// - `GET /destinations`
/// - `POST /destinations`: the ops destination
/// - `GET /destinations/new`, `POST /destinations/new`
/// - `GET /destinations/{id}`, `POST /destinations/{id}`
/// - `POST /destinations/{id}/verify`
/// - `POST /destinations/{id}/rotate-secret`
/// - `POST /destinations/{id}/status`
/// - `POST /destinations/{id}/delete`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/destinations", get(index::<S>).post(set_ops::<S>))
        .route("/destinations/new", get(new_form::<S>).post(create::<S>))
        .route("/destinations/{id}", get(show::<S>).post(save::<S>))
        .route("/destinations/{id}/verify", post(verify::<S>))
        .route("/destinations/{id}/rotate-secret", post(rotate::<S>))
        .route("/destinations/{id}/status", post(set_status::<S>))
        .route("/destinations/{id}/delete", post(delete::<S>))
}

// --- The API, in process -----------------------------------------------------------------------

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

    /// How far the change got, from the activation members the API adds to a change's answer.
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

    /// A refusal as the page shows it: the API's `/validation` errors with their pointers, and
    /// a notice saying what failed. A failure inside the API is the page's failure too.
    pub(super) fn refusal(&self, what: &str) -> Result<(Notice, Vec<FieldError>), Stop> {
        if self.status.is_server_error() && self.status != StatusCode::SERVICE_UNAVAILABLE {
            if self.status == StatusCode::NOT_IMPLEMENTED {
                return Ok((
                    Notice::error(format!("{what}: {}", self.detail())),
                    Vec::new(),
                ));
            }
            return Err(Stop::from(about_blank(self.status, None)));
        }
        let errors: Vec<FieldError> = self
            .body
            .get("errors")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|error| FieldError {
                pointer: text(error.get("pointer")),
                detail: text(error.get("detail")),
            })
            .collect();
        let notice = if errors.is_empty() {
            Notice::error(format!("{what}: {}", self.detail()))
        } else {
            Notice::error(format!("{what}: check the fields marked below."))
        };
        Ok((notice, errors))
    }

    /// The problem's detail, else its title.
    fn detail(&self) -> String {
        let detail = self.text("detail");
        if detail.is_empty() {
            self.text("title")
        } else {
            detail
        }
    }
}

/// The text of a JSON value, empty when it is not text.
fn text(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// 500 for a failure the person cannot fix; the cause is logged, never shown.
fn failed(error: &dyn std::fmt::Display) -> Stop {
    tracing::error!(%error, "a page's API call failed");
    Stop::from(about_blank(StatusCode::INTERNAL_SERVER_ERROR, None))
}

/// Calls the API in process as the page request's own principal: its session cookie, CSRF
/// token and origin headers go along, so the API checks them as its own. Covers the
/// destinations, tenant, mutes, schedules, sources, keys and rules endpoints.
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
    let api = crate::api::destinations::routes::<S>()
        .merge(crate::api::destinations_webhook::routes())
        .merge(crate::api::tenant::routes())
        .merge(crate::api::mutes::routes())
        .merge(crate::api::schedules::routes())
        .merge(crate::api::sources::routes())
        .merge(crate::api::keys::routes())
        .merge(crate::api::rules::routes())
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

/// An option of a select: an id and the name shown for it.
pub(super) struct Choice {
    /// The id posted.
    pub(super) id: String,
    /// The name shown, which the owner chose: the template escapes it.
    pub(super) name: String,
}

impl Choice {
    fn schedule(schedule: &StoredSchedule) -> Self {
        Self {
            id: schedule.id.to_string(),
            name: schedule.name.to_string(),
        }
    }
}

/// `at` as pages show times.
pub(super) fn time_text(at: UtcMillis) -> String {
    format_rfc3339(at).unwrap_or_else(|_| at.as_millis().to_string())
}

/// `base/id` for a path segment that reads as a `T` id; anything else names nothing, so it is
/// 404 before any API call.
pub(super) fn api_path<T: FromStr + Display>(base: &str, id: &str) -> Result<String, Stop> {
    id.parse::<T>()
        .map(|id| format!("{base}/{id}"))
        .map_err(|_| Stop::from(about_blank(StatusCode::NOT_FOUND, None)))
}

/// An htmx redirect: the browser loads `to` as a page.
fn redirect(to: &str) -> Response {
    match HeaderValue::from_str(to) {
        Ok(value) => ([(HX_REDIRECT, value)], StatusCode::OK).into_response(),
        Err(_) => about_blank(StatusCode::INTERNAL_SERVER_ERROR, None),
    }
}

// --- Names -------------------------------------------------------------------------------------

/// The kinds a page creates: the milestone 1 ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormKind {
    Discord,
    Webhook,
}

impl FormKind {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "discord_webhook" => Some(Self::Discord),
            "webhook" => Some(Self::Webhook),
            _ => None,
        }
    }

    const fn of(kind: DestinationKind) -> Option<Self> {
        match kind {
            DestinationKind::DiscordWebhook => Some(Self::Discord),
            DestinationKind::Webhook => Some(Self::Webhook),
            DestinationKind::DiscordBotChannel => None,
        }
    }

    const fn kind(self) -> DestinationKind {
        match self {
            Self::Discord => DestinationKind::DiscordWebhook,
            Self::Webhook => DestinationKind::Webhook,
        }
    }

    const fn is_webhook(self) -> bool {
        matches!(self, Self::Webhook)
    }
}

const fn kind_name(kind: DestinationKind) -> &'static str {
    match kind {
        DestinationKind::Webhook => "webhook",
        DestinationKind::DiscordWebhook => "discord_webhook",
        DestinationKind::DiscordBotChannel => "discord_bot_channel",
    }
}

const fn kind_label(kind: DestinationKind) -> &'static str {
    match kind {
        DestinationKind::Webhook => "Webhook",
        DestinationKind::DiscordWebhook => "Discord webhook",
        DestinationKind::DiscordBotChannel => "Discord bot channel",
    }
}

const fn class_name(class: DestinationClass) -> &'static str {
    match class {
        DestinationClass::Human => "human",
        DestinationClass::Machine => "machine",
    }
}

const fn status_name(status: DestinationStatus) -> &'static str {
    match status {
        DestinationStatus::Active => "active",
        DestinationStatus::Disabled => "disabled",
        DestinationStatus::Suspended => "suspended",
    }
}

const fn style_name(style: FormatStyle) -> &'static str {
    match style {
        FormatStyle::Compact => "compact",
        FormatStyle::Detailed => "detailed",
    }
}

/// A digest cadence as the API reads it back: whole seconds in the largest unit that divides
/// them, such as `1h` or `90m`.
fn cadence_text(every: Duration) -> String {
    let seconds = every.as_secs();
    let (amount, unit) = [(86_400, 'd'), (3_600, 'h'), (60, 'm')]
        .into_iter()
        .find(|(size, _)| seconds != 0 && seconds.is_multiple_of(*size))
        .map_or((seconds, 's'), |(size, unit)| (seconds / size, unit));
    format!("{amount}{unit}")
}

/// A destination's config as its kind shows it, secrets masked: its text members, or why it
/// cannot be shown.
fn public_config<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    destination: &StoredDestination,
) -> Result<Vec<(String, String)>, &'static str> {
    let ops = ctx
        .destination_kinds
        .get(destination.kind)
        .ok_or("this kind is not available in this process")?;
    let config = ops
        .public_config(tenant, destination)
        .map_err(|ConfigUnreadable| "the config cannot be opened")?;
    Ok(config
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| match value {
            Value::String(text) => Some((name.clone(), text.clone())),
            Value::Number(number) => Some((name.clone(), number.to_string())),
            Value::Bool(flag) => Some((name.clone(), flag.to_string())),
            Value::Null | Value::Array(_) | Value::Object(_) => None,
        })
        .collect())
}

// --- The list and the ops destination ----------------------------------------------------------

struct DestinationRow {
    id: String,
    name: String,
    kind: &'static str,
    class: &'static str,
    status: &'static str,
    status_reason: Option<String>,
    auto_route: bool,
    digest: String,
    quiet: String,
    is_ops: bool,
}

#[derive(Template)]
#[template(path = "destinations.html")]
struct DestinationsPage {
    csrf: String,
    notice: Option<Notice>,
    rows: Vec<DestinationRow>,
    ops: String,
    choices: Vec<Choice>,
}

async fn index_page<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    notice: Option<Notice>,
) -> PageReply {
    let (destinations, settings, schedules) = tokio::try_join!(
        ctx.store.destinations(tenant),
        ctx.store.tenant_settings(tenant),
        ctx.store.schedules(tenant)
    )
    .map_err(store_failure)?;
    let schedule_name = |id| {
        schedules
            .iter()
            .find(|schedule| schedule.id == id)
            .map_or_else(|| id.to_string(), |schedule| schedule.name.to_string())
    };
    let rows = destinations
        .iter()
        .map(|destination| DestinationRow {
            id: destination.id.to_string(),
            name: destination.name.to_string(),
            kind: kind_label(destination.kind),
            class: class_name(destination.class),
            status: status_name(destination.status),
            status_reason: destination
                .status_reason
                .as_ref()
                .map(|reason| reason.as_str().to_owned()),
            auto_route: destination.auto_route,
            digest: destination
                .digest_every
                .map_or_else(|| "default".to_owned(), cadence_text),
            quiet: destination
                .quiet_schedule
                .map_or_else(|| "tenant default".to_owned(), schedule_name),
            is_ops: settings.ops_destination == Some(destination.id),
        })
        .collect();
    let choices = destinations
        .iter()
        .map(|destination| Choice {
            id: destination.id.to_string(),
            name: destination.name.to_string(),
        })
        .collect();
    let ops = settings
        .ops_destination
        .map(|id| id.to_string())
        .unwrap_or_default();
    let template = DestinationsPage {
        csrf,
        notice,
        rows,
        ops,
        choices,
    };
    Ok(page(StatusCode::OK, &template))
}

/// `GET /destinations`.
async fn index<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    let csrf = page_csrf(&principal)?;
    index_page(&ctx, principal.tenant(), csrf, None).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpsIn {
    #[serde(default)]
    ops_destination: String,
}

/// `POST /destinations`: sets or clears the ops destination through `PATCH /v1/tenant`.
async fn set_ops<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    form: Result<Form<OpsIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let chosen = input.ops_destination.trim();
    let value = if chosen.is_empty() {
        Value::Null
    } else {
        Value::from(chosen)
    };
    let body = json!({ "ops_destination": value });
    let answer = call_api(&ctx, &headers, Method::PATCH, "/v1/tenant", Some(&body)).await?;
    let notice = if answer.is_success() {
        let done = if chosen.is_empty() {
            "System alerts now go to the inbox only."
        } else {
            "System alerts now also go to the ops destination."
        };
        answer.applied().notice(done)
    } else {
        answer.refusal("The ops destination was not changed")?.0
    };
    index_page(&ctx, principal.tenant(), csrf, Some(notice)).await
}

// --- The form ----------------------------------------------------------------------------------

/// What the destination form holds as typed. The URL is never kept: it can hold a secret.
#[derive(Default)]
struct FormFields {
    name: String,
    class: String,
    auto_route: bool,
    roles: String,
    users: String,
    digest_every: String,
    digest_max_items: String,
    style: String,
    include_event: bool,
    quiet_schedule: String,
}

impl FormFields {
    /// A new destination's form: its kind's default class, everything else empty.
    fn new(kind: FormKind) -> Self {
        Self {
            class: class_name(kind.kind().default_class()).to_owned(),
            ..Self::default()
        }
    }

    /// The stored destination's settings.
    fn of(destination: &StoredDestination) -> Self {
        let ids = |ids: &[polyzing_core::rules::ast::MentionId]| {
            ids.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let format = destination.default_format.as_ref();
        Self {
            name: destination.name.to_string(),
            class: class_name(destination.class).to_owned(),
            auto_route: destination.auto_route,
            roles: ids(destination.mentions.roles()),
            users: ids(destination.mentions.users()),
            digest_every: destination
                .digest_every
                .map(cadence_text)
                .unwrap_or_default(),
            digest_max_items: destination
                .digest_max_items
                .map(|items| items.get().to_string())
                .unwrap_or_default(),
            style: format
                .and_then(|format| format.style)
                .map(|style| style_name(style).to_owned())
                .unwrap_or_default(),
            include_event: format
                .and_then(|format| format.include_event)
                .unwrap_or(false),
            quiet_schedule: destination
                .quiet_schedule
                .map(|id| id.to_string())
                .unwrap_or_default(),
        }
    }

    fn of_input(input: &DestinationIn) -> Self {
        Self {
            name: input.name.clone(),
            class: input.class.clone(),
            auto_route: input.auto_route.is_some(),
            roles: input.roles.clone(),
            users: input.users.clone(),
            digest_every: input.digest_every.clone(),
            digest_max_items: input.digest_max_items.clone(),
            style: input.style.clone(),
            include_event: input.include_event.is_some(),
            quiet_schedule: input.quiet_schedule.clone(),
        }
    }
}

/// A stored destination, beside its form.
struct Existing {
    id: String,
    status: &'static str,
    status_reason: Option<String>,
    is_active: bool,
    is_suspended: bool,
    /// Its config's public view, or why there is none.
    config: Result<Vec<(String, String)>, &'static str>,
}

struct FormView {
    kind: FormKind,
    kind_label: &'static str,
    existing: Option<Existing>,
    fields: FormFields,
    schedules: Vec<Choice>,
    errors: Vec<FieldError>,
}

impl FormView {
    fn action(&self) -> String {
        self.existing.as_ref().map_or_else(
            || "/destinations/new".to_owned(),
            |existing| format!("/destinations/{}", existing.id),
        )
    }
}

/// A secret the API made, shown this once.
struct Revealed {
    id: String,
    name: String,
    secret: String,
}

enum EditView {
    Form(Box<FormView>),
    Secret(Revealed),
}

#[derive(Template)]
#[template(path = "destination_edit.html")]
struct DestinationEditPage {
    csrf: String,
    notice: Option<Notice>,
    view: EditView,
}

/// The destination form as posted; the fields that do not apply to a kind are left out.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationIn {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    class: String,
    auto_route: Option<String>,
    #[serde(default)]
    roles: String,
    #[serde(default)]
    users: String,
    #[serde(default)]
    digest_every: String,
    #[serde(default)]
    digest_max_items: String,
    #[serde(default)]
    style: String,
    include_event: Option<String>,
    #[serde(default)]
    quiet_schedule: String,
}

/// Whether the body creates a destination or changes one: a change sends `null` to reset what
/// was emptied and leaves the URL out unless a new one was pasted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Write {
    Create,
    Change,
}

/// Mention ids as typed, split on commas and spaces; the API checks each.
fn id_list(text: &str) -> Vec<Value> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|id| !id.is_empty())
        .map(Value::from)
        .collect()
}

/// The API body for the form: every member the page edits, from `input`.
fn request_body(
    kind: FormKind,
    input: &DestinationIn,
    write: Write,
) -> Result<Map<String, Value>, Vec<FieldError>> {
    let mut body = Map::new();
    let mut errors = Vec::new();
    let empty = || match write {
        Write::Create => None,
        Write::Change => Some(Value::Null),
    };
    if write == Write::Create {
        body.insert("kind".to_owned(), kind_name(kind.kind()).into());
    }
    body.insert("name".to_owned(), input.name.trim().into());
    let url = input.url.trim();
    if !url.is_empty() || write == Write::Create {
        body.insert("config".to_owned(), json!({ "url": url }));
    }
    if !input.class.is_empty() {
        body.insert("class".to_owned(), input.class.as_str().into());
    }
    body.insert("auto_route".to_owned(), input.auto_route.is_some().into());
    if kind == FormKind::Discord {
        let mentions = json!({ "roles": id_list(&input.roles), "users": id_list(&input.users) });
        body.insert("mentions".to_owned(), mentions);
    }
    let digest_every = input.digest_every.trim();
    let digest_every = if digest_every.is_empty() {
        empty()
    } else {
        Some(digest_every.into())
    };
    let items = input.digest_max_items.trim();
    let items = if items.is_empty() {
        empty()
    } else if let Ok(items) = items.parse::<u32>() {
        Some(items.into())
    } else {
        errors.push(FieldError {
            pointer: "/digest_max_items".to_owned(),
            detail: "must be a whole number from 1 to 100".to_owned(),
        });
        None
    };
    let format = match kind {
        FormKind::Discord if !input.style.is_empty() => {
            Some(json!({ "style": input.style.as_str() }))
        }
        FormKind::Webhook if input.include_event.is_some() => {
            Some(json!({ "include_event": true }))
        }
        FormKind::Discord | FormKind::Webhook => empty(),
    };
    let quiet = input.quiet_schedule.trim();
    let quiet = if quiet.is_empty() {
        empty()
    } else {
        Some(quiet.into())
    };
    for (name, value) in [
        ("digest_every", digest_every),
        ("digest_max_items", items),
        ("default_format", format),
        ("quiet_schedule", quiet),
    ] {
        if let Some(value) = value {
            body.insert(name.to_owned(), value);
        }
    }
    if errors.is_empty() {
        Ok(body)
    } else {
        Err(errors)
    }
}

async fn schedule_choices<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
) -> Result<Vec<Choice>, Stop> {
    let schedules = ctx.store.schedules(tenant).await.map_err(store_failure)?;
    Ok(schedules.iter().map(Choice::schedule).collect())
}

/// The new-destination form for `kind`.
async fn new_page<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    kind: FormKind,
    fields: FormFields,
    errors: Vec<FieldError>,
    notice: Option<Notice>,
) -> PageReply {
    let view = EditView::Form(Box::new(FormView {
        kind,
        kind_label: kind_label(kind.kind()),
        existing: None,
        fields,
        schedules: schedule_choices(ctx, tenant).await?,
        errors,
    }));
    Ok(page(
        StatusCode::OK,
        &DestinationEditPage { csrf, notice, view },
    ))
}

/// The tenant's destination `id` of a kind the pages edit; anything else is 404.
async fn stored<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: &str,
) -> Result<(StoredDestination, FormKind), Stop> {
    let not_found = || Stop::from(about_blank(StatusCode::NOT_FOUND, None));
    let id: DestinationId = id.parse().map_err(|_| not_found())?;
    let destination = ctx
        .store
        .destination(tenant, id)
        .await
        .map_err(store_failure)?
        .ok_or_else(not_found)?;
    let kind = FormKind::of(destination.kind).ok_or_else(not_found)?;
    Ok((destination, kind))
}

/// The edit page of `destination`, its form holding `fields` (the stored settings when
/// `None`).
async fn edit_page<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    destination: &StoredDestination,
    fields: Option<FormFields>,
    errors: Vec<FieldError>,
    notice: Option<Notice>,
) -> PageReply {
    let kind = FormKind::of(destination.kind)
        .ok_or_else(|| Stop::from(about_blank(StatusCode::NOT_FOUND, None)))?;
    let existing = Existing {
        id: destination.id.to_string(),
        status: status_name(destination.status),
        status_reason: destination
            .status_reason
            .as_ref()
            .map(|reason| reason.as_str().to_owned()),
        is_active: destination.status == DestinationStatus::Active,
        is_suspended: destination.status == DestinationStatus::Suspended,
        config: public_config(ctx, tenant, destination),
    };
    let view = EditView::Form(Box::new(FormView {
        kind,
        kind_label: kind_label(destination.kind),
        existing: Some(existing),
        fields: fields.unwrap_or_else(|| FormFields::of(destination)),
        schedules: schedule_choices(ctx, tenant).await?,
        errors,
    }));
    Ok(page(
        StatusCode::OK,
        &DestinationEditPage { csrf, notice, view },
    ))
}

/// The edit page of the tenant's destination `id` as stored now.
async fn fresh_edit_page<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    id: &str,
    notice: Notice,
) -> PageReply {
    let (destination, _) = stored(ctx, tenant, id).await?;
    edit_page(
        ctx,
        tenant,
        csrf,
        &destination,
        None,
        Vec::new(),
        Some(notice),
    )
    .await
}

/// The page that shows a secret the API made, this once.
fn secret_page(
    csrf: String,
    answer: &ApiAnswer,
    id: String,
    name: String,
    notice: Notice,
) -> Response {
    let view = EditView::Secret(Revealed {
        id,
        name,
        secret: answer.text("secret"),
    });
    page(
        StatusCode::OK,
        &DestinationEditPage {
            csrf,
            notice: Some(notice),
            view,
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewQuery {
    kind: Option<String>,
}

/// `GET /destinations/new`, `?kind=webhook` for a webhook; a Discord webhook by default.
async fn new_form<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    query: Result<Query<NewQuery>, QueryRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let Query(query) = query.map_err(|_| unreadable_form())?;
    let kind = match query.kind.as_deref() {
        None => FormKind::Discord,
        Some(text) => FormKind::parse(text).ok_or_else(unreadable_form)?,
    };
    let fields = FormFields::new(kind);
    new_page(
        &ctx,
        principal.tenant(),
        csrf,
        kind,
        fields,
        Vec::new(),
        None,
    )
    .await
}

/// `POST /destinations/new`: creates the destination through `POST /v1/destinations`. A webhook's
/// signing secret is shown this once; a Discord webhook goes on to its page.
async fn create<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    form: Result<Form<DestinationIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let kind = FormKind::parse(&input.kind).ok_or_else(unreadable_form)?;
    let body = match request_body(kind, &input, Write::Create) {
        Ok(body) => Value::Object(body),
        Err(errors) => {
            let fields = FormFields::of_input(&input);
            let notice =
                Notice::error("The destination was not created: check the fields marked below.");
            return new_page(&ctx, tenant, csrf, kind, fields, errors, Some(notice)).await;
        }
    };
    let answer = call_api(
        &ctx,
        &headers,
        Method::POST,
        "/v1/destinations",
        Some(&body),
    )
    .await?;
    if !answer.is_success() {
        let (notice, errors) = answer.refusal("The destination was not created")?;
        let fields = FormFields::of_input(&input);
        return new_page(&ctx, tenant, csrf, kind, fields, errors, Some(notice)).await;
    }
    let id = answer.text("id");
    let name = answer.text("name");
    let notice = answer.applied().notice(format!("Created {name}."));
    if answer.body.get("secret").is_some_and(Value::is_string) {
        return Ok(secret_page(csrf, &answer, id, name, notice));
    }
    let mut response = fresh_edit_page(&ctx, tenant, csrf, &id, notice).await?;
    if let Ok(value) = HeaderValue::from_str(&format!("/destinations/{id}")) {
        response.headers_mut().insert(HX_PUSH_URL, value);
    }
    Ok(response)
}

/// `GET /destinations/{id}`.
async fn show<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let (destination, _) = stored(&ctx, tenant, &id).await?;
    edit_page(&ctx, tenant, csrf, &destination, None, Vec::new(), None).await
}

/// `POST /destinations/{id}`: saves the form through `PATCH /v1/destinations/{id}`. A URL left
/// empty keeps the stored one.
async fn save<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
    form: Result<Form<DestinationIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let (destination, kind) = stored(&ctx, tenant, &id).await?;
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let refused = |errors, notice| {
        let fields = Some(FormFields::of_input(&input));
        edit_page(
            &ctx,
            tenant,
            csrf.clone(),
            &destination,
            fields,
            errors,
            Some(notice),
        )
    };
    let body = match request_body(kind, &input, Write::Change) {
        Ok(body) => Value::Object(body),
        Err(errors) => {
            let notice = Notice::error("Not saved: check the fields marked below.");
            return refused(errors, notice).await;
        }
    };
    let uri = format!("/v1/destinations/{}", destination.id);
    let answer = call_api(&ctx, &headers, Method::PATCH, &uri, Some(&body)).await?;
    if !answer.is_success() {
        let (notice, errors) = answer.refusal("Not saved")?;
        return refused(errors, notice).await;
    }
    let notice = answer.applied().notice("Saved.");
    fresh_edit_page(&ctx, tenant, csrf, &id, notice).await
}

/// `POST /destinations/{id}/verify`: the kind sends a test message.
async fn verify<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let (destination, _) = stored(&ctx, tenant, &id).await?;
    let uri = format!("/v1/destinations/{}/verify", destination.id);
    let answer = call_api(&ctx, &headers, Method::POST, &uri, None).await?;
    let notice = if !answer.is_success() {
        answer.refusal("Not verified")?.0
    } else if answer.body.get("verified") == Some(&Value::Bool(true)) {
        Notice::ok("Verified: the test message was delivered.")
    } else {
        Notice::error(format!("Not verified: {}", answer.text("detail")))
    };
    edit_page(
        &ctx,
        tenant,
        csrf,
        &destination,
        None,
        Vec::new(),
        Some(notice),
    )
    .await
}

/// `POST /destinations/{id}/rotate-secret`: a webhook's new signing secret, shown this once.
async fn rotate<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let (destination, _) = stored(&ctx, tenant, &id).await?;
    let uri = format!("/v1/destinations/{}/rotate-secret", destination.id);
    let answer = call_api(&ctx, &headers, Method::POST, &uri, None).await?;
    if !answer.is_success() {
        let notice = answer.refusal("The secret was not rotated")?.0;
        return fresh_edit_page(&ctx, tenant, csrf, &id, notice).await;
    }
    let notice = answer.applied().notice(
        "Rotated. The old secret keeps signing for 24 hours, beside the new one, so receivers can switch.",
    );
    Ok(secret_page(
        csrf,
        &answer,
        destination.id.to_string(),
        destination.name.to_string(),
        notice,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusIn {
    status: String,
}

/// `POST /destinations/{id}/status`: turns the destination on (`active`) or off (`disabled`).
async fn set_status<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
    form: Result<Form<StatusIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let (destination, _) = stored(&ctx, tenant, &id).await?;
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let done = match input.status.as_str() {
        "active" => "Turned on.",
        "disabled" => "Turned off: new alerts skip it.",
        _ => return Err(unreadable_form()),
    };
    let uri = format!("/v1/destinations/{}", destination.id);
    let body = json!({ "status": input.status });
    let answer = call_api(&ctx, &headers, Method::PATCH, &uri, Some(&body)).await?;
    let notice = if answer.is_success() {
        answer.applied().notice(done)
    } else {
        answer.refusal("The status was not changed")?.0
    };
    fresh_edit_page(&ctx, tenant, csrf, &id, notice).await
}

/// `POST /destinations/{id}/delete`: deletes it and goes back to the list.
async fn delete<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let (destination, _) = stored(&ctx, tenant, &id).await?;
    let uri = format!("/v1/destinations/{}", destination.id);
    let answer = call_api(&ctx, &headers, Method::DELETE, &uri, None).await?;
    if answer.is_success() {
        return Ok(redirect("/destinations"));
    }
    let notice = answer.refusal("Not deleted")?.0;
    edit_page(
        &ctx,
        tenant,
        csrf,
        &destination,
        None,
        Vec::new(),
        Some(notice),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> DestinationIn {
        DestinationIn {
            kind: "discord_webhook".to_owned(),
            name: " Alerts ".to_owned(),
            url: String::new(),
            class: "human".to_owned(),
            auto_route: Some("on".to_owned()),
            roles: "123, 456\n789".to_owned(),
            users: String::new(),
            digest_every: "1h".to_owned(),
            digest_max_items: String::new(),
            style: "compact".to_owned(),
            include_event: None,
            quiet_schedule: String::new(),
        }
    }

    #[test]
    fn a_new_discord_webhook_sends_its_url_mentions_and_settings() {
        let mut new = input();
        new.url = " https://discord.com/api/webhooks/1/token ".to_owned();
        let body = request_body(FormKind::Discord, &new, Write::Create).unwrap();
        assert_eq!(
            Value::Object(body),
            json!({
                "kind": "discord_webhook",
                "name": "Alerts",
                "config": {"url": "https://discord.com/api/webhooks/1/token"},
                "class": "human",
                "auto_route": true,
                "mentions": {"roles": ["123", "456", "789"], "users": []},
                "digest_every": "1h",
                "default_format": {"style": "compact"},
            })
        );
    }

    #[test]
    fn a_change_resets_what_was_emptied_and_keeps_the_url_unless_one_is_pasted() {
        let mut change = input();
        change.digest_every = "  ".to_owned();
        change.style = String::new();
        change.auto_route = None;
        let body = request_body(FormKind::Discord, &change, Write::Change).unwrap();
        assert!(
            !body.contains_key("config"),
            "an empty URL keeps the stored one"
        );
        assert!(!body.contains_key("kind"));
        assert_eq!(body["auto_route"], json!(false));
        for name in [
            "digest_every",
            "digest_max_items",
            "default_format",
            "quiet_schedule",
        ] {
            assert_eq!(body[name], Value::Null, "{name}");
        }
    }

    #[test]
    fn a_webhook_has_no_mentions_and_its_format_is_include_event() {
        let mut webhook = input();
        webhook.include_event = Some("on".to_owned());
        let body = request_body(FormKind::Webhook, &webhook, Write::Create).unwrap();
        assert!(!body.contains_key("mentions"));
        assert_eq!(body["default_format"], json!({"include_event": true}));
        webhook.include_event = None;
        let body = request_body(FormKind::Webhook, &webhook, Write::Create).unwrap();
        assert!(!body.contains_key("default_format"));
    }

    #[test]
    fn digest_items_that_are_not_a_number_are_refused_with_a_pointer() {
        for bad in ["ten", "-1", "1.5", "99999999999"] {
            let mut change = input();
            bad.clone_into(&mut change.digest_max_items);
            let errors = request_body(FormKind::Discord, &change, Write::Change).unwrap_err();
            assert_eq!(errors[0].pointer, "/digest_max_items", "{bad}");
        }
        let mut zero = input();
        "0".clone_into(&mut zero.digest_max_items);
        let body = request_body(FormKind::Discord, &zero, Write::Change).unwrap();
        assert_eq!(
            body["digest_max_items"],
            json!(0),
            "the API checks the range"
        );
    }

    #[test]
    fn mention_ids_split_on_commas_and_spaces_and_skip_empties() {
        assert_eq!(id_list(""), Vec::<Value>::new());
        assert_eq!(id_list(" ,, \n"), Vec::<Value>::new());
        assert_eq!(id_list("1,2 3"), vec![json!("1"), json!("2"), json!("3")]);
        assert_eq!(
            id_list("1,1"),
            vec![json!("1"), json!("1")],
            "the API dedups"
        );
    }

    #[test]
    fn cadences_read_in_their_largest_whole_unit() {
        for (seconds, text) in [
            (300, "5m"),
            (3_600, "1h"),
            (5_400, "90m"),
            (86_400, "1d"),
            (0, "0s"),
        ] {
            assert_eq!(cadence_text(Duration::from_secs(seconds)), text);
        }
    }

    #[test]
    fn only_the_milestone_one_kinds_have_a_form() {
        assert_eq!(FormKind::parse("discord_webhook"), Some(FormKind::Discord));
        assert_eq!(FormKind::parse("webhook"), Some(FormKind::Webhook));
        assert_eq!(FormKind::parse("discord_bot_channel"), None);
        assert_eq!(FormKind::parse(""), None);
        assert_eq!(FormKind::of(DestinationKind::DiscordBotChannel), None);
    }
}
