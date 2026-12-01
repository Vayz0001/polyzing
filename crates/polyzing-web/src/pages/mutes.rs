//! The mutes and quiet-hours page (A §9): mutes with their subject, target (`human` or one
//! destination), `spare_at` and an expiry from 15 minutes to forever; quiet-hours schedules; and the
//! tenant's default schedule, which destinations without their own follow. The mute form's
//! `spare_at` starts at the API's own default (as `api::mutes::default_spare_at` reads it): the
//! default schedule's `bypass_at`, critical without one, and the page says which it is.
//!
//! As on the destination pages, every change is the API's own handler (`/v1/mutes`,
//! `/v1/schedules`, `PATCH /v1/tenant`) called in process with the page request's credentials
//! (`api_call::call_api`), so its checks and activation apply unchanged, and its refusals are
//! shown on the page with status 200 beside the form that caused them. A schedule's days are typed
//! as ranges such as `22:00-07:00, 12:00-13:00`, one field per day; a range belongs to the day it
//! starts on and may run past midnight. Writes need the CSRF header that htmx sends from
//! `hx-headers`, so a plain form post gets 403.

use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::{get, post};
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::envelope::SourceKind;
use polyzing_core::ids::{MuteId, ScheduleId, TenantId};
use polyzing_core::rules::ast::{MuteSubject, MuteTarget};
use polyzing_core::schedule::{ClockTime, Day, QuietBehaviour, default_bypass};
use polyzing_core::severity::Severity;
use polyzing_core::time::format_rfc3339;
use polyzing_store::auth::StoredSource;
use polyzing_store::rules::{StoredDestination, StoredMute, StoredRule, StoredSchedule};
use serde::Deserialize;
use serde_json::{Value, json};

use super::api_call::call_api;
use super::destinations::{Choice, api_path, time_text};
use super::login::page;
use super::rules::{NoFields, Notice, PageReply, page_csrf, store_failure, unreadable_form};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::FieldError;

/// This module's routes:
/// - `GET /mutes`
/// - `POST /mutes`: a new mute
/// - `POST /mutes/{id}/delete`
/// - `POST /mutes/schedules`: a new schedule
/// - `POST /mutes/schedules/{id}`: a schedule replaced
/// - `POST /mutes/schedules/{id}/delete`
/// - `POST /mutes/default-schedule`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/mutes", get(show::<S>).post(create_mute::<S>))
        .route("/mutes/{id}/delete", post(delete_mute::<S>))
        .route("/mutes/schedules", post(create_schedule::<S>))
        .route("/mutes/schedules/{id}", post(replace_schedule::<S>))
        .route("/mutes/schedules/{id}/delete", post(delete_schedule::<S>))
        .route("/mutes/default-schedule", post(set_default::<S>))
}

// --- Mutes -------------------------------------------------------------------------------------

/// How long a mute lasts, 15 minutes to forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MuteFor {
    QuarterHour,
    Hour,
    FourHours,
    Day,
    Week,
    Forever,
}

impl MuteFor {
    const ALL: [Self; 6] = [
        Self::QuarterHour,
        Self::Hour,
        Self::FourHours,
        Self::Day,
        Self::Week,
        Self::Forever,
    ];

    const fn value(self) -> &'static str {
        match self {
            Self::QuarterHour => "15m",
            Self::Hour => "1h",
            Self::FourHours => "4h",
            Self::Day => "24h",
            Self::Week => "7d",
            Self::Forever => "forever",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::QuarterHour => "15 minutes",
            Self::Hour => "1 hour",
            Self::FourHours => "4 hours",
            Self::Day => "24 hours",
            Self::Week => "7 days",
            Self::Forever => "forever",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|length| length.value() == text)
    }

    /// When a mute made at `now` ends; `None` is never.
    fn ends(self, now: UtcMillis) -> Option<UtcMillis> {
        let minutes = match self {
            Self::QuarterHour => 15,
            Self::Hour => 60,
            Self::FourHours => 4 * 60,
            Self::Day => 24 * 60,
            Self::Week => 7 * 24 * 60,
            Self::Forever => return None,
        };
        Some(now.saturating_add(Duration::from_secs(minutes * 60)))
    }
}

/// The subjects chosen from a list, their id after the colon: `rule:rul_...`.
const PICKED_SUBJECTS: [&str; 3] = ["rule", "source", "source_kind"];

/// The subjects typed into the value field, with what to type.
const TYPED_SUBJECTS: [(&str, &str); 5] = [
    ("wallet", "a wallet (0x and 40 hex digits)"),
    ("market", "a market condition id (0x and 64 hex digits)"),
    ("tag", "a market tag"),
    ("label", "a rule label"),
    ("below_usd", "an amount in USD, such as 1000"),
];

/// The source kinds a mute can name, every source of the kind.
const SOURCE_KINDS: [SourceKind; 6] = [
    SourceKind::Chain,
    SourceKind::DataApi,
    SourceKind::Gamma,
    SourceKind::Clob,
    SourceKind::Connector,
    SourceKind::System,
];

/// A select option: the value posted and the text shown.
struct Pick {
    value: String,
    label: String,
}

/// The mute form as typed, shown again beside the API's refusal.
struct MuteForm {
    subject: String,
    value: String,
    target: String,
    spare_at: String,
    duration: String,
    errors: Vec<FieldError>,
}

impl MuteForm {
    /// An empty form whose `spare_at` is the tenant's default, `spare_at`.
    fn new(spare_at: Severity) -> Self {
        Self {
            subject: String::new(),
            value: String::new(),
            target: "human".to_owned(),
            spare_at: spare_at.as_str().to_owned(),
            duration: MuteFor::Hour.value().to_owned(),
            errors: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MuteIn {
    #[serde(default)]
    subject: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    spare_at: String,
    #[serde(default)]
    duration: String,
}

fn field_error(pointer: &str, detail: impl Into<String>) -> FieldError {
    FieldError {
        pointer: pointer.to_owned(),
        detail: detail.into(),
    }
}

/// The API's `subject` for the chosen subject and the typed value.
fn subject_json(subject: &str, value: &str) -> Result<Value, FieldError> {
    if let Some((kind, id)) = subject.split_once(':') {
        if PICKED_SUBJECTS.contains(&kind) && !id.is_empty() {
            return Ok(json!({ kind: id }));
        }
    } else if let Some((kind, what)) = TYPED_SUBJECTS.iter().find(|(kind, _)| *kind == subject) {
        let value = value.trim();
        if value.is_empty() {
            return Err(field_error("/value", format!("enter {what}")));
        }
        return Ok(json!({ *kind: value }));
    }
    Err(field_error("/subject", "choose what to mute"))
}

/// The API's `target`: `human`, or `destination:<id>` as `{"destination": id}`.
fn target_json(target: &str) -> Result<Value, FieldError> {
    match target.split_once(':') {
        None if target == "human" => Ok(json!("human")),
        Some(("destination", id)) if !id.is_empty() => Ok(json!({ "destination": id })),
        _ => Err(field_error("/target", "choose where the mute applies")),
    }
}

/// The `POST /v1/mutes` body for `input` at `now`, or every field at fault.
fn mute_body(input: &MuteIn, now: UtcMillis) -> Result<Value, Vec<FieldError>> {
    let subject = subject_json(&input.subject, &input.value);
    let target = target_json(&input.target);
    let ends = MuteFor::parse(&input.duration)
        .ok_or_else(|| field_error("/duration", "choose how long, 15 minutes to forever"))
        .and_then(|length| match length.ends(now).map(format_rfc3339) {
            None => Ok(None),
            Some(Ok(at)) => Ok(Some(at)),
            Some(Err(_)) => Err(field_error("/duration", "that is past the end of time")),
        });
    match (subject, target, ends) {
        (Ok(subject), Ok(target), Ok(ends)) => {
            let mut body = json!({
                "subject": subject,
                "target": target,
                "spare_at": input.spare_at,
            });
            if let (Some(ends), Some(fields)) = (ends, body.as_object_mut()) {
                fields.insert("expires_at".to_owned(), Value::from(ends));
            }
            Ok(body)
        }
        (subject, target, ends) => Err([subject.err(), target.err(), ends.err()]
            .into_iter()
            .flatten()
            .collect()),
    }
}

struct MuteRow {
    id: String,
    subject: String,
    target: String,
    spare_at: &'static str,
    until: String,
}

/// What a mute applies to, in words, rules and sources by name.
fn subject_text(subject: &MuteSubject, rules: &[StoredRule], sources: &[StoredSource]) -> String {
    match subject {
        MuteSubject::Rule(id) => rules.iter().find(|rule| rule.id == *id).map_or_else(
            || format!("rule {id}"),
            |rule| format!("rule {}", rule.current.body.name),
        ),
        MuteSubject::Source(id) => sources.iter().find(|source| source.id == *id).map_or_else(
            || format!("source {id}"),
            |source| format!("source {}", source.name),
        ),
        other => match serde_json::to_value(other) {
            Ok(Value::Object(fields)) => fields
                .iter()
                .map(|(kind, value)| {
                    let value = value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned);
                    format!("{} {value}", kind.replace('_', " "))
                })
                .collect::<Vec<_>>()
                .join(", "),
            _ => "unknown".to_owned(),
        },
    }
}

fn target_text(target: MuteTarget, destinations: &[StoredDestination]) -> String {
    match target {
        MuteTarget::Human => "every Human destination".to_owned(),
        MuteTarget::Destination(id) => destinations
            .iter()
            .find(|destination| destination.id == id)
            .map_or_else(
                || id.to_string(),
                |destination| destination.name.to_string(),
            ),
    }
}

// --- Schedules ---------------------------------------------------------------------------------

/// One day's field of a schedule form.
struct DayField {
    day: &'static str,
    ranges: String,
}

/// A schedule's form, stored or new, as typed.
struct ScheduleForm {
    id: Option<String>,
    name: String,
    tz: String,
    behaviour: String,
    bypass_at: String,
    days: Vec<DayField>,
    errors: Vec<FieldError>,
}

impl ScheduleForm {
    fn blank() -> Self {
        Self {
            id: None,
            name: String::new(),
            tz: "UTC".to_owned(),
            behaviour: behaviour_name(QuietBehaviour::Digest).to_owned(),
            bypass_at: Severity::Critical.as_str().to_owned(),
            days: Day::ALL
                .into_iter()
                .map(|day| DayField {
                    day: day.as_str(),
                    ranges: String::new(),
                })
                .collect(),
            errors: Vec::new(),
        }
    }

    fn of(stored: &StoredSchedule) -> Self {
        let schedule = &stored.schedule;
        let days = Day::ALL
            .into_iter()
            .map(|day| DayField {
                day: day.as_str(),
                ranges: schedule
                    .days()
                    .iter()
                    .filter(|quiet| quiet.day == day)
                    .flat_map(|quiet| quiet.ranges.iter())
                    .map(|range| format!("{}-{}", range.start, range.end))
                    .collect::<Vec<_>>()
                    .join(", "),
            })
            .collect();
        Self {
            id: Some(stored.id.to_string()),
            name: stored.name.to_string(),
            tz: schedule.tz().to_owned(),
            behaviour: behaviour_name(schedule.behaviour()).to_owned(),
            bypass_at: schedule.bypass_at().as_str().to_owned(),
            days,
            errors: Vec::new(),
        }
    }

    fn of_input(id: Option<String>, input: &ScheduleIn, errors: Vec<FieldError>) -> Self {
        Self {
            id,
            name: input.name.clone(),
            tz: input.tz.clone(),
            behaviour: input.behaviour.clone(),
            bypass_at: input.bypass_at.clone(),
            days: input
                .days()
                .into_iter()
                .map(|(day, ranges)| DayField {
                    day,
                    ranges: ranges.to_owned(),
                })
                .collect(),
            errors,
        }
    }

    fn action(&self) -> String {
        self.id.as_ref().map_or_else(
            || "/mutes/schedules".to_owned(),
            |id| format!("/mutes/schedules/{id}"),
        )
    }
}

const fn behaviour_name(behaviour: QuietBehaviour) -> &'static str {
    match behaviour {
        QuietBehaviour::Skip => "skip",
        QuietBehaviour::Digest => "digest",
        QuietBehaviour::Silent => "silent",
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleIn {
    #[serde(default)]
    name: String,
    #[serde(default)]
    tz: String,
    #[serde(default)]
    behaviour: String,
    #[serde(default)]
    bypass_at: String,
    #[serde(default)]
    mon: String,
    #[serde(default)]
    tue: String,
    #[serde(default)]
    wed: String,
    #[serde(default)]
    thu: String,
    #[serde(default)]
    fri: String,
    #[serde(default)]
    sat: String,
    #[serde(default)]
    sun: String,
}

impl ScheduleIn {
    fn days(&self) -> [(&'static str, &str); 7] {
        [
            ("mon", &self.mon),
            ("tue", &self.tue),
            ("wed", &self.wed),
            ("thu", &self.thu),
            ("fri", &self.fri),
            ("sat", &self.sat),
            ("sun", &self.sun),
        ]
    }
}

/// A day's typed ranges, `HH:MM-HH:MM` separated by commas or spaces, as the API's ranges.
fn parse_ranges(text: &str) -> Result<Vec<Value>, String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|range| !range.is_empty())
        .map(|range| {
            let times = range.split_once('-').and_then(|(start, end)| {
                Some((
                    start.parse::<ClockTime>().ok()?,
                    end.parse::<ClockTime>().ok()?,
                ))
            });
            match times {
                Some((start, end)) => Ok(json!({ "start": start, "end": end })),
                None => Err(format!("{range:?} is not a range such as 22:00-07:00")),
            }
        })
        .collect()
}

/// The schedule body for `input` and the days it lists, in order, or every day at fault.
fn schedule_body(input: &ScheduleIn) -> Result<(Value, Vec<&'static str>), Vec<FieldError>> {
    let mut days = Vec::new();
    let mut listed = Vec::new();
    let mut errors = Vec::new();
    for (day, text) in input.days() {
        match parse_ranges(text) {
            Ok(ranges) if ranges.is_empty() => {}
            Ok(ranges) => {
                days.push(json!({ "day": day, "ranges": ranges }));
                listed.push(day);
            }
            Err(detail) => errors.push(field_error(&format!("/days/{day}"), detail)),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let body = json!({
        "name": input.name.trim(),
        "tz": input.tz.trim(),
        "days": days,
        "behaviour": input.behaviour,
        "bypass_at": input.bypass_at,
    });
    Ok((body, listed))
}

/// An API pointer into `days` by index, such as `/days/0/ranges`, by day name instead.
fn day_pointer(pointer: String, listed: &[&str]) -> String {
    let Some(rest) = pointer.strip_prefix("/days/") else {
        return pointer;
    };
    let (index, tail) = rest
        .split_once('/')
        .map_or((rest, ""), |(index, tail)| (index, tail));
    match index
        .parse::<usize>()
        .ok()
        .and_then(|index| listed.get(index))
    {
        Some(day) if tail.is_empty() => format!("/days/{day}"),
        Some(day) => format!("/days/{day}/{tail}"),
        None => pointer,
    }
}

// --- The page ----------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "mutes.html")]
struct MutesPage {
    csrf: String,
    notice: Option<Notice>,
    mutes: Vec<MuteRow>,
    subjects: Vec<Pick>,
    targets: Vec<Pick>,
    durations: Vec<Pick>,
    severities: [Severity; 4],
    /// What a mute spares unless it says: the default quiet hours' `bypass_at`, else critical.
    default_spare: Severity,
    mute_form: MuteForm,
    schedules: Vec<ScheduleForm>,
    new_schedule: ScheduleForm,
    behaviours: [&'static str; 3],
    default_schedule: String,
    schedule_choices: Vec<Choice>,
}

/// What was typed into a form the API refused, shown again in its place.
#[derive(Default)]
struct Typed {
    mute: Option<MuteForm>,
    schedule: Option<ScheduleForm>,
}

async fn render<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    notice: Option<Notice>,
    typed: Typed,
) -> PageReply {
    let now = ctx.clock.now();
    let (mutes, rules, sources, destinations, schedules, settings) = tokio::try_join!(
        ctx.store.mutes(tenant, now),
        ctx.store.rules(tenant),
        ctx.store.sources(tenant),
        ctx.store.destinations(tenant),
        ctx.store.schedules(tenant),
        ctx.store.tenant_settings(tenant)
    )
    .map_err(store_failure)?;
    // What `api::mutes::default_spare_at` reads, from the settings and schedules just loaded:
    // the default schedule's `bypass_at`, critical without one or when it is gone.
    let default_spare = settings
        .default_quiet_schedule
        .and_then(|id| schedules.iter().find(|schedule| schedule.id == id))
        .map_or_else(default_bypass, |schedule| schedule.schedule.bypass_at());
    let rows = mutes
        .iter()
        .map(|mute: &StoredMute| MuteRow {
            id: mute.id.to_string(),
            subject: subject_text(&mute.body.subject, &rules, &sources),
            target: target_text(mute.body.target, &destinations),
            spare_at: mute.body.spare_at.as_str(),
            until: mute
                .body
                .expires_at
                .map_or_else(|| "forever".to_owned(), time_text),
        })
        .collect();
    let subjects = rules
        .iter()
        .map(|rule| Pick {
            value: format!("rule:{}", rule.id),
            label: format!("Rule: {}", rule.current.body.name),
        })
        .chain(sources.iter().map(|source| Pick {
            value: format!("source:{}", source.id),
            label: format!("Source: {}", source.name),
        }))
        .chain(SOURCE_KINDS.into_iter().map(|kind| Pick {
            value: format!("source_kind:{}", kind.as_str()),
            label: format!("Every {} source", kind.as_str()),
        }))
        .chain(TYPED_SUBJECTS.into_iter().map(|(kind, what)| Pick {
            value: kind.to_owned(),
            label: format!("Other: {what}, typed below"),
        }))
        .collect();
    let targets = std::iter::once(Pick {
        value: "human".to_owned(),
        label: "Every Human destination".to_owned(),
    })
    .chain(destinations.iter().map(|destination| Pick {
        value: format!("destination:{}", destination.id),
        label: format!("Only {}", destination.name),
    }))
    .collect();
    let durations = MuteFor::ALL
        .into_iter()
        .map(|length| Pick {
            value: length.value().to_owned(),
            label: length.label().to_owned(),
        })
        .collect();
    let mut forms: Vec<ScheduleForm> = schedules.iter().map(ScheduleForm::of).collect();
    let mut new_schedule = ScheduleForm::blank();
    if let Some(typed) = typed.schedule {
        match forms
            .iter_mut()
            .find(|form| form.id.is_some() && form.id == typed.id)
        {
            Some(form) => *form = typed,
            None => new_schedule = typed,
        }
    }
    let template = MutesPage {
        csrf,
        notice,
        mutes: rows,
        subjects,
        targets,
        durations,
        severities: Severity::ALL,
        mute_form: typed.mute.unwrap_or_else(|| MuteForm::new(default_spare)),
        default_spare,
        schedules: forms,
        new_schedule,
        behaviours: ["skip", "digest", "silent"],
        default_schedule: settings
            .default_quiet_schedule
            .map(|id| id.to_string())
            .unwrap_or_default(),
        schedule_choices: schedules
            .iter()
            .map(|schedule| Choice {
                id: schedule.id.to_string(),
                name: schedule.name.to_string(),
            })
            .collect(),
    };
    Ok(page(StatusCode::OK, &template))
}

/// `GET /mutes`.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    let csrf = page_csrf(&principal)?;
    render(&ctx, principal.tenant(), csrf, None, Typed::default()).await
}

/// `POST /mutes`: a mute through `POST /v1/mutes`.
async fn create_mute<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    form: Result<Form<MuteIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let typed = |errors| MuteForm {
        subject: input.subject.clone(),
        value: input.value.clone(),
        target: input.target.clone(),
        spare_at: input.spare_at.clone(),
        duration: input.duration.clone(),
        errors,
    };
    let refused = |notice, errors| {
        let typed = Typed {
            mute: Some(typed(errors)),
            schedule: None,
        };
        render(&ctx, tenant, csrf.clone(), Some(notice), typed)
    };
    let body = match mute_body(&input, ctx.clock.now()) {
        Ok(body) => body,
        Err(errors) => {
            let notice = Notice::error("Not muted: check the fields marked below.");
            return refused(notice, errors).await;
        }
    };
    let answer = call_api(&ctx, &headers, Method::POST, "/v1/mutes", Some(&body)).await?;
    if !answer.is_success() {
        let (notice, errors) = answer.refusal("Not muted")?;
        return refused(notice, errors).await;
    }
    let notice = answer.applied().notice("Muted.");
    render(&ctx, tenant, csrf, Some(notice), Typed::default()).await
}

/// `POST /mutes/{id}/delete`: ends a mute.
async fn delete_mute<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
    form: Result<Form<NoFields>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let uri = api_path::<MuteId>("/v1/mutes", &id)?;
    let Form(NoFields {}) = form.map_err(|_| unreadable_form())?;
    let answer = call_api(&ctx, &headers, Method::DELETE, &uri, None).await?;
    let notice = if answer.is_success() {
        Notice::ok("The mute was removed.")
    } else {
        answer.refusal("The mute was not removed")?.0
    };
    render(
        &ctx,
        principal.tenant(),
        csrf,
        Some(notice),
        Typed::default(),
    )
    .await
}

/// Saves a schedule form through `method uri` and shows the page with how that went.
async fn save_schedule<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    headers: &HeaderMap,
    (method, uri, id): (Method, &str, Option<String>),
    input: &ScheduleIn,
) -> PageReply {
    let csrf = page_csrf(principal)?;
    let tenant = principal.tenant();
    let refused = |notice, errors| {
        let typed = Typed {
            mute: None,
            schedule: Some(ScheduleForm::of_input(id.clone(), input, errors)),
        };
        render(ctx, tenant, csrf.clone(), Some(notice), typed)
    };
    let (body, listed) = match schedule_body(input) {
        Ok(read) => read,
        Err(errors) => {
            let notice = Notice::error("Not saved: check the fields marked below.");
            return refused(notice, errors).await;
        }
    };
    let answer = call_api(ctx, headers, method, uri, Some(&body)).await?;
    if !answer.is_success() {
        let (notice, errors) = answer.refusal("Not saved")?;
        let errors = errors
            .into_iter()
            .map(|error| FieldError {
                pointer: day_pointer(error.pointer, &listed),
                detail: error.detail,
            })
            .collect();
        return refused(notice, errors).await;
    }
    let notice = answer.applied().notice("Schedule saved.");
    render(ctx, tenant, csrf, Some(notice), Typed::default()).await
}

/// `POST /mutes/schedules`: a new schedule.
async fn create_schedule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    form: Result<Form<ScheduleIn>, FormRejection>,
) -> PageReply {
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let target = (Method::POST, "/v1/schedules", None);
    save_schedule(&ctx, &principal, &headers, target, &input).await
}

/// `POST /mutes/schedules/{id}`: replaces a schedule.
async fn replace_schedule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
    form: Result<Form<ScheduleIn>, FormRejection>,
) -> PageReply {
    let uri = api_path::<ScheduleId>("/v1/schedules", &id)?;
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let target = (Method::PUT, uri.as_str(), Some(id));
    save_schedule(&ctx, &principal, &headers, target, &input).await
}

/// `POST /mutes/schedules/{id}/delete`: deletes a schedule no destination uses.
async fn delete_schedule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
    form: Result<Form<NoFields>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let uri = api_path::<ScheduleId>("/v1/schedules", &id)?;
    let Form(NoFields {}) = form.map_err(|_| unreadable_form())?;
    let answer = call_api(&ctx, &headers, Method::DELETE, &uri, None).await?;
    let notice = if answer.is_success() {
        Notice::ok("The schedule was deleted.")
    } else {
        answer.refusal("The schedule was not deleted")?.0
    };
    render(
        &ctx,
        principal.tenant(),
        csrf,
        Some(notice),
        Typed::default(),
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultIn {
    #[serde(default)]
    default_schedule: String,
}

/// `POST /mutes/default-schedule`: the tenant's default schedule through `PATCH /v1/tenant`.
async fn set_default<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    form: Result<Form<DefaultIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let chosen = input.default_schedule.trim();
    let value = if chosen.is_empty() {
        Value::Null
    } else {
        Value::from(chosen)
    };
    let body = json!({ "default_quiet_schedule": value });
    let answer = call_api(&ctx, &headers, Method::PATCH, "/v1/tenant", Some(&body)).await?;
    let notice = if answer.is_success() {
        answer
            .applied()
            .notice("The default quiet hours were saved.")
    } else {
        answer
            .refusal("The default quiet hours were not changed")?
            .0
    };
    render(
        &ctx,
        principal.tenant(),
        csrf,
        Some(notice),
        Typed::default(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    fn mute(subject: &str, value: &str, target: &str, duration: &str) -> MuteIn {
        MuteIn {
            subject: subject.to_owned(),
            value: value.to_owned(),
            target: target.to_owned(),
            spare_at: "critical".to_owned(),
            duration: duration.to_owned(),
        }
    }

    #[test]
    fn a_mute_lasts_from_fifteen_minutes_to_forever() {
        let body = mute_body(&mute("rule:rul_1", "", "human", "15m"), NOW).unwrap();
        assert_eq!(body["subject"], json!({"rule": "rul_1"}));
        assert_eq!(body["target"], json!("human"));
        assert_eq!(body["expires_at"], json!("2025-11-24T16:15:00.000Z"));
        let forever = mute_body(&mute("rule:rul_1", "", "human", "forever"), NOW).unwrap();
        assert!(forever.get("expires_at").is_none());
        let week = mute_body(&mute("rule:rul_1", "", "human", "7d"), NOW).unwrap();
        assert_eq!(week["expires_at"], json!("2025-12-01T16:00:00.000Z"));
    }

    #[test]
    fn typed_subjects_take_the_value_and_one_destination_is_a_target() {
        let body = mute_body(&mute("wallet", " 0xabc ", "destination:dst_1", "1h"), NOW).unwrap();
        assert_eq!(body["subject"], json!({"wallet": "0xabc"}));
        assert_eq!(body["target"], json!({"destination": "dst_1"}));
    }

    #[test]
    fn every_field_at_fault_is_reported() {
        let errors = mute_body(&mute("wallet", "  ", "everywhere", "2h"), NOW).unwrap_err();
        let pointers: Vec<_> = errors.iter().map(|error| error.pointer.as_str()).collect();
        assert_eq!(pointers, ["/value", "/target", "/duration"]);
        for bad in ["", "rule:", "nope", "nope:x", "wallet:0x1"] {
            assert!(subject_json(bad, "x").is_err(), "{bad:?}");
        }
        for bad in ["", "destination:", "human:x", "Human"] {
            assert!(target_json(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ranges_read_with_commas_or_spaces_and_may_wrap_midnight() {
        let ranges = parse_ranges("22:00-07:00, 12:00-13:00\n09:00-09:00").unwrap();
        assert_eq!(
            Value::from(ranges),
            json!([
                {"start": "22:00", "end": "07:00"},
                {"start": "12:00", "end": "13:00"},
                {"start": "09:00", "end": "09:00"},
            ])
        );
        assert_eq!(parse_ranges(" , ").unwrap(), Vec::<Value>::new());
        for bad in [
            "22:00",
            "22-07",
            "24:00-01:00",
            "9:00-10:00",
            "22:00 - 07:00",
            "a-b",
        ] {
            assert!(parse_ranges(bad).is_err(), "{bad:?}");
        }
    }

    fn schedule(mon: &str, sat: &str) -> ScheduleIn {
        ScheduleIn {
            name: " Nights ".to_owned(),
            tz: "Europe/Lisbon".to_owned(),
            behaviour: "digest".to_owned(),
            bypass_at: "critical".to_owned(),
            mon: mon.to_owned(),
            tue: String::new(),
            wed: String::new(),
            thu: String::new(),
            fri: String::new(),
            sat: sat.to_owned(),
            sun: String::new(),
        }
    }

    #[test]
    fn a_schedule_lists_only_the_days_with_ranges() {
        let (body, listed) = schedule_body(&schedule("22:00-07:00", "00:00-00:00")).unwrap();
        assert_eq!(listed, ["mon", "sat"]);
        assert_eq!(body["name"], "Nights");
        assert_eq!(
            body["days"][1],
            json!({"day": "sat", "ranges": [{"start": "00:00", "end": "00:00"}]})
        );
        let (empty, none) = schedule_body(&schedule("", "")).unwrap();
        assert_eq!(empty["days"], json!([]));
        assert!(none.is_empty());
        let errors = schedule_body(&schedule("late", "x")).unwrap_err();
        let pointers: Vec<_> = errors.iter().map(|error| error.pointer.as_str()).collect();
        assert_eq!(pointers, ["/days/mon", "/days/sat"]);
    }

    #[test]
    fn api_pointers_into_days_name_the_day() {
        let listed = ["mon", "sat"];
        assert_eq!(
            day_pointer("/days/1/ranges".to_owned(), &listed),
            "/days/sat/ranges"
        );
        assert_eq!(day_pointer("/days/0".to_owned(), &listed), "/days/mon");
        assert_eq!(
            day_pointer("/days/2/day".to_owned(), &listed),
            "/days/2/day"
        );
        assert_eq!(day_pointer("/tz".to_owned(), &listed), "/tz");
    }

    #[test]
    fn only_ids_reach_the_api() {
        let id = MuteId::new(NOW).to_string();
        assert_eq!(
            api_path::<MuteId>("/v1/mutes", &id).ok(),
            Some(format!("/v1/mutes/{id}"))
        );
        let schedule = ScheduleId::new(NOW).to_string();
        for bad in ["", "../keys", "a/b", "x?y", schedule.as_str()] {
            assert!(api_path::<MuteId>("/v1/mutes", bad).is_err(), "{bad:?}");
        }
    }
}
