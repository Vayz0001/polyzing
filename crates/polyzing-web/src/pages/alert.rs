//! The alert page: facts, rule version, transitions, deliveries with reasons and one-click mutes
//! (A §9).
//!
//! A mute is made from the alert: its subject is this alert's rule, or the source, wallet or market
//! its facts name; its target is every Human route (the default) or one destination this alert was
//! routed to; it lasts from 1 hour to forever, and alerts at or above the `spare_at` the mutes API
//! defaults to still get through (the tenant's quiet `bypass_at`, critical without one), as the
//! page says. The server reads the subject and destination from the
//! stored alert, never from the form, so a form names only which of them to use, and then checks
//! them as `/v1/mutes` does: a source or destination that is not the tenant's is refused. A rule
//! test's alert offers only its rule, as its facts are the catalog's example with made-up ids. The form posts
//! with htmx and the session's CSRF token in `X-CSRF-Token` (a plain form post has no token and
//! gets 403), and the answer is this page with a notice, swapped into `#main` (200 even for a
//! refusal, as htmx swaps no 4xx answer).
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::collections::HashMap;
use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use axum::routing::{get, post};
use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{DestinationId, TenantId};
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::rules::policy::DigestCause;
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertDetail, AlertOrigin, AlertState};
use polyzing_store::error::StoreError;
use polyzing_store::outbox::DeliveryStatus;
use serde::Deserialize;
use serde_json::{Value, json};

use super::inbox::{
    Badge, alert_id, badges, fact, headline, latest_facts, rule_name, rule_names, time_text,
};
use super::login::page;
use super::rules::{
    Notice, PageReply, Stop, apply, page_csrf, refusal_text, spared_text, store_failure,
    unreadable_form,
};
use crate::api::mutes::{check_references, default_spare_at};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::{about_blank, limit_kind_name};

/// Why a mute naming a gone or foreign rule, source or destination is refused.
const NOT_OURS: &str =
    "That source or destination does not exist or is not one of yours, so nothing was muted.";

/// The form value of the target "every Human route".
const HUMAN: &str = "human";

/// This module's routes:
/// - `GET /alerts/{id}`
/// - `POST /alerts/{id}/mute`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/alerts/{id}", get(show::<S>))
        .route("/alerts/{id}/mute", post(mute::<S>))
}

/// What a one-click mute applies to, read from the alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubjectChoice {
    Rule,
    Source,
    Wallet,
    Market,
}

impl SubjectChoice {
    const ALL: [Self; 4] = [Self::Rule, Self::Source, Self::Wallet, Self::Market];

    /// The form value, which is also the facts key and the `MuteSubject` name.
    const fn name(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Source => "source",
            Self::Wallet => "wallet",
            Self::Market => "market",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|choice| choice.name() == text)
    }

    /// The mute subject for the alert, or `None` when its facts name no such thing.
    fn subject(self, detail: &AlertDetail) -> Option<MuteSubject> {
        if self == Self::Rule {
            return Some(MuteSubject::Rule(detail.summary.rule));
        }
        // A rule test's facts are the catalog's example, whose ids are made up.
        if detail.summary.origin == AlertOrigin::Test {
            return None;
        }
        let value = fact(detail, self.name())?.as_str()?;
        serde_json::from_value(json!({ self.name(): value })).ok()
    }

    /// How the page names it.
    fn label(self, detail: &AlertDetail, rule: &str) -> String {
        let value = fact(detail, self.name())
            .and_then(Value::as_str)
            .unwrap_or_default();
        match self {
            Self::Rule => format!("the rule {rule}"),
            Self::Source => format!("the source {value}"),
            Self::Wallet => format!("the wallet {value}"),
            Self::Market => format!("the market {value}"),
        }
    }
}

/// How long a one-click mute lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MuteFor {
    Hour,
    FourHours,
    Day,
    Week,
    Forever,
}

impl MuteFor {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "1h" => Some(Self::Hour),
            "4h" => Some(Self::FourHours),
            "24h" => Some(Self::Day),
            "7d" => Some(Self::Week),
            "forever" => Some(Self::Forever),
            _ => None,
        }
    }

    /// When a mute made at `now` ends; `None` is never.
    fn ends(self, now: UtcMillis) -> Option<UtcMillis> {
        let hours = match self {
            Self::Hour => 1,
            Self::FourHours => 4,
            Self::Day => 24,
            Self::Week => 24 * 7,
            Self::Forever => return None,
        };
        Some(now.saturating_add(Duration::from_secs(hours * 3600)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MuteForm {
    subject: String,
    duration: String,
    target: String,
}

/// A choice in a form: its value and what the page calls it.
struct Choice {
    value: String,
    label: String,
}

struct TransitionView {
    n: u32,
    kind: &'static str,
    at: String,
    severity: &'static str,
    rule_version: u32,
    corrects: Option<String>,
}

struct DeliveryView {
    transition: String,
    destination: String,
    status: &'static str,
    reason: Option<String>,
    attempts: u32,
    external_id: Option<String>,
    last_attempt: Option<String>,
    next_attempt: Option<String>,
}

#[derive(Template)]
#[template(path = "alert.html")]
struct AlertPage {
    csrf: String,
    notice: Option<Notice>,
    id: String,
    headline: String,
    severity: &'static str,
    state: &'static str,
    finality: &'static str,
    origin: &'static str,
    rule_id: String,
    rule: String,
    rule_version: u32,
    /// Which alerts a mute made here spares.
    spared: &'static str,
    created: String,
    acknowledged: Option<String>,
    badges: Vec<Badge>,
    facts: Vec<(String, String)>,
    transitions: Vec<TransitionView>,
    deliveries: Vec<DeliveryView>,
    subjects: Vec<Choice>,
    targets: Vec<Choice>,
}

/// `GET /alerts/{id}`.
async fn show<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let detail = find(&ctx, tenant, &id).await?;
    render(&ctx, tenant, csrf, &detail, None).await
}

/// `POST /alerts/{id}/mute`: a mute made from the alert, with the default `spare_at`.
async fn mute<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    form: Result<axum::Form<MuteForm>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let detail = find(&ctx, tenant, &id).await?;
    let axum::Form(input) = form.map_err(|_| unreadable_form())?;
    let rule = ctx
        .store
        .rule(tenant, detail.summary.rule)
        .await
        .map_err(store_failure)?;
    let rule = rule_name(&rule_names(rule.as_slice()), detail.summary.rule);
    let spare_at = default_spare_at(&ctx, tenant)
        .await
        .map_err(store_failure)?;
    let now = ctx.clock.now();
    let notice = match mute_body(&detail, &input, &rule, spare_at, now) {
        Err(problem) => Notice::error(problem),
        Ok((mute, what)) => match foreign_reference(&ctx, tenant, &mute).await? {
            Some(refused) => refused,
            None => match ctx.store.create_mute(tenant, &mute, now).await {
                Ok((_, revision)) => {
                    let until = mute.expires_at.map_or_else(
                        || "forever".to_owned(),
                        |at| format!("until {}", time_text(at)),
                    );
                    apply(&ctx, tenant, revision).await.notice(format!(
                        "Muted {what} {until}. {}.",
                        spared_text(mute.spare_at)
                    ))
                }
                Err(StoreError::NotFound) => Notice::error(NOT_OURS),
                Err(error) => match refusal_text(&error) {
                    Some(text) => Notice::error(text),
                    None => return Err(store_failure(error)),
                },
            },
        },
    };
    render(&ctx, tenant, csrf, &detail, Some(notice)).await
}

/// `None` when the rule, source and destination the mute names are the tenant's, as
/// `/v1/mutes` checks; else the notice that refuses it. A failed read stops the page.
async fn foreign_reference<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    mute: &MuteBody,
) -> Result<Option<Notice>, Stop> {
    let Err(error) = check_references(ctx, tenant, mute).await else {
        return Ok(None);
    };
    let response = error.into_response();
    if response.status() == StatusCode::UNPROCESSABLE_ENTITY {
        Ok(Some(Notice::error(NOT_OURS)))
    } else {
        Err(Stop::from(response))
    }
}

/// The mute the form asks for and how the page names it, or what is wrong with the form.
/// `rule` is the name of the alert's rule; the mute spares alerts at or above `spare_at`.
fn mute_body(
    detail: &AlertDetail,
    input: &MuteForm,
    rule: &str,
    spare_at: Severity,
    now: UtcMillis,
) -> Result<(MuteBody, String), &'static str> {
    let duration = MuteFor::parse(&input.duration)
        .ok_or("Choose how long to mute: 1 hour, 4 hours, 24 hours, 7 days or forever.")?;
    let (choice, subject) = SubjectChoice::parse(&input.subject)
        .and_then(|choice| Some((choice, choice.subject(detail)?)))
        .ok_or("This alert does not name that, so it cannot be muted from here.")?;
    let (target, place) = if input.target == HUMAN {
        (MuteTarget::Human, "every Human route")
    } else {
        let destination = input
            .target
            .parse::<DestinationId>()
            .ok()
            .filter(|id| routed_to(detail).contains(id))
            .ok_or("Choose every Human route or a destination this alert was routed to.")?;
        (MuteTarget::Destination(destination), "that destination")
    };
    let mute = MuteBody {
        subject,
        target,
        spare_at,
        expires_at: duration.ends(now),
    };
    Ok((mute, format!("{} on {place}", choice.label(detail, rule))))
}

/// The destinations the alert was routed to, each once, in the order of its delivery rows.
fn routed_to(detail: &AlertDetail) -> Vec<DestinationId> {
    let mut seen = Vec::new();
    for row in &detail.deliveries {
        if !seen.contains(&row.destination) {
            seen.push(row.destination);
        }
    }
    seen
}

/// The tenant's alert `id`, or 404.
async fn find<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: &str,
) -> Result<AlertDetail, Stop> {
    let id = alert_id(id)?;
    ctx.store
        .alert(tenant, id)
        .await
        .map_err(store_failure)?
        .ok_or_else(|| Stop::from(about_blank(StatusCode::NOT_FOUND, None)))
}

async fn render<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    detail: &AlertDetail,
    notice: Option<Notice>,
) -> PageReply {
    let alert = &detail.summary;
    let (rule, destinations, spare_at) = tokio::try_join!(
        ctx.store.rule(tenant, alert.rule),
        ctx.store.destinations(tenant),
        default_spare_at(ctx, tenant)
    )
    .map_err(store_failure)?;
    let rule = rule_name(&rule_names(rule.as_slice()), alert.rule);
    let destination_names: HashMap<DestinationId, String> = destinations
        .iter()
        .map(|destination| (destination.id, destination.name.to_string()))
        .collect();
    let destination_name = |id: DestinationId| {
        destination_names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| id.to_string())
    };
    let numbers: HashMap<_, _> = detail
        .transitions
        .iter()
        .map(|row| (row.transition.id, row.transition.n.get()))
        .collect();
    let template = AlertPage {
        csrf,
        notice,
        id: alert.id.to_string(),
        headline: headline(detail),
        severity: alert.severity.as_str(),
        state: match alert.state {
            AlertState::Open => "open",
            AlertState::Cleared => "cleared",
            AlertState::Retracted => "retracted",
        },
        finality: alert.finality.as_str(),
        origin: match alert.origin {
            AlertOrigin::Rule => "a rule",
            AlertOrigin::Test => "a rule test",
            AlertOrigin::FloodTrip { .. } => "the flood guard",
        },
        rule_id: alert.rule.to_string(),
        rule: rule.clone(),
        rule_version: alert.rule_version.get(),
        spared: spared_text(spare_at),
        created: time_text(alert.created_at),
        acknowledged: alert.acknowledged_at.map(time_text),
        badges: badges(detail),
        facts: latest_facts(detail)
            .into_iter()
            .flatten()
            .map(|(key, value)| {
                let text = value
                    .as_str()
                    .map_or_else(|| value.to_string(), ToOwned::to_owned);
                (key.clone(), text)
            })
            .collect(),
        transitions: detail
            .transitions
            .iter()
            .map(|row| TransitionView {
                n: row.transition.n.get(),
                kind: row.transition.kind.type_name(),
                at: time_text(row.transition.at),
                severity: row.transition.severity.as_str(),
                rule_version: row.transition.rule_version.get(),
                corrects: row.transition.corrects.map(|id| id.to_string()),
            })
            .collect(),
        deliveries: detail
            .deliveries
            .iter()
            .map(|row| {
                let (status, reason) = status_text(row.status);
                DeliveryView {
                    transition: numbers
                        .get(&row.transition)
                        .map_or_else(|| row.transition.to_string(), ToString::to_string),
                    destination: destination_name(row.destination),
                    status,
                    reason,
                    attempts: row.attempts,
                    external_id: row.external_id.as_ref().map(|id| id.as_str().to_owned()),
                    last_attempt: row.last_attempt_at.map(time_text),
                    next_attempt: row.next_attempt_at.map(time_text),
                }
            })
            .collect(),
        subjects: SubjectChoice::ALL
            .into_iter()
            .filter(|choice| choice.subject(detail).is_some())
            .map(|choice| Choice {
                value: choice.name().to_owned(),
                label: choice.label(detail, &rule),
            })
            .collect(),
        targets: std::iter::once(Choice {
            value: HUMAN.to_owned(),
            label: "every Human route".to_owned(),
        })
        .chain(
            routed_to(detail)
                .into_iter()
                .filter_map(|id| destination_names.get(&id).map(|name| (id, name)))
                .map(|(id, name)| Choice {
                    value: id.to_string(),
                    label: format!("only {name}"),
                }),
        )
        .collect(),
    };
    Ok(page(StatusCode::OK, &template))
}

/// A delivery row's status as the page shows it, and why it stands there (A §7.1, §7.8).
fn status_text(status: DeliveryStatus) -> (&'static str, Option<String>) {
    match status {
        DeliveryStatus::Filtered => (
            "filtered",
            Some("below the route's minimum severity".to_owned()),
        ),
        DeliveryStatus::Skipped(reason) => ("skipped", Some(reason.as_str().replace('_', " "))),
        DeliveryStatus::Held(limit) => (
            "held",
            Some(format!("over the {} limit", limit_kind_name(limit))),
        ),
        DeliveryStatus::Muted(mute) => ("muted", Some(format!("by mute {mute}"))),
        DeliveryStatus::QuietSkipped => ("skipped", Some("quiet hours".to_owned())),
        DeliveryStatus::Digested { cause, .. } => (
            "digested",
            Some(
                match cause {
                    DigestCause::Route => "a digest route",
                    DigestCause::Quiet => "quiet hours",
                    DigestCause::Flood => "the flood guard tripped",
                    DigestCause::Correction => "its firing was digested",
                }
                .to_owned(),
            ),
        ),
        DeliveryStatus::Pending => ("pending", None),
        DeliveryStatus::Leased => ("sending", None),
        DeliveryStatus::Retrying(error) => ("retrying", error.map(|error| error.to_string())),
        DeliveryStatus::Sent => ("sent", None),
        DeliveryStatus::Failed(error) => ("failed", Some(error.to_string())),
        DeliveryStatus::Expired => ("expired", Some("too late to send".to_owned())),
    }
}
