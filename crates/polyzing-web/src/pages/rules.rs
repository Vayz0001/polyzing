//! The rules list with counters, status and snooze (A §9).
//!
//! Snooze is a rule mute on `human` with an expiry, 1 hour to forever (A §6.1). Every write is a
//! form that htmx posts with the session's CSRF token in `X-CSRF-Token`; a plain form post has no
//! token and gets 403. A handler answers a write with the whole page again, which the form swaps
//! into `#main`, so a refused change shows its message beside the rule. That answer is 200 even
//! for a refusal because htmx does not swap 4xx bodies.
//!
//! The helpers shared with `lists` (owner check, store failures, activation) are `pub(super)`.

use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::future::join_all;
use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConfigRevision, RuleId, TenantId};
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::rules::summary::summary;
use polyzing_core::severity::Severity;
use polyzing_core::time::format_rfc3339;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{RuleCounters, StoredMute, StoredRule};
use serde::Deserialize;
use serde_json::Value;

use super::login::page;
use super::presets::{self, PresetsView};
use crate::api::rules::{activation, store_error};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::about_blank;

/// The counters on the page cover this many days, today included.
const COUNTER_DAYS: u64 = 7;

/// `spare_at` of a snooze: critical alerts still deliver, as the mutes API defaults it.
const SNOOZE_SPARE_AT: Severity = Severity::Critical;

/// A page handler's answer: the page, or the response that stopped it.
pub(super) type PageReply = Result<Response, Stop>;

/// The response that stopped a page handler, boxed so every `Err` stays small.
pub(super) struct Stop(Box<Response>);

impl From<Response> for Stop {
    fn from(response: Response) -> Self {
        Self(Box::new(response))
    }
}

impl IntoResponse for Stop {
    fn into_response(self) -> Response {
        *self.0
    }
}

/// This module's routes:
/// - `GET /rules`
/// - `POST /rules/{id}/snooze`
/// - `POST /rules/{id}/unsnooze`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/rules", get(show::<S>))
        .route("/rules/{id}/snooze", post(snooze::<S>))
        .route("/rules/{id}/unsnooze", post(unsnooze::<S>))
}

/// How long a snooze lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnoozeFor {
    Hour,
    FourHours,
    Day,
    Week,
    Forever,
}

impl SnoozeFor {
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

    /// When a snooze made at `now` ends; `None` is never.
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
struct SnoozeForm {
    duration: String,
}

/// A message above the list.
pub(super) struct Notice {
    pub(super) text: String,
    pub(super) is_error: bool,
}

impl Notice {
    pub(super) fn ok(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: false,
        }
    }

    pub(super) fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
        }
    }
}

/// One rule's counters over the last days.
struct Counts {
    matches: u64,
    fires: u64,
    suppressions: u64,
}

enum Snoozed {
    No,
    Until(String),
    Forever,
}

struct RuleRow {
    id: String,
    name: String,
    summary: String,
    status: &'static str,
    reason: Option<String>,
    built_in: bool,
    /// `None` when the counters could not be read.
    counts: Option<Counts>,
    snoozed: Snoozed,
}

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesPage {
    csrf: String,
    rules: Vec<RuleRow>,
    presets: PresetsView,
    notice: Option<Notice>,
    counter_days: u64,
}

/// The session's CSRF token for the page's forms; only a user session sees pages.
pub(super) fn page_csrf(principal: &Principal) -> Result<String, Stop> {
    principal
        .owner()
        .map(crate::principal::UserActor::csrf_token)
        .map_err(|problem| Stop::from(problem.into_response()))
}

/// A store failure as the response a page gives: the API's own answer for it.
pub(super) fn store_failure(error: StoreError) -> Stop {
    Stop::from(store_error(error).into_response())
}

/// How far a saved change got, from the activation the API reports (A §6.3).
pub(super) enum Applied {
    /// The engine compiled it: it is in effect.
    Active,
    /// Saved, and the engine has not activated it yet.
    Pending { saved: String, active: String },
    /// The engine did not take the request.
    Unavailable,
}

/// Asks the engine to activate `revision` and says how that went.
pub(super) async fn apply<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    revision: ConfigRevision,
) -> Applied {
    let fields = activation(ctx, tenant, revision).await;
    let revision_text = |name: &str| match fields.get(name) {
        Some(Value::Null) | None => "none".to_owned(),
        Some(value) => value.to_string(),
    };
    match fields.get("activation").and_then(Value::as_str) {
        Some("active") => Applied::Active,
        Some("pending") => Applied::Pending {
            saved: revision_text("saved_revision"),
            active: revision_text("active_revision"),
        },
        _ => Applied::Unavailable,
    }
}

impl Applied {
    /// The notice for a change: `done` only when the change is in effect, else what is true.
    pub(super) fn notice(&self, done: impl Into<String>) -> Notice {
        match self {
            Self::Active => Notice::ok(done),
            Self::Pending { saved, active } => Notice::ok(format!(
                "Saved, but not active yet: revision {saved} is saved and {active} is active. \
                 It takes effect once the engine has loaded it."
            )),
            Self::Unavailable => Notice::error(
                "Saved, but the engine did not take the change, so it is not active. \
                 It takes effect when the engine next loads the config.",
            ),
        }
    }
}

/// UTC midnight `COUNTER_DAYS - 1` days before the day of `now`. `rule_counters` returns whole
/// days overlapping its range, so starting mid-day would count one day too many.
fn counters_start(now: UtcMillis) -> UtcMillis {
    const DAY_MS: i64 = 86_400_000;
    let midnight = now.as_millis().div_euclid(DAY_MS) * DAY_MS;
    let days = i64::try_from(COUNTER_DAYS - 1).unwrap_or(0);
    UtcMillis::from_millis(midnight - days * DAY_MS)
}

fn time_text(at: UtcMillis) -> String {
    format_rfc3339(at).unwrap_or_else(|_| at.as_millis().to_string())
}

/// `GET /rules`.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    let csrf = page_csrf(&principal)?;
    render(&ctx, principal.tenant(), csrf, None).await
}

/// `POST /rules/{id}/snooze`: a mute of the rule on `human` that ends after the chosen time. An
/// earlier snooze of the rule is replaced.
async fn snooze<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    form: Result<axum::Form<SnoozeForm>, axum::extract::rejection::FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let rule = rule_of(&ctx, tenant, &id).await?;
    let axum::Form(input) = form.map_err(|_| {
        Stop::from(about_blank(
            StatusCode::BAD_REQUEST,
            Some("The form could not be read."),
        ))
    })?;
    let Some(length) = SnoozeFor::parse(&input.duration) else {
        let notice = Notice::error(
            "Choose how long to snooze: 1 hour, 4 hours, 24 hours, 7 days or forever.",
        );
        return render(&ctx, tenant, csrf, Some(notice)).await;
    };
    let now = ctx.clock.now();
    let mute = MuteBody {
        subject: MuteSubject::Rule(rule.id),
        target: MuteTarget::Human,
        spare_at: SNOOZE_SPARE_AT,
        expires_at: length.ends(now),
    };
    // Replacing a snooze is two writes (create the new mute, delete the old ones): the store has
    // no call that does both. The new mute goes first, so a crash between them leaves both
    // snoozes in force until the old ones expire or the person unsnoozes, never none.
    let earlier = snoozes_of(&ctx, tenant, rule.id, now).await?;
    let (_, mut revision) = ctx
        .store
        .create_mute(tenant, &mute, now)
        .await
        .map_err(store_failure)?;
    for old in earlier {
        revision = ctx
            .store
            .delete_mute(tenant, old.id, now)
            .await
            .map_err(store_failure)?;
    }
    let applied = apply(&ctx, tenant, revision).await;
    let until = mute.expires_at.map_or_else(
        || "forever".to_owned(),
        |at| format!("until {}", time_text(at)),
    );
    let notice = applied.notice(format!("Snoozed {} {until}.", rule.current.body.name));
    render(&ctx, tenant, csrf, Some(notice)).await
}

/// `POST /rules/{id}/unsnooze`: ends the rule's snoozes.
async fn unsnooze<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let rule = rule_of(&ctx, tenant, &id).await?;
    let now = ctx.clock.now();
    let mut revision = None;
    for old in snoozes_of(&ctx, tenant, rule.id, now).await? {
        revision = Some(
            ctx.store
                .delete_mute(tenant, old.id, now)
                .await
                .map_err(store_failure)?,
        );
    }
    let notice = match revision {
        Some(revision) => apply(&ctx, tenant, revision)
            .await
            .notice(format!("{} is no longer snoozed.", rule.current.body.name)),
        None => Notice::ok(format!("{} was not snoozed.", rule.current.body.name)),
    };
    render(&ctx, tenant, csrf, Some(notice)).await
}

/// The tenant's rule `id`; an id that does not parse names nothing, so it is 404.
async fn rule_of<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: &str,
) -> Result<StoredRule, Stop> {
    let id: RuleId = id
        .parse()
        .map_err(|_| about_blank(StatusCode::NOT_FOUND, None))?;
    ctx.store
        .rule(tenant, id)
        .await
        .map_err(store_failure)?
        .ok_or_else(|| Stop::from(about_blank(StatusCode::NOT_FOUND, None)))
}

/// The rule's mutes that are snoozes: subject the rule, target `human`.
async fn snoozes_of<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rule: RuleId,
    now: UtcMillis,
) -> Result<Vec<StoredMute>, Stop> {
    let mutes = ctx.store.mutes(tenant, now).await.map_err(store_failure)?;
    Ok(mutes
        .into_iter()
        .filter(|mute| is_snooze_of(mute, rule))
        .collect())
}

fn is_snooze_of(mute: &StoredMute, rule: RuleId) -> bool {
    mute.body.subject == MuteSubject::Rule(rule) && mute.body.target == MuteTarget::Human
}

/// The page with every rule, its counters and snooze, and the presets.
async fn render<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    notice: Option<Notice>,
) -> PageReply {
    let now = ctx.clock.now();
    let since = counters_start(now);
    let until = now.saturating_add(Duration::from_millis(1));
    let (rules, mutes, sources) = tokio::try_join!(
        ctx.store.rules(tenant),
        ctx.store.mutes(tenant, now),
        ctx.store.sources(tenant)
    )
    .map_err(store_failure)?;
    let counters = join_all(
        rules
            .iter()
            .map(|rule| ctx.store.rule_counters(tenant, rule.id, since, until)),
    )
    .await;
    let rows = rules
        .iter()
        .zip(counters)
        .map(|(rule, counters)| row(rule, counters, &mutes))
        .collect();
    let template = RulesPage {
        csrf,
        rules: rows,
        presets: presets::view(&ctx.health.source_health(), &sources),
        notice,
        counter_days: COUNTER_DAYS,
    };
    Ok(page(StatusCode::OK, &template))
}

fn row(
    rule: &StoredRule,
    counters: Result<Vec<RuleCounters>, StoreError>,
    mutes: &[StoredMute],
) -> RuleRow {
    let counts = match counters {
        Ok(days) => Some(days.iter().fold(
            Counts {
                matches: 0,
                fires: 0,
                suppressions: 0,
            },
            |sum, day| Counts {
                matches: sum.matches.saturating_add(day.matches),
                fires: sum.fires.saturating_add(day.fires),
                suppressions: sum.suppressions.saturating_add(day.suppressions),
            },
        )),
        Err(error) => {
            tracing::warn!(%error, "rules page: counters could not be read");
            None
        }
    };
    // The latest end wins; a snooze with no end is forever.
    let snoozed = mutes
        .iter()
        .filter(|mute| is_snooze_of(mute, rule.id))
        .fold(Snoozed::No, |seen, mute| {
            match (seen, mute.body.expires_at) {
                (Snoozed::Forever, _) | (_, None) => Snoozed::Forever,
                (Snoozed::No, Some(at)) => Snoozed::Until(time_text(at)),
                (Snoozed::Until(earlier), Some(at)) => {
                    let later = time_text(at);
                    Snoozed::Until(if later > earlier { later } else { earlier })
                }
            }
        });
    RuleRow {
        id: rule.id.to_string(),
        name: rule.current.body.name.to_string(),
        summary: summary(&rule.current.body),
        status: rule.status.as_str(),
        reason: rule.status_reason.as_ref().map(ToString::to_string),
        built_in: rule.built_in,
        counts,
        snoozed,
    }
}
