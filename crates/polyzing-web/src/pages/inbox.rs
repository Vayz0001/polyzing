//! The inbox: every alert with badges and filters, the sticky system-alert banner and the
//! first-run checklist (A §9).
//!
//! The list pages backwards by the latest transition's `seq`, 50 alerts at a time; filters (minimum
//! severity, rule, test alerts) are a GET form, so a filtered view is a link. The first page also
//! opens the live tail (`inbox_stream`) from where the list ends: the writer's high-water mark
//! read before the list, or the newest listed transition when that is later, so no row is missed
//! or listed twice.
//!
//! System alerts are the built-in system rule's alerts; each unacknowledged one is a banner entry
//! whose button posts to `/v1/alerts/{id}/ack` with the session's CSRF token, and the entry then
//! reloads the page. The checklist shows until every step is done.
//!
//! Badges read each listed alert's detail (its latest transition's facts and delivery rows), one
//! read per alert, run concurrently.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use askama::Template;
use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use futures_util::future::try_join_all;
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::alert::{TransitionKind, transition_id};
use polyzing_core::event::envelope::Finality;
use polyzing_core::ids::{AlertId, RuleId, Seq, TenantId};
use polyzing_core::severity::Severity;
use polyzing_core::time::format_rfc3339;
use polyzing_store::alerts::{AlertDetail, AlertFilter, AlertOrigin, AlertSummary};
use polyzing_store::error::StoreResult;
use polyzing_store::outbox::DeliveryStatus;
use polyzing_store::rules::StoredRule;
use serde_json::{Map, Value};

use super::login::page;
use super::rules::{PageReply, Stop, page_csrf, store_failure};
use crate::api::reader::{Params, StreamCursor};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// Alerts on one page of the inbox.
pub(super) const PAGE_SIZE: NonZeroU32 = match NonZeroU32::new(50) {
    Some(size) => size,
    None => NonZeroU32::MIN,
};

/// The most system alerts the banner lists.
const BANNER_SIZE: NonZeroU32 = match NonZeroU32::new(20) {
    Some(size) => size,
    None => NonZeroU32::MIN,
};

/// This module's route: `GET /`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/", get(show::<S>))
}

/// Which test alerts a view shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum TestFilter {
    /// Test and real alerts.
    #[default]
    All,
    /// Only test alerts.
    Only,
    /// Only real alerts.
    Hide,
}

impl TestFilter {
    const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Only => "only",
            Self::Hide => "hide",
        }
    }

    const fn selects(self) -> Option<bool> {
        match self {
            Self::All => None,
            Self::Only => Some(true),
            Self::Hide => Some(false),
        }
    }
}

impl FromStr for TestFilter {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "all" => Ok(Self::All),
            "only" => Ok(Self::Only),
            "hide" => Ok(Self::Hide),
            _ => Err("expected all, only or hide"),
        }
    }
}

/// What a view of the inbox selects: the query parameters `min_severity`, `rule` and `test`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Filters {
    pub(super) min_severity: Option<Severity>,
    pub(super) rule: Option<RuleId>,
    pub(super) test: TestFilter,
}

impl Filters {
    /// The names the filters read; a view's other parameters are added to them.
    pub(super) const NAMES: [&'static str; 3] = ["min_severity", "rule", "test"];

    /// The filters in `params`.
    pub(super) fn parse(params: &Params) -> Result<Self, Problem> {
        Ok(Self {
            min_severity: params.one("min_severity")?,
            rule: params.one("rule")?,
            test: params.one("test")?.unwrap_or_default(),
        })
    }

    /// The store's filter for the list.
    pub(super) fn alert_filter(&self) -> AlertFilter {
        AlertFilter {
            rules: self.rule.into_iter().collect(),
            min_severity: self.min_severity,
            acknowledged: None,
            test: self.test.selects(),
        }
    }

    /// Whether the alert passes, for rows the live tail reads.
    pub(super) fn admits(&self, alert: &AlertSummary) -> bool {
        self.min_severity
            .is_none_or(|lowest| alert.severity >= lowest)
            && self.rule.is_none_or(|rule| alert.rule == rule)
            && self
                .test
                .selects()
                .is_none_or(|test| matches!(alert.origin, AlertOrigin::Test) == test)
    }

    /// The filters as query parameters, followed by `extra`, for links that keep them.
    pub(super) fn query(&self, extra: &[(&str, String)]) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        if let Some(severity) = self.min_severity {
            query.append_pair("min_severity", severity.as_str());
        }
        if let Some(rule) = self.rule {
            query.append_pair("rule", &rule.to_string());
        }
        if self.test != TestFilter::All {
            query.append_pair("test", self.test.as_str());
        }
        for (name, value) in extra {
            query.append_pair(name, value);
        }
        query.finish()
    }
}

/// A badge on an alert (A §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Badge {
    /// Every route of its latest transition was muted or skipped: nobody was notified.
    MutedOrSkipped,
    /// Its fact is not final yet.
    PendingFinality,
    /// Its facts say it was seen late.
    Delayed,
    /// It was updated or retracted after it fired.
    Corrected,
    /// A rule test made it.
    Test,
}

impl Badge {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::MutedOrSkipped => "all routes muted or skipped",
            Self::PendingFinality => "pending finality",
            Self::Delayed => "delayed",
            Self::Corrected => "corrected",
            Self::Test => "test",
        }
    }
}

impl fmt::Display for Badge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// The badges of an alert, from its summary, latest facts and delivery rows.
pub(super) fn badges(detail: &AlertDetail) -> Vec<Badge> {
    let alert = &detail.summary;
    let latest = transition_id(alert.id, alert.last_n);
    let routed: Vec<DeliveryStatus> = detail
        .deliveries
        .iter()
        .filter(|row| row.transition == latest && row.status != DeliveryStatus::Filtered)
        .map(|row| row.status)
        .collect();
    let not_sent = |status: &DeliveryStatus| {
        matches!(
            status,
            DeliveryStatus::Muted(_) | DeliveryStatus::Skipped(_) | DeliveryStatus::QuietSkipped
        )
    };
    let delayed = fact(detail, "delayed") == Some(&Value::Bool(true));
    [
        (!routed.is_empty() && routed.iter().all(not_sent)).then_some(Badge::MutedOrSkipped),
        matches!(alert.finality, Finality::Pending | Finality::Provisional)
            .then_some(Badge::PendingFinality),
        delayed.then_some(Badge::Delayed),
        (alert.last_n.get() > 1
            && matches!(
                alert.last_kind,
                TransitionKind::Updated | TransitionKind::Retracted
            ))
        .then_some(Badge::Corrected),
        matches!(alert.origin, AlertOrigin::Test).then_some(Badge::Test),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The facts of the alert's latest transition, when it has one.
pub(super) fn latest_facts(detail: &AlertDetail) -> Option<&Map<String, Value>> {
    detail.transitions.last().map(|row| &row.transition.facts)
}

/// The fact `key` of the alert's latest transition.
pub(super) fn fact<'a>(detail: &'a AlertDetail, key: &str) -> Option<&'a Value> {
    latest_facts(detail)?.get(key)
}

/// A line that names the alert: its title, else its kind or market question, else its fact.
pub(super) fn headline(detail: &AlertDetail) -> String {
    ["title", "kind", "market_question"]
        .into_iter()
        .find_map(|key| fact(detail, key).and_then(Value::as_str))
        .map_or_else(
            || detail.summary.fact_key.as_str().to_owned(),
            ToOwned::to_owned,
        )
}

/// A time as the pages show it.
pub(super) fn time_text(at: UtcMillis) -> String {
    format_rfc3339(at).unwrap_or_else(|_| at.as_millis().to_string())
}

/// The rule's name, or its id when it is gone.
pub(super) fn rule_name(names: &HashMap<RuleId, String>, rule: RuleId) -> String {
    names
        .get(&rule)
        .cloned()
        .unwrap_or_else(|| rule.to_string())
}

/// One alert as a row of the list.
pub(super) struct AlertRow {
    pub(super) id: String,
    pub(super) severity: &'static str,
    pub(super) headline: String,
    pub(super) rule: String,
    pub(super) transition: &'static str,
    pub(super) at: String,
    pub(super) badges: Vec<Badge>,
}

impl AlertRow {
    pub(super) fn new(detail: &AlertDetail, names: &HashMap<RuleId, String>) -> Self {
        let alert = &detail.summary;
        Self {
            id: alert.id.to_string(),
            severity: alert.severity.as_str(),
            headline: headline(detail),
            rule: rule_name(names, alert.rule),
            transition: alert.last_kind.type_name(),
            at: time_text(alert.last_at),
            badges: badges(detail),
        }
    }
}

/// One row as the live tail sends it: the row, after markup that removes an earlier row of the
/// same alert and the empty-inbox note.
#[derive(Template)]
#[template(path = "_alert_row.html")]
pub(super) struct LiveRow<'a> {
    pub(super) row: &'a AlertRow,
    pub(super) live: bool,
}

/// The names of the tenant's rules by id.
pub(super) fn rule_names(rules: &[StoredRule]) -> HashMap<RuleId, String> {
    rules
        .iter()
        .map(|rule| (rule.id, rule.current.body.name.to_string()))
        .collect()
}

/// The details of `alerts`, read concurrently; an alert gone since it was listed is left out.
pub(super) async fn details<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    alerts: &[AlertSummary],
) -> StoreResult<Vec<AlertDetail>> {
    let found = try_join_all(alerts.iter().map(|alert| ctx.store.alert(tenant, alert.id))).await?;
    Ok(found.into_iter().flatten().collect())
}

/// One step of the first-run checklist.
struct Step {
    title: &'static str,
    detail: &'static str,
    href: &'static str,
    done: bool,
}

/// A system alert in the banner.
struct SystemAlert {
    id: String,
    severity: &'static str,
    headline: String,
    at: String,
}

/// A rule in the filter's list.
struct RuleChoice {
    id: String,
    name: String,
    selected: bool,
}

#[derive(Template)]
#[template(path = "inbox.html")]
struct InboxPage {
    csrf: String,
    banner: Vec<SystemAlert>,
    /// `None` once every step is done.
    checklist: Option<Vec<Step>>,
    rules: Vec<RuleChoice>,
    severities: Vec<(&'static str, bool)>,
    test: &'static str,
    rows: Vec<AlertRow>,
    /// The live tail's URL, on the first page only.
    stream: Option<String>,
    /// The next page's URL.
    older: Option<String>,
    /// Whether this is a later page.
    paged: bool,
    filtered: bool,
    live: bool,
}

/// A query that does not read: its `/validation` problem.
fn bad_query(problem: Problem) -> Stop {
    Stop::from(problem.into_response())
}

/// `GET /`.
async fn show<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    RawQuery(query): RawQuery,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let names: Vec<&str> = Filters::NAMES.into_iter().chain(["before"]).collect();
    let params = Params::parse(query.as_deref(), &names).map_err(bad_query)?;
    let filters = Filters::parse(&params).map_err(bad_query)?;
    let before = params
        .one::<i64>("before")
        .map_err(bad_query)?
        .map(|seq| {
            Seq::new(seq).ok_or_else(|| {
                bad_query(crate::api::reader::invalid(
                    "before",
                    "must not be negative",
                ))
            })
        })
        .transpose()?;
    // Read before the list: every row at or below it is in the list or on an older page.
    let high = *ctx.committed.commits().borrow();
    // One more alert than a page, to know whether an older page exists.
    let alert_filter = filters.alert_filter();
    let (rules, mut alerts) = tokio::try_join!(
        ctx.store.rules(tenant),
        ctx.store
            .recent_alerts(tenant, before, &alert_filter, PAGE_SIZE.saturating_add(1),),
    )
    .map_err(store_failure)?;
    let names = rule_names(&rules);
    let page_size = usize::try_from(PAGE_SIZE.get()).unwrap_or(usize::MAX);
    let more = alerts.len() > page_size;
    alerts.truncate(page_size);
    let (listed, banner, checklist) = tokio::try_join!(
        details(&ctx, tenant, &alerts),
        system_alerts(&ctx, tenant, &rules),
        checklist(&ctx, tenant, &rules),
    )
    .map_err(store_failure)?;
    let rows = listed
        .iter()
        .map(|detail| AlertRow::new(detail, &names))
        .collect();
    let older = alerts.last().filter(|_| more).map(|last| {
        format!(
            "/?{}",
            filters.query(&[("before", last.last_seq.get().to_string())])
        )
    });
    let stream = before.is_none().then(|| {
        let newest = alerts
            .first()
            .map_or(high, |alert| alert.last_seq.max(high));
        format!(
            "/inbox/stream?{}",
            filters.query(&[("after", StreamCursor::after(newest).to_string())])
        )
    });
    let template = InboxPage {
        csrf,
        banner,
        checklist,
        rules: rules
            .iter()
            .filter(|rule| !rule.built_in)
            .map(|rule| RuleChoice {
                id: rule.id.to_string(),
                name: rule.current.body.name.to_string(),
                selected: filters.rule == Some(rule.id),
            })
            .collect(),
        severities: Severity::ALL
            .into_iter()
            .map(|severity| (severity.as_str(), filters.min_severity == Some(severity)))
            .collect(),
        test: filters.test.as_str(),
        rows,
        stream,
        older,
        paged: before.is_some(),
        filtered: filters != Filters::default(),
        live: false,
    };
    Ok(page(StatusCode::OK, &template))
}

/// The unacknowledged alerts of the built-in system rule, newest first (A §7.3).
async fn system_alerts<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rules: &[StoredRule],
) -> StoreResult<Vec<SystemAlert>> {
    let system: Vec<RuleId> = rules
        .iter()
        .filter(|rule| rule.built_in)
        .map(|rule| rule.id)
        .collect();
    if system.is_empty() {
        return Ok(Vec::new());
    }
    let filter = AlertFilter {
        rules: system,
        acknowledged: Some(false),
        ..AlertFilter::default()
    };
    let alerts = ctx
        .store
        .recent_alerts(tenant, None, &filter, BANNER_SIZE)
        .await?;
    Ok(details(ctx, tenant, &alerts)
        .await?
        .iter()
        .map(|detail| SystemAlert {
            id: detail.summary.id.to_string(),
            severity: detail.summary.severity.as_str(),
            headline: headline(detail),
            at: time_text(detail.summary.last_at),
        })
        .collect())
}

/// The first-run checklist in the order of A §9, or `None` once every step is done.
async fn checklist<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rules: &[StoredRule],
) -> StoreResult<Option<Vec<Step>>> {
    let own_rules: Vec<RuleId> = rules
        .iter()
        .filter(|rule| !rule.built_in)
        .map(|rule| rule.id)
        .collect();
    let (sources, destinations, settings) = tokio::try_join!(
        ctx.store.sources(tenant),
        ctx.store.destinations(tenant),
        ctx.store.tenant_settings(tenant),
    )?;
    let alerted = if own_rules.is_empty() {
        false
    } else {
        let filter = AlertFilter {
            rules: own_rules.clone(),
            ..AlertFilter::default()
        };
        !ctx.store
            .recent_alerts(tenant, None, &filter, NonZeroU32::MIN)
            .await?
            .is_empty()
    };
    let steps = vec![
        Step {
            title: "Add a source with its default rule",
            detail: "A connector source gets the rule \"every event from this source\".",
            href: "/connector",
            done: !sources.is_empty() && !own_rules.is_empty(),
        },
        Step {
            title: "Add a Discord webhook or a webhook",
            detail: "Where alerts are sent besides this inbox.",
            href: "/destinations/new",
            done: !destinations.is_empty(),
        },
        Step {
            title: "Choose an ops destination",
            detail: "System alerts go there as well as to the banner here.",
            href: "/destinations",
            done: settings.ops_destination.is_some(),
        },
        Step {
            title: "Send a test event",
            detail: "Its alert shows up here and at your destinations.",
            href: "/connector",
            done: alerted,
        },
    ];
    Ok(steps.iter().any(|step| !step.done).then_some(steps))
}

/// The alert's id in a path, or 404: an id that does not parse names nothing.
pub(super) fn alert_id(text: &str) -> Result<AlertId, Stop> {
    text.parse()
        .map_err(|_| Stop::from(crate::problem::about_blank(StatusCode::NOT_FOUND, None)))
}
