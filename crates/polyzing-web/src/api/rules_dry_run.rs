//! `POST /v1/rules/dry-run` over stored events with its coverage, and `GET /v1/events/{id}/explain`
//! (A §6.8, milestone 2).
//!
//! A dry run compiles the posted rule against the tenant's config as the engine compiles it,
//! auto-routed destinations included, reads the window's stored rows in the order the engine
//! committed them, and decides them with `polyzing_core::rules::trace::dry_run`, which is the
//! engine's own evaluator: trigger, `where`, gate and route policy, with frequency limits
//! simulated over the window. Connector and system rules read the tenant's own events. Every
//! other kind reads public rows only through [`PublicReplay`], which returns only the rows the
//! tenant's own alerts recorded, so a dry run never shows rows stored because of another tenant;
//! its coverage is then at most partial, and the answer says shadow is the way to test a new
//! public rule. Without public rows the coverage is `none` and the answer suggests a shadow
//! rule instead of reporting 0 matches. Reads run on the web's read connections, which stop a
//! read after 2 s (`StoreError::TimedOut`, answered 503).
//!
//! Every event is decided alone, at the time it was committed: the engine decides batches, and
//! stored rows do not keep them, so each answer says where the engine can differ.
//!
//! Explain answers the recorded decision of one rule on one event, the tenant's own or a public
//! row one of its alerts recorded: the alert or suppressions the engine committed on the event
//! (on a public row, the rule's transitions that name that very row; a suppression names only a
//! fact, so on a public fact it is reported as ambiguous), or else a simulation labelled as one,
//! with the rule version active when the event was committed (a version saved but never
//! activated by then is labelled as such) and the tenant's current lists and mutes. A public row
//! whose fact type does not replay is never simulated. Both need `rules:read`; delivery rows and predicted route outcomes also need
//! `alerts:read`. The tenant comes from the credentials only.
//!
//! [`shadow_matches`] is the rule editor's shadow panel: a shadow rule's matches in the last
//! hour, before frequency limits, with the first 20 rendered in the rule's first route's format,
//! looked up by their facts. A public match whose content cannot be established (no alert of the
//! tenant recorded it, or its fact has another stored content) is counted and said to be
//! unshowable, never left out silently or shown as another content.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::num::NonZeroU32;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::future::try_join_all;
use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationClass;
use polyzing_core::entitlements::{Cap, Limits};
use polyzing_core::event::alert::{AlertTransition, TransitionKind, alert_id, transition_id};
use polyzing_core::event::connector::ConnectorEventIn;
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::json::alert_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, MarketRef, Role, SystemEvent, TradeLeg};
use polyzing_core::ids::{
    BlockNumber, ConfigRevision, DestinationId, EventId, ListId, ProtocolVersion, RuleId,
    RuleVersion, SourceId, StateGeneration, TenantId, TransitionId,
};
use polyzing_core::money::{FixedPoint, Side, parse_strict};
use polyzing_core::render::format::{HumanAlert, RenderSpec};
use polyzing_core::render::text;
use polyzing_core::rules::ast::{ListKind, RuleBody, RuleStatus};
use polyzing_core::rules::catalog::{SYSTEM_KINDS, TriggerKind, facts};
use polyzing_core::rules::compile::{
    AnyRules, CompiledRule, DestinationRef, RefResolver, compile, parse_json,
};
use polyzing_core::rules::eval::Tri;
use polyzing_core::rules::firing::{Matched, Suppression};
use polyzing_core::rules::index::{CompiledSet, ListMembers, RuleMode, SetRule};
use polyzing_core::rules::policy::{DigestCause, Notify, RouteOutcome};
use polyzing_core::rules::trace::{Decision, Trace, coverage, dry_run, fires_per_day};
use polyzing_core::seams::{Coverage, PublicRecord, PublicReplayError};
use polyzing_core::severity::{Scope, Severity};
use polyzing_core::time::parse_rfc3339;
use polyzing_engine::activate::{SnapshotRefs, policy};
use polyzing_store::alerts::{AlertDetail, AlertState};
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::events::{StoredEvent, StoredPublicEvent};
use polyzing_store::outbox::{DeliveryRecord, DeliveryStatus};
use polyzing_store::rules::{ConfigSnapshot, StoredRule, StoredRuleVersion, SuppressionRow};
use polyzing_store::seen::SEEN_HORIZON;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::rules::{
    ApiError, Reply, allow, internal, invalid, not_found, parse_body, parse_id, read_json,
    store_error, time,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, Problem, limit_kind_name};

/// The most matches a dry run returns rendered, and the most a shadow panel renders.
pub(crate) const RENDERED_MAX: u32 = 20;

/// The most stored rows one dry run reads of each kind; past it the answer says `truncated`.
const SCAN_LIMIT: NonZeroU32 = NonZeroU32::MIN.saturating_add(9_999);

/// The window a shadow panel counts over.
const SHADOW_WINDOW: Duration = Duration::from_secs(3_600);

/// How many suppressions are kept per rule (A §7.8): a shadow count that reads them all is a
/// lower bound.
const SUPPRESSIONS_KEPT: NonZeroU32 = NonZeroU32::MIN.saturating_add(999);

/// How to make a shadow rule, the end of every hint that suggests one.
const SHADOW_HOW: &str = "A shadow rule counts its live matches without alerts; save the rule, \
                          then set its status to shadow (the shadow link), or use \"Save as \
                          shadow\" in the editor.";

/// What a dry run cannot tell from stored rows, in every answer.
pub(crate) const DECIDED_ALONE: &str = "Each event is decided on its own, at the time it was \
    committed. The engine decides events in batches: it measures a chain event's max_age against \
    the newest block of its whole batch and counts the daily delivery cap on the batch's clock. \
    Stored rows do not keep their batches, so near a burst of blocks or midnight the engine can \
    decide differently.";

/// The id a dry-run rule takes: it is not stored, so it has none of its own.
const DRY_RUN_RULE: RuleId = RuleId::from_uuid(uuid::Uuid::nil());

/// This module's routes:
/// - `POST /v1/rules/dry-run`
/// - `GET /v1/events/{id}/explain`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/rules/dry-run", post(dry_run_rule::<S>))
        .route("/v1/events/{id}/explain", get(explain::<S>))
}

// --- Dry run -----------------------------------------------------------------------------------

/// The body of `POST /v1/rules/dry-run`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DryRunIn {
    rule: Value,
    #[serde(default)]
    window: DryRunWindow,
    #[serde(default)]
    limit: Option<u32>,
}

/// How far back a dry run reads.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
enum DryRunWindow {
    /// The last 24 hours.
    #[default]
    #[serde(rename = "24h")]
    Day,
    /// The last 7 days.
    #[serde(rename = "7d")]
    Week,
}

impl DryRunWindow {
    const fn duration(self) -> Duration {
        match self {
            Self::Day => Duration::from_secs(86_400),
            Self::Week => Duration::from_secs(7 * 86_400),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "24h",
            Self::Week => "7d",
        }
    }
}

/// The rows a dry run decides, and how completely they cover the window.
struct Rows {
    events: Vec<Envelope>,
    coverage: Coverage,
    truncated: bool,
    /// Stored rows that could not be read back as events: a storage bug, counted, not hidden.
    unreadable: usize,
}

async fn dry_run_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    let answer = dry_run_answer(&ctx, &principal, &read_json(body)?).await?;
    Ok(Json(answer).into_response())
}

/// The answer of `POST /v1/rules/dry-run` to `principal` for the request body `body`; the rule
/// editor's "Test against last 24 h" calls it in process.
pub(crate) async fn dry_run_answer<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    body: &Value,
) -> Result<Value, ApiError> {
    allow(principal, ApiScope::RulesRead)?;
    let tenant = principal.tenant();
    let input: DryRunIn = parse_body(body)?;
    let limit = match input.limit {
        None => RENDERED_MAX,
        Some(limit @ 1..=RENDERED_MAX) => limit,
        Some(_) => {
            return Err(invalid("/limit", &format!("must be 1 to {RENDERED_MAX}")));
        }
    };
    let body: RuleBody = parse_json(&input.rule).map_err(|error| {
        Problem::Validation(vec![FieldError {
            pointer: format!("/rule{}", error.pointer),
            detail: error.problem.to_string(),
        }])
    })?;
    let config = TenantConfig::load(ctx, tenant).await?;
    let limits = ctx.entitlements.limits(tenant);
    let rule = config.compile(&body, &limits).map_err(|errors| {
        Problem::Validation(
            errors
                .into_iter()
                .map(|error| FieldError {
                    pointer: format!("/rule{}", error.pointer),
                    detail: error.problem.to_string(),
                })
                .collect(),
        )
    })?;
    let kind = body.trigger.kind;
    let to = ctx.clock.now();
    let window = input.window.duration();
    let from = to.saturating_sub(window);
    let rows = rows(ctx, tenant, kind, from, to).await?;
    let set_rule = SetRule {
        id: DRY_RUN_RULE,
        version: RuleVersion::FIRST,
        generation: StateGeneration::FIRST,
        mode: RuleMode::Active,
        rule,
    };
    let set = config.set(set_rule)?;
    let traces = dry_run(&set, &rows.events, &limits, SEEN_HORIZON);
    let mut matches = 0_u64;
    let mut fires = 0_u64;
    let mut results = Vec::new();
    let named = Named {
        tenant,
        rule: DRY_RUN_RULE,
        version: RuleVersion::FIRST,
        name: body.name.as_str(),
        kind,
    };
    for trace in &traces {
        if trace.decision.matched().is_none() {
            continue;
        }
        matches += 1;
        if matches!(trace.decision, Decision::Fires { .. }) {
            fires += 1;
        }
        if results.len() < usize::try_from(limit).unwrap_or(usize::MAX) {
            let Some(event) = rows.events.get(trace.event) else {
                continue;
            };
            let rendered = rendered(&named, &set, &config, event, &trace.decision, to);
            results.push(match_json(event, trace, rendered.as_deref(), true)?);
        }
    }
    let suggest_shadow = rows.coverage != Coverage::Full;
    let hint = match rows.coverage {
        Coverage::None => Some(format!(
            "No stored {} data covers this window: no stored data, try shadow. {SHADOW_HOW}",
            kind.as_str()
        )),
        Coverage::Partial => Some(format!(
            "This dry run only sees the public {} events your rules already recorded, so it can \
             miss matches: shadow is the way to test a new public rule. {SHADOW_HOW}",
            kind.as_str()
        )),
        Coverage::Full => None,
    };
    Ok(json!({
        "trigger": kind.as_str(),
        "window": input.window.as_str(),
        "from": time(from)?,
        "to": time(to)?,
        "coverage": rows.coverage.as_str(),
        "scanned": rows.events.len(),
        "truncated": rows.truncated,
        "unreadable": rows.unreadable,
        "matches": matches,
        "fires": fires,
        "suppressed": matches - fires,
        "estimated_fires_per_day": fires_per_day(fires, window),
        "suggest_shadow": suggest_shadow,
        "hint": hint,
        "note": DECIDED_ALONE,
        "shadow": suggest_shadow.then(|| json!({
            "href": "/v1/rules/{id}/status",
            "method": "POST",
            "body": {"status": "shadow"},
        })),
        "results": results,
    }))
}

/// The window's stored rows a `kind` rule can match: the tenant's own events for connector and
/// system rules, else the public rows the tenant's own alerts recorded.
async fn rows<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    kind: TriggerKind,
    from: UtcMillis,
    to: UtcMillis,
) -> Result<Rows, ApiError> {
    match kind {
        TriggerKind::Connector | TriggerKind::System => {
            // In commit order, so a full window keeps the first events the engine took; one row
            // past the limit tells a full window from a truncated one.
            let mut stored = ctx
                .store
                .events_between(tenant, from, to, SCAN_LIMIT.saturating_add(1))
                .await
                .map_err(store_error)?;
            let cap = usize::try_from(SCAN_LIMIT.get()).unwrap_or(usize::MAX);
            let truncated = stored.len() > cap;
            stored.truncate(cap);
            let (events, unreadable) = envelopes(&stored);
            Ok(Rows {
                events,
                coverage: coverage(kind, None),
                truncated,
                unreadable,
            })
        }
        _ => match ctx
            .public_replay
            .public_between(tenant, from, to, SCAN_LIMIT)
            .await
        {
            Ok(mut page) => {
                // Stable: rows observed at the same time keep the replay's order, the order they
                // were committed in; their ids are random within a millisecond.
                page.events.sort_by_key(|event| event.observed_at);
                Ok(Rows {
                    coverage: coverage(kind, Some(&page.coverage)),
                    events: page.events,
                    truncated: page.truncated,
                    unreadable: 0,
                })
            }
            Err(PublicReplayError::NotConfigured) => Ok(Rows {
                events: Vec::new(),
                coverage: coverage(kind, None),
                truncated: false,
                unreadable: 0,
            }),
            Err(PublicReplayError::Unavailable) => {
                Err(Problem::Unavailable { retry_after: None }.into())
            }
        },
    }
}

/// The events of `stored` in order, and how many could not be read back.
fn envelopes(stored: &[StoredEvent]) -> (Vec<Envelope>, usize) {
    let mut events = Vec::with_capacity(stored.len());
    let mut unreadable = 0;
    for row in stored {
        match envelope_of(row) {
            Ok(event) => events.push(event),
            Err(Unreadable(why)) => {
                tracing::warn!(event = %row.id, why, "dry run: a stored event could not be read back");
                unreadable += 1;
            }
        }
    }
    (events, unreadable)
}

// --- Explain -----------------------------------------------------------------------------------

/// The query of `GET /v1/events/{id}/explain`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainQuery {
    rule: String,
}

async fn explain<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    query: Result<Query<ExplainQuery>, QueryRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let detail = principal.require(ApiScope::AlertsRead).is_ok();
    let tenant = principal.tenant();
    let Query(query) = query.map_err(|_| invalid("/rule", "give the rule to explain as ?rule="))?;
    let id: EventId = parse_id(&id)?;
    let rule_id: RuleId = parse_id(&query.rule)?;
    let (subject, rule) = tokio::try_join!(explained(&ctx, tenant, rule_id, id), async {
        ctx.store.rule(tenant, rule_id).await.map_err(store_error)
    })?;
    let (Some(subject), Some(rule)) = (subject, rule) else {
        return Err(not_found());
    };
    let fact_key = subject.fact_key();
    let (alert, suppressions) = tokio::try_join!(
        ctx.store.alert_for_fact(tenant, rule.id, fact_key),
        ctx.store.suppressions_for_fact(tenant, rule.id, fact_key)
    )
    .map_err(store_error)?;
    let mut body = json!({
        "event_id": id.to_string(),
        "fact_key": fact_key.as_str(),
        "rule_id": rule.id.to_string(),
        "deliveries_shown": detail,
    });
    // A suppression names only its fact: on a public fact, which may have several contents, it
    // cannot be tied to this row.
    let (alert, suppressions, ambiguous) = match &subject {
        Explained::Own(_) => (alert, suppressions, Vec::new()),
        Explained::Public { record, .. } => (
            alert.and_then(|alert| named_part(alert, &record.transitions)),
            Vec::new(),
            suppressions,
        ),
    };
    if alert.is_some() || !suppressions.is_empty() {
        body["decision"] = "recorded".into();
        body["label"] = "The decision the engine recorded when it took the event.".into();
        body["recorded"] = recorded_json(alert.as_ref(), &suppressions, detail)?;
        body["simulation"] = Value::Null;
        return Ok(Json(body).into_response());
    }
    let simulation = match subject.event() {
        Some(event) => Some(simulate(&ctx, tenant, &rule, event, detail).await?),
        None => None,
    };
    let (decision, label) = match (&simulation, ambiguous.is_empty()) {
        (Some(simulated), true) => ("simulated", simulated.label()),
        (Some(simulated), false) => ("ambiguous", format!("{AMBIGUOUS} {}", simulated.with())),
        (None, true) => ("not_recorded", NOT_SIMULATED.to_owned()),
        (None, false) => ("ambiguous", format!("{AMBIGUOUS} {NOT_REPLAYED}")),
    };
    body["decision"] = decision.into();
    body["label"] = label.into();
    body["recorded"] = if ambiguous.is_empty() {
        Value::Null
    } else {
        recorded_json(None, &ambiguous, detail)?
    };
    body["simulation"] = simulation.map_or(Value::Null, |simulated| simulated.json);
    Ok(Json(body).into_response())
}

/// The start of the label of a public event whose fact has suppressions of the rule but no
/// alert transition naming the event.
const AMBIGUOUS: &str = "Ambiguous: the rule recorded suppressions on this event's fact, but a \
                         suppression names only the fact, not which of its stored contents it \
                         stopped, so they may be about another content.";

/// Why an event of a fact type that does not replay is not simulated.
const NOT_REPLAYED: &str = "This event's stored row does not carry every field a rule reads, so \
                            it is not simulated.";

/// The label of a public event with nothing recorded that is not simulated.
const NOT_SIMULATED: &str = "Not recorded: no alert of this rule names this event. This event's \
                             stored row does not carry every field a rule reads, so it is not \
                             simulated.";

/// The event explain answers for.
enum Explained {
    /// One of the tenant's own events. Its fact, `evt:<id>`, names this event alone, so the
    /// rule's alert and suppressions on the fact are exactly its recorded decision.
    Own(Envelope),
    /// A public row one of the tenant's own alerts names: the rule's recorded decision on it is
    /// the transitions that name the row, and `event` is the row as the engine evaluated it,
    /// when its fact type replays.
    Public {
        record: PublicRecord,
        event: Option<Envelope>,
    },
}

impl Explained {
    fn fact_key(&self) -> &FactKey {
        match self {
            Self::Own(event) => &event.fact_key,
            Self::Public { record, .. } => &record.fact_key,
        }
    }

    const fn event(&self) -> Option<&Envelope> {
        match self {
            Self::Own(event) => Some(event),
            Self::Public { event, .. } => event.as_ref(),
        }
    }
}

/// The event `id` for explaining `rule`: one of the tenant's own events, or a public row one of
/// the tenant's own alerts names, read through [`PublicReplay`]; `None` for any other tenant's
/// event or public row.
async fn explained<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rule: RuleId,
    id: EventId,
) -> Result<Option<Explained>, ApiError> {
    if let Some(stored) = ctx.store.event(tenant, id).await.map_err(store_error)? {
        return envelope_of(&stored)
            .map(|event| Some(Explained::Own(event)))
            .map_err(|Unreadable(why)| internal(why));
    }
    let replay = &ctx.public_replay;
    let (record, event) = tokio::join!(
        replay.public_record(tenant, rule, id),
        replay.public_event(tenant, id)
    );
    let unavailable = || ApiError::from(Problem::Unavailable { retry_after: None });
    let record = match record {
        Ok(Some(record)) => record,
        Ok(None) | Err(PublicReplayError::NotConfigured) => return Ok(None),
        Err(PublicReplayError::Unavailable) => return Err(unavailable()),
    };
    let event = match event {
        Ok(event) => event,
        Err(PublicReplayError::NotConfigured) => None,
        Err(PublicReplayError::Unavailable) => return Err(unavailable()),
    };
    Ok(Some(Explained::Public { record, event }))
}

/// The part of `alert` that the `named` transitions make: those transitions and their delivery
/// rows; `None` when none of its transitions is named.
fn named_part(mut alert: AlertDetail, named: &[TransitionId]) -> Option<AlertDetail> {
    alert
        .transitions
        .retain(|row| named.contains(&row.transition.id));
    if alert.transitions.is_empty() {
        return None;
    }
    alert
        .deliveries
        .retain(|row| named.contains(&row.transition));
    Some(alert)
}

/// A simulation of one rule on one event, with the version it used.
struct Simulated {
    json: Value,
    then: VersionThen,
    version: u32,
}

impl Simulated {
    /// What was simulated with.
    fn with(&self) -> String {
        let number = self.version;
        match self.then {
            VersionThen::Active => format!(
                "Simulated with version {number}, the version active when the event was \
                 committed, and the current lists and mutes."
            ),
            VersionThen::NotActive => format!(
                "Simulated with version {number}, the newest saved by then, and the current \
                 lists and mutes."
            ),
            VersionThen::NotSaved => format!(
                "Simulated with its first version, {number}, and the current lists and mutes."
            ),
        }
    }

    /// The label of a simulation of an event nothing was recorded on.
    fn label(&self) -> String {
        let why = match self.then {
            VersionThen::Active => "no alert or suppression of this rule on this event is stored.",
            VersionThen::NotActive => {
                "no version of the rule was active when the event was committed."
            }
            VersionThen::NotSaved => "the rule did not exist when the event was committed.",
        };
        format!("Not recorded: {why} {}", self.with())
    }
}

/// `rule` on `event` alone, with the version it had when the event was committed and the
/// tenant's current lists and mutes.
async fn simulate<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rule: &StoredRule,
    event: &Envelope,
    detail: bool,
) -> Result<Simulated, ApiError> {
    let versions = ctx
        .store
        .rule_versions(tenant, rule.id)
        .await
        .map_err(store_error)?;
    let (version, then) = version_at(&versions, event.observed_at).ok_or_else(not_found)?;
    let config = TenantConfig::load(ctx, tenant).await?;
    let limits = ctx.entitlements.limits(tenant);
    let compiled = config.compile(&version.body, &limits).map_err(|errors| {
        internal(format!(
            "a stored rule version no longer compiles: {} problems",
            errors.len()
        ))
    })?;
    let mode = if rule.status == RuleStatus::Shadow {
        RuleMode::Shadow
    } else {
        RuleMode::Active
    };
    let set = config.set(SetRule {
        id: rule.id,
        version: version.version,
        generation: version.generation,
        mode,
        rule: compiled,
    })?;
    let traces = dry_run(&set, std::slice::from_ref(event), &limits, SEEN_HORIZON);
    let trace = traces
        .first()
        .ok_or_else(|| internal("a dry run of one rule on one event gave no trace"))?;
    let number = version.version.get();
    Ok(Simulated {
        json: json!({
            "version": number,
            "trace": trace_json(trace, detail),
        }),
        then,
        version: number,
    })
}

/// How the version explain simulates with stood when the event was committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VersionThen {
    /// It was the active version.
    Active,
    /// It was the newest saved, and no version had been activated yet.
    NotActive,
    /// No version was saved yet: it is the first.
    NotSaved,
}

/// The version of `versions` (oldest first) to explain an event committed at `at` with: the
/// newest one activated by then; else the newest saved by then, which was never active then;
/// else the first.
fn version_at(
    versions: &[StoredRuleVersion],
    at: UtcMillis,
) -> Option<(&StoredRuleVersion, VersionThen)> {
    let newest = |then: fn(&StoredRuleVersion) -> Option<UtcMillis>| {
        versions
            .iter()
            .rev()
            .find(|version| then(version).is_some_and(|since| since <= at))
    };
    newest(|version| version.activated_at)
        .map(|version| (version, VersionThen::Active))
        .or_else(|| {
            newest(|version| Some(version.saved_at))
                .map(|version| (version, VersionThen::NotActive))
        })
        .or_else(|| {
            versions
                .first()
                .map(|version| (version, VersionThen::NotSaved))
        })
}

/// The recorded alert, its delivery rows when `detail` allows, and the suppressions.
fn recorded_json(
    alert: Option<&AlertDetail>,
    suppressions: &[SuppressionRow],
    detail: bool,
) -> Result<Value, ApiError> {
    let alert_json = match alert {
        None => Value::Null,
        Some(alert) => {
            let summary = &alert.summary;
            let transitions = alert
                .transitions
                .iter()
                .map(|row| {
                    let transition = &row.transition;
                    Ok(json!({
                        "n": transition.n.get(),
                        "type": transition.kind.type_name(),
                        "at": time(transition.at)?,
                        "rule_version": transition.rule_version.get(),
                        "severity": transition.severity.as_str(),
                    }))
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
            let state = match summary.state {
                AlertState::Open => "open",
                AlertState::Cleared => "cleared",
                AlertState::Retracted => "retracted",
            };
            json!({
                "id": summary.id.to_string(),
                "rule_version": summary.rule_version.get(),
                "severity": summary.severity.as_str(),
                "state": state,
                "created_at": time(summary.created_at)?,
                "transitions": transitions,
            })
        }
    };
    let deliveries = match alert {
        Some(alert) if detail => Value::Array(
            alert
                .deliveries
                .iter()
                .map(delivery_json)
                .collect::<Result<_, _>>()?,
        ),
        _ => Value::Null,
    };
    let suppressions = suppressions
        .iter()
        .map(|row| {
            Ok(json!({
                "version": row.version.get(),
                "reason": row.reason.as_str(),
                "at": time(row.at)?,
            }))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(json!({
        "alert": alert_json,
        "deliveries": deliveries,
        "suppressions": suppressions,
    }))
}

/// One recorded delivery row: destination, status and its reason, attempts.
fn delivery_json(row: &DeliveryRecord) -> Result<Value, ApiError> {
    let (status, reason) = match row.status {
        DeliveryStatus::Filtered => ("filtered", None),
        DeliveryStatus::Skipped(reason) => ("skipped", Some(reason.as_str().to_owned())),
        DeliveryStatus::Held(limit) => ("held", Some(limit_kind_name(limit).to_owned())),
        DeliveryStatus::Muted(mute) => ("muted", Some(mute.to_string())),
        DeliveryStatus::QuietSkipped => ("quiet_skipped", None),
        DeliveryStatus::Digested { cause, .. } => ("digested", Some(cause_name(cause).to_owned())),
        DeliveryStatus::Pending => ("pending", None),
        DeliveryStatus::Leased => ("leased", None),
        DeliveryStatus::Retrying(error) => ("retrying", error.map(|error| error.to_string())),
        DeliveryStatus::Sent => ("sent", None),
        DeliveryStatus::Failed(error) => ("failed", Some(error.to_string())),
        DeliveryStatus::Expired => ("expired", None),
    };
    Ok(json!({
        "destination_id": row.destination.to_string(),
        "status": status,
        "reason": reason,
        "attempts": row.attempts,
        "created_at": time(row.created_at)?,
    }))
}

// --- Traces as JSON ----------------------------------------------------------------------------

/// A matched event of a dry run: the event, its trace and how it would read.
fn match_json(
    event: &Envelope,
    trace: &Trace,
    rendered: Option<&str>,
    routes: bool,
) -> Result<Value, ApiError> {
    Ok(json!({
        "event_id": event.id.to_string(),
        "fact_key": event.fact_key.as_str(),
        "occurred_at": time(event.occurred_at)?,
        "trace": trace_json(trace, routes),
        "rendered": rendered,
    }))
}

/// A trace: what the rule did, each leaf's result and, when `routes` allows, each route's
/// predicted outcome.
fn trace_json(trace: &Trace, routes: bool) -> Value {
    let leaves: Vec<Value> = trace
        .leaves
        .iter()
        .map(|leaf| {
            json!({
                "pointer": leaf.pointer,
                "field": leaf.field.to_string(),
                "result": tri_name(leaf.result),
            })
        })
        .collect();
    let matched = trace.decision.matched().map(|matched| match matched {
        Matched::True => "true",
        Matched::Unknown => "unknown",
    });
    let (decision, reason, severity, outcomes) = match &trace.decision {
        Decision::NotTriggered => ("not_triggered", None, None, Vec::new()),
        Decision::NotMatched => ("not_matched", None, None, Vec::new()),
        Decision::Suppressed { reason, .. } => {
            ("suppressed", Some(reason.as_str()), None, Vec::new())
        }
        Decision::Fires {
            severity, routes, ..
        } => ("fires", None, Some(severity.as_str()), routes.clone()),
    };
    let routes = routes.then(|| {
        outcomes
            .iter()
            .map(|route| {
                let (outcome, why) = outcome_name(&route.outcome);
                json!({
                    "destination_id": route.destination.to_string(),
                    "outcome": outcome,
                    "reason": why,
                })
            })
            .collect::<Vec<_>>()
    });
    json!({
        "decision": decision,
        "matched": matched,
        "reason": reason,
        "severity": severity,
        "leaves": leaves,
        "routes": routes,
    })
}

const fn tri_name(tri: Tri) -> &'static str {
    match tri {
        Tri::True => "true",
        Tri::Unknown => "unknown",
        Tri::False => "false",
    }
}

/// A route outcome's name and its reason, as delivery rows name them.
fn outcome_name(outcome: &RouteOutcome) -> (&'static str, Option<String>) {
    match outcome {
        RouteOutcome::Filtered => ("filtered", None),
        RouteOutcome::Skipped => ("skipped", None),
        RouteOutcome::Held(limit) => ("held", Some(limit_kind_name(*limit).to_owned())),
        RouteOutcome::Muted(mute) => ("muted", Some(mute.to_string())),
        RouteOutcome::QuietSkipped => ("quiet_skipped", None),
        RouteOutcome::Digested { cause, .. } => ("digested", Some(cause_name(*cause).to_owned())),
        RouteOutcome::Pending(Notify::Push) => ("pending", None),
        RouteOutcome::Pending(Notify::Silent) => ("pending", Some("silent".to_owned())),
    }
}

const fn cause_name(cause: DigestCause) -> &'static str {
    match cause {
        DigestCause::Route => "route",
        DigestCause::Quiet => "quiet",
        DigestCause::Flood => "flood",
        DigestCause::Correction => "correction",
    }
}

// --- Rendering ---------------------------------------------------------------------------------

/// The rule a match is rendered for.
struct Named<'a> {
    tenant: TenantId,
    rule: RuleId,
    version: RuleVersion,
    name: &'a str,
    kind: TriggerKind,
}

/// A matched event as its alert would read, in the format of the rule's first route (the inbox's
/// compact text without routes), or `None` when it cannot be rendered, which is logged.
fn rendered(
    named: &Named<'_>,
    set: &CompiledSet,
    config: &TenantConfig,
    event: &Envelope,
    decision: &Decision,
    at: UtcMillis,
) -> Option<String> {
    let rule = set.rules().first()?;
    let level = match decision {
        Decision::Fires { severity, .. } => *severity,
        _ => polyzing_core::rules::eval::severity(&rule.rule.severity, event),
    };
    match render(named, &rule.rule, config, event, level, at) {
        Ok(text) => Some(text),
        Err(why) => {
            tracing::warn!(event = %event.id, why, "dry run: a match could not be rendered");
            None
        }
    }
}

fn render(
    named: &Named<'_>,
    rule: &CompiledRule,
    config: &TenantConfig,
    event: &Envelope,
    level: Severity,
    at: UtcMillis,
) -> Result<String, String> {
    let facts = facts(event).map_err(|error| error.to_string())?;
    let alert = alert_id(named.tenant, named.rule, &event.fact_key);
    let transition = AlertTransition {
        alert_id: alert,
        id: transition_id(alert, NonZeroU32::MIN),
        n: NonZeroU32::MIN,
        kind: TransitionKind::Fired,
        at,
        rule_id: named.rule,
        rule_version: named.version,
        severity: level,
        facts,
        corrects: None,
    };
    let spec = match rule.routes.first() {
        Some(route) => RenderSpec::resolve(
            named.kind,
            route.class,
            route.format.as_ref(),
            config.default_format(route.destination),
        ),
        None => RenderSpec::resolve(named.kind, DestinationClass::Human, None, None),
    };
    match spec {
        RenderSpec::Human(format) => {
            let alert = HumanAlert {
                transition: &transition,
                trigger: named.kind,
                rule_name: named.name,
            };
            text::alert(&alert, &format, None).map_err(|error| error.to_string())
        }
        RenderSpec::Machine(format) => {
            let event = format.include_event.then_some(event);
            alert_v1(&transition, event)
                .map(|payload| payload.to_string())
                .map_err(|error| error.to_string())
        }
    }
}

// --- Shadow rules ------------------------------------------------------------------------------

/// A shadow rule's matches in the last hour, before frequency limits (A §6.8).
pub(crate) struct ShadowMatches {
    /// Shadow suppressions in the last hour.
    pub(crate) count: usize,
    /// Every kept suppression is a shadow match of the hour, so there may be more.
    pub(crate) at_least: bool,
    /// The first of them, oldest first, as their alerts would read; at most [`RENDERED_MAX`].
    pub(crate) rendered: Vec<String>,
    /// How many of the first ones could not be shown because their event is no longer stored or
    /// does not render.
    pub(crate) unshown: usize,
    /// How many of the first ones are public facts whose matched content cannot be shown:
    /// counted, but a public match is shown only when one of the tenant's own alerts recorded
    /// it and it is the only content of its fact stored, observed by the time of the match.
    pub(crate) public_unshown: usize,
}

/// Why a shadow panel could not be read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ShadowError {
    /// A store read failed or timed out.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The public rows could not be read just now.
    #[error(transparent)]
    Public(#[from] PublicReplayError),
}

/// The shadow panel of `rule` at `now`: its recorded shadow suppressions of the last hour, the
/// first [`RENDERED_MAX`] rendered with the rule's current version.
pub(crate) async fn shadow_matches<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rule: &StoredRule,
) -> Result<ShadowMatches, ShadowError> {
    let now = ctx.clock.now();
    let from = now.saturating_sub(SHADOW_WINDOW);
    let kept = ctx
        .store
        .suppressions(tenant, rule.id, SUPPRESSIONS_KEPT)
        .await?;
    let at_least = kept.len() >= usize::try_from(SUPPRESSIONS_KEPT.get()).unwrap_or(usize::MAX)
        && kept.last().is_some_and(|oldest| oldest.at >= from);
    // Newest first, as stored; the panel shows the first ones of the hour.
    let mut hour: Vec<&SuppressionRow> = kept
        .iter()
        .filter(|row| row.reason == Suppression::Shadow && row.at >= from)
        .collect();
    let count = hour.len();
    hour.reverse();
    hour.truncate(usize::try_from(RENDERED_MAX).unwrap_or(usize::MAX));
    let (events, public_unshown) = shadow_events(ctx, tenant, &hour).await?;
    let mut rendered = Vec::new();
    let mut unshown = hour.len() - events.len() - public_unshown;
    if !events.is_empty() {
        let config = TenantConfig::load_store(ctx, tenant).await?;
        let limits = Limits {
            any_rules: Cap::Unlimited,
            ..ctx.entitlements.limits(tenant)
        };
        let body = &rule.current.body;
        let named = Named {
            tenant,
            rule: rule.id,
            version: rule.current.version,
            name: body.name.as_str(),
            kind: body.trigger.kind,
        };
        match config.compile(body, &limits) {
            Ok(compiled) => {
                for event in &events {
                    let level = polyzing_core::rules::eval::severity(&compiled.severity, event);
                    match render(&named, &compiled, &config, event, level, event.observed_at) {
                        Ok(text) => rendered.push(text),
                        Err(why) => {
                            tracing::warn!(event = %event.id, why, "shadow: a match could not be rendered");
                            unshown += 1;
                        }
                    }
                }
            }
            Err(errors) => {
                tracing::warn!(rule = %rule.id, problems = errors.len(), "shadow: the rule no longer compiles");
                unshown += events.len();
            }
        }
    }
    Ok(ShadowMatches {
        count,
        at_least,
        rendered,
        unshown,
        public_unshown,
    })
}

/// The events of `rows` that can still be read, in their order, and how many public facts
/// among them have no content the panel can show as the one matched. The tenant's own events are read by id, at most
/// [`RENDERED_MAX`] point reads run together; public facts are looked up by key, in one read
/// through [`PublicReplay`] that returns only rows the tenant's own alerts recorded.
async fn shadow_events<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rows: &[&SuppressionRow],
) -> Result<(Vec<Envelope>, usize), ShadowError> {
    let own: Vec<EventId> = rows.iter().filter_map(|row| own_event(row)).collect();
    let mut keys: Vec<FactKey> = rows
        .iter()
        .filter(|row| own_event(row).is_none())
        .map(|row| row.fact.clone())
        .collect();
    keys.sort_unstable();
    keys.dedup();
    let (stored, public) = tokio::try_join!(
        async {
            try_join_all(own.iter().map(|id| ctx.store.event(tenant, *id)))
                .await
                .map_err(ShadowError::from)
        },
        async {
            if keys.is_empty() {
                return Ok(Vec::new());
            }
            match ctx.public_replay.public_facts(tenant, &keys).await {
                Ok(found) => Ok(found),
                Err(PublicReplayError::NotConfigured) => Ok(Vec::new()),
                Err(error) => Err(ShadowError::from(error)),
            }
        }
    )?;
    let own: Vec<Envelope> = stored
        .iter()
        .flatten()
        .filter_map(|row| envelope_of(row).ok())
        .collect();
    let mut events = Vec::with_capacity(rows.len());
    let mut public_unshown = 0;
    for row in rows {
        if let Some(id) = own_event(row) {
            events.extend(own.iter().find(|event| event.id == id).cloned());
            continue;
        }
        // A suppression names only its fact. The content it matched is known only when the fact
        // has a single content, observed by the time of the match; a later content, or one of
        // several, could be another event than the one matched.
        let mut contents = public.iter().filter(|event| event.fact_key == row.fact);
        match (contents.next(), contents.next()) {
            (Some(only), None) if only.observed_at <= row.at => events.push(only.clone()),
            _ => public_unshown += 1,
        }
    }
    Ok((events, public_unshown))
}

/// The tenant's own event a suppression names: connector and system facts are `evt:<id>`.
fn own_event(row: &SuppressionRow) -> Option<EventId> {
    row.fact.as_str().strip_prefix("evt:")?.parse().ok()
}

// --- The tenant's config -----------------------------------------------------------------------

/// The tenant's config a dry run compiles against and decides with, read in one snapshot: lists,
/// destinations with their quiet schedules, mutes, and the connector sources the API checks.
struct TenantConfig {
    snapshot: ConfigSnapshot,
    sources: Vec<SourceId>,
}

impl TenantConfig {
    async fn load<S: WebStore>(ctx: &AppCtx<S>, tenant: TenantId) -> Result<Self, ApiError> {
        Self::load_store(ctx, tenant).await.map_err(store_error)
    }

    async fn load_store<S: WebStore>(
        ctx: &AppCtx<S>,
        tenant: TenantId,
    ) -> Result<Self, StoreError> {
        let (snapshot, sources) =
            tokio::try_join!(ctx.store.snapshot(tenant), ctx.store.sources(tenant))?;
        Ok(Self {
            snapshot,
            sources: sources.into_iter().map(|source| source.id).collect(),
        })
    }

    /// `body` compiled against this config under `limits` as the engine compiles it, with the
    /// connector sources checked as a save checks them and without counting `any` rules: a dry
    /// run stores nothing.
    fn compile(
        &self,
        body: &RuleBody,
        limits: &Limits,
    ) -> Result<CompiledRule, Vec<polyzing_core::rules::compile::RuleError>> {
        let refs = Refs {
            engine: SnapshotRefs::new(&self.snapshot),
            sources: &self.sources,
        };
        compile(body, &refs, limits)
    }

    /// A set of `rule` alone with the tenant's lists and the engine's route policy.
    fn set(&self, rule: SetRule) -> Result<CompiledSet, ApiError> {
        let lists = self
            .snapshot
            .lists
            .iter()
            .map(|list| ListMembers {
                id: list.id,
                items: list
                    .members
                    .iter()
                    .map(|member| member.item.clone())
                    .collect(),
            })
            .collect();
        CompiledSet::build(
            ConfigRevision::new(0),
            vec![rule],
            lists,
            policy(&self.snapshot),
        )
        .map_err(internal)
    }

    fn default_format(&self, id: DestinationId) -> Option<&polyzing_core::rules::ast::RouteFormat> {
        self.snapshot
            .destinations
            .iter()
            .find(|destination| destination.id == id)
            .and_then(|destination| destination.default_format.as_ref())
    }
}

/// What a dry run compiles against: the engine's view of the snapshot, auto-routed destinations
/// included, with the tenant's connector sources checked, which the engine leaves to the save.
struct Refs<'a> {
    engine: SnapshotRefs<'a>,
    sources: &'a [SourceId],
}

impl RefResolver for Refs<'_> {
    fn destination(&self, id: DestinationId) -> Option<DestinationRef<'_>> {
        self.engine.destination(id)
    }

    fn list(&self, id: ListId) -> Option<ListKind> {
        self.engine.list(id)
    }

    fn has_source(&self, id: SourceId) -> bool {
        self.sources.contains(&id)
    }

    fn auto_route(&self) -> &[DestinationId] {
        self.engine.auto_route()
    }

    fn any_rules(&self) -> AnyRules {
        self.engine.any_rules()
    }
}

// --- Stored events back to envelopes -----------------------------------------------------------

/// Why a stored event could not be read back: its payload does not have the shape
/// `event_v1` writes, or its fact type is not replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Unreadable(pub &'static str);

/// The envelope the engine evaluated for a stored public row: a trade leg or a listed market,
/// read back from its `polyzing.event/v1` payload. The store-backed `PublicReplay` reads rows
/// with it. Other fact types are refused: their stored payload leaves out fields the evaluator
/// reads (a position change's fill and costs, a lifecycle stage's tags).
///
/// # Errors
///
/// [`Unreadable`] for a payload `event_v1` did not write, or another fact type.
pub fn public_envelope(row: &StoredPublicEvent) -> Result<Envelope, Unreadable> {
    let top = row
        .payload
        .as_object()
        .ok_or(Unreadable("the payload is not an object"))?;
    let payload = top
        .get("payload")
        .and_then(Value::as_object)
        .ok_or(Unreadable("no payload object"))?;
    let kind = match row.kind.as_str() {
        "trade_leg" => EventKind::TradeLeg(trade_leg(payload)?),
        "market_listed" => EventKind::MarketListed(market_ref(payload)?),
        _ => return Err(Unreadable("a public fact type that is not replayed")),
    };
    let finality = match top.get("finality").and_then(Value::as_str) {
        Some("pending") => Finality::Pending,
        Some("provisional") => Finality::Provisional,
        Some("final") => Finality::Final,
        Some("not_applicable") => Finality::NotApplicable,
        _ => return Err(Unreadable("an unknown finality")),
    };
    Ok(Envelope {
        schema: SchemaVersion::V1,
        id: row.id,
        fact_key: row.fact_key.clone(),
        revision: row.revision,
        scope: Scope::Public,
        source: public_source(top.get("source"))?,
        occurred_at: row.occurred_at,
        observed_at: row.observed_at,
        finality,
        delayed: top
            .get("delayed")
            .and_then(Value::as_bool)
            .ok_or(Unreadable("no delayed flag"))?,
        kind,
    })
}

/// A public row's source: a chain provider, the Data API, Gamma or the CLOB.
fn public_source(source: Option<&Value>) -> Result<SourceRef, Unreadable> {
    let source = source
        .and_then(Value::as_object)
        .ok_or(Unreadable("no source"))?;
    match source.get("kind").and_then(Value::as_str) {
        Some("chain") => Ok(SourceRef::Chain {
            provider: source
                .get("provider")
                .and_then(Value::as_str)
                .ok_or(Unreadable("a chain source without its provider"))?
                .to_owned(),
        }),
        Some("data_api") => Ok(SourceRef::DataApi),
        Some("gamma") => Ok(SourceRef::Gamma),
        Some("clob") => Ok(SourceRef::Clob),
        _ => Err(Unreadable("not a public source")),
    }
}

/// A trade leg's payload, every member as `event_v1` writes it.
fn trade_leg(leg: &Map<String, Value>) -> Result<TradeLeg, Unreadable> {
    fn parsed<T: std::str::FromStr>(
        leg: &Map<String, Value>,
        key: &str,
        why: &'static str,
    ) -> Result<T, Unreadable> {
        leg.get(key)
            .and_then(Value::as_str)
            .and_then(|text| text.parse().ok())
            .ok_or(Unreadable(why))
    }
    fn amount<T: FixedPoint>(
        leg: &Map<String, Value>,
        key: &str,
        why: &'static str,
    ) -> Result<T, Unreadable> {
        leg.get(key)
            .and_then(Value::as_str)
            .and_then(|text| parse_strict(text).ok())
            .ok_or(Unreadable(why))
    }
    let text = |key| leg.get(key).and_then(Value::as_str);
    let block_hash = match leg.get("block_hash") {
        None | Some(Value::Null) => None,
        Some(_) => Some(parsed(leg, "block_hash", "a bad block hash")?),
    };
    Ok(TradeLeg {
        protocol: protocol(text("protocol"))?,
        exchange: parsed(leg, "exchange", "a bad exchange")?,
        tx: parsed(leg, "tx", "a bad transaction")?,
        block: BlockNumber::new(
            leg.get("block")
                .and_then(Value::as_u64)
                .ok_or(Unreadable("a bad block"))?,
        ),
        block_hash,
        wallet: parsed(leg, "wallet", "a bad wallet")?,
        role: match text("role") {
            Some("taker") => Role::Taker,
            Some("maker") => Role::Maker,
            _ => return Err(Unreadable("an unknown role")),
        },
        side: match text("side") {
            Some("buy") => Side::Buy,
            Some("sell") => Side::Sell,
            _ => return Err(Unreadable("an unknown side")),
        },
        token: parsed(leg, "token", "a bad token")?,
        shares: amount(leg, "shares", "bad shares")?,
        notional: amount(leg, "notional", "a bad notional")?,
        price: amount(leg, "price", "a bad price")?,
        fills: leg
            .get("fills")
            .and_then(Value::as_u64)
            .and_then(|fills| u16::try_from(fills).ok())
            .ok_or(Unreadable("a bad fill count"))?,
        market: market_link(leg.get("market"))?,
    })
}

fn protocol(name: Option<&str>) -> Result<ProtocolVersion, Unreadable> {
    match name {
        Some("ctf_v1") => Ok(ProtocolVersion::CtfV1),
        Some("pm_v2") => Ok(ProtocolVersion::PmV2),
        _ => Err(Unreadable("an unknown protocol")),
    }
}

/// The envelope the engine evaluated for a stored connector or system event, read back from its
/// `polyzing.event/v1` payload with its market enrichment.
fn envelope_of(stored: &StoredEvent) -> Result<Envelope, Unreadable> {
    let payload = stored
        .payload
        .get("payload")
        .and_then(Value::as_object)
        .ok_or(Unreadable("no payload object"))?;
    match stored.source {
        Some(source) => connector_envelope(stored, source, payload),
        None => system_envelope(stored, payload),
    }
}

fn connector_envelope(
    stored: &StoredEvent,
    source: SourceId,
    payload: &Map<String, Value>,
) -> Result<Envelope, Unreadable> {
    let present = |object: &Map<String, Value>, keys: &[&str]| -> Map<String, Value> {
        keys.iter()
            .filter_map(|key| {
                object
                    .get(*key)
                    .filter(|value| !value.is_null())
                    .map(|value| ((*key).to_owned(), value.clone()))
            })
            .collect()
    };
    let mut body = present(
        payload,
        &[
            "kind",
            "title",
            "dedup_key",
            "severity",
            "occurred_at",
            "body",
            "tags",
            "amounts",
            "data",
        ],
    );
    if let Some(subject) = payload.get("subject").and_then(Value::as_object) {
        let mut fields = present(subject, &["wallet", "url"]);
        if let Some(market) = subject.get("market").and_then(Value::as_object) {
            fields.insert(
                "market".to_owned(),
                Value::Object(present(market, &["condition_id", "token_id"])),
            );
        }
        if !fields.is_empty() {
            body.insert("subject".to_owned(), Value::Object(fields));
        }
    }
    let event: ConnectorEventIn =
        serde_json::from_value(Value::Object(body)).map_err(|_| Unreadable("not an event body"))?;
    let mut event = event
        .parse(stored.id, stored.observed_at)
        .map_err(|_| Unreadable("the event body does not parse"))?;
    event.set_market(market_link(payload.get("market"))?);
    let mut envelope =
        Envelope::connector(stored.id, stored.tenant, source, stored.observed_at, event);
    envelope.fact_key = stored.fact_key.clone();
    Ok(envelope)
}

fn system_envelope(
    stored: &StoredEvent,
    payload: &Map<String, Value>,
) -> Result<Envelope, Unreadable> {
    let text = |key| payload.get(key).and_then(Value::as_str);
    let kind = SYSTEM_KINDS
        .iter()
        .copied()
        .find(|kind| Some(kind.as_str()) == text("kind"))
        .ok_or(Unreadable("not a system kind"))?;
    let severity = text("severity")
        .and_then(|level| level.parse::<Severity>().ok())
        .ok_or(Unreadable("no severity"))?;
    let title = text("title").ok_or(Unreadable("no title"))?.to_owned();
    let details = payload
        .get("details")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    Ok(Envelope {
        schema: SchemaVersion::V1,
        id: stored.id,
        fact_key: stored.fact_key.clone(),
        revision: 0,
        scope: Scope::Tenant(stored.tenant),
        source: SourceRef::System,
        occurred_at: stored.occurred_at,
        observed_at: stored.observed_at,
        finality: Finality::NotApplicable,
        delayed: false,
        kind: EventKind::System(SystemEvent {
            kind,
            severity,
            title,
            details,
        }),
    })
}

/// A payload's market link: `null` is unknown, else a `known` market or a `combo` condition.
fn market_link(link: Option<&Value>) -> Result<MarketLink, Unreadable> {
    let Some(link) = link.and_then(Value::as_object) else {
        return Ok(MarketLink::Unknown);
    };
    let text = |key| link.get(key).and_then(Value::as_str);
    let condition_id = text("condition_id")
        .and_then(|id| id.parse().ok())
        .ok_or(Unreadable("a market link without a condition"))?;
    match text("link") {
        Some("combo") => Ok(MarketLink::Combo { condition_id }),
        Some("known") => market_ref(link).map(MarketLink::Known),
        _ => Err(Unreadable("an unknown market link")),
    }
}

/// A market as `event_v1` writes it: a known market link's members, or a listed market.
fn market_ref(market: &Map<String, Value>) -> Result<MarketRef, Unreadable> {
    let text = |key| market.get(key).and_then(Value::as_str);
    let condition_id = text("condition_id")
        .and_then(|id| id.parse().ok())
        .ok_or(Unreadable("a market without a condition"))?;
    let tags = market
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|tag| tag.as_str().and_then(|tag| tag.parse().ok()))
        .collect::<Option<Vec<_>>>()
        .ok_or(Unreadable("a market tag does not parse"))?;
    let end_date = match text("end_date") {
        None => None,
        Some(at) => Some(parse_rfc3339(at).map_err(|_| Unreadable("a bad end date"))?),
    };
    Ok(MarketRef {
        condition_id,
        question: text("question").unwrap_or_default().to_owned(),
        outcome: text("outcome").map(str::to_owned),
        tags,
        end_date,
        protocol: protocol(text("protocol"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_is_24_hours_or_7_days() {
        assert_eq!(DryRunWindow::default(), DryRunWindow::Day);
        assert_eq!(DryRunWindow::Day.duration(), Duration::from_secs(86_400));
        assert_eq!(DryRunWindow::Week.duration(), Duration::from_secs(604_800));
        let parsed: DryRunWindow = serde_json::from_value(json!("7d")).unwrap();
        assert_eq!(parsed, DryRunWindow::Week);
        assert!(serde_json::from_value::<DryRunWindow>(json!("30d")).is_err());
    }

    #[test]
    fn explain_simulates_with_the_version_active_then_never_one_only_saved() {
        let body: RuleBody = parse_json(&json!({
            "schema": "polyzing.rule/v1",
            "name": "Whales",
            "trigger": {"kind": "trade", "markets": "any"},
            "routes": [],
        }))
        .unwrap();
        let version = |saved: i64, activated: Option<i64>| StoredRuleVersion {
            version: RuleVersion::FIRST,
            generation: StateGeneration::FIRST,
            body: body.clone(),
            saved_at: UtcMillis::from_millis(saved),
            activated_at: activated.map(UtcMillis::from_millis),
        };
        let at = |versions: &[StoredRuleVersion], at: i64| {
            version_at(versions, UtcMillis::from_millis(at))
                .map(|(version, then)| (version.saved_at.as_millis(), then))
        };
        // Version 2 was saved but never activated: version 1 stays the one active.
        let saved_only = [version(100, Some(110)), version(200, None)];
        assert_eq!(at(&saved_only, 300), Some((100, VersionThen::Active)));
        assert_eq!(at(&saved_only, 110), Some((100, VersionThen::Active)));
        assert_eq!(at(&saved_only, 105), Some((100, VersionThen::NotActive)));
        assert_eq!(at(&saved_only, 50), Some((100, VersionThen::NotSaved)));
        // Once version 2 is activated, it is the one active from then on.
        let activated = [version(100, Some(110)), version(200, Some(250))];
        assert_eq!(at(&activated, 220), Some((100, VersionThen::Active)));
        assert_eq!(at(&activated, 250), Some((200, VersionThen::Active)));
        let never = [version(100, None)];
        assert_eq!(at(&never, 300), Some((100, VersionThen::NotActive)));
        assert_eq!(at(&[], 300), None);
    }

    #[test]
    fn unknown_or_partial_market_links_do_not_read() {
        assert!(matches!(market_link(None), Ok(MarketLink::Unknown)));
        assert!(matches!(
            market_link(Some(&Value::Null)),
            Ok(MarketLink::Unknown)
        ));
        assert!(market_link(Some(&json!({"link": "known"}))).is_err());
        assert!(market_link(Some(&json!({"link": "other", "condition_id": "x"}))).is_err());
    }
}
