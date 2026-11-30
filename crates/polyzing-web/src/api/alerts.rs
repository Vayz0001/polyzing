//! `/v1/alerts`: pull alerts, their transitions and delivery log, and acknowledge system alerts
//! and flood trips through `EngineControl::acknowledge_flood` (A §8.1, §6.5). Every endpoint needs
//! `alerts:read`.
//!
//! `GET /v1/alerts` pages alert transitions as AlertPayloads, the same rows the stream's alert
//! frames carry, in the body `{"alerts": [...], "next", "more", "gap"}` (see `events_out`). An
//! alert of another tenant, or an id that does not parse, is 404. Only the built-in system rule's
//! alerts and flood trips can be acknowledged; the others are 409.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::LimitKind;
use polyzing_core::event::json::{JsonError, alert_v1};
use polyzing_core::ids::{AlertId, RuleId, TenantId};
use polyzing_core::rules::policy::DigestCause;
use polyzing_core::time::format_rfc3339;
use polyzing_store::alerts::{AlertDetail, AlertOrigin, AlertState, AlertSummary};
use polyzing_store::auth::ApiScope;
use polyzing_store::events::EventFilter;
use polyzing_store::outbox::{DeliveryRecord, DeliveryStatus, ExternalId};
use serde_json::{Value, json};

use crate::api::reader::{ApiError, Params, StreamQuery, Topics, page_json, pull};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// This module's routes:
/// - `GET /v1/alerts`
/// - `GET /v1/alerts/{id}`
/// - `GET /v1/alerts/{id}/transitions`
/// - `GET /v1/alerts/{id}/deliveries`
/// - `POST /v1/alerts/{id}/ack`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/alerts", get(list::<S>))
        .route("/v1/alerts/{id}", get(one::<S>))
        .route("/v1/alerts/{id}/transitions", get(transitions::<S>))
        .route("/v1/alerts/{id}/deliveries", get(deliveries::<S>))
        .route("/v1/alerts/{id}/ack", post(acknowledge::<S>))
}

async fn list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    principal.require(ApiScope::AlertsRead)?;
    let params = Params::parse(query.as_deref(), &["after", "rule", "limit"])?;
    let query = StreamQuery {
        topics: Topics::Alerts,
        events: EventFilter::default(),
        rules: params.one::<RuleId>("rule")?.into_iter().collect(),
        min_severity: None,
    };
    let page = pull(
        ctx.committed.as_ref(),
        principal.tenant(),
        &query,
        params.after()?,
        params.limit()?,
    )
    .await?;
    Ok(Json(page_json("alerts", page)))
}

async fn one<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let detail = find(&ctx, &principal, &id, query.as_deref()).await?;
    Ok(Json(alert_json(&detail.summary)?))
}

async fn transitions<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let detail = find(&ctx, &principal, &id, query.as_deref()).await?;
    let transitions = detail
        .transitions
        .iter()
        .map(|row| alert_v1(&row.transition, None))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "transitions": transitions })))
}

async fn deliveries<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let detail = find(&ctx, &principal, &id, query.as_deref()).await?;
    let deliveries = detail
        .deliveries
        .iter()
        .map(delivery_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "deliveries": deliveries })))
}

/// Acknowledges a system alert or a flood trip; acknowledging twice keeps the first time. A
/// flood trip's acknowledgement then reaches the engine, which lifts the destination's hold; if
/// the engine does not take it, the answer is 503 and a retry signals it again.
async fn acknowledge<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<StatusCode, ApiError> {
    let tenant = principal.tenant();
    let alert = find(&ctx, &principal, &id, query.as_deref()).await?.summary;
    let flood = matches!(alert.origin, AlertOrigin::FloodTrip { .. });
    if !flood && !is_system_rule(&ctx, tenant, alert.rule).await? {
        return Err(ApiError::Explained(
            Problem::Conflict,
            "Only system alerts and flood trips are acknowledged.",
        ));
    }
    ctx.store
        .acknowledge(tenant, alert.id, ctx.clock.now())
        .await?;
    if flood {
        ctx.engine
            .acknowledge_flood(tenant, alert.id)
            .await
            .map_err(ApiError::Engine)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The tenant's alert `id` after the scope and query checks every alert endpoint shares.
async fn find<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    id: &str,
    query: Option<&str>,
) -> Result<AlertDetail, ApiError> {
    principal.require(ApiScope::AlertsRead)?;
    Params::parse(query, &[])?;
    let id: AlertId = id.parse().map_err(|_| ApiError::NotFound)?;
    ctx.store
        .alert(principal.tenant(), id)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn is_system_rule<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    rule: RuleId,
) -> Result<bool, ApiError> {
    Ok(ctx
        .store
        .rule(tenant, rule)
        .await?
        .is_some_and(|rule| rule.built_in))
}

fn time(at: UtcMillis) -> Result<Value, JsonError> {
    Ok(format_rfc3339(at)?.into())
}

fn optional_time(at: Option<UtcMillis>) -> Result<Value, JsonError> {
    at.map_or(Ok(Value::Null), time)
}

/// The `Alert` schema of `docs/openapi.yaml`.
fn alert_json(alert: &AlertSummary) -> Result<Value, JsonError> {
    let (origin, flood) = match alert.origin {
        AlertOrigin::Rule => ("rule", Value::Null),
        AlertOrigin::Test => ("test", Value::Null),
        AlertOrigin::FloodTrip {
            destination,
            until_acknowledged,
        } => (
            "flood_trip",
            json!({
                "destination_id": destination.to_string(),
                "until_acknowledged": until_acknowledged,
            }),
        ),
    };
    let state = match alert.state {
        AlertState::Open => "open",
        AlertState::Cleared => "cleared",
        AlertState::Retracted => "retracted",
    };
    Ok(json!({
        "id": alert.id.to_string(),
        "rule": {"id": alert.rule.to_string(), "version": alert.rule_version.get()},
        "fact_key": alert.fact_key.as_str(),
        "severity": alert.severity.as_str(),
        "state": state,
        "finality": alert.finality.as_str(),
        "origin": origin,
        "flood": flood,
        "created_at": time(alert.created_at)?,
        "acknowledged_at": optional_time(alert.acknowledged_at)?,
        "last_transition": {
            "n": alert.last_n.get(),
            "type": alert.last_kind.type_name(),
            "at": time(alert.last_at)?,
        },
    }))
}

/// One row of the `DeliveryList` schema.
fn delivery_json(row: &DeliveryRecord) -> Result<Value, JsonError> {
    let (status, reason) = status_name(row.status);
    let digest = match row.status {
        DeliveryStatus::Digested { digest, .. } => Value::from(digest.to_string()),
        _ => Value::Null,
    };
    Ok(json!({
        "id": row.id.to_string(),
        "transition_id": row.transition.to_string(),
        "destination_id": row.destination.to_string(),
        "status": status,
        "reason": reason,
        "digest_id": digest,
        "attempts": row.attempts,
        "external_id": row.external_id.as_ref().map(ExternalId::as_str),
        "created_at": time(row.created_at)?,
        "last_attempt_at": optional_time(row.last_attempt_at)?,
        "next_attempt_at": optional_time(row.next_attempt_at)?,
    }))
}

/// A delivery status's API name and its reason: why it was skipped, held, muted or digested,
/// or the last error of a retrying or failed row (A §7.1, §7.8).
fn status_name(status: DeliveryStatus) -> (&'static str, Option<String>) {
    match status {
        DeliveryStatus::Filtered => ("filtered", None),
        DeliveryStatus::Skipped(reason) => ("skipped", Some(reason.as_str().to_owned())),
        DeliveryStatus::Held(limit) => ("held", Some(limit_name(limit).to_owned())),
        DeliveryStatus::Muted(mute) => ("muted", Some(mute.to_string())),
        DeliveryStatus::QuietSkipped => ("quiet_skipped", None),
        DeliveryStatus::Digested { cause, .. } => ("digested", Some(cause_name(cause).to_owned())),
        DeliveryStatus::Pending => ("pending", None),
        DeliveryStatus::Leased => ("leased", None),
        DeliveryStatus::Retrying(error) => ("retrying", error.map(|error| error.to_string())),
        DeliveryStatus::Sent => ("sent", None),
        DeliveryStatus::Failed(error) => ("failed", Some(error.to_string())),
        DeliveryStatus::Expired => ("expired", None),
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

/// The limit that held a row, named as `/limit-exceeded` names its `kind` (A §8.4).
const fn limit_name(limit: LimitKind) -> &'static str {
    match limit {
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
