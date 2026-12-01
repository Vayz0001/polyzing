//! `/v1/schedules`: quiet-hours schedules (A §7.7).
//!
//! A schedule is `{name, tz, days: [{day, ranges: [{start, end}]}], behaviour, bypass_at}`: an
//! IANA zone, the days of the week (`mon` to `sun`) with `HH:MM` ranges that belong to the day they
//! start on and may run past midnight, what quiet hours do below `bypass_at` (`skip`, `digest` or
//! `silent`) and `bypass_at` itself, critical when left out. Destinations name one as their
//! `quiet_schedule` and the tenant as its default (`/v1/tenant`); routes inherit it unless their
//! `quiet` says otherwise. Reading needs `rules:read` and changing `rules:write`. Every change
//! activates the tenant's config and answers how that went, as rule saves do. A schedule in use
//! by a destination or as the tenant default cannot be deleted.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use polyzing_core::ids::ScheduleId;
use polyzing_core::schedule::{QuietBehaviour, QuietDay, QuietSchedule, default_bypass};
use polyzing_core::severity::Severity;
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{NewSchedule, ScheduleName, StoredSchedule};
use serde::Deserialize;
use serde_json::{Value, json};

use super::rules::{
    ApiError, Reply, activation, allow, conflict, invalid, parse_body, parse_id, read_json,
    store_error, time, with,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;

/// This module's routes:
/// - `GET /v1/schedules`
/// - `POST /v1/schedules`
/// - `GET /v1/schedules/{id}`
/// - `PUT /v1/schedules/{id}`
/// - `DELETE /v1/schedules/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/schedules",
            get(list_schedules::<S>).post(create_schedule::<S>),
        )
        .route(
            "/v1/schedules/{id}",
            get(show_schedule::<S>)
                .put(replace_schedule::<S>)
                .delete(delete_schedule::<S>),
        )
}

/// A schedule as a request writes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleBody {
    name: ScheduleName,
    tz: String,
    days: Vec<QuietDay>,
    behaviour: QuietBehaviour,
    #[serde(default = "default_bypass")]
    bypass_at: Severity,
}

/// The request body as a schedule, with the pointer of its first problem.
fn parse_schedule(body: Result<Bytes, BytesRejection>) -> Result<NewSchedule, ApiError> {
    let body: ScheduleBody = parse_body(&read_json(body)?)?;
    let schedule = QuietSchedule::new(&body.tz, body.days, body.behaviour, body.bypass_at)
        .map_err(|error| invalid(&error.pointer(), &error.to_string()))?;
    Ok(NewSchedule {
        name: body.name,
        schedule,
    })
}

/// `GET /v1/schedules`: `{"schedules": [...]}`, oldest first.
async fn list_schedules<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let schedules = ctx
        .store
        .schedules(principal.tenant())
        .await
        .map_err(store_error)?;
    let schedules = schedules
        .iter()
        .map(schedule_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "schedules": schedules })).into_response())
}

/// `POST /v1/schedules`: 201 with the schedule.
async fn create_schedule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let new = parse_schedule(body)?;
    let now = ctx.clock.now();
    let (id, revision) = ctx
        .store
        .create_schedule(tenant, &new, now)
        .await
        .map_err(store_error)?;
    let fields = activation(&ctx, tenant, revision).await;
    let created = StoredSchedule {
        id,
        name: new.name,
        schedule: new.schedule,
        created_at: now,
    };
    Ok((
        StatusCode::CREATED,
        Json(with(schedule_json(&created)?, fields)),
    )
        .into_response())
}

/// `GET /v1/schedules/{id}`.
async fn show_schedule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let schedule = ctx
        .store
        .schedule(principal.tenant(), parse_id(&id)?)
        .await
        .map_err(store_error)?
        .ok_or_else(|| store_error(StoreError::NotFound))?;
    Ok(Json(schedule_json(&schedule)?).into_response())
}

/// `PUT /v1/schedules/{id}`: replaces the schedule; destinations that follow it follow the new
/// one from the activation on.
async fn replace_schedule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let id: ScheduleId = parse_id(&id)?;
    let new = parse_schedule(body)?;
    let revision = ctx
        .store
        .update_schedule(tenant, id, &new, ctx.clock.now())
        .await
        .map_err(store_error)?;
    let fields = activation(&ctx, tenant, revision).await;
    let stored = ctx
        .store
        .schedule(tenant, id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| store_error(StoreError::NotFound))?;
    Ok(Json(with(schedule_json(&stored)?, fields)).into_response())
}

/// `DELETE /v1/schedules/{id}`: 204; 409 while a destination or the tenant default uses it.
async fn delete_schedule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let id: ScheduleId = parse_id(&id)?;
    let revision = ctx
        .store
        .delete_schedule(tenant, id, ctx.clock.now())
        .await
        .map_err(|error| match error {
            StoreError::Conflict => conflict(
                "The schedule is in use by a destination or as the tenant default; \
                 point them elsewhere first.",
            ),
            error => store_error(error),
        })?;
    activation(&ctx, tenant, revision).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `schedule` as the API shows it: id, name, the schedule's members and creation time.
fn schedule_json(stored: &StoredSchedule) -> Result<Value, ApiError> {
    let mut body = serde_json::to_value(&stored.schedule).map_err(super::rules::internal)?;
    if let Some(fields) = body.as_object_mut() {
        fields.insert("id".to_owned(), json!(stored.id));
        fields.insert("name".to_owned(), json!(stored.name));
        fields.insert("created_at".to_owned(), time(stored.created_at)?);
    }
    Ok(body)
}
