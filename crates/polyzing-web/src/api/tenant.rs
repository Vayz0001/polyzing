//! `/v1/tenant`: the ops destination and the default quiet schedule (A §8.1; session Owner only).
//!
//! The ops destination is where system alerts go besides the inbox banner (A §7.3); it must be
//! one of the tenant's destinations, and `null` clears it. The default quiet schedule, which
//! destinations without their own follow (A §7.7), must be one of the tenant's schedules, and
//! `null` clears it. A change answers with the settings and how activation went.

use axum::extract::{Request, State};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use polyzing_core::ids::{DestinationId, ScheduleId};
use polyzing_store::error::StoreError;
use polyzing_store::rules::{TenantSettings, TenantSettingsPatch};
use serde_json::{Value, json};

use super::destinations::{check_schedule, members, refused, typed};
use super::rules::{ApiError, Reply, activation, invalid, store_error, with};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;

/// This module's routes:
/// - `GET /v1/tenant`
/// - `PATCH /v1/tenant`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/tenant", get(show::<S>).patch(update::<S>))
}

/// `GET /v1/tenant`.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    owner_only(&principal)?;
    let settings = ctx
        .store
        .tenant_settings(principal.tenant())
        .await
        .map_err(store_error)?;
    Ok(Json(settings_json(&settings)).into_response())
}

/// `PATCH /v1/tenant`: a member left out keeps its value, `null` clears it.
async fn update<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    request: Request,
) -> Reply {
    owner_only(&principal)?;
    let tenant = principal.tenant();
    let mut body = members(request).await?;
    let ops_destination = body.clearable("ops_destination", typed::<DestinationId>);
    let default_quiet_schedule = body.clearable("default_quiet_schedule", typed::<ScheduleId>);
    let patch = TenantSettingsPatch {
        ops_destination,
        default_quiet_schedule,
    };
    let patch = body.finish(Some(patch)).map_err(refused)?;
    if patch == TenantSettingsPatch::default() {
        return Err(invalid("", "nothing to change"));
    }
    if let Some(Some(schedule)) = patch.default_quiet_schedule {
        check_schedule(&ctx, tenant, schedule, "/default_quiet_schedule").await?;
    }
    let revision = ctx
        .store
        .update_tenant_settings(tenant, &patch, ctx.clock.now())
        .await
        .map_err(|error| match error {
            // The schedule was checked above, so a missing row is the destination.
            StoreError::NotFound => invalid("/ops_destination", "no such destination"),
            error => store_error(error),
        })?;
    let activation = activation(&ctx, tenant, revision).await;
    let settings = ctx
        .store
        .tenant_settings(tenant)
        .await
        .map_err(store_error)?;
    Ok(Json(with(settings_json(&settings), activation)).into_response())
}

/// Refuses every principal but the Owner's session: tenant settings are never changed with a
/// key (A §8.1).
fn owner_only(principal: &Principal) -> Result<(), ApiError> {
    principal.owner().map(drop).map_err(|problem| {
        problem
            .response(Some(
                "Tenant settings are managed from the Owner's session.",
            ))
            .into()
    })
}

/// The settings as the API shows them.
fn settings_json(settings: &TenantSettings) -> Value {
    json!({
        "ops_destination": settings.ops_destination,
        "default_quiet_schedule": settings.default_quiet_schedule,
    })
}
