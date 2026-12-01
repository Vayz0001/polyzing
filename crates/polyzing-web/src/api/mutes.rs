//! `/v1/mutes`: mutes with subject, target, `spare_at` and expiry; rule snooze is a rule mute on
//! `human` (A §6.1).
//!
//! A mute targets every Human route (`"human"`) or one destination (`{"destination": ...}`);
//! there is no "everywhere", because stopping a rule everywhere is pausing it. A mute never stops
//! a fire: covered routes below `spare_at` are `muted` (A §7.1), and a mute that leaves it out
//! spares what quiet hours spare: the `bypass_at` of the tenant's default schedule, critical
//! without one (A §6.1, [`default_spare_at`]). The rule, source and destination
//! a mute names must be the tenant's, and an expiry must be in the future. Every change activates
//! the tenant's config and answers how that went, as rule saves do.

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get};
use axum::{Json, Router};
use polyzing_core::ids::{MuteId, TenantId};
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::schedule::default_bypass;
use polyzing_core::severity::Severity;
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{StoredMute, StoredSchedule, TenantSettings};
use serde_json::Value;

use super::rules::{
    ApiError, Reply, activation, allow, internal, invalid, parse_body, parse_id, read_json,
    store_error, time, with,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;

/// This module's routes:
/// - `GET /v1/mutes`
/// - `POST /v1/mutes`
/// - `DELETE /v1/mutes/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/mutes", get(list_mutes::<S>).post(create_mute::<S>))
        .route("/v1/mutes/{id}", delete(delete_mute::<S>))
}

async fn list_mutes<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let mutes = ctx
        .store
        .mutes(principal.tenant(), ctx.clock.now())
        .await
        .map_err(store_error)?;
    let mutes = mutes.iter().map(mute_json).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(serde_json::json!({ "mutes": mutes })).into_response())
}

async fn create_mute<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let mut json = read_json(body)?;
    if let Some(fields) = json.as_object_mut()
        && !fields.contains_key("spare_at")
    {
        let spare_at = default_spare_at(&ctx, tenant).await.map_err(store_error)?;
        fields.insert("spare_at".to_owned(), Value::from(spare_at.as_str()));
    }
    let mute: MuteBody = parse_body(&json)?;
    let now = ctx.clock.now();
    if mute.expires_at.is_some_and(|expires_at| expires_at <= now) {
        return Err(invalid("/expires_at", "must be in the future"));
    }
    check_references(&ctx, tenant, &mute).await?;
    let (id, revision) = ctx
        .store
        .create_mute(tenant, &mute, now)
        .await
        .map_err(store_error)?;
    let fields = activation(&ctx, tenant, revision).await;
    let created = StoredMute {
        id,
        body: mute,
        created_at: now,
    };
    Ok((
        StatusCode::CREATED,
        Json(with(mute_json(&created)?, fields)),
    )
        .into_response())
}

async fn delete_mute<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let id = parse_id::<MuteId>(&id)?;
    let revision = ctx
        .store
        .delete_mute(tenant, id, ctx.clock.now())
        .await
        .map_err(store_error)?;
    activation(&ctx, tenant, revision).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `spare_at` when a mute does not say (A §6.1), read from the store: see [`spare_at_of`].
///
/// # Errors
///
/// The store's error.
pub(crate) async fn default_spare_at<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
) -> Result<Severity, StoreError> {
    let settings = ctx.store.tenant_settings(tenant).await?;
    let Some(id) = settings.default_quiet_schedule else {
        return Ok(spare_at_of(&settings, &[]));
    };
    let schedule = ctx.store.schedule(tenant, id).await?;
    Ok(spare_at_of(&settings, schedule.as_slice()))
}

/// `spare_at` when a mute does not say (A §6.1), from a tenant's `settings` and its `schedules`
/// (all of them, or just the default one): the `bypass_at` of the default quiet schedule, or
/// [`default_bypass`] (critical) when the tenant has none. A default naming a schedule that is
/// not among `schedules`, because it is gone, counts as none, as route policy reads it.
pub(crate) fn spare_at_of(settings: &TenantSettings, schedules: &[StoredSchedule]) -> Severity {
    settings
        .default_quiet_schedule
        .and_then(|id| schedules.iter().find(|schedule| schedule.id == id))
        .map_or_else(default_bypass, |schedule| schedule.schedule.bypass_at())
}

/// Checks that the rule or source the subject names, and the destination the target names, are
/// the tenant's: `/validation` at the id's pointer otherwise.
pub(crate) async fn check_references<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    mute: &MuteBody,
) -> Result<(), ApiError> {
    let subject = match &mute.subject {
        MuteSubject::Rule(rule) => ctx
            .store
            .rule(tenant, *rule)
            .await
            .map_err(store_error)?
            .is_some()
            .then_some(())
            .ok_or("/subject/rule"),
        MuteSubject::Source(source) => ctx
            .store
            .source(tenant, *source)
            .await
            .map_err(store_error)?
            .is_some()
            .then_some(())
            .ok_or("/subject/source"),
        MuteSubject::Wallet(_)
        | MuteSubject::Market(_)
        | MuteSubject::Tag(_)
        | MuteSubject::Label(_)
        | MuteSubject::SourceKind(_)
        | MuteSubject::BelowUsd(_) => Ok(()),
    };
    let target = match mute.target {
        MuteTarget::Human => Ok(()),
        MuteTarget::Destination(destination) => ctx
            .store
            .destination(tenant, destination)
            .await
            .map_err(store_error)?
            .is_some()
            .then_some(())
            .ok_or("/target/destination"),
    };
    match subject.and(target) {
        Ok(()) => Ok(()),
        Err(pointer) => Err(invalid(pointer, "not found")),
    }
}

/// `mute` as the API shows it: id, subject, target, `spare_at`, expiry and creation time.
fn mute_json(mute: &StoredMute) -> Result<Value, ApiError> {
    let mut body = serde_json::to_value(&mute.body).map_err(internal)?;
    if let Some(fields) = body.as_object_mut() {
        fields.insert("id".to_owned(), serde_json::json!(mute.id));
        fields.insert("created_at".to_owned(), time(mute.created_at)?);
    }
    Ok(body)
}
