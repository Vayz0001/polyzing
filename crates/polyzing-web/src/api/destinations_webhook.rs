//! `POST /v1/destinations/{id}/rotate-secret`: a webhook's new signing secret, shown once; both
//! secrets sign for 24 h (A §7.5).
//!
//! The webhook kind makes the rotation through its `DestinationKindOps::prepare`, asked with
//! `{"rotate_secret": true}` and the stored destination: it keeps the URL, makes a new secret and
//! keeps the replaced one signing for 24 h. The target is unchanged, so `config_generation` is
//! too and queued rows go out signed with both secrets. Scope `destinations:manage`. The answer
//! carries the destination id, the new secret (the only time it is shown), the public config and
//! how activation went, with `Cache-Control: no-store`. A destination of another kind is 409; a
//! process that builds no webhook kind, or a stored config that does not open, answers 503.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use polyzing_core::destination::DestinationKind;
use polyzing_core::ids::DestinationId;
use polyzing_delivery::kinds::PrepareError;
use polyzing_store::auth::ApiScope;
use polyzing_store::rules::{DestinationPatch, SealedConfig};
use secrecy::ExposeSecret as _;
use serde_json::json;

use super::rules::{
    ApiError, activation, allow, conflict, internal, not_found, parse_id, store_error, with,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// This module's route: `POST /v1/destinations/{id}/rotate-secret`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/destinations/{id}/rotate-secret", post(rotate::<S>))
}

/// Rotates the webhook `id`'s signing secret and stores the new config.
async fn rotate<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let id: DestinationId = parse_id(&id)?;
    let destination = ctx
        .store
        .destination(tenant, id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    if destination.kind != DestinationKind::Webhook {
        return Err(conflict(
            "Only a webhook destination has a signing secret to rotate.",
        ));
    }
    let Some(webhooks) = ctx.destination_kinds.get(DestinationKind::Webhook) else {
        return Err(unavailable(
            "Webhook destinations are not available in this process.",
        ));
    };
    let rotated = webhooks
        .prepare(tenant, &json!({"rotate_secret": true}), Some(&destination))
        .await
        .map_err(prepare_error)?;
    let Some(secret) = rotated.reveal else {
        return Err(internal("a webhook rotation revealed no secret"));
    };
    let patch = DestinationPatch {
        config: Some(SealedConfig {
            sealed: rotated.sealed,
            target: rotated.target,
        }),
        ..DestinationPatch::default()
    };
    let revision = ctx
        .store
        .update_destination(tenant, id, &patch, ctx.clock.now())
        .await
        .map_err(store_error)?;
    let activation = activation(&ctx, tenant, revision).await;
    let body = json!({
        "id": id.to_string(),
        "secret": secret.expose_secret(),
        "config": rotated.public,
    });
    Ok(([(CACHE_CONTROL, "no-store")], Json(with(body, activation))).into_response())
}

/// `/unavailable`, saying why.
fn unavailable(detail: &str) -> ApiError {
    Problem::Unavailable { retry_after: None }
        .response(Some(detail))
        .into()
}

/// A refused rotation: the kind cannot open the stored config now, or a bug.
fn prepare_error(error: PrepareError) -> ApiError {
    match error {
        PrepareError::Unavailable(detail) => {
            unavailable(&format!("The rotation failed: {detail}."))
        }
        PrepareError::Store(error) => store_error(error),
        PrepareError::Invalid(problems) => internal(format!(
            "the webhook kind refused its own rotation request: {problems:?}"
        )),
    }
}
