//! `/v1/sources`: connector sources and their test event (A §8.1; session Owner only).
//!
//! A source is where connector events come from: an `events:write` key names one, and ingest
//! takes the source from the key. Creating one checks `Limits::sources`; a taken name is 409.
//! Pausing keeps a source's keys and rules while ingest refuses its events; deleting it stops its
//! keys. Every change is written to the audit log.
//!
//! The test event goes through the ingest path, enrichment and engine included: kind
//! `<source id>.test`, such as `src_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f.test` (an id is always a valid
//! kind, a name need not be), title `Test event from <name>`, severity `info` and no `dedup_key`,
//! so every test event is new. The reply is the bare-event reply of ingest, with the event's id.
//! A paused source's test event is 409.

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::connector::{ConnectorEvent, ConnectorEventIn};
use polyzing_core::ids::{EventId, SourceId};
use polyzing_store::auth::{
    AuditAction, AuditEntry, AuditTarget, NewSource, SourceName, SourcePatch, SourceStatus,
    SourceStore, StoredSource,
};
use polyzing_store::error::StoreError;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::events_in::{
    ObjectBody, Refusal, bare_reply, commit, field_error, internal, not_found, parse_event,
    read_body, store_problem, time_json,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, Problem};

/// This module's routes:
/// - `GET /v1/sources`
/// - `POST /v1/sources`
/// - `GET /v1/sources/{id}`
/// - `PATCH /v1/sources/{id}`
/// - `DELETE /v1/sources/{id}`
/// - `POST /v1/sources/{id}/test-event`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/sources", get(list::<S>).post(create::<S>))
        .route(
            "/v1/sources/{id}",
            get(show::<S>).patch(update::<S>).delete(remove::<S>),
        )
        .route("/v1/sources/{id}/test-event", post(test_event::<S>))
}

/// `GET /v1/sources`: `{"sources": [...]}`, oldest first.
async fn list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let sources = ctx
        .store
        .sources(principal.tenant())
        .await
        .map_err(store_problem)?;
    let sources = sources
        .iter()
        .map(source_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "sources": sources })).into_response())
}

/// `POST /v1/sources` with `{"name": ...}`: 201 with the source, which starts active.
async fn create<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    request: Request,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let tenant = principal.tenant();
    let body = read_body(request).await?;
    let mut fields = ObjectBody::parse(&body)?;
    let name = fields.required("name", source_name);
    let name = fields.finish(name)?;
    let now = ctx.clock.now();
    let limits = ctx.entitlements.limits(tenant);
    let new = NewSource { name };
    let id = ctx
        .store
        .create_source(tenant, &new, &limits, now)
        .await
        .map_err(name_taken)?;
    audit(
        &ctx,
        &principal,
        AuditAction::SourceCreated,
        AuditTarget::Source(id),
        now,
    )
    .await;
    let source = StoredSource {
        id,
        name: new.name,
        status: SourceStatus::Active,
        created_at: now,
        updated_at: now,
    };
    Ok((StatusCode::CREATED, Json(source_json(&source)?)).into_response())
}

/// `GET /v1/sources/{id}`.
async fn show<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let source = stored(&*ctx.store, &principal, &id).await?;
    Ok(Json(source_json(&source)?).into_response())
}

/// `PATCH /v1/sources/{id}` with `name`, `status` (`active` or `paused`) or both; a member left
/// out or `null` keeps its value. Answers with the source.
async fn update<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    request: Request,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let tenant = principal.tenant();
    let id = source_id(&id)?;
    let body = read_body(request).await?;
    let mut fields = ObjectBody::parse(&body)?;
    let name = fields.optional("name", source_name);
    let status = fields.optional("status", source_status);
    let patch = fields.finish(
        name.zip(status)
            .map(|(name, status)| SourcePatch { name, status }),
    )?;
    let now = ctx.clock.now();
    ctx.store
        .update_source(tenant, id, &patch, now)
        .await
        .map_err(name_taken)?;
    audit(
        &ctx,
        &principal,
        AuditAction::SourceUpdated,
        AuditTarget::Source(id),
        now,
    )
    .await;
    let source = ctx
        .store
        .source(tenant, id)
        .await
        .map_err(store_problem)?
        .ok_or_else(not_found)?;
    Ok(Json(source_json(&source)?).into_response())
}

/// `DELETE /v1/sources/{id}`: 204; the source's keys stop working.
async fn remove<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let id = source_id(&id)?;
    let now = ctx.clock.now();
    ctx.store
        .delete_source(principal.tenant(), id)
        .await
        .map_err(store_problem)?;
    audit(
        &ctx,
        &principal,
        AuditAction::SourceDeleted,
        AuditTarget::Source(id),
        now,
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /v1/sources/{id}/test-event`: ingests the source's test event and answers as ingest
/// answers a bare event, with the new event's id.
async fn test_event<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let source = stored(&*ctx.store, &principal, &id).await?;
    match source.status {
        SourceStatus::Active => {}
        SourceStatus::Paused => {
            let detail = "The source is paused; resume it to send a test event.";
            return Err(Problem::Conflict.response(Some(detail)).into());
        }
    }
    let now = ctx.clock.now();
    let event = test_event_of(&source, now)?;
    let results = commit(&ctx, principal.tenant(), source.id, now, vec![event]).await?;
    Ok(bare_reply(&results))
}

/// The test event of `source`, received at `now` and validated as any ingested event is.
fn test_event_of(
    source: &StoredSource,
    now: UtcMillis,
) -> Result<(EventId, ConnectorEvent), Refusal> {
    let body = json!({
        "kind": format!("{}.test", source.id),
        "title": format!("Test event from {}", source.name),
    });
    let event = ConnectorEventIn::deserialize(body).map_err(|error| {
        tracing::error!(%error, "sources: the test event is not an event object");
        Refusal::from(internal())
    })?;
    parse_event(event, "", now).map_err(|errors| {
        tracing::error!(?errors, "sources: the test event does not validate");
        Refusal::from(internal())
    })
}

/// Refuses every principal but the Owner's session: sources and keys are never managed with a
/// key (A §8.1).
pub(crate) fn owner_only(principal: &Principal) -> Result<(), Refusal> {
    principal.owner().map(drop).map_err(|problem| {
        problem
            .response(Some(
                "Sources and keys are managed from the Owner's session.",
            ))
            .into()
    })
}

/// Appends the audit entry of `principal` doing `action` to `target` at `at`; a failure is
/// logged and does not undo the action.
pub(crate) async fn audit<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    action: AuditAction,
    target: AuditTarget,
    at: UtcMillis,
) {
    let entry = AuditEntry {
        actor: principal.audit_actor(),
        action,
        target: Some(target),
        at,
    };
    crate::auth::audit(&*ctx.store, principal.tenant(), &entry).await;
}

/// The tenant's source named by the path segment `id`, or 404.
async fn stored<S: SourceStore>(
    store: &S,
    principal: &Principal,
    id: &str,
) -> Result<StoredSource, Refusal> {
    store
        .source(principal.tenant(), source_id(id)?)
        .await
        .map_err(store_problem)?
        .ok_or_else(not_found)
}

/// The source id of a path segment; a malformed one names nothing, so it is 404 too.
fn source_id(text: &str) -> Result<SourceId, Refusal> {
    text.parse().map_err(|_| not_found())
}

/// A failed create or rename: 409 for a name another source has.
fn name_taken(error: StoreError) -> Refusal {
    match error {
        StoreError::Conflict => Problem::Conflict
            .response(Some("Another source has this name."))
            .into(),
        error => store_problem(error),
    }
}

/// The member `name`: a [`SourceName`].
fn source_name(value: Value) -> Result<SourceName, FieldError> {
    let text = value
        .as_str()
        .ok_or_else(|| field_error("", "must be a string"))?;
    SourceName::new(text).map_err(|error| field_error("", error.to_string()))
}

/// The member `status`: `active` or `paused`.
fn source_status(value: Value) -> Result<SourceStatus, FieldError> {
    value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| field_error("", "must be active or paused"))
}

/// A source as the API writes it.
fn source_json(source: &StoredSource) -> Result<Value, Refusal> {
    Ok(json!({
        "id": source.id.to_string(),
        "name": source.name.as_str(),
        "status": source.status.as_str(),
        "created_at": time_json(Some(source.created_at))?,
        "updated_at": time_json(Some(source.updated_at))?,
    }))
}
