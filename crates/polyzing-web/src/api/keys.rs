//! `/v1/keys`: API keys, shown once (A §8.3; session Owner only).
//!
//! A key is `pzk_<key id>_<secret>`, generated in core and stored as its key id and
//! `HMAC-SHA256(pepper, secret)`, the pepper being `AppCtx::api_key_pepper`. The whole key is in the
//! creating response only, which is never cached. A key has one or more scopes and an optional
//! expiry; `events:write` needs a `source`, and only it may have one, so a consumer-only app gets
//! an `alerts:read` key without a source. Several keys per source allow rotation. A listing shows
//! ids, scopes, sources and times, never a secret or its MAC. Revoking takes effect at once and
//! again changes nothing; deleting a source stops its keys. Every change is audited.

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKey, ApiKeyPepper};
use polyzing_core::ids::{ApiKeyId, SourceId};
use polyzing_core::time::parse_rfc3339;
use polyzing_store::auth::{
    ApiKeySummary, ApiScope, ApiScopes, AuditAction, AuditTarget, InvalidKeyGrant, KeyGrant,
    NewApiKey,
};
use polyzing_store::error::StoreError;
use serde_json::{Map, Value, json};

use crate::api::events_in::{
    ObjectBody, Refusal, field_error, internal, not_found, read_body, store_problem, time_json,
};
use crate::api::sources::{audit, owner_only};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, Problem};

/// This module's routes:
/// - `GET /v1/keys`
/// - `POST /v1/keys`
/// - `DELETE /v1/keys/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/keys", get(list::<S>).post(create::<S>))
        .route("/v1/keys/{id}", delete(revoke::<S>))
}

/// `GET /v1/keys`: `{"keys": [...]}`, revoked and expired keys included.
async fn list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let keys = ctx
        .store
        .api_keys(principal.tenant())
        .await
        .map_err(store_problem)?;
    let keys = keys
        .iter()
        .map(|key| key_json(key).map(Value::Object))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "keys": keys })).into_response())
}

/// `POST /v1/keys` with `{"scopes": [...], "source": ..., "expires_at": ...}`: 201 with the key's
/// summary and, this once, the key itself under `key`.
async fn create<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    request: Request,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    let tenant = principal.tenant();
    let body = read_body(request).await?;
    let now = ctx.clock.now();
    let mut fields = ObjectBody::parse(&body)?;
    let scopes = fields.required("scopes", scope_set);
    let source = fields.optional("source", source_ref);
    let expires_at = fields.optional("expires_at", |value| expiry(value, now));
    let (scopes, source, expires_at) = fields.finish(
        scopes
            .zip(source)
            .zip(expires_at)
            .map(|((scopes, source), expires_at)| (scopes, source, expires_at)),
    )?;
    let grant = KeyGrant::new(scopes, source).map_err(grant_problem)?;
    let key = ApiKey::generate().map_err(|error| {
        tracing::error!(%error, "keys: a new key could not be generated");
        Refusal::from(internal())
    })?;
    let new = NewApiKey {
        id: key.id(),
        mac: key.mac(&ApiKeyPepper::from_bytes(&ctx.api_key_pepper)),
        grant,
        expires_at,
    };
    ctx.store
        .create_api_key(tenant, &new, now)
        .await
        .map_err(|error| match error {
            // The grant's source is not one of the tenant's.
            StoreError::NotFound => invalid("/source", "no such source"),
            error => store_problem(error),
        })?;
    audit(
        &ctx,
        &principal,
        AuditAction::ApiKeyCreated,
        AuditTarget::ApiKey(new.id),
        now,
    )
    .await;
    let summary = ApiKeySummary {
        id: new.id,
        grant,
        created_at: now,
        expires_at,
        revoked_at: None,
        last_used_at: None,
    };
    let mut body = key_json(&summary)?;
    body.insert("key".to_owned(), Value::from(key.expose_secret()));
    Ok((
        StatusCode::CREATED,
        [(CACHE_CONTROL, "no-store")],
        Json(Value::Object(body)),
    )
        .into_response())
}

/// `DELETE /v1/keys/{id}`: 204; the key stops working at once.
async fn revoke<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Result<Response, Refusal> {
    owner_only(&principal)?;
    // A malformed id names no key, so it is 404 as an unknown one is.
    let id: ApiKeyId = id.parse().map_err(|_| not_found())?;
    let now = ctx.clock.now();
    ctx.store
        .revoke_api_key(principal.tenant(), id, now)
        .await
        .map_err(store_problem)?;
    audit(
        &ctx,
        &principal,
        AuditAction::ApiKeyRevoked,
        AuditTarget::ApiKey(id),
        now,
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The member `scopes`: one or more scope names, each once.
fn scope_set(value: Value) -> Result<ApiScopes, FieldError> {
    let Value::Array(items) = value else {
        return Err(field_error("", "must be an array of scope names"));
    };
    if items.is_empty() {
        return Err(field_error("", "must name at least one scope"));
    }
    items
        .iter()
        .enumerate()
        .try_fold(ApiScopes::empty(), |scopes, (index, item)| {
            let at = format!("/{index}");
            let scope = item
                .as_str()
                .and_then(|name| name.parse::<ApiScope>().ok())
                .ok_or_else(|| field_error(&at, format!("must be one of {}", scope_names())))?;
            if scopes.contains(scope) {
                return Err(field_error(&at, "duplicate"));
            }
            Ok(scopes.with(scope))
        })
}

/// Every scope name, for the problem of an unknown one.
fn scope_names() -> String {
    ApiScope::ALL
        .iter()
        .map(|scope| scope.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The member `source`: a source id.
fn source_ref(value: Value) -> Result<SourceId, FieldError> {
    value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| field_error("", "must be a source id"))
}

/// The member `expires_at`: an RFC 3339 time after `now`.
fn expiry(value: Value, now: UtcMillis) -> Result<UtcMillis, FieldError> {
    let at = value
        .as_str()
        .and_then(|text| parse_rfc3339(text).ok())
        .ok_or_else(|| field_error("", "must be an RFC 3339 time with an offset"))?;
    if at > now {
        Ok(at)
    } else {
        Err(field_error("", "must be in the future"))
    }
}

/// The problem of scopes and a source that make no grant, at the member at fault.
fn grant_problem(error: InvalidKeyGrant) -> Refusal {
    let at = match error {
        InvalidKeyGrant::NoScopes => "/scopes",
        InvalidKeyGrant::SourceRequired | InvalidKeyGrant::SourceNotAllowed => "/source",
    };
    invalid(at, &error.to_string())
}

/// `/validation` with one error.
fn invalid(pointer: &str, detail: &str) -> Refusal {
    Problem::Validation(vec![field_error(pointer, detail)]).into()
}

/// A key as the API lists it: never its secret or MAC.
fn key_json(key: &ApiKeySummary) -> Result<Map<String, Value>, Refusal> {
    let scopes: Vec<&str> = key.grant.scopes().iter().map(ApiScope::as_str).collect();
    let body = json!({
        "id": key.id.to_string(),
        "scopes": scopes,
        "source": key.grant.source().map(|source| source.to_string()),
        "created_at": time_json(Some(key.created_at))?,
        "expires_at": time_json(key.expires_at)?,
        "revoked_at": time_json(key.revoked_at)?,
        "last_used_at": time_json(key.last_used_at)?,
    });
    match body {
        Value::Object(members) => Ok(members),
        _ => Err(internal().into()),
    }
}
