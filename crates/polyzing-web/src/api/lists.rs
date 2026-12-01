//! `/v1/lists` and their members: follow and unfollow (A §8.1).
//!
//! A list holds wallets, markets, tokens or tags, each member with an optional label; its kind
//! never changes. Members of the wrong kind are `/validation` errors at their pointer, and the
//! store checks `Limits::wallets`, `Limits::markets` and the detector limits when members are
//! added. A list a rule references cannot be deleted. Every change activates the tenant's
//! config and answers how that went, as rule saves do.

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use polyzing_core::ids::{ListId, TenantId};
use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember};
use polyzing_core::rules::compile::MAX_LIST_VALUES;
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::rules::StoredList;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::rules::{
    ApiError, Reply, activation, allow, conflict, invalid, not_found, parse_body, parse_id,
    read_json, store_error, time, with,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;

/// This module's routes:
/// - `GET /v1/lists`
/// - `POST /v1/lists`
/// - `GET /v1/lists/{id}`
/// - `PATCH /v1/lists/{id}`
/// - `DELETE /v1/lists/{id}`
/// - `POST /v1/lists/{id}/members`
/// - `DELETE /v1/lists/{id}/members/{member}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/lists", get(list_lists::<S>).post(create_list::<S>))
        .route(
            "/v1/lists/{id}",
            get(get_list::<S>)
                .patch(rename_list::<S>)
                .delete(delete_list::<S>),
        )
        .route("/v1/lists/{id}/members", post(add_members::<S>))
        .route(
            "/v1/lists/{id}/members/{member}",
            delete(remove_member::<S>),
        )
}

async fn list_lists<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let lists = ctx
        .store
        .lists(principal.tenant())
        .await
        .map_err(store_error)?;
    let lists = lists.iter().map(list_json).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "lists": lists })).into_response())
}

async fn create_list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let body: ListBody = parse_body(&read_json(body)?)?;
    let (id, revision) = ctx
        .store
        .create_list(tenant, &body, ctx.clock.now())
        .await
        .map_err(store_error)?;
    let fields = activation(&ctx, tenant, revision).await;
    changed(&ctx, tenant, id, fields, StatusCode::CREATED).await
}

async fn get_list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let list = stored_list(&ctx, principal.tenant(), &id).await?;
    Ok(Json(list_json(&list)?).into_response())
}

async fn rename_list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let current = stored_list(&ctx, tenant, &id).await?;
    let body: ListBody = parse_body(&read_json(body)?)?;
    if body.kind != current.body.kind {
        return Err(kind_never_changes(current.body.kind));
    }
    let revision = match ctx
        .store
        .update_list(tenant, current.id, &body, ctx.clock.now())
        .await
    {
        Ok(revision) => revision,
        // The kind was checked above; only a concurrent delete and re-create can differ.
        Err(StoreError::Conflict) => return Err(kind_never_changes(current.body.kind)),
        Err(error) => return Err(store_error(error)),
    };
    let fields = activation(&ctx, tenant, revision).await;
    changed(&ctx, tenant, current.id, fields, StatusCode::OK).await
}

async fn delete_list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let id = parse_id::<ListId>(&id)?;
    let revision = match ctx.store.delete_list(tenant, id, ctx.clock.now()).await {
        Ok(revision) => revision,
        Err(StoreError::Conflict) => {
            return Err(conflict(
                "A rule references this list; change the rule first.",
            ));
        }
        Err(error) => return Err(store_error(error)),
    };
    activation(&ctx, tenant, revision).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The body of `POST /v1/lists/{id}/members`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MembersIn {
    members: Vec<ListMember>,
}

async fn add_members<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let list = stored_list(&ctx, tenant, &id).await?;
    let body: MembersIn = parse_body(&read_json(body)?)?;
    if body.members.is_empty() {
        return Err(invalid("/members", "must not be empty"));
    }
    if body.members.len() > MAX_LIST_VALUES {
        return Err(invalid(
            "/members",
            &format!("at most {MAX_LIST_VALUES} members at once"),
        ));
    }
    let kind = list.body.kind;
    if let Some(index) = body
        .members
        .iter()
        .position(|member| member.item.kind() != kind)
    {
        return Err(invalid(
            &format!("/members/{index}/item"),
            &format!("a list of {kind} holds only {kind}"),
        ));
    }
    let limits = ctx.entitlements.limits(tenant);
    let revision = ctx
        .store
        .add_members(tenant, list.id, &body.members, &limits, ctx.clock.now())
        .await
        .map_err(store_error)?;
    let fields = activation(&ctx, tenant, revision).await;
    changed(&ctx, tenant, list.id, fields, StatusCode::OK).await
}

async fn remove_member<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path((id, member)): Path<(String, String)>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let list = stored_list(&ctx, tenant, &id).await?;
    let item = parse_item(list.body.kind, &member).ok_or_else(|| {
        let kind = list.body.kind;
        invalid("", &format!("{member:?} is not one of a list of {kind}"))
    })?;
    let member = ListMember { item, label: None };
    let revision = ctx
        .store
        .remove_members(tenant, list.id, &[member], ctx.clock.now())
        .await
        .map_err(store_error)?;
    activation(&ctx, tenant, revision).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A member of a `kind` list in its path form: a 0x wallet, a condition id, a token id or a
/// tag.
pub(crate) fn parse_item(kind: ListKind, text: &str) -> Option<ListItem> {
    match kind {
        ListKind::Wallets => text.parse().ok().map(ListItem::Wallet),
        ListKind::Markets => text.parse().ok().map(ListItem::Market),
        ListKind::Tokens => text.parse().ok().map(ListItem::Token),
        ListKind::Tags => text.parse().ok().map(ListItem::Tag),
    }
}

fn kind_never_changes(kind: ListKind) -> ApiError {
    invalid(
        "/kind",
        &format!("a list's kind never changes; this one holds {kind}"),
    )
}

/// The tenant's list `id` with its members, or 404.
async fn stored_list<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: &str,
) -> Result<StoredList, ApiError> {
    let id = parse_id::<ListId>(id)?;
    ctx.store
        .list(tenant, id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)
}

/// Answers a change: the list as it is now, with how activation went.
async fn changed<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: ListId,
    activation: Map<String, Value>,
    code: StatusCode,
) -> Reply {
    let list = ctx
        .store
        .list(tenant, id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    Ok((code, Json(with(list_json(&list)?, activation))).into_response())
}

/// `list` as the API shows it: id, name, kind, members in the order first added, creation time.
fn list_json(list: &StoredList) -> Result<Value, ApiError> {
    Ok(json!({
        "id": list.id,
        "name": list.body.name.as_str(),
        "kind": list.body.kind,
        "members": list.members,
        "created_at": time(list.created_at)?,
    }))
}
