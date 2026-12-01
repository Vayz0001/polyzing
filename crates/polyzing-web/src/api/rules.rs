//! `/v1/rules`: create, save versions, validate, status changes incl. shadow and promote, versions
//! and the synthetic test alert; saves return after activation or with both revisions (A §6.3,
//! §8.1).
//!
//! A body is read as JSON, parsed with `parse_json` and compiled here against the tenant's
//! destinations, lists and connector sources, so every problem comes back as a `/validation`
//! pointer before anything is stored. The store compiles again in its save transaction and checks
//! the plan limits there (A §11), so this compile counts no `any` rules: a limit the save refuses
//! is `/limit-exceeded`, and `validate` does not predict it. A rule is created active, or paused
//! when its body says `"enabled": false`; saving a new version keeps the rule's status, which
//! only `/status` changes. The built-in system rule (A §7.3) can be paused but never edited or
//! deleted. The shared helpers below (JSON bodies, store errors, activation) also serve
//! `lists` and `mutes`.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationClass;
use polyzing_core::entitlements::{Cap, Limits};
use polyzing_core::ids::{
    ConfigRevision, DestinationId, ListId, RuleId, ScheduleId, SourceId, TenantId,
};
use polyzing_core::rules::ast::{ListKind, Route, RuleBody, RuleStatus};
use polyzing_core::rules::compile::{
    AnyRules, CompiledRule, DestinationRef, RefResolver, RuleError, RuleProblem, compile,
    parse_json,
};
use polyzing_core::rules::summary::summary;
use polyzing_core::schedule::QuietBehaviour;
use polyzing_core::seams::{Activation, EngineUnavailable, RuleTest};
use polyzing_core::time::format_rfc3339;
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{
    AllowedMentions, RuleStatusChange, SavedRule, StatusReason, StoredRule, StoredRuleVersion,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, Problem, about_blank};

/// A handler's answer: the success response, or the problem that stopped it.
pub(super) type Reply = Result<Response, ApiError>;

/// How long a client waits before retrying when the writer's queue was full.
const RETRY_SATURATED: Duration = Duration::from_secs(1);

/// This module's routes:
/// - `GET /v1/rules`
/// - `POST /v1/rules`
/// - `POST /v1/rules/validate`
/// - `GET /v1/rules/{id}`
/// - `PUT /v1/rules/{id}`
/// - `DELETE /v1/rules/{id}`
/// - `POST /v1/rules/{id}/status`
/// - `GET /v1/rules/{id}/versions`
/// - `POST /v1/rules/{id}/test`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/rules", get(list_rules::<S>).post(create_rule::<S>))
        .route("/v1/rules/validate", post(validate_rule::<S>))
        .route(
            "/v1/rules/{id}",
            get(get_rule::<S>)
                .put(save_rule::<S>)
                .delete(delete_rule::<S>),
        )
        .route("/v1/rules/{id}/status", post(set_status::<S>))
        .route("/v1/rules/{id}/versions", get(versions::<S>))
        .route("/v1/rules/{id}/test", post(test_rule::<S>))
}

async fn list_rules<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let rules = ctx
        .store
        .rules(principal.tenant())
        .await
        .map_err(store_error)?;
    let rules = rules.iter().map(rule_json).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "rules": rules })).into_response())
}

async fn create_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let body: RuleBody = parse_body(&read_json(body)?)?;
    let limits = ctx.entitlements.limits(tenant);
    checked(&ctx, tenant, &body, &limits).await?;
    let status = if body.enabled {
        RuleStatus::Active
    } else {
        RuleStatus::Paused
    };
    let saved = ctx
        .store
        .create_rule(tenant, &body, status, &limits, ctx.clock.now())
        .await
        .map_err(store_error)?;
    saved_reply(&ctx, tenant, &saved, status, StatusCode::CREATED).await
}

async fn validate_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let tenant = principal.tenant();
    let body: RuleBody = parse_body(&read_json(body)?)?;
    let limits = ctx.entitlements.limits(tenant);
    let (filled, compiled) = checked(&ctx, tenant, &body, &limits).await?;
    let routes: Vec<_> = compiled
        .routes
        .iter()
        .map(|route| route.destination.to_string())
        .collect();
    Ok(Json(json!({ "summary": summary(&filled), "routes": routes })).into_response())
}

async fn get_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let rule = stored_rule(&ctx, principal.tenant(), &id).await?;
    Ok(Json(rule_json(&rule)?).into_response())
}

async fn save_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let current = stored_rule(&ctx, tenant, &id).await?;
    if current.built_in {
        return Err(conflict("The built-in system rule cannot be edited."));
    }
    let body: RuleBody = parse_body(&read_json(body)?)?;
    let limits = ctx.entitlements.limits(tenant);
    checked(&ctx, tenant, &body, &limits).await?;
    let saved = ctx
        .store
        .save_rule(tenant, current.id, &body, &limits, ctx.clock.now())
        .await
        .map_err(store_error)?;
    saved_reply(&ctx, tenant, &saved, current.status, StatusCode::OK).await
}

async fn delete_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let id = parse_id::<RuleId>(&id)?;
    let revision = match ctx.store.delete_rule(tenant, id, ctx.clock.now()).await {
        Ok(revision) => revision,
        Err(StoreError::Conflict) => {
            return Err(conflict("The built-in system rule cannot be deleted."));
        }
        Err(error) => return Err(store_error(error)),
    };
    // A 204 carries no body; activation still runs so the rule stops firing before the reply.
    activation(&ctx, tenant, revision).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The body of `POST /v1/rules/{id}/status`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusIn {
    status: RuleStatus,
    #[serde(default)]
    reason: Option<StatusReason>,
}

async fn set_status<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let tenant = principal.tenant();
    let change: StatusIn = parse_body(&read_json(body)?)?;
    if change.status == RuleStatus::Suspended {
        return Err(invalid(
            "/status",
            "suspended is set by the plan; use active, paused or shadow",
        ));
    }
    let current = stored_rule(&ctx, tenant, &id).await?;
    if current.status == RuleStatus::Suspended {
        return Err(conflict(
            "The rule is suspended by the plan; its status cannot change.",
        ));
    }
    let change = RuleStatusChange {
        status: change.status,
        reason: change.reason,
    };
    let revision = ctx
        .store
        .set_rule_status(tenant, current.id, &change, ctx.clock.now())
        .await
        .map_err(store_error)?;
    let activation = activation(&ctx, tenant, revision).await;
    let rule = ctx
        .store
        .rule(tenant, current.id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    Ok(Json(with(rule_json(&rule)?, activation)).into_response())
}

async fn versions<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesRead)?;
    let id = parse_id::<RuleId>(&id)?;
    // The store keeps a deleted rule's versions so retrying deliveries can render them, so
    // the live rule is checked first: a deleted rule answers like an unknown one.
    ctx.store
        .rule(principal.tenant(), id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    let versions = ctx
        .store
        .rule_versions(principal.tenant(), id)
        .await
        .map_err(store_error)?;
    let versions = versions
        .iter()
        .map(version_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "versions": versions })).into_response())
}

async fn test_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::RulesWrite)?;
    let id = parse_id::<RuleId>(&id)?;
    // The engine may still run a just-deleted rule until the next activation lands.
    ctx.store
        .rule(principal.tenant(), id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    match ctx.engine.test_rule(principal.tenant(), id).await {
        Ok(RuleTest::Fired(alert)) => Ok((
            StatusCode::CREATED,
            Json(json!({ "alert": alert, "rule": id, "test": true })),
        )
            .into_response()),
        Ok(RuleTest::UnknownRule) => Err(not_found()),
        Err(error) => Err(engine_unavailable(error)),
    }
}

/// Answers a save: the saved version, the rule's status and how activation went.
async fn saved_reply<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    saved: &SavedRule,
    status: RuleStatus,
    code: StatusCode,
) -> Reply {
    let (activation, version) = tokio::join!(
        activation(ctx, tenant, saved.revision),
        ctx.store.rule_version(tenant, saved.rule, saved.version)
    );
    let version = version.map_err(store_error)?.ok_or_else(not_found)?;
    let mut body = version_json(&version)?;
    if let Some(fields) = body.as_object_mut() {
        fields.insert("id".to_owned(), json!(saved.rule));
        fields.insert("status".to_owned(), json!(status));
    }
    Ok((code, Json(with(body, activation))).into_response())
}

/// The tenant's rule `id`, or 404.
async fn stored_rule<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: &str,
) -> Result<StoredRule, ApiError> {
    let id = parse_id::<RuleId>(id)?;
    ctx.store
        .rule(tenant, id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)
}

/// Compiles `body` against the tenant's config and `limits`, returning the body with absent
/// `routes` filled from the `auto_route` destinations, as it will be stored, and the
/// compiled rule.
async fn checked<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    body: &RuleBody,
    limits: &Limits,
) -> Result<(RuleBody, CompiledRule), ApiError> {
    let refs = TenantRefs::load(ctx, tenant).await?;
    let mut filled = body.clone();
    if filled.routes.is_none() {
        filled.routes = Some(refs.auto_route.iter().copied().map(Route::to).collect());
    }
    let compiled = compile(body, &refs, limits).map_err(compile_problem)?;
    Ok((filled, compiled))
}

/// The tenant's config a rule compiles against in the API. Every lookup is the tenant's own, so
/// another tenant's id is not found. Unlike the save transaction's resolver, this one checks
/// connector sources (U09's rows), which the store does not. A destination's inherited quiet
/// behaviour is resolved as the save resolves it, so a route the save would refuse is a
/// `/validation` problem at its pointer here.
struct TenantRefs {
    destinations: Vec<RefDestination>,
    lists: Vec<(ListId, ListKind)>,
    sources: Vec<SourceId>,
    auto_route: Vec<DestinationId>,
}

/// What compile reads of one destination in the API.
struct RefDestination {
    id: DestinationId,
    class: DestinationClass,
    mentions: AllowedMentions,
    /// The behaviour of its schedule, else of the tenant's default one (A §7.7).
    inherited_quiet: Option<QuietBehaviour>,
}

impl TenantRefs {
    async fn load<S: WebStore>(ctx: &AppCtx<S>, tenant: TenantId) -> Result<Self, ApiError> {
        let (destinations, lists, sources, schedules, settings) = tokio::try_join!(
            ctx.store.destinations(tenant),
            ctx.store.lists(tenant),
            ctx.store.sources(tenant),
            ctx.store.schedules(tenant),
            ctx.store.tenant_settings(tenant)
        )
        .map_err(store_error)?;
        let behaviour = |id: Option<ScheduleId>| {
            let id = id.or(settings.default_quiet_schedule)?;
            schedules
                .iter()
                .find(|stored| stored.id == id)
                .map(|stored| stored.schedule.behaviour())
        };
        let auto_route = destinations
            .iter()
            .filter(|destination| destination.auto_route)
            .map(|destination| destination.id)
            .collect();
        Ok(Self {
            destinations: destinations
                .into_iter()
                .map(|destination| RefDestination {
                    id: destination.id,
                    class: destination.class,
                    inherited_quiet: behaviour(destination.quiet_schedule),
                    mentions: destination.mentions,
                })
                .collect(),
            lists: lists
                .into_iter()
                .map(|list| (list.id, list.body.kind))
                .collect(),
            sources: sources.into_iter().map(|source| source.id).collect(),
            auto_route,
        })
    }
}

impl RefResolver for TenantRefs {
    fn destination(&self, id: DestinationId) -> Option<DestinationRef<'_>> {
        self.destinations
            .iter()
            .find(|destination| destination.id == id)
            .map(|destination| DestinationRef {
                class: destination.class,
                mention_roles: destination.mentions.roles(),
                mention_users: destination.mentions.users(),
                inherited_quiet: destination.inherited_quiet,
            })
    }

    fn list(&self, id: ListId) -> Option<ListKind> {
        self.lists
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, kind)| *kind)
    }

    fn has_source(&self, id: SourceId) -> bool {
        self.sources.contains(&id)
    }

    fn auto_route(&self) -> &[DestinationId] {
        &self.auto_route
    }

    fn any_rules(&self) -> AnyRules {
        // The save transaction counts `any` rules against the plan; see the module docs.
        AnyRules {
            tenant: 0,
            instance: 0,
            instance_cap: Cap::Unlimited,
        }
    }
}

/// A compile failure: `/limit-exceeded` when only limits refused the rule, else `/validation`
/// with every problem's pointer.
fn compile_problem(errors: Vec<RuleError>) -> ApiError {
    let limit = errors.iter().find_map(|error| match error.problem {
        RuleProblem::Limit(exceeded) => Some(exceeded),
        _ => None,
    });
    let only_limits = errors
        .iter()
        .all(|error| matches!(error.problem, RuleProblem::Limit(_)));
    match limit {
        Some(exceeded) if only_limits => Problem::LimitExceeded(exceeded).into(),
        _ => validation(errors),
    }
}

/// `rule` as the API shows it: its current version, status and summary.
fn rule_json(rule: &StoredRule) -> Result<Value, ApiError> {
    let mut body = version_json(&rule.current)?;
    if let Some(fields) = body.as_object_mut() {
        fields.insert("id".to_owned(), json!(rule.id));
        fields.insert("status".to_owned(), json!(rule.status));
        fields.insert(
            "status_reason".to_owned(),
            json!(rule.status_reason.as_ref().map(ToString::to_string)),
        );
        fields.insert("built_in".to_owned(), json!(rule.built_in));
        fields.insert("created_at".to_owned(), time(rule.created_at)?);
        fields.insert("summary".to_owned(), json!(summary(&rule.current.body)));
    }
    Ok(body)
}

/// One immutable version: number, state generation, save and first activation time, body.
fn version_json(version: &StoredRuleVersion) -> Result<Value, ApiError> {
    let activated_at = match version.activated_at {
        Some(at) => time(at)?,
        None => Value::Null,
    };
    Ok(json!({
        "version": version.version,
        "state_generation": version.generation,
        "saved_at": time(version.saved_at)?,
        "activated_at": activated_at,
        "rule": serde_json::to_value(&version.body).map_err(internal)?,
    }))
}

// --- Shared by the rules, lists and mutes modules ----------------------------------------------

/// The problem that stopped a handler, boxed so every `Err` stays small.
pub(crate) struct ApiError(Box<Response>);

impl From<Response> for ApiError {
    fn from(response: Response) -> Self {
        Self(Box::new(response))
    }
}

impl From<Problem> for ApiError {
    fn from(problem: Problem) -> Self {
        problem.into_response().into()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        *self.0
    }
}

/// Allows the request when its principal may use `scope`.
pub(super) fn allow(principal: &Principal, scope: ApiScope) -> Result<(), ApiError> {
    principal.require(scope).map_err(ApiError::from)
}

/// The request body as JSON: `/payload-too-large` past the cap, `/validation` at the root when
/// it is not JSON.
pub(super) fn read_json(body: Result<Bytes, BytesRejection>) -> Result<Value, ApiError> {
    let body = body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::from(Problem::PayloadTooLarge)
        } else {
            ApiError::from(rejection.into_response())
        }
    })?;
    serde_json::from_slice(&body).map_err(|error| invalid("", &format!("not JSON: {error}")))
}

/// `json` read as a `T` that must be a JSON object, with the pointer of the first problem.
pub(super) fn parse_body<T: DeserializeOwned>(json: &Value) -> Result<T, ApiError> {
    if !json.is_object() {
        return Err(invalid("", "expected a JSON object"));
    }
    parse_json(json).map_err(|error| validation(vec![error]))
}

/// The id in a path segment; one that does not parse names nothing, so it is 404.
pub(super) fn parse_id<T: std::str::FromStr>(text: &str) -> Result<T, ApiError> {
    text.parse().map_err(|_| not_found())
}

/// `/validation` with one error at `pointer`.
pub(super) fn invalid(pointer: &str, detail: &str) -> ApiError {
    Problem::Validation(vec![FieldError {
        pointer: pointer.to_owned(),
        detail: detail.to_owned(),
    }])
    .into()
}

/// `/validation` with one error per rule-document problem.
pub(super) fn validation(errors: Vec<RuleError>) -> ApiError {
    Problem::Validation(
        errors
            .into_iter()
            .map(|error| FieldError {
                pointer: error.pointer,
                detail: error.problem.to_string(),
            })
            .collect(),
    )
    .into()
}

/// 404: no such object for this tenant.
pub(super) fn not_found() -> ApiError {
    about_blank(StatusCode::NOT_FOUND, None).into()
}

/// `/conflict`, saying why.
pub(super) fn conflict(detail: &str) -> ApiError {
    Problem::Conflict.response(Some(detail)).into()
}

/// A store failure as a response. `NotFound` and `Conflict` get generic answers; callers that
/// know what a conflict means say so with [`conflict`] instead.
pub(crate) fn store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound => not_found(),
        StoreError::Conflict => Problem::Conflict.into(),
        StoreError::Limit(exceeded) => Problem::LimitExceeded(exceeded).into(),
        StoreError::Saturated => Problem::Unavailable {
            retry_after: Some(RETRY_SATURATED),
        }
        .into(),
        StoreError::Closed | StoreError::TimedOut => {
            Problem::Unavailable { retry_after: None }.into()
        }
        StoreError::Fatal(_) | StoreError::Backend(_) => internal(error),
    }
}

/// The engine could not take the request: `/unavailable`, with a wait unless it has stopped.
pub(super) fn engine_unavailable(error: EngineUnavailable) -> ApiError {
    let retry_after = match error {
        EngineUnavailable::Saturated(_) | EngineUnavailable::Failed => Some(RETRY_SATURATED),
        EngineUnavailable::Stopped => None,
    };
    Problem::Unavailable { retry_after }
        .response(Some(&error.to_string()))
        .into()
}

/// 500 for a failure the client cannot fix; the cause is logged, never sent.
pub(super) fn internal(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "api: request failed");
    about_blank(StatusCode::INTERNAL_SERVER_ERROR, None).into()
}

/// `at` as RFC 3339 text.
pub(super) fn time(at: UtcMillis) -> Result<Value, ApiError> {
    format_rfc3339(at).map(Value::from).map_err(internal)
}

/// Asks the engine to activate the tenant's config now that `saved` is stored, and says how it
/// went (A §6.3): `saved_revision`, `active_revision` and `activation`, which is `active`,
/// `pending` after 2 s, or `unavailable` when the engine did not take the request. The save
/// stands in every case and activates when the engine next compiles the tenant.
pub(crate) async fn activation<S>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    saved: ConfigRevision,
) -> Map<String, Value> {
    let (state, active) = match ctx.engine.activate(tenant, saved).await {
        Ok(Activation::Active(active)) => ("active", Some(active)),
        Ok(Activation::Pending { active }) => ("pending", active),
        Err(error) => {
            tracing::warn!(%error, %tenant, "api: a saved config was not activated");
            ("unavailable", None)
        }
    };
    let mut fields = Map::new();
    fields.insert("saved_revision".to_owned(), json!(saved));
    fields.insert("active_revision".to_owned(), json!(active));
    fields.insert("activation".to_owned(), Value::from(state));
    fields
}

/// `object` with `fields` added.
pub(super) fn with(mut object: Value, fields: Map<String, Value>) -> Value {
    if let Some(object) = object.as_object_mut() {
        object.extend(fields);
    }
    object
}
