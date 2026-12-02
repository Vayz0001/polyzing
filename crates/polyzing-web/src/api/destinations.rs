//! `/v1/destinations`: create, list, get, change and delete through the `DestinationKindOps` of
//! each kind, verify, and replay of `skipped(destination_changed)` rows (A §7.1, §8.1).
//!
//! Every endpoint needs `destinations:manage`. A destination's config is the kind's: create and a
//! config change hand it to the kind's `prepare`, which checks and seals it for the destination's
//! id (minted here, never taken from the request), and reads show the kind's `public_config`,
//! secrets masked. A secret the kind makes, such as a webhook's signing secret, is shown once as
//! `secret` in the answer that made it, with `Cache-Control: no-store`; nothing else ever shows
//! one. A kind this process does not build answers 501 naming the unit that builds it; a read
//! shows such a destination with `config: null` and says why in `config_error`.
//!
//! A change holds the destination's lock (`destinations_webhook::lock_destination`, shared with
//! the secret rotation) across the read, the kind's `prepare` and the write, so two changes never
//! seal from one read. `status` (`active` or `disabled`) changes in a PATCH of its own;
//! `suspended` is the plan's. A quiet-hours schedule must be one of the tenant's. Changes answer with the
//! destination and how activation went. Replay re-queues the destination's
//! `skipped(destination_changed)` rows for its current config, while it is active.
//!
//! The store audits every write as the principal's. A change whose config the kind sealed with a
//! new secret (`rotate_secret`) is written as a secret rotation, and a PATCH that also changes
//! other members is audited as both, in the write's one transaction.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::event::fact::ContentHash;
use polyzing_core::ids::{ConfigRevision, DestinationId, ScheduleId, TenantId};
use polyzing_core::rules::ast::{MentionId, RouteFormat, RuleDuration};
use polyzing_core::rules::compile::parse_json;
use polyzing_delivery::kinds::{
    ConfigUnreadable, KindOpsRegistry, PrepareError, PreparedConfig, VerifyOutcome,
};
use polyzing_delivery::webhook::ROTATE_SECRET;
use polyzing_delivery::webhook_bodies::WebhookBody;
use polyzing_store::auth::ApiScope;
use polyzing_store::rules::{
    AllowedMentions, DestinationName, DestinationPatch, DestinationStatusChange, NewDestination,
    SealedConfig, StoredDestination,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use super::destinations_webhook::{ConfigWrite, DestinationLock, lock_destination, write_under};
use super::events_in::{ObjectBody, Refusal, read_body};
use super::rules::{
    ApiError, Reply, activation, allow, conflict, internal, invalid, not_found, parse_id,
    store_error, time, with,
};
use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented;
use crate::principal::Principal;
use crate::problem::{FieldError, Problem};

/// Human webhook digests cannot be carried over to Machine, but a preset change can.
/// Derive the key from the full URL hash: the public config's masked URL cannot identify a target.
pub(super) fn stored_target(
    kind: DestinationKind,
    class: DestinationClass,
    target: String,
) -> String {
    if kind == DestinationKind::Webhook && class == DestinationClass::Human {
        ContentHash::of_json(&json!([target, "human"])).to_string()
    } else {
        target
    }
}

/// The shortest digest cadence (A §7.7).
const MIN_DIGEST_EVERY: Duration = Duration::from_secs(5 * 60);

/// The longest digest cadence (A §7.7).
const MAX_DIGEST_EVERY: Duration = Duration::from_secs(24 * 3_600);

/// The most alerts one digest may list. A digest is one message, and the renderers cut it to
/// their own length limits too.
const MAX_DIGEST_ITEMS: u32 = 100;

/// This module's routes:
/// - `GET /v1/destinations`
/// - `POST /v1/destinations`
/// - `GET /v1/destinations/{id}`
/// - `PATCH /v1/destinations/{id}`
/// - `DELETE /v1/destinations/{id}`
/// - `POST /v1/destinations/{id}/verify`
/// - `POST /v1/destinations/{id}/replay`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/destinations", get(list::<S>).post(create::<S>))
        .route(
            "/v1/destinations/{id}",
            get(show::<S>).patch(update::<S>).delete(remove::<S>),
        )
        .route("/v1/destinations/{id}/verify", post(verify::<S>))
        .route("/v1/destinations/{id}/replay", post(replay::<S>))
}

/// `GET /v1/destinations`: `{"destinations": [...]}`, oldest first.
async fn list<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let destinations = ctx.store.destinations(tenant).await.map_err(store_error)?;
    let destinations = destinations
        .iter()
        .map(|destination| {
            let created_at = time(destination.created_at)?;
            let shown = shown(&ctx.destination_kinds, tenant, destination);
            Ok(destination_json(destination, shown, created_at))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(json!({ "destinations": destinations })).into_response())
}

/// `GET /v1/destinations/{id}`.
async fn show<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let destination = stored(&ctx, tenant, parse_id(&id)?).await?;
    let created_at = time(destination.created_at)?;
    let shown = shown(&ctx.destination_kinds, tenant, &destination);
    Ok(Json(destination_json(&destination, shown, created_at)).into_response())
}

/// `POST /v1/destinations`: 201 with the destination, active, and the secret the kind made. A
/// member other than `kind`, `name` and `config` that is left out or `null` takes its default.
/// The answer is built from what was written, never read back, and everything that can fail is
/// done before the write, so a secret the kind made is always shown once it is stored.
async fn create<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    request: Request,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let mut body = members(request).await?;
    let kind = body.required("kind", typed::<DestinationKind>);
    let name = body.required("name", typed::<DestinationName>);
    let config = body.required("config", Ok);
    let class = body.optional("class", typed::<DestinationClass>).flatten();
    let auto_route = body.optional("auto_route", typed::<bool>).flatten();
    let mentions = body.optional("mentions", allowed_mentions).flatten();
    let digest_every = body.optional("digest_every", digest_every).flatten();
    let digest_max_items = body
        .optional("digest_max_items", digest_max_items)
        .flatten();
    let default_format = body
        .optional("default_format", typed::<RouteFormat>)
        .flatten();
    let quiet_schedule = body
        .optional("quiet_schedule", typed::<ScheduleId>)
        .flatten();
    let required = kind
        .zip(name)
        .zip(config)
        .map(|((kind, name), config)| (kind, name, config));
    let (kind, name, config) = body.finish(required).map_err(refused)?;
    let preset = requested_body(kind, &config)?;
    let class = class
        .unwrap_or_else(|| preset.map_or_else(|| kind.default_class(), WebhookBody::default_class));
    check_class(kind, class, preset.unwrap_or_default())?;
    check_format(class, default_format.as_ref(), "/default_format")?;
    if let Some(schedule) = quiet_schedule {
        check_schedule(&ctx, tenant, schedule, "/quiet_schedule").await?;
    }
    let Some(ops) = ctx.destination_kinds.get(kind) else {
        return Err(not_implemented::response(kind_unit(kind)).into());
    };
    let now = ctx.clock.now();
    let created_at = time(now)?;
    let id = DestinationId::new(now);
    let prepared = ops
        .prepare(tenant, id, &config, None)
        .await
        .map_err(|error| config_refused(error, Rotation::NotAsked))?;
    let new = NewDestination {
        id,
        kind,
        class,
        name,
        auto_route: auto_route.unwrap_or(false),
        config: SealedConfig {
            sealed: prepared.sealed,
            target: stored_target(kind, class, prepared.target),
        },
        mentions: mentions.unwrap_or_default(),
        digest_every,
        digest_max_items,
        default_format,
        quiet_schedule,
    };
    let limits = ctx.entitlements.limits(tenant);
    let (_, revision) = ctx
        .store
        .create_destination(tenant, &new, &limits, principal.audit_actor(), now)
        .await
        .map_err(store_error)?;
    let activation = activation(&ctx, tenant, revision).await;
    let shown = Shown {
        config: prepared.public,
        error: Value::Null,
    };
    let body = with(
        destination_json(&created(new, now), shown, created_at),
        activation,
    );
    Ok(revealing(
        StatusCode::CREATED,
        body,
        prepared.reveal.as_ref(),
    ))
}

/// What a PATCH asks to change besides the status.
struct Change {
    name: Option<DestinationName>,
    class: Option<DestinationClass>,
    auto_route: Option<bool>,
    config: Option<Value>,
    mentions: Option<AllowedMentions>,
    digest_every: Option<Option<Duration>>,
    digest_max_items: Option<Option<NonZeroU32>>,
    default_format: Option<Option<RouteFormat>>,
    quiet_schedule: Option<Option<ScheduleId>>,
}

impl Change {
    const fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.class.is_none()
            && self.auto_route.is_none()
            && self.config.is_none()
            && self.mentions.is_none()
            && self.digest_every.is_none()
            && self.digest_max_items.is_none()
            && self.default_format.is_none()
            && self.quiet_schedule.is_none()
    }
}

/// `PATCH /v1/destinations/{id}`: a member left out keeps its value; `null` resets the digest
/// cadence and size to their defaults and clears the default format and quiet schedule, and on
/// any other member is the same as leaving it out. The answer is the destination as the write
/// left it, read in the write's own transaction, and everything that can fail is done before the
/// write, so a secret the kind made is always shown once it is stored.
async fn update<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    request: Request,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let id: DestinationId = parse_id(&id)?;
    let mut body = members(request).await?;
    let change = Change {
        name: body.optional("name", typed::<DestinationName>).flatten(),
        class: body.optional("class", typed::<DestinationClass>).flatten(),
        auto_route: body.optional("auto_route", typed::<bool>).flatten(),
        config: body.optional("config", config_change).flatten(),
        mentions: body.optional("mentions", allowed_mentions).flatten(),
        digest_every: body.clearable("digest_every", digest_every),
        digest_max_items: body.clearable("digest_max_items", digest_max_items),
        default_format: body.clearable("default_format", typed::<RouteFormat>),
        quiet_schedule: body.clearable("quiet_schedule", typed::<ScheduleId>),
    };
    let status = body.optional("status", status_in).flatten();
    let change = body.finish(Some(change)).map_err(refused)?;
    let status = match (status, change.is_empty()) {
        (Some(_), false) => {
            return Err(invalid(
                "/status",
                "change the status in a PATCH of its own, without other members",
            ));
        }
        (None, true) => return Err(invalid("", "nothing to change")),
        (status, _) => status,
    };
    let held = lock_destination(tenant, id).await;
    let current = stored(&ctx, tenant, id).await?;
    // Its creation time never changes; written now, nothing after the write can fail.
    let created_at = time(current.created_at)?;
    let changed = match status {
        Some(status) => {
            // A status write leaves the config alone, so the lock need not outlive it.
            let revision = set_status(&ctx, &principal, &current, status).await?;
            drop(held);
            Changed {
                revision,
                // The status write holds the lock, so no config change came between; the status
                // and reason are the ones it wrote.
                destination: StoredDestination {
                    status,
                    status_reason: None,
                    ..current
                },
                public: None,
                reveal: None,
            }
        }
        None => changed(&ctx, held, &principal, &current, change).await?,
    };
    let activation = activation(&ctx, tenant, changed.revision).await;
    let shown = match changed.public {
        Some(config) => Shown {
            config,
            error: Value::Null,
        },
        None => shown(&ctx.destination_kinds, tenant, &changed.destination),
    };
    let body = with(
        destination_json(&changed.destination, shown, created_at),
        activation,
    );
    Ok(revealing(StatusCode::OK, body, changed.reveal.as_ref()))
}

/// What a change wrote, for its answer.
struct Changed {
    revision: ConfigRevision,
    /// The destination as the change left it.
    destination: StoredDestination,
    /// The public view of the config the change wrote, when it wrote one.
    public: Option<Value>,
    /// A secret the kind made, shown this once.
    reveal: Option<SecretString>,
}

/// Turns `current` on or off for `principal`, unless the plan suspended it.
async fn set_status<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    current: &StoredDestination,
    status: DestinationStatus,
) -> Result<ConfigRevision, ApiError> {
    if current.status == DestinationStatus::Suspended {
        return Err(conflict(
            "The destination is suspended by the plan; its status cannot change.",
        ));
    }
    let change = DestinationStatusChange {
        status,
        reason: None,
    };
    let now = ctx.clock.now();
    ctx.store
        .set_destination_status(
            principal.tenant(),
            current.id,
            &change,
            principal.audit_actor(),
            now,
        )
        .await
        .map_err(store_error)
}

/// Applies `principal`'s `change` to `current` while `held`: the kind seals a new config from the
/// stored one, and the write releases the lock once the store has answered.
async fn changed<S: WebStore>(
    ctx: &AppCtx<S>,
    held: DestinationLock,
    principal: &Principal,
    current: &StoredDestination,
    change: Change,
) -> Result<Changed, ApiError> {
    let tenant = principal.tenant();
    let requested = change
        .config
        .as_ref()
        .map(|config| requested_body(current.kind, config))
        .transpose()?
        .flatten();
    let class = change.class.unwrap_or(current.class);
    if class != current.class || requested.is_some() {
        let preset = if requested.is_none()
            && current.kind == DestinationKind::Webhook
            && class == DestinationClass::Human
        {
            requested_body(
                current.kind,
                &shown(&ctx.destination_kinds, tenant, current).config,
            )?
        } else {
            requested
        };
        check_class(current.kind, class, preset.unwrap_or_default())?;
    }
    let format = change
        .default_format
        .as_ref()
        .unwrap_or(&current.default_format);
    let pointer = if change.default_format.is_some() {
        "/default_format"
    } else {
        "/class"
    };
    check_format(class, format.as_ref(), pointer)?;
    if let Some(Some(schedule)) = change.quiet_schedule {
        check_schedule(ctx, tenant, schedule, "/quiet_schedule").await?;
    }
    let prepared = match &change.config {
        Some(config) => Some(prepare_change(ctx, tenant, current, config).await?),
        None if current.kind == DestinationKind::Webhook && class != current.class => {
            Some(prepare_change(ctx, tenant, current, &json!({})).await?)
        }
        None => None,
    };
    let (config, public, reveal) = match prepared {
        Some(prepared) => (
            Some(SealedConfig {
                sealed: prepared.sealed,
                target: stored_target(current.kind, class, prepared.target),
            }),
            Some(prepared.public),
            prepared.reveal,
        ),
        None => (None, None, None),
    };
    let patch = DestinationPatch {
        name: change.name,
        class: change.class,
        auto_route: change.auto_route,
        config,
        mentions: change.mentions,
        digest_every: change.digest_every,
        digest_max_items: change.digest_max_items,
        default_format: change.default_format,
        quiet_schedule: change.quiet_schedule,
    };
    // A kind reveals a secret only when it made a new one, which for a stored destination is a
    // rotation: audited as one, whatever else the PATCH changes.
    let write = if reveal.is_some() {
        ConfigWrite::SecretRotation
    } else {
        ConfigWrite::Change
    };
    let actor = principal.audit_actor();
    let now = ctx.clock.now();
    let (revision, destination) =
        write_under(Arc::clone(&ctx.store), held, patch, write, actor, now)
            .await
            .map_err(|error| internal(format!("a destination write failed to finish: {error}")))?
            .map_err(store_error)?;
    Ok(Changed {
        revision,
        destination,
        public,
        reveal,
    })
}

/// `new` as the store creates it at `now`: active, at `config_generation` 1.
fn created(new: NewDestination, now: polyzing_core::clock::UtcMillis) -> StoredDestination {
    StoredDestination {
        id: new.id,
        kind: new.kind,
        class: new.class,
        name: new.name,
        auto_route: new.auto_route,
        config_enc: new.config.sealed,
        config_generation: 1,
        status: DestinationStatus::Active,
        status_reason: None,
        mentions: new.mentions,
        digest_every: new.digest_every,
        digest_max_items: new.digest_max_items,
        default_format: new.default_format,
        quiet_schedule: new.quiet_schedule,
        created_at: now,
    }
}

/// The kind's new sealed config for `current` from the `config` a PATCH sent.
async fn prepare_change<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    current: &StoredDestination,
    config: &Value,
) -> Result<PreparedConfig, ApiError> {
    let Some(ops) = ctx.destination_kinds.get(current.kind) else {
        return Err(not_implemented::response(kind_unit(current.kind)).into());
    };
    ops.prepare(tenant, current.id, config, Some(current))
        .await
        .map_err(|error| config_refused(error, Rotation::of(config)))
}

/// `DELETE /v1/destinations/{id}`: 204. Its delivery log stays; its queued rows are skipped.
async fn remove<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let id: DestinationId = parse_id(&id)?;
    let revision = ctx
        .store
        .delete_destination(tenant, id, principal.audit_actor(), ctx.clock.now())
        .await
        .map_err(store_error)?;
    // A 204 carries no body; activation still runs so routes to it stop before the reply.
    activation(&ctx, tenant, revision).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /v1/destinations/{id}/verify`: the kind sends a test message, `{"verified", "detail"}`.
async fn verify<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let destination = stored(&ctx, tenant, parse_id(&id)?).await?;
    let Some(ops) = ctx.destination_kinds.get(destination.kind) else {
        return Err(not_implemented::response(kind_unit(destination.kind)).into());
    };
    let body = match ops.verify(tenant, &destination).await {
        VerifyOutcome::Verified => json!({ "verified": true, "detail": null }),
        VerifyOutcome::Failed { detail } => json!({ "verified": false, "detail": detail }),
    };
    Ok(Json(body).into_response())
}

/// `POST /v1/destinations/{id}/replay`: `{"requeued": n}`, the `skipped(destination_changed)`
/// rows queued again for the current config.
async fn replay<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let tenant = principal.tenant();
    let destination = stored(&ctx, tenant, parse_id(&id)?).await?;
    if destination.status != DestinationStatus::Active {
        return Err(conflict(
            "The destination is not active; turn it on before replaying.",
        ));
    }
    let requeued = ctx
        .store
        .requeue_skipped(tenant, destination.id, ctx.clock.now())
        .await
        .map_err(store_error)?;
    Ok(Json(json!({ "requeued": requeued })).into_response())
}

/// The tenant's destination `id`, or 404.
async fn stored<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: DestinationId,
) -> Result<StoredDestination, ApiError> {
    ctx.store
        .destination(tenant, id)
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)
}

/// `body` with `code`; with the secret the kind made, shown this once and never cached.
fn revealing(code: StatusCode, body: Value, reveal: Option<&SecretString>) -> Response {
    match reveal {
        Some(secret) => {
            let mut fields = Map::new();
            fields.insert("secret".to_owned(), Value::from(secret.expose_secret()));
            (
                code,
                [(CACHE_CONTROL, "no-store")],
                Json(with(body, fields)),
            )
                .into_response()
        }
        None => (code, Json(body)).into_response(),
    }
}

/// The unit that builds a kind's operations, named when this process has none.
const fn kind_unit(kind: DestinationKind) -> &'static str {
    match kind {
        DestinationKind::Webhook => "U16",
        DestinationKind::DiscordWebhook => "U17",
        DestinationKind::DiscordBotChannel => "U17b",
    }
}

fn requested_body(kind: DestinationKind, config: &Value) -> Result<Option<WebhookBody>, ApiError> {
    if kind != DestinationKind::Webhook {
        return Ok(None);
    }
    config
        .get("body")
        .map(|body| {
            WebhookBody::parse(body).ok_or_else(|| invalid("/config/body", WebhookBody::EXPECTED))
        })
        .transpose()
}

/// Canonical webhooks have no digest payload. Discord always notifies a channel, so a Machine
/// class would bypass routing policy meant for human readers.
fn check_class(
    kind: DestinationKind,
    class: DestinationClass,
    preset: WebhookBody,
) -> Result<(), ApiError> {
    let refusal = match (kind, class, preset) {
        (DestinationKind::Webhook, DestinationClass::Human, WebhookBody::Canonical) => Some(
            "canonical webhooks are Machine-class; use text, slack or ntfy for Human-class webhooks",
        ),
        (DestinationKind::DiscordWebhook, DestinationClass::Machine, _) => {
            Some("Discord webhooks are read by people, so they are Human-class")
        }
        (DestinationKind::DiscordBotChannel, DestinationClass::Machine, _) => {
            Some("Discord bot channels are read by people, so they are Human-class")
        }
        _ => None,
    };
    refusal.map_or(Ok(()), |detail| Err(invalid("/class", detail)))
}

/// Refuses `style` and `fields` in the default format of a Machine-class destination, whose
/// payloads always carry the full facts (A §7.5, §7.9).
fn check_format(
    class: DestinationClass,
    format: Option<&RouteFormat>,
    pointer: &str,
) -> Result<(), ApiError> {
    let human_only = format.is_some_and(|format| format.style.is_some() || format.fields.is_some());
    if class == DestinationClass::Machine && human_only {
        return Err(invalid(
            pointer,
            "style and fields apply to Human-class destinations only",
        ));
    }
    Ok(())
}

/// Whether a config change asks for a new secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rotation {
    NotAsked,
    Asked,
}

impl Rotation {
    /// Whether `config` sends `"rotate_secret": true`.
    fn of(config: &Value) -> Self {
        if config.get(ROTATE_SECRET) == Some(&Value::Bool(true)) {
            Self::Asked
        } else {
            Self::NotAsked
        }
    }
}

/// A config the kind refused. When a change asked for a rotation, the kind's refusal of
/// `rotate_secret` conflicts with the stored config (a rotation still in its overlap) and is 409;
/// every other problem is `/validation` under `/config`.
fn config_refused(error: PrepareError, rotation: Rotation) -> ApiError {
    match error {
        PrepareError::Unavailable(detail) => Problem::Unavailable { retry_after: None }
            .response(Some(&format!("The config could not be checked: {detail}.")))
            .into(),
        PrepareError::Store(error) => store_error(error),
        PrepareError::Invalid(problems) => {
            let pointer = format!("/{ROTATE_SECRET}");
            let rotating = problems.iter().find(|problem| problem.pointer == pointer);
            match rotating {
                Some(problem) if rotation == Rotation::Asked => conflict(&problem.detail),
                _ => Problem::Validation(
                    problems
                        .into_iter()
                        .map(|problem| FieldError {
                            pointer: format!("/config{}", problem.pointer),
                            detail: problem.detail,
                        })
                        .collect(),
                )
                .into(),
            }
        }
    }
}

/// A destination's config as the API shows it: the kind's public view, secrets masked, or
/// `null` with `config_error` saying why (`kind_unavailable`, `unreadable`).
struct Shown {
    config: Value,
    error: Value,
}

/// `tenant`'s `destination`'s config as its kind shows it.
fn shown(kinds: &KindOpsRegistry, tenant: TenantId, destination: &StoredDestination) -> Shown {
    let (config, error) = match kinds.get(destination.kind) {
        None => (Value::Null, Value::from("kind_unavailable")),
        Some(ops) => match ops.public_config(tenant, destination) {
            Ok(config) => (config, Value::Null),
            Err(ConfigUnreadable) => {
                tracing::warn!(
                    destination = %destination.id,
                    "api: a destination's config cannot be opened"
                );
                (Value::Null, Value::from("unreadable"))
            }
        },
    };
    Shown { config, error }
}

/// `destination` as the API shows it, with its config `shown` and its `created_at` written
/// beforehand, so showing it cannot fail.
fn destination_json(destination: &StoredDestination, shown: Shown, created_at: Value) -> Value {
    json!({
        "id": destination.id,
        "kind": destination.kind,
        "class": destination.class,
        "name": destination.name.as_str(),
        "auto_route": destination.auto_route,
        "status": destination.status,
        "status_reason": destination.status_reason.as_ref().map(|reason| reason.as_str()),
        "config": shown.config,
        "config_error": shown.error,
        "config_generation": destination.config_generation,
        "mentions": destination.mentions,
        "digest_every": destination.digest_every.map(duration_text),
        "digest_max_items": destination.digest_max_items.map(NonZeroU32::get),
        "default_format": destination.default_format,
        "quiet_schedule": destination.quiet_schedule,
        "created_at": created_at,
    })
}

/// A digest cadence as the API writes it: whole seconds in the largest unit that divides them,
/// such as `1h` or `90m`, so it reads back as the same cadence.
fn duration_text(every: Duration) -> String {
    let seconds = every.as_secs();
    let (amount, unit) = [(86_400, 'd'), (3_600, 'h'), (60, 'm')]
        .into_iter()
        .find(|(size, _)| seconds != 0 && seconds.is_multiple_of(*size))
        .map_or((seconds, 's'), |(size, unit)| (seconds / size, unit));
    format!("{amount}{unit}")
}

// --- Request members -------------------------------------------------------------------------------

/// The members of a request's JSON object body.
pub(super) async fn members(request: Request) -> Result<ObjectBody, ApiError> {
    let body = read_body(request).await.map_err(refused)?;
    ObjectBody::parse(&body).map_err(refused)
}

/// A refusal of the shared body reader as this module's error.
pub(super) fn refused(refusal: Refusal) -> ApiError {
    ApiError::from(refusal.into_response())
}

/// The member `config` of a change, which the kind checks. A `rotate_secret` that is not a
/// boolean is malformed here, so only the kind's refusal of an asked rotation is a conflict.
fn config_change(value: Value) -> Result<Value, FieldError> {
    match value.get(ROTATE_SECRET) {
        Some(flag) if !flag.is_boolean() => Err(FieldError {
            pointer: format!("/{ROTATE_SECRET}"),
            detail: "must be true or false".to_owned(),
        }),
        _ => Ok(value),
    }
}

/// `value` read as a `T`, with the pointer of its first problem relative to the member.
pub(super) fn typed<T: DeserializeOwned>(value: Value) -> Result<T, FieldError> {
    parse_json(&value).map_err(|error| FieldError {
        pointer: error.pointer,
        detail: error.problem.to_string(),
    })
}

/// A problem with the member itself.
fn member_error(detail: impl Into<String>) -> FieldError {
    FieldError {
        pointer: String::new(),
        detail: detail.into(),
    }
}

/// Checks that the quiet-hours schedule a member at `pointer` names is one of the tenant's:
/// `/validation` there otherwise.
pub(super) async fn check_schedule<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    schedule: ScheduleId,
    pointer: &str,
) -> Result<(), ApiError> {
    match ctx
        .store
        .schedule(tenant, schedule)
        .await
        .map_err(store_error)?
    {
        Some(_) => Ok(()),
        None => Err(invalid(pointer, "no such schedule")),
    }
}

/// The mention lists as the API takes them; a list left out is empty.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MentionsIn {
    #[serde(default)]
    roles: Vec<MentionId>,
    #[serde(default)]
    users: Vec<MentionId>,
}

/// The member `mentions`: `{"roles": [...], "users": [...]}`, at most 25 distinct ids each.
fn allowed_mentions(value: Value) -> Result<AllowedMentions, FieldError> {
    let lists: MentionsIn = typed(value)?;
    AllowedMentions::new(lists.roles, lists.users).map_err(|error| member_error(error.to_string()))
}

/// The member `digest_every`: a duration such as `1h`, from 5 minutes to 24 hours.
fn digest_every(value: Value) -> Result<Duration, FieldError> {
    let every = typed::<RuleDuration>(value)?.as_duration();
    if (MIN_DIGEST_EVERY..=MAX_DIGEST_EVERY).contains(&every) {
        Ok(every)
    } else {
        Err(member_error("outside 5m to 24h"))
    }
}

/// The member `digest_max_items`: 1 to [`MAX_DIGEST_ITEMS`].
fn digest_max_items(value: Value) -> Result<NonZeroU32, FieldError> {
    let items = typed::<u32>(value)?;
    NonZeroU32::new(items)
        .filter(|items| items.get() <= MAX_DIGEST_ITEMS)
        .ok_or_else(|| member_error(format!("outside 1 to {MAX_DIGEST_ITEMS}")))
}

/// The member `status`: `active` or `disabled`; the plan sets `suspended`.
fn status_in(value: Value) -> Result<DestinationStatus, FieldError> {
    match typed::<DestinationStatus>(value)? {
        DestinationStatus::Suspended => Err(member_error(
            "suspended is set by the plan; use active or disabled",
        )),
        status => Ok(status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cadences_read_back_in_their_largest_whole_unit() {
        let cases = [
            (300, "5m"),
            (3_600, "1h"),
            (5_400, "90m"),
            (86_400, "1d"),
            (301, "301s"),
            (0, "0s"),
        ];
        for (seconds, text) in cases {
            assert_eq!(duration_text(Duration::from_secs(seconds)), text);
            if seconds > 0 {
                let parsed: RuleDuration = text.parse().unwrap();
                assert_eq!(parsed.as_duration(), Duration::from_secs(seconds));
            }
        }
    }

    #[test]
    fn digest_settings_have_bounds() {
        assert!(digest_every(json!("4m")).is_err());
        assert!(digest_every(json!("299s")).is_err());
        assert_eq!(digest_every(json!("5m")).unwrap(), MIN_DIGEST_EVERY);
        assert_eq!(digest_every(json!("24h")).unwrap(), MAX_DIGEST_EVERY);
        assert!(digest_every(json!("1441m")).is_err());
        assert!(digest_every(json!(3600)).is_err());
        assert!(digest_max_items(json!(0)).is_err());
        assert!(digest_max_items(json!(-1)).is_err());
        assert_eq!(digest_max_items(json!(1)).unwrap().get(), 1);
        assert_eq!(digest_max_items(json!(100)).unwrap().get(), 100);
        assert!(digest_max_items(json!(101)).is_err());
    }
}
