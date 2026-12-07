//! `/v1/discord`: the bot's status and invite URL, the guild, channel and mentionable-role
//! pickers, and each guild's button allowlist, through `DiscordSetup` (A §7.4, milestone 2).
//!
//! The pickers need `destinations:manage`. The button allowlist, who besides the members with
//! Manage Server may press PolyZing's message buttons in a guild (U19b), decides who may act for
//! the tenant in Discord, so only the Owner's session reads and edits it, as with tenant
//! settings. An entry is `{"kind": "role" | "user", "id": "<snowflake>"}`: the id is decimal
//! digits without a leading zero, 1 to 2^63 - 1, and a role may not be the guild's @everyone, whose
//! id is the guild's own; anything else, and any other member, is refused with its pointer.
//!
//! Ids are Discord's, as decimal strings. A guild the tenant does not own answers 404, as an
//! unknown or malformed id does, so an answer never says another tenant owns it. Without a bot the
//! listings answer `/conflict` saying so, and the status says `not_configured`; a failed Discord
//! or store call answers `/unavailable`, its cause logged by the setup helpers, never sent.

use std::num::NonZeroU64;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get};
use axum::{Json, Router};
use polyzing_core::seams::{
    BotStatus, ButtonAllow, DiscordGuildId, DiscordRoleId, DiscordSetupError, DiscordUserId,
    MAX_BUTTON_ALLOWS,
};
use polyzing_store::auth::ApiScope;
use serde::Deserialize;
use serde_json::{Value, json};

use super::rules::{
    ApiError, Reply, allow, conflict, invalid, not_found, parse_body, parse_id, read_json,
};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// This module's routes:
/// - `GET /v1/discord/bot`
/// - `GET /v1/discord/guilds`
/// - `GET /v1/discord/guilds/{guild}/channels`
/// - `GET /v1/discord/guilds/{guild}/roles`
/// - `GET /v1/discord/guilds/{guild}/button-allowlist`
/// - `POST /v1/discord/guilds/{guild}/button-allowlist`
/// - `DELETE /v1/discord/guilds/{guild}/button-allowlist/{kind}/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/discord/bot", get(bot::<S>))
        .route("/v1/discord/guilds", get(guilds::<S>))
        .route("/v1/discord/guilds/{guild}/channels", get(channels::<S>))
        .route("/v1/discord/guilds/{guild}/roles", get(roles::<S>))
        .route(
            "/v1/discord/guilds/{guild}/button-allowlist",
            get(allowlist::<S>).post(add_allowed::<S>),
        )
        .route(
            "/v1/discord/guilds/{guild}/button-allowlist/{kind}/{id}",
            delete(remove_allowed::<S>),
        )
}

/// `GET /v1/discord/bot`: `{"status": "not_configured"}`, or `{"status": "ready",
/// "invite_url": ...}`.
async fn bot<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let status = match ctx.discord_setup.status() {
        BotStatus::NotConfigured => json!({"status": "not_configured"}),
        BotStatus::Ready { invite_url } => {
            json!({"status": "ready", "invite_url": invite_url.as_str()})
        }
    };
    Ok(Json(status).into_response())
}

/// `GET /v1/discord/guilds`: `{"guilds": [{"id", "name"}]}`, the bot's guilds the tenant owns.
async fn guilds<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let guilds = ctx
        .discord_setup
        .guilds(principal.tenant())
        .await
        .map_err(refused)?;
    let guilds: Vec<Value> = guilds
        .iter()
        .map(|guild| entry(guild.id.to_string(), &guild.name))
        .collect();
    Ok(Json(json!({ "guilds": guilds })).into_response())
}

/// `GET /v1/discord/guilds/{guild}/channels`: `{"channels": [{"id", "name"}]}`, the text
/// channels the bot can post in.
async fn channels<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(guild): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let guild: DiscordGuildId = parse_id(&guild)?;
    let channels = ctx
        .discord_setup
        .channels(principal.tenant(), guild)
        .await
        .map_err(refused)?;
    let channels: Vec<Value> = channels
        .iter()
        .map(|channel| entry(channel.id.to_string(), &channel.name))
        .collect();
    Ok(Json(json!({ "channels": channels })).into_response())
}

/// `GET /v1/discord/guilds/{guild}/roles`: `{"roles": [{"id", "name"}]}`, the mentionable roles.
async fn roles<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(guild): Path<String>,
) -> Reply {
    allow(&principal, ApiScope::DestinationsManage)?;
    let guild: DiscordGuildId = parse_id(&guild)?;
    let roles = ctx
        .discord_setup
        .mentionable_roles(principal.tenant(), guild)
        .await
        .map_err(refused)?;
    let roles: Vec<Value> = roles
        .iter()
        .map(|role| entry(role.id.to_string(), &role.name))
        .collect();
    Ok(Json(json!({ "roles": roles })).into_response())
}

/// An allowlist entry's kind, as the API names it.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AllowKind {
    Role,
    User,
}

/// The body of `POST .../button-allowlist`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowIn {
    kind: AllowKind,
    id: String,
}

/// `GET /v1/discord/guilds/{guild}/button-allowlist`: `{"roles": [id], "users": [id]}`, each
/// ascending.
async fn allowlist<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(guild): Path<String>,
) -> Reply {
    owner_only(&principal)?;
    let guild = allowlist_guild(&guild)?;
    let list = ctx
        .discord_setup
        .button_allowlist(principal.tenant(), guild)
        .await
        .map_err(refused)?;
    Ok(Json(allowlist_json(&list)).into_response())
}

/// `POST /v1/discord/guilds/{guild}/button-allowlist`: adds one role or user, once however
/// often it is posted, and answers with the list.
async fn add_allowed<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(guild): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Reply {
    owner_only(&principal)?;
    let tenant = principal.tenant();
    let guild = allowlist_guild(&guild)?;
    let input: AllowIn = parse_body(&read_json(body)?)?;
    let allow = allowed_entry(input.kind, &input.id, guild).ok_or_else(|| {
        invalid(
            "/id",
            "a Discord id: decimal digits from 1 to 9223372036854775807, and not the guild's own id for a role (@everyone)",
        )
    })?;
    ctx.discord_setup
        .allow_buttons(tenant, guild, allow)
        .await
        .map_err(refused)?;
    let list = ctx
        .discord_setup
        .button_allowlist(tenant, guild)
        .await
        .map_err(refused)?;
    Ok(Json(allowlist_json(&list)).into_response())
}

/// `DELETE /v1/discord/guilds/{guild}/button-allowlist/{kind}/{id}`: 204, or 404 when it is not
/// on the list.
async fn remove_allowed<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path((guild, kind, id)): Path<(String, String, String)>,
) -> Reply {
    owner_only(&principal)?;
    let guild = allowlist_guild(&guild)?;
    let kind = match kind.as_str() {
        "role" => AllowKind::Role,
        "user" => AllowKind::User,
        _ => return Err(not_found()),
    };
    let allow = allowed_entry(kind, &id, guild).ok_or_else(not_found)?;
    let removed = ctx
        .discord_setup
        .disallow_buttons(principal.tenant(), guild, allow)
        .await
        .map_err(refused)?;
    if removed {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(not_found())
    }
}

/// A Discord id as the allowlist routes and the bot page take it, checked as sent: decimal digits
/// without a sign or a leading zero, from 1 to 2^63 - 1, the range the store keeps a snowflake in.
/// Any other spelling names nothing, so an id reaches the store one way only.
pub(crate) fn snowflake(text: &str) -> Option<NonZeroU64> {
    let canonical =
        !text.starts_with('0') && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let id = text.parse::<i64>().ok().filter(|_| canonical)?;
    NonZeroU64::new(u64::try_from(id).ok()?)
}

/// The guild of an allowlist path segment; anything but a [`snowflake`] is 404.
fn allowlist_guild(text: &str) -> Result<DiscordGuildId, ApiError> {
    snowflake(text)
        .map(DiscordGuildId::from)
        .ok_or_else(not_found)
}

/// The allowlist entry `kind` and `id` name in `guild`, or `None`. A role with the guild's own
/// id is @everyone, which Discord never lists among a member's roles, so it would allow nobody.
fn allowed_entry(kind: AllowKind, id: &str, guild: DiscordGuildId) -> Option<ButtonAllow> {
    let id = snowflake(id)?;
    match kind {
        AllowKind::Role if id.get() == guild.get() => None,
        AllowKind::Role => Some(ButtonAllow::Role(DiscordRoleId::from(id))),
        AllowKind::User => Some(ButtonAllow::User(DiscordUserId::from(id))),
    }
}

/// The allowlist as the API shows it: role ids and user ids, as decimal strings.
fn allowlist_json(list: &[ButtonAllow]) -> Value {
    let mut roles = Vec::new();
    let mut users = Vec::new();
    for allow in list {
        match allow {
            ButtonAllow::Role(role) => roles.push(role.to_string()),
            ButtonAllow::User(user) => users.push(user.to_string()),
        }
    }
    json!({ "roles": roles, "users": users })
}

/// Refuses every principal but the Owner's session: the allowlist decides who acts for the
/// tenant in Discord, so it is never changed with a key.
fn owner_only(principal: &Principal) -> Result<(), ApiError> {
    principal.owner().map(drop).map_err(|problem| {
        problem
            .response(Some(
                "The Discord button allowlist is managed from the Owner's session.",
            ))
            .into()
    })
}

fn entry(id: String, name: &str) -> Value {
    json!({ "id": id, "name": name })
}

/// A listing's refusal as the API answers it.
fn refused(error: DiscordSetupError) -> ApiError {
    match error {
        DiscordSetupError::NotConfigured => conflict(
            "the Discord bot is not configured: set POLYZING_DISCORD_TOKEN_FILE, or use a Discord webhook destination",
        ),
        DiscordSetupError::NotInstalled => not_found(),
        DiscordSetupError::AllowlistFull => conflict(&format!(
            "the guild's button allowlist holds {MAX_BUTTON_ALLOWS} roles and users already; remove one first"
        )),
        DiscordSetupError::Unavailable => Problem::Unavailable { retry_after: None }
            .response(Some("Discord is unavailable; try again later"))
            .into(),
    }
}
