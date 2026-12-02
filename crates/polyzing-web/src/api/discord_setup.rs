//! `/v1/discord`: the bot's status and invite URL, and the guild, channel and mentionable-role
//! pickers, through `DiscordSetup` (A §7.4, milestone 2).
//!
//! Every endpoint needs `destinations:manage`. Ids are Discord's, as decimal strings. A guild the
//! tenant does not own answers 404, as an unknown or malformed id does, so an answer never says
//! another tenant owns it. Without a bot the listings answer `/conflict` saying so, and the status
//! says `not_configured`; a failed Discord or store call answers `/unavailable`, its cause logged
//! by the setup helpers, never sent.

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use polyzing_core::seams::{BotStatus, DiscordGuildId, DiscordSetupError};
use polyzing_store::auth::ApiScope;
use serde_json::{Value, json};

use super::rules::{ApiError, Reply, allow, conflict, not_found, parse_id};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// This module's routes:
/// - `GET /v1/discord/bot`
/// - `GET /v1/discord/guilds`
/// - `GET /v1/discord/guilds/{guild}/channels`
/// - `GET /v1/discord/guilds/{guild}/roles`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/discord/bot", get(bot::<S>))
        .route("/v1/discord/guilds", get(guilds::<S>))
        .route("/v1/discord/guilds/{guild}/channels", get(channels::<S>))
        .route("/v1/discord/guilds/{guild}/roles", get(roles::<S>))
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
        DiscordSetupError::Unavailable => Problem::Unavailable { retry_after: None }
            .response(Some("Discord is unavailable; try again later"))
            .into(),
    }
}
