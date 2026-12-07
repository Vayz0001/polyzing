//! The Discord bot page: setup steps and the Compose `secrets:` snippet without a token, the
//! invite URL and installed guilds with one (A §7.4, milestone 2).
//!
//! Without a bot it suggests a Discord webhook destination first, which needs no bot, then lists
//! the steps to make one: the token goes in a file outside the checkout, readable by the
//! container's UID 65532, handed to PolyZing as a Compose secret through
//! `POLYZING_DISCORD_TOKEN_FILE`, never in the environment (docs/self-hosting.md, "Secret files").
//! With a bot it shows the invite link and the guilds the bot is in that the tenant owns; listing
//! them is what claims, on self-host, the guilds the bot joined since startup. The destination form
//! cannot make a bot channel destination yet, so the page points at the API for that. The page
//! holds nothing secret: the web never has the token. Guild names are Discord's, escaped like every
//! value.
//!
//! Each guild shows its button allowlist (U19b): the roles and users who, besides the members with
//! Manage Server, may press PolyZing's alert buttons there, typed as ids, since listing every role
//! would need Discord reads the pickers do not make. Adding and removing one is the API's own
//! handler, called in process with the page request's credentials (`api_call::call_api`), so its
//! Owner-only and CSRF checks apply unchanged and its refusals are shown on the page.

use askama::Template;
use axum::Router;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::{get, post};
use futures_util::future::join_all;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{BotStatus, ButtonAllow, DiscordSetupError};
use serde::Deserialize;
use serde_json::json;

use super::api_call::call_api;
use super::login::page;
use super::rules::{NoFields, Notice, PageReply, Stop, page_csrf, unreadable_form};
use crate::api::discord_setup::snowflake;
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::about_blank;

/// This module's routes:
/// - `GET /discord`
/// - `POST /discord/guilds/{guild}/button-allowlist`: a role or user allowed
/// - `POST /discord/guilds/{guild}/button-allowlist/{kind}/{id}/delete`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/discord", get(show::<S>))
        .route("/discord/guilds/{guild}/button-allowlist", post(allow::<S>))
        .route(
            "/discord/guilds/{guild}/button-allowlist/{kind}/{id}/delete",
            post(disallow::<S>),
        )
}

/// The Compose lines that hand the bot token to PolyZing as a secret, named as in
/// `docker-compose.example.yml`.
const COMPOSE_SECRET: &str = "services:
  polyzing:
    environment:
      POLYZING_DISCORD_TOKEN_FILE: /run/secrets/polyzing_discord_token
    secrets:
      - polyzing_discord_token

secrets:
  polyzing_discord_token:
    file: /srv/polyzing-secrets/discord_token";

/// A guild the bot is in that the tenant owns, with its button allowlist or why it could not be
/// read.
struct GuildRow {
    id: String,
    name: String,
    allowed: Result<Vec<AllowedRow>, &'static str>,
}

/// A role or user on a guild's button allowlist.
struct AllowedRow {
    /// `role` or `user`, as the API names it.
    kind: &'static str,
    label: &'static str,
    id: String,
}

impl AllowedRow {
    fn of(allow: ButtonAllow) -> Self {
        match allow {
            ButtonAllow::Role(role) => Self {
                kind: "role",
                label: "Role",
                id: role.to_string(),
            },
            ButtonAllow::User(user) => Self {
                kind: "user",
                label: "User",
                id: user.to_string(),
            },
        }
    }
}

/// The bot as the page shows it.
enum Bot {
    /// No token: the setup steps.
    NotConfigured,
    /// The invite link and the tenant's guilds, or why they could not be listed.
    Ready {
        invite: String,
        guilds: Result<Vec<GuildRow>, &'static str>,
    },
}

#[derive(Template)]
#[template(path = "discord_bot.html")]
struct DiscordBotPage {
    csrf: String,
    notice: Option<Notice>,
    bot: Bot,
    compose: &'static str,
}

/// `GET /discord`.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    let csrf = page_csrf(&principal)?;
    render(&ctx, principal.tenant(), csrf, None).await
}

/// The page, with `notice` above it.
async fn render<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    notice: Option<Notice>,
) -> PageReply {
    let bot = match ctx.discord_setup.status() {
        BotStatus::NotConfigured => Bot::NotConfigured,
        BotStatus::Ready { invite_url } => {
            let guilds = match ctx.discord_setup.guilds(tenant).await {
                Ok(guilds) => {
                    let lists = guilds
                        .iter()
                        .map(|guild| ctx.discord_setup.button_allowlist(tenant, guild.id));
                    let lists = join_all(lists).await;
                    Ok(guilds
                        .into_iter()
                        .zip(lists)
                        .map(|(guild, list)| GuildRow {
                            id: guild.id.to_string(),
                            name: guild.name,
                            allowed: list
                                .map(|list| list.into_iter().map(AllowedRow::of).collect())
                                .map_err(allowlist_error),
                        })
                        .collect())
                }
                Err(error) => Err(listing_error(error)),
            };
            Bot::Ready {
                invite: invite_url.to_string(),
                guilds,
            }
        }
    };
    let template = DiscordBotPage {
        csrf,
        notice,
        bot,
        compose: COMPOSE_SECRET,
    };
    Ok(page(StatusCode::OK, &template))
}

/// The add form; the API checks both fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowIn {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    id: String,
}

/// 404, for a path segment that names nothing.
fn not_found() -> Stop {
    Stop::from(about_blank(StatusCode::NOT_FOUND, None))
}

/// The API path of `guild`'s allowlist, the segment checked as sent with the API's own rule, or
/// 404.
fn allowlist_path(guild: &str) -> Result<String, Stop> {
    snowflake(guild).ok_or_else(not_found)?;
    Ok(format!("/v1/discord/guilds/{guild}/button-allowlist"))
}

/// `POST /discord/guilds/{guild}/button-allowlist`: allows a role or user to press the buttons.
async fn allow<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path(guild): Path<String>,
    form: Result<Form<AllowIn>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let uri = allowlist_path(&guild)?;
    let Form(input) = form.map_err(|_| unreadable_form())?;
    let body = json!({"kind": input.kind, "id": input.id.trim()});
    let answer = call_api(&ctx, &headers, Method::POST, &uri, Some(&body)).await?;
    let notice = if answer.is_success() {
        Notice::ok("Allowed to use the buttons in that server.")
    } else {
        answer.refusal("Not allowed")?.0
    };
    render(&ctx, principal.tenant(), csrf, Some(notice)).await
}

/// `POST /discord/guilds/{guild}/button-allowlist/{kind}/{id}/delete`: takes a role or user off
/// the list.
async fn disallow<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    Path((guild, kind, id)): Path<(String, String, String)>,
    form: Result<Form<NoFields>, FormRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let base = allowlist_path(&guild)?;
    if !matches!(kind.as_str(), "role" | "user") || snowflake(&id).is_none() {
        return Err(not_found());
    }
    let uri = format!("{base}/{kind}/{id}");
    let Form(NoFields {}) = form.map_err(|_| unreadable_form())?;
    let answer = call_api(&ctx, &headers, Method::DELETE, &uri, None).await?;
    let notice = if answer.is_success() {
        Notice::ok(
            "Removed: they can no longer use the buttons in that server, unless Manage Server or another entry allows them.",
        )
    } else {
        answer.refusal("Not removed")?.0
    };
    render(&ctx, principal.tenant(), csrf, Some(notice)).await
}

const fn allowlist_error(error: DiscordSetupError) -> &'static str {
    match error {
        DiscordSetupError::NotConfigured => "The Discord bot is not configured in this process.",
        DiscordSetupError::NotInstalled
        | DiscordSetupError::Unavailable
        | DiscordSetupError::AllowlistFull => {
            "The button allowlist could not be read; reload the page to try again."
        }
    }
}

const fn listing_error(error: DiscordSetupError) -> &'static str {
    match error {
        DiscordSetupError::NotConfigured => "The Discord bot is not configured in this process.",
        DiscordSetupError::NotInstalled
        | DiscordSetupError::Unavailable
        | DiscordSetupError::AllowlistFull => {
            "Discord could not be reached to list the bot's servers; reload the page to try again."
        }
    }
}
