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

use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use polyzing_core::seams::{BotStatus, DiscordSetupError};

use super::login::page;
use super::rules::{PageReply, page_csrf};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;

/// This module's route: `GET /discord`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/discord", get(show::<S>))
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

/// A guild the bot is in that the tenant owns.
struct GuildRow {
    id: String,
    name: String,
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
    bot: Bot,
    compose: &'static str,
}

/// `GET /discord`.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let bot = match ctx.discord_setup.status() {
        BotStatus::NotConfigured => Bot::NotConfigured,
        BotStatus::Ready { invite_url } => {
            let guilds = match ctx.discord_setup.guilds(principal.tenant()).await {
                Ok(guilds) => Ok(guilds
                    .into_iter()
                    .map(|guild| GuildRow {
                        id: guild.id.to_string(),
                        name: guild.name,
                    })
                    .collect()),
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
        bot,
        compose: COMPOSE_SECRET,
    };
    Ok(page(StatusCode::OK, &template))
}

const fn listing_error(error: DiscordSetupError) -> &'static str {
    match error {
        DiscordSetupError::NotConfigured => "The Discord bot is not configured in this process.",
        DiscordSetupError::NotInstalled | DiscordSetupError::Unavailable => {
            "Discord could not be reached to list the bot's servers; reload the page to try again."
        }
    }
}
