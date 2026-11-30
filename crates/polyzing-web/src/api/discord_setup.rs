//! `/v1/discord`: the bot's status and invite URL, and the guild, channel and mentionable-role
//! pickers, through `DiscordSetup` (A §7.4, milestone 2).
//!
//! Stub: U17b. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U17b";

/// This module's routes:
/// - `GET /v1/discord/bot`
/// - `GET /v1/discord/guilds`
/// - `GET /v1/discord/guilds/{guild}/channels`
/// - `GET /v1/discord/guilds/{guild}/roles`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/discord/bot", get(not_implemented(UNIT)))
        .route("/v1/discord/guilds", get(not_implemented(UNIT)))
        .route(
            "/v1/discord/guilds/{guild}/channels",
            get(not_implemented(UNIT)),
        )
        .route(
            "/v1/discord/guilds/{guild}/roles",
            get(not_implemented(UNIT)),
        )
}
