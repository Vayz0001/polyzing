//! The Discord bot page: setup steps and the Compose `secrets:` snippet without a token, the
//! invite URL and installed guilds with one (A §7.4, milestone 2).
//!
//! Stub: U17b. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U17b";

/// This module's route: `GET /discord`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/discord", get(not_implemented(UNIT)))
}
