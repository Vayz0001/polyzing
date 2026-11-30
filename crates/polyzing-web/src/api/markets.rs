//! `GET /v1/markets`: search the market catalogue through `MarketSearch`, for lists and pickers
//! (A §9, milestone 2).
//!
//! Stub: U37. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U37";

/// This module's route: `GET /v1/markets`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/markets", get(not_implemented(UNIT)))
}
