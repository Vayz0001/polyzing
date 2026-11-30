//! The wallet page: seeding status and `Unknown` reasons of a followed wallet's positions (A §9,
//! milestone 2).
//!
//! Stub: U37. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U37";

/// This module's route: `GET /wallets/{wallet}`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/wallets/{wallet}", get(not_implemented(UNIT)))
}
