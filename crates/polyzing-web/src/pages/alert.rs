//! The alert page: facts, rule version, transitions, deliveries with reasons and one-click mutes
//! (A §9).
//!
//! Stub: U20. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U20";

/// This module's route: `GET /alerts/{id}`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/alerts/{id}", get(not_implemented(UNIT)))
}
