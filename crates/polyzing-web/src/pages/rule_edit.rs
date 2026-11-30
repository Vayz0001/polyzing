//! The rule editor in sections: trigger and where as a preset form or raw JSON, severity tiers,
//! frequency and routes as forms (A §9); U48 adds dry run, explain and shadow (milestone 2).
//!
//! Stub: U21d. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U21d";

/// This module's routes:
/// - `GET /rules/new`
/// - `GET /rules/{id}/edit`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/rules/new", get(not_implemented(UNIT)))
        .route("/rules/{id}/edit", get(not_implemented(UNIT)))
}
