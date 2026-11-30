//! The destination pages: Discord webhooks and webhooks, class, `auto_route`, digest cadence,
//! format, quiet schedule, verify and the ops destination (A §9); U49 adds webhook body presets
//! (milestone 3).
//!
//! Stub: U22. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U22";

/// This module's routes:
/// - `GET /destinations`
/// - `GET /destinations/new`
/// - `GET /destinations/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/destinations", get(not_implemented(UNIT)))
        .route("/destinations/new", get(not_implemented(UNIT)))
        .route("/destinations/{id}", get(not_implemented(UNIT)))
}
