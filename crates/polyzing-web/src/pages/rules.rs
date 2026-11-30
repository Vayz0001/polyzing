//! The rules list with counters, status and snooze (A §9).
//!
//! Stub: U21b. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U21b";

/// This module's route: `GET /rules`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/rules", get(not_implemented(UNIT)))
}
