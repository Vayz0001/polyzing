//! The mutes and quiet-hours page (A §9).
//!
//! Stub: U22. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U22";

/// This module's route: `GET /mutes`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/mutes", get(not_implemented(UNIT)))
}
