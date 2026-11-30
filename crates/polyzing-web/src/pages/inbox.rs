//! The inbox: every alert with badges and filters, the sticky system-alert banner and the
//! first-run checklist (A §9).
//!
//! Stub: U20. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U20";

/// This module's route: `GET /`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/", get(not_implemented(UNIT)))
}
