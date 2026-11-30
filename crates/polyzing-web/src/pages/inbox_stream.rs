//! The inbox's live rows: htmx SSE fragments from `CommittedRead` (A §9).
//!
//! Stub: U20. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U20";

/// This module's route: `GET /inbox/stream`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/inbox/stream", get(not_implemented(UNIT)))
}
