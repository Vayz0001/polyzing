//! Embedded assets (htmx and its SSE extension, vendored with recorded sha256) served under
//! hashed long-cache names (A §9).
//!
//! Stub: U11b. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U11b";

/// This module's route: `GET /assets/{file}`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/assets/{file}", get(not_implemented(UNIT)))
}
