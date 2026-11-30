//! `GET /v1/events`: pull the tenant's connector and system events after a cursor (A §8.1).
//!
//! Stub: U18. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U18";

/// This module's route: `GET /v1/events`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/events", get(not_implemented(UNIT)))
}
