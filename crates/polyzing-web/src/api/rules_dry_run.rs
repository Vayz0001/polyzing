//! `POST /v1/rules/dry-run` over stored events with its coverage, and `GET /v1/events/{id}/explain`
//! (A §6.8, milestone 2).
//!
//! Stub: U48. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{get, post};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U48";

/// This module's routes:
/// - `POST /v1/rules/dry-run`
/// - `GET /v1/events/{id}/explain`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/rules/dry-run", post(not_implemented(UNIT)))
        .route("/v1/events/{id}/explain", get(not_implemented(UNIT)))
}
