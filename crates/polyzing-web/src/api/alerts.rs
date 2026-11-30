//! `/v1/alerts`: pull alerts, their transitions and delivery log, and acknowledge system alerts
//! and flood trips through `EngineControl::acknowledge_flood` (A §8.1, §6.5).
//!
//! Stub: U18. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{get, post};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U18";

/// This module's routes:
/// - `GET /v1/alerts`
/// - `GET /v1/alerts/{id}`
/// - `GET /v1/alerts/{id}/transitions`
/// - `GET /v1/alerts/{id}/deliveries`
/// - `POST /v1/alerts/{id}/ack`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/v1/alerts", get(not_implemented(UNIT)))
        .route("/v1/alerts/{id}", get(not_implemented(UNIT)))
        .route("/v1/alerts/{id}/transitions", get(not_implemented(UNIT)))
        .route("/v1/alerts/{id}/deliveries", get(not_implemented(UNIT)))
        .route("/v1/alerts/{id}/ack", post(not_implemented(UNIT)))
}
