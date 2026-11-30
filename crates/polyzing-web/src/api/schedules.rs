//! `/v1/schedules`: quiet-hours schedules (A §7.7).
//!
//! Stub: U23. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U23";

/// This module's routes:
/// - `GET /v1/schedules`
/// - `POST /v1/schedules`
/// - `GET /v1/schedules/{id}`
/// - `PUT /v1/schedules/{id}`
/// - `DELETE /v1/schedules/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/schedules",
            get(not_implemented(UNIT)).post(not_implemented(UNIT)),
        )
        .route(
            "/v1/schedules/{id}",
            get(not_implemented(UNIT))
                .put(not_implemented(UNIT))
                .delete(not_implemented(UNIT)),
        )
}
