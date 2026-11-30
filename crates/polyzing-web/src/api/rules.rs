//! `/v1/rules`: create, save versions, validate, status changes incl. shadow and promote, versions
//! and the synthetic test alert; saves return after activation or with both revisions (A §6.3,
//! §8.1).
//!
//! Stub: U21a. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{get, post};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U21a";

/// This module's routes:
/// - `GET /v1/rules`
/// - `POST /v1/rules`
/// - `POST /v1/rules/validate`
/// - `GET /v1/rules/{id}`
/// - `PUT /v1/rules/{id}`
/// - `DELETE /v1/rules/{id}`
/// - `POST /v1/rules/{id}/status`
/// - `GET /v1/rules/{id}/versions`
/// - `POST /v1/rules/{id}/test`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/rules",
            get(not_implemented(UNIT)).post(not_implemented(UNIT)),
        )
        .route("/v1/rules/validate", post(not_implemented(UNIT)))
        .route(
            "/v1/rules/{id}",
            get(not_implemented(UNIT))
                .put(not_implemented(UNIT))
                .delete(not_implemented(UNIT)),
        )
        .route("/v1/rules/{id}/status", post(not_implemented(UNIT)))
        .route("/v1/rules/{id}/versions", get(not_implemented(UNIT)))
        .route("/v1/rules/{id}/test", post(not_implemented(UNIT)))
}
