//! `/v1/lists` and their members: follow and unfollow (A §8.1).
//!
//! Stub: U21a. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{delete, get, post};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U21a";

/// This module's routes:
/// - `GET /v1/lists`
/// - `POST /v1/lists`
/// - `GET /v1/lists/{id}`
/// - `PATCH /v1/lists/{id}`
/// - `DELETE /v1/lists/{id}`
/// - `POST /v1/lists/{id}/members`
/// - `DELETE /v1/lists/{id}/members/{member}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/lists",
            get(not_implemented(UNIT)).post(not_implemented(UNIT)),
        )
        .route(
            "/v1/lists/{id}",
            get(not_implemented(UNIT))
                .patch(not_implemented(UNIT))
                .delete(not_implemented(UNIT)),
        )
        .route("/v1/lists/{id}/members", post(not_implemented(UNIT)))
        .route(
            "/v1/lists/{id}/members/{member}",
            delete(not_implemented(UNIT)),
        )
}
