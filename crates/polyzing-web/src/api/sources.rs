//! `/v1/sources`: connector sources and their test event (A §8.1; session Owner only).
//!
//! Stub: U14. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{get, post};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U14";

/// This module's routes:
/// - `GET /v1/sources`
/// - `POST /v1/sources`
/// - `GET /v1/sources/{id}`
/// - `PATCH /v1/sources/{id}`
/// - `DELETE /v1/sources/{id}`
/// - `POST /v1/sources/{id}/test-event`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/sources",
            get(not_implemented(UNIT)).post(not_implemented(UNIT)),
        )
        .route(
            "/v1/sources/{id}",
            get(not_implemented(UNIT))
                .patch(not_implemented(UNIT))
                .delete(not_implemented(UNIT)),
        )
        .route("/v1/sources/{id}/test-event", post(not_implemented(UNIT)))
}
