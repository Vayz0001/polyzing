//! `/v1/keys`: API keys, shown once (A §8.3; session Owner only).
//!
//! Stub: U14. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{delete, get};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U14";

/// This module's routes:
/// - `GET /v1/keys`
/// - `POST /v1/keys`
/// - `DELETE /v1/keys/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/keys",
            get(not_implemented(UNIT)).post(not_implemented(UNIT)),
        )
        .route("/v1/keys/{id}", delete(not_implemented(UNIT)))
}
