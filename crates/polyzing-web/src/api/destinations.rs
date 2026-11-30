//! `/v1/destinations`: create, list, get, change and delete through the `DestinationKindOps` of
//! each kind, verify, and replay of `skipped(destination_changed)` rows (A §7.1, §8.1).
//!
//! Stub: U21c. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{get, post};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U21c";

/// This module's routes:
/// - `GET /v1/destinations`
/// - `POST /v1/destinations`
/// - `GET /v1/destinations/{id}`
/// - `PATCH /v1/destinations/{id}`
/// - `DELETE /v1/destinations/{id}`
/// - `POST /v1/destinations/{id}/verify`
/// - `POST /v1/destinations/{id}/replay`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/destinations",
            get(not_implemented(UNIT)).post(not_implemented(UNIT)),
        )
        .route(
            "/v1/destinations/{id}",
            get(not_implemented(UNIT))
                .patch(not_implemented(UNIT))
                .delete(not_implemented(UNIT)),
        )
        .route("/v1/destinations/{id}/verify", post(not_implemented(UNIT)))
        .route("/v1/destinations/{id}/replay", post(not_implemented(UNIT)))
}
