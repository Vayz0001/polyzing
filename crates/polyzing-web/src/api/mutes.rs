//! `/v1/mutes`: mutes with subject, target, `spare_at` and expiry; rule snooze is a rule mute on
//! `human` (A §6.1).
//!
//! Stub: U21a. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::{delete, get};

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U21a";

/// This module's routes:
/// - `GET /v1/mutes`
/// - `POST /v1/mutes`
/// - `DELETE /v1/mutes/{id}`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route(
            "/v1/mutes",
            get(not_implemented(UNIT)).post(not_implemented(UNIT)),
        )
        .route("/v1/mutes/{id}", delete(not_implemented(UNIT)))
}
