//! `POST /v1/destinations/{id}/rotate-secret`: a webhook's new signing secret, shown once; both
//! secrets sign for 24 h (A §7.5).
//!
//! Stub: U16. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::post;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U16";

/// This module's route: `POST /v1/destinations/{id}/rotate-secret`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route(
        "/v1/destinations/{id}/rotate-secret",
        post(not_implemented(UNIT)),
    )
}
