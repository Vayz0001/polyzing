//! `/v1/tenant`: the ops destination and the default quiet schedule (A §8.1; session Owner only).
//!
//! Stub: U21c. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U21c";

/// This module's routes:
/// - `GET /v1/tenant`
/// - `PATCH /v1/tenant`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route(
        "/v1/tenant",
        get(not_implemented(UNIT)).patch(not_implemented(UNIT)),
    )
}
