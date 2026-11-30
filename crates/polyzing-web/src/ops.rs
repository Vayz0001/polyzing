//! Operations endpoints: `/healthz` (alive), `/readyz` (migrations done, writer accepting,
//! needed source parts healthy), `/metrics` (loopback or session) and the OpenAPI document
//! (A §8.1, §12).
//!
//! Stub: U11b. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U11b";

/// This module's routes:
/// - `GET /healthz`
/// - `GET /readyz`
/// - `GET /metrics`
/// - `GET /v1/openapi.yaml`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/healthz", get(not_implemented(UNIT)))
        .route("/readyz", get(not_implemented(UNIT)))
        .route("/metrics", get(not_implemented(UNIT)))
        .route("/v1/openapi.yaml", get(not_implemented(UNIT)))
}
