//! First-boot setup: `/setup` requires the one-time token from `data_dir/setup-token`, sets the
//! Owner's password and deletes the token (A §9).
//!
//! Stub: U11a. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::get;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U11a";

/// This module's routes:
/// - `GET /setup`
/// - `POST /setup`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route(
        "/setup",
        get(not_implemented(UNIT)).post(not_implemented(UNIT)),
    )
}
