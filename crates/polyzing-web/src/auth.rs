//! Login and logout: argon2id verification, lockout after 5 attempts per minute per IP and
//! account, a new session id on login (A §9).
//!
//! Stub: U11a. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::post;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U11a";

/// This module's routes:
/// - `POST /login`
/// - `POST /logout`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/login", post(not_implemented(UNIT)))
        .route("/logout", post(not_implemented(UNIT)))
}
