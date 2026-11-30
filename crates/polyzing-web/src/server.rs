//! The web server: the app with its layers, and serving it with graceful shutdown.
//!
//! Stub: U11b fills both functions: security headers (`crate::headers`), body limits (256 KiB
//! for the API, 64 KiB for forms) and the state on `crate::router::routes`, and serving until
//! the stop signal. Frozen by U00b3: their signatures.

use axum::Router;
use polyzing_core::seams::StopSignal;
use tokio::net::TcpListener;

use crate::ctx::{AppCtx, WebStore};

/// The web application: every route of `crate::router::routes` with the security headers, body
/// limits and `ctx` applied.
#[expect(clippy::todo, reason = "stub: U11b")]
pub fn app<S: WebStore>(_ctx: AppCtx<S>) -> Router {
    todo!()
}

/// Serves `app` on `listener` until `stop` fires, then lets requests in flight finish.
///
/// # Errors
///
/// The listener's I/O error when accepting fails for good.
#[expect(clippy::todo, reason = "stub: U11b")]
pub async fn serve(_listener: TcpListener, _app: Router, _stop: StopSignal) -> std::io::Result<()> {
    todo!()
}
