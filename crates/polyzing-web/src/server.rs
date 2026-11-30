//! The web server: the app with its layers, and serving it with graceful shutdown.
//!
//! Frozen by U00b3: the signatures of [`app`] and [`serve`].

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::{self, Next};
use axum::response::Response;
use polyzing_core::seams::StopSignal;
use tokio::net::TcpListener;
use tower::{Layer as _, ServiceExt as _};

use crate::ctx::{AppCtx, WebSettings, WebStore};
use crate::headers::{self, Transport};

/// The body cap of API requests, the paths under `/v1` (A §13).
pub const API_BODY_LIMIT: usize = 256 * 1024;

/// The body cap of every other request: the web UI's forms (A §13).
pub const FORM_BODY_LIMIT: usize = 64 * 1024;

/// The web application: every route of `crate::router::routes` with the security headers, body
/// limits and `ctx` applied.
pub fn app<S: WebStore>(ctx: AppCtx<S>) -> Router {
    let settings = Arc::clone(&ctx.settings);
    with_layers(crate::router::routes::<S>().with_state(ctx), &settings)
}

/// `routes` with the body limits and the security headers, which also cover the 404 and 405
/// answers of paths no route claims.
pub fn with_layers(routes: Router, settings: &WebSettings) -> Router {
    let transport = Transport::of(settings.public_url.as_ref());
    routes
        .layer(middleware::from_fn(body_limit))
        .layer(middleware::map_response(
            move |mut response: Response| async move {
                headers::apply(transport, response.headers_mut());
                response
            },
        ))
}

/// Caps the body by path: [`API_BODY_LIMIT`] under `/v1`, [`FORM_BODY_LIMIT`] elsewhere. axum's
/// body extractors answer 413 past the cap.
async fn body_limit(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let limit = if path == "/v1" || path.starts_with("/v1/") {
        API_BODY_LIMIT
    } else {
        FORM_BODY_LIMIT
    };
    let result: Result<Response, Infallible> = DefaultBodyLimit::max(limit)
        .layer(next)
        .oneshot(request)
        .await;
    match result {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// Serves `app` on `listener` until `stop` fires, then lets requests in flight finish.
/// Handlers see the peer address as `ConnectInfo<SocketAddr>` (`/metrics` needs it).
///
/// # Errors
///
/// The listener's I/O error when accepting fails for good.
pub async fn serve(listener: TcpListener, app: Router, stop: StopSignal) -> std::io::Result<()> {
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stop.stopped())
    .await
}
