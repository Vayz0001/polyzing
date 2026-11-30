//! The web component: binds `POLYZING_BIND`, builds the `AppCtx` and serves
//! `polyzing_web::server::app` until its stop trigger fires; started last.
//!
//! Stub: U25a fills `start`. Frozen by U00b3: the signature of `start`.

use std::net::SocketAddr;

use metrics_exporter_prometheus::PrometheusHandle;
use polyzing_delivery::kinds::KindOpsRegistry;

use super::{CompleteWebParts, Component, StartCtx, StartError};
use crate::config::core::CoreConfig;

/// The started web component and the address it listens on.
pub struct WebStarted {
    /// The component.
    pub component: Component,
    /// The bound address, which differs from the configured one when its port is 0.
    pub local_addr: SocketAddr,
}

/// Starts the web server with every merged web part and destination kind.
///
/// # Errors
///
/// [`StartError`] when the address cannot be bound.
#[expect(clippy::todo, reason = "stub: U25a")]
pub async fn start(
    _ctx: &StartCtx,
    _cfg: &CoreConfig,
    _parts: CompleteWebParts,
    _kinds: KindOpsRegistry,
    _metrics: PrometheusHandle,
) -> Result<WebStarted, StartError> {
    todo!()
}
