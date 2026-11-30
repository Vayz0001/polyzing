//! `POST /v1/events`: connector ingest, with the key checked before the body is read, body-shape
//! statuses and replies after COMMIT through `IngestSink` (A §8.2).
//!
//! Stub: U14. Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::Router;
use axum::routing::post;

use crate::ctx::{AppCtx, WebStore};
use crate::not_implemented::not_implemented;

/// The unit that builds this module's endpoints.
const UNIT: &str = "U14";

/// This module's route: `POST /v1/events`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/events", post(not_implemented(UNIT)))
}
