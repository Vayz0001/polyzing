//! `GET /v1/events`: pull the tenant's connector and system events after a cursor (A §8.1).
//!
//! The body is `{"events": [EventPayload...], "next", "more", "gap"}`: page with `next` as
//! `?after=` while `more` is set. Without `after` the pull starts at the oldest retained event and
//! reports no gap. A cursor below the topic's retention mark gets `gap: true`, and the page still
//! holds every event that outlived the prune (A §7.6, §10.4); its `next` remembers the prune, so
//! the gap is reported once.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use axum::extract::{RawQuery, State};
use axum::routing::get;
use axum::{Json, Router};
use polyzing_store::auth::ApiScope;
use polyzing_store::events::EventFilter;
use serde_json::Value;

use crate::api::reader::{ApiError, Params, StreamQuery, Topics, page_json, pull};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;

/// This module's route: `GET /v1/events`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/events", get(list::<S>))
}

async fn list<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    principal.require(ApiScope::EventsRead)?;
    let params = Params::parse(query.as_deref(), &["after", "limit", "kinds", "sources"])?;
    let query = StreamQuery {
        topics: Topics::Events,
        events: EventFilter {
            kinds: params.list("kinds")?,
            sources: params.list("sources")?,
        },
        rules: Vec::new(),
        min_severity: None,
    };
    let page = pull(
        ctx.committed.as_ref(),
        principal.tenant(),
        &query,
        params.after()?,
        params.limit()?,
    )
    .await?;
    Ok(Json(page_json("events", page)))
}
