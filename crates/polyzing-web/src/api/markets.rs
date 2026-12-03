//! `GET /v1/markets`: search the market catalogue through `MarketSearch`, for lists and pickers
//! (A §9, milestone 2).
//!
//! `q` is the search text, 1 to 100 characters once trimmed, and `limit` the most hits (1 to
//! 1,000, 100 by default). The answer is `{"markets": [...]}`, best match first. Any credential
//! may search, since the catalogue is public market data; an answer carries Gamma's text as it
//! is, so pages that show it escape it. No catalogue in this process is 503 without
//! `Retry-After`; a catalogue that is syncing, or a Gamma failure, is 503 with it.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::time::Duration;

use axum::extract::{RawQuery, State};
use axum::routing::get;
use axum::{Json, Router};
use polyzing_core::event::json::JsonError;
use polyzing_core::event::kinds::Tag;
use polyzing_core::seams::{MarketHit, MarketQuery, MarketSearchError, MarketSlug};
use polyzing_core::time::format_rfc3339;
use serde_json::{Value, json};

use crate::api::reader::{ApiError, Params, invalid};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::Problem;

/// How long a client waits before searching a catalogue that is unavailable again.
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// This module's route: `GET /v1/markets`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/v1/markets", get(search::<S>))
}

/// `GET /v1/markets?q=&limit=`. The principal is only checked: no scope guards public data.
async fn search<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    _principal: Principal,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let params = Params::parse(query.as_deref(), &["q", "limit"])?;
    let text = params.one::<String>("q")?.unwrap_or_default();
    let query = MarketQuery::new(&text).map_err(|error| invalid("q", error))?;
    let limit = params.limit()?;
    let hits = ctx
        .market_search
        .search(&query, limit)
        .await
        .map_err(search_failure)?;
    let markets = hits.iter().map(hit_json).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "markets": markets })))
}

fn search_failure(error: MarketSearchError) -> ApiError {
    match error {
        MarketSearchError::NotConfigured => ApiError::Explained(
            Problem::Unavailable { retry_after: None },
            "Market search is not configured in this process: no Polymarket source runs.",
        ),
        MarketSearchError::Unavailable => ApiError::Explained(
            Problem::Unavailable {
                retry_after: Some(RETRY_AFTER),
            },
            "The market catalogue is syncing or Gamma failed; retry.",
        ),
    }
}

/// A hit as the API writes it.
fn hit_json(hit: &MarketHit) -> Result<Value, JsonError> {
    let outcomes: Vec<Value> = hit
        .outcomes
        .iter()
        .map(|outcome| json!({"label": outcome.label, "token_id": outcome.token.to_string()}))
        .collect();
    let end_date = hit.end_date.map(format_rfc3339).transpose()?;
    Ok(json!({
        "condition_id": hit.condition_id.to_string(),
        "question": hit.question,
        "slug": hit.slug.as_ref().map(MarketSlug::as_str),
        "outcomes": outcomes,
        "tags": hit.tags.iter().map(Tag::as_str).collect::<Vec<_>>(),
        "closed": hit.closed,
        "end_date": end_date,
    }))
}
