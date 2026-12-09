//! Typed `/markets/keyset` calls with both versions, `include_tag`, `_cb`, the incremental
//! orderings, reads by condition ("Gamma by id", A §3.2), and connect retries for TLS resets
//! (A §3.5, §3.11).
//!
//! Every read asks for `version=v1&version=v2` (Gamma's default has changed under its own docs)
//! and `include_tag=true`, and carries `_cb` because Gamma's CDN caches listings for 300 s.
//! About half of fresh handshakes to Gamma's CDN are reset; the Polymarket HTTP client retries
//! them within its deadline and keeps connections pooled. Pages come from the `/markets` budget,
//! and 429 and 503 honour `Retry-After` as the Data API client does.

use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_core::ids::ConditionId;
use polyzing_core::seams::GammaOrder;
use polyzing_net::budget::{Budget, GAMMA_MARKETS};
use polyzing_net::http::HttpClient;
use url::Url;

use super::types::{GammaCursor, GammaPage, parse_markets};
use crate::data_api::client::{ApiError, Fetcher, InvalidOrigin, count_rejected};
use crate::data_api::types::ParseNotes;

/// A `/markets/keyset` page size: 1 to 100 markets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GammaLimit(u8);

impl GammaLimit {
    /// 100 markets, the most Gamma allows.
    pub const MAX: Self = Self(100);

    /// 20 markets: the catalogue's incremental reads, sized to what is new between two of
    /// them.
    pub const INCREMENTAL: Self = Self(20);

    /// One market: the newest of an ordering, and nothing else.
    pub const ONE: Self = Self(1);

    /// `markets` markets, or `None` outside 1 to 100.
    #[must_use]
    pub const fn new(markets: u8) -> Option<Self> {
        if markets == 0 || markets > Self::MAX.0 {
            None
        } else {
            Some(Self(markets))
        }
    }

    /// The number of markets.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Which markets a keyset walk lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GammaListing {
    /// Every open market (`closed=false`), for the catalogue sync.
    Open,
    /// Newest first by one ordering, for the incremental reads: open markets by `updatedAt` or
    /// `createdAt`, closed ones by `closedTime`.
    Newest(GammaOrder),
}

/// 1 to 100 distinct conditions for one read by condition, in first-seen order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GammaConditions(Vec<ConditionId>);

impl GammaConditions {
    /// The most conditions one read takes: Gamma's limit per identifier filter.
    pub const MAX: usize = 100;

    /// The distinct conditions of `conditions`, or `None` for none or more than
    /// [`Self::MAX`].
    #[must_use]
    pub fn new(conditions: impl IntoIterator<Item = ConditionId>) -> Option<Self> {
        let mut kept: Vec<ConditionId> = Vec::new();
        for condition in conditions {
            if kept.contains(&condition) {
                continue;
            }
            if kept.len() == Self::MAX {
                return None;
            }
            kept.push(condition);
        }
        (!kept.is_empty()).then_some(Self(kept))
    }

    /// The conditions.
    #[must_use]
    pub fn conditions(&self) -> &[ConditionId] {
        &self.0
    }
}

/// The Gamma client. Clones share connections and budgets.
#[derive(Clone, Debug)]
pub struct GammaClient {
    fetch: Fetcher,
}

impl GammaClient {
    /// A client of Gamma at `origin` (`https://gamma-api.polymarket.com`, or a fake's), sending
    /// through `http` (a Polymarket client), taking pages from `budget` (which must hold
    /// [`GAMMA_MARKETS`]) and waiting on `clock`.
    ///
    /// # Errors
    ///
    /// [`InvalidOrigin`] when `origin` is more than an http or https origin.
    pub fn new(
        http: HttpClient,
        origin: Url,
        budget: Arc<Budget>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, InvalidOrigin> {
        Fetcher::new(http, origin, budget, clock).map(|fetch| Self { fetch })
    }

    /// One page of `listing`; `cursor` continues the walk from the previous page's
    /// [`GammaPage::next`], with the same listing and limit.
    ///
    /// # Errors
    ///
    /// [`ApiError`] when the page could not be read.
    pub async fn markets(
        &self,
        listing: GammaListing,
        limit: GammaLimit,
        cursor: Option<&GammaCursor>,
    ) -> Result<GammaPage, ApiError> {
        let mut params = vec![
            ("version", "v1".to_owned()),
            ("version", "v2".to_owned()),
            ("include_tag", "true".to_owned()),
            ("limit", limit.get().to_string()),
        ];
        let (closed, order) = match listing {
            GammaListing::Open => ("false", None),
            GammaListing::Newest(GammaOrder::UpdatedAt) => ("false", Some("updatedAt")),
            GammaListing::Newest(GammaOrder::CreatedAt) => ("false", Some("createdAt")),
            GammaListing::Newest(GammaOrder::ClosedTime) => ("true", Some("closedTime")),
        };
        params.push(("closed", closed.to_owned()));
        if let Some(order) = order {
            params.push(("order", order.to_owned()));
            params.push(("ascending", "false".to_owned()));
        }
        if let Some(cursor) = cursor {
            params.push(("after_cursor", cursor.as_str().to_owned()));
        }
        self.read(params).await
    }

    /// The markets of `conditions`, open or closed (`closed=any`, which Gamma allows only
    /// with an identifier filter): "Gamma by id". One condition is one market, so they fit one
    /// page and no cursor is followed.
    ///
    /// # Errors
    ///
    /// [`ApiError`] when the page could not be read.
    pub async fn markets_by_condition(
        &self,
        conditions: &GammaConditions,
    ) -> Result<GammaPage, ApiError> {
        let mut params = vec![
            ("version", "v1".to_owned()),
            ("version", "v2".to_owned()),
            ("include_tag", "true".to_owned()),
            ("limit", GammaLimit::MAX.get().to_string()),
            ("closed", "any".to_owned()),
        ];
        params.extend(
            conditions
                .conditions()
                .iter()
                .map(|condition| ("condition_ids", condition.to_string())),
        );
        self.read(params).await
    }

    /// One `/markets/keyset` page with `params` and a cache buster, from the `/markets`
    /// budget.
    async fn read(&self, mut params: Vec<(&str, String)>) -> Result<GammaPage, ApiError> {
        params.push(self.fetch.cache_buster());
        let url = self.fetch.url("/markets/keyset", &params);
        let body = self.fetch.get(url, &[GAMMA_MARKETS]).await?;
        let mut notes = ParseNotes::default();
        let parsed = parse_markets(&body, &mut notes);
        // Reported before any error: the names may say why the response did not parse.
        self.fetch.report("gamma_markets", &notes);
        let page = parsed?;
        count_rejected("gamma_markets", &page.markets);
        if page.untradeable > 0 {
            let count = u64::try_from(page.untradeable).unwrap_or(u64::MAX);
            metrics::counter!("gamma_markets_untradeable_total").increment(count);
            tracing::debug!(count, "skipped markets with no condition and no token ids");
        }
        Ok(page)
    }
}
