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

    /// 20 markets: the catalogue's baselines and the sync's sample.
    pub const INCREMENTAL: Self = Self(20);

    /// 5 markets: the catalogue's reads of what is new since its watermark, a little more than
    /// the 2 to 4 that come between two of them at live rates, and what an overlap read asks
    /// for beyond the markets it has seen.
    pub const NEW: Self = Self(5);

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

/// The most bytes of path and query one `/markets/keyset` read sends. Gamma's CDN (CloudFront)
/// answers 414 to more than 8,192; half that leaves room for its other limits.
pub const URL_BUDGET: usize = 4_096;

/// The bytes a read by condition spends on all but its conditions: the path, the other
/// parameters and `_cb`, under 100 today, with room for more.
const BY_CONDITION_REST: usize = 512;

/// The bytes one condition adds to a read by condition: `&condition_ids=` and its `0x` hex.
const BY_CONDITION_EACH: usize = "&condition_ids=0x".len() + 64;

/// 1 to [`GammaConditions::MAX`] distinct conditions for one read by condition, in first-seen
/// order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GammaConditions(Vec<ConditionId>);

impl GammaConditions {
    /// The most conditions one read takes, 44: as many as fit [`URL_BUDGET`]. Gamma itself
    /// takes 100 per identifier filter, but a read of 100 is a URL its CDN refuses.
    pub const MAX: usize = (URL_BUDGET - BY_CONDITION_REST) / BY_CONDITION_EACH;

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
        self.read(by_condition(conditions)).await
    }

    /// One `/markets/keyset` page with `params` and a cache buster, from the `/markets`
    /// budget.
    async fn read(&self, params: Vec<(&str, String)>) -> Result<GammaPage, ApiError> {
        let url = self.keyset_url(params);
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

    /// The `/markets/keyset` URL with `params` and a cache buster.
    fn keyset_url(&self, mut params: Vec<(&str, String)>) -> Url {
        params.push(self.fetch.cache_buster());
        self.fetch.url("/markets/keyset", &params)
    }
}

/// The parameters of a read of `conditions`.
fn by_condition(conditions: &GammaConditions) -> Vec<(&'static str, String)> {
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
    params
}

#[cfg(test)]
mod tests {
    use polyzing_core::clock::SystemClock;
    use polyzing_net::http::ClientKind;

    use super::*;

    /// A client of Gamma's real origin; nothing is sent.
    fn client() -> GammaClient {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let budget = Arc::new(Budget::new(Arc::clone(&clock), [GAMMA_MARKETS]).unwrap());
        let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
        let origin = Url::parse("https://gamma-api.polymarket.com").unwrap();
        GammaClient::new(http, origin, budget, clock).unwrap()
    }

    #[test]
    fn a_full_read_by_condition_is_a_url_within_the_budget() {
        let full = GammaConditions::new(
            (0..GammaConditions::MAX)
                .map(|n| ConditionId::from_bytes([u8::try_from(n).unwrap(); 32])),
        )
        .unwrap();
        assert_eq!(full.conditions().len(), GammaConditions::MAX);
        let url = client().keyset_url(by_condition(&full));
        let query = url.query().unwrap();
        let bytes = url.path().len() + "?".len() + query.len();
        assert!(bytes <= URL_BUDGET, "{bytes} bytes");
        assert!(query.contains("&_cb="));
    }

    #[test]
    fn one_condition_more_than_the_most_is_refused() {
        let conditions = |count: usize| {
            GammaConditions::new(
                (0..count).map(|n| ConditionId::from_bytes([u8::try_from(n).unwrap(); 32])),
            )
        };
        assert!(conditions(GammaConditions::MAX).is_some());
        assert!(conditions(GammaConditions::MAX + 1).is_none());
        assert!(conditions(0).is_none());
    }
}
