//! Typed calls for `/v2/trades` (keyset cursor, cache buster, both `taker_only` values),
//! `/v2/tokens`, `/v2/positions` (OPEN, `filter_amount=0`, paged with a per-call cap;
//! `user=&condition=` lookups), `/v2/resolutions` and `/v2/status`, within the page budgets (A
//! §3.4, §3.10).
//!
//! Each page is one GET through a Polymarket [`HttpClient`], whose total timeout bounds every
//! send and which retries connection resets itself (A §3.11). Before each send the page is taken
//! from the shared [`Budget`]: the all-`/v2` family and, for trades and positions, the route's
//! own. A 429 or 503 is sent again after its `Retry-After` plus up to 1 s of jitter, waited on
//! the caller's `Clock` (A §3.10), at most [`MAX_THROTTLE_RETRIES`] times. `Retry-After` is read
//! as seconds or as an HTTP date. One longer than [`LONGEST_RETRY_AFTER`] is not waited out
//! here: it comes back as [`ApiError::Throttled`] so the caller's own schedule decides when to
//! ask again.
//!
//! Field names a response carries that the parsers do not know are counted in
//! `api_unknown_fields_total{endpoint,field}` and logged the first time each is seen (names only,
//! never values); the counter counts the responses that carry a name, not its occurrences in
//! their rows. Metric labels are process-wide, so is their bound: at most [`MAX_SEEN_FIELDS`]
//! names, over every client and endpoint, get their own label, and later ones are counted as
//! [`OTHER_FIELD`], so neither a hostile upstream nor recreated clients can grow memory or the
//! metric's cardinality. The [`OTHER_FIELD`] series counts, per response, each distinct name
//! that overflowed, so unlike a named series it can grow by more than one per response. The names
//! are reported even when the response then fails to parse. Values dropped as invalid (slugs, tags) are counted in
//! `api_values_dropped_total{endpoint,field}`, and rejected rows in
//! `api_rows_rejected_total{route}`.
//!
//! Sizes that the API bounds are typed: [`PageLimit`] never exceeds 1,000, [`TokenBatch`] holds
//! at most 50 tokens and [`ConditionBatch`] at most 20 conditions, so an over-long request is
//! unrepresentable rather than a 400. The shared [`Fetcher`] also serves the Gamma client.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::{ConditionId, TokenId, Wallet};
use polyzing_core::seams::TradeFeed;
use polyzing_net::backoff::{Backoff, BackoffPolicy};
use polyzing_net::budget::{
    Budget, BudgetError, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, Family,
};
use polyzing_net::http::{HttpClient, HttpError, Request};
use serde::Deserialize;
use time::PrimitiveDateTime;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use url::Url;

use super::types::{
    DataApiStatus, DataCursor, OTHER_FIELD, Page, ParseError, ParseNotes, PositionRow,
    ResolutionRow, Rows, TokenRow, TradeRow, parse_positions, parse_resolutions, parse_status,
    parse_tokens, parse_trades,
};

/// How many times one page is sent again after a 429 or 503.
pub const MAX_THROTTLE_RETRIES: u32 = 3;

/// The longest `Retry-After` a call waits out itself.
pub const LONGEST_RETRY_AFTER: Duration = Duration::from_secs(30);

/// The wait after a 429 or 503 that names none.
const MISSING_RETRY_AFTER: Duration = Duration::from_secs(1);

/// The most unknown field names, over all clients and endpoints, counted under their own label.
pub const MAX_SEEN_FIELDS: usize = 64;

/// `Retry-After` as an HTTP date (RFC 9110 IMF-fixdate): `Wed, 02 Dec 2026 03:18:24 GMT`.
const HTTP_DATE: &[BorrowedFormatItem<'_>] = format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);

const NANOS_PER_MILLI: i128 = 1_000_000;

/// Jitter added to each throttled wait: uniform from zero to 1 s.
const THROTTLE_JITTER: BackoffPolicy = BackoffPolicy {
    base: Duration::from_secs(1),
    cap: Duration::from_secs(1),
    down_after: u32::MAX,
    down_every: Duration::from_secs(1),
};

/// A page size the Data API accepts: 1 to 1,000 rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageLimit(u16);

impl PageLimit {
    /// 1,000 rows, the most the API allows.
    pub const MAX: Self = Self(1_000);

    /// `rows` rows, or `None` outside 1 to 1,000.
    #[must_use]
    pub const fn new(rows: u16) -> Option<Self> {
        if rows == 0 || rows > Self::MAX.0 {
            None
        } else {
            Some(Self(rows))
        }
    }

    /// The number of rows.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Why a batch was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum BatchError {
    /// Nothing to ask for.
    #[error("the batch is empty")]
    Empty,
    /// More distinct values than one call takes.
    #[error("more than {max} distinct values")]
    TooMany {
        /// The most one call takes.
        max: usize,
    },
}

/// 1 to 50 distinct tokens for one `/v2/tokens` call, in first-seen order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBatch(Vec<TokenId>);

impl TokenBatch {
    /// The most tokens one call takes.
    pub const MAX: usize = 50;

    /// The distinct tokens of `tokens`.
    ///
    /// # Errors
    ///
    /// [`BatchError`] for none or more than [`Self::MAX`] distinct tokens.
    pub fn new(tokens: impl IntoIterator<Item = TokenId>) -> Result<Self, BatchError> {
        distinct(tokens, Self::MAX).map(Self)
    }

    /// The tokens.
    #[must_use]
    pub fn tokens(&self) -> &[TokenId] {
        &self.0
    }
}

/// 1 to 20 distinct conditions for one `condition=` filter, in first-seen order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionBatch(Vec<ConditionId>);

impl ConditionBatch {
    /// The most conditions one filter takes.
    pub const MAX: usize = 20;

    /// The distinct conditions of `conditions`.
    ///
    /// # Errors
    ///
    /// [`BatchError`] for none or more than [`Self::MAX`] distinct conditions.
    pub fn new(conditions: impl IntoIterator<Item = ConditionId>) -> Result<Self, BatchError> {
        distinct(conditions, Self::MAX).map(Self)
    }

    /// The conditions.
    #[must_use]
    pub fn conditions(&self) -> &[ConditionId] {
        &self.0
    }
}

fn distinct<T: PartialEq>(
    values: impl IntoIterator<Item = T>,
    max: usize,
) -> Result<Vec<T>, BatchError> {
    let mut kept: Vec<T> = Vec::new();
    for value in values {
        if !kept.contains(&value) {
            if kept.len() == max {
                return Err(BatchError::TooMany { max });
            }
            kept.push(value);
        }
    }
    if kept.is_empty() {
        return Err(BatchError::Empty);
    }
    Ok(kept)
}

/// One `/v2/trades` read: the feed, the first page's size and, for a wallet's own trades, the
/// wallet and where its rows start. Later pages of a walk re-send the same query with the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TradesQuery {
    /// `taker_only=true` ([`TradeFeed::Taker`]) or `false` ([`TradeFeed::Full`]).
    pub feed: TradeFeed,
    /// The first page's size.
    pub limit: PageLimit,
    /// `user=`: one wallet's trades instead of the global feed.
    pub user: Option<Wallet>,
    /// `start=`, in whole seconds: only rows at or after it. Only the `user=` shape honours it;
    /// the global feed ignores it.
    pub start: Option<UtcMillis>,
}

/// One `/v2/positions` read of a wallet's OPEN positions, always with `filter_amount=0` so dust
/// is listed too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PositionsQuery {
    /// Every OPEN position of the wallet.
    Open(Wallet),
    /// The wallet's OPEN positions in these markets (`user=&condition=`).
    InMarkets {
        /// The wallet.
        wallet: Wallet,
        /// The markets.
        conditions: ConditionBatch,
    },
}

/// Why a Data API or Gamma call failed.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// The send failed: timeout, wire failure, backing off or an oversized body.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The page budget refused: a wiring bug.
    #[error(transparent)]
    Budget(#[from] BudgetError),
    /// A status other than success, 429 and 503, with the API's error `code` when it gave one.
    #[error("the API answered {status} ({})", code.as_deref().unwrap_or("no code"))]
    Status {
        /// The status.
        status: u16,
        /// The `code` of the API's JSON error body.
        code: Option<String>,
    },
    /// 429 or 503 after the retries, or asking for a longer wait than a call waits out.
    #[error("throttled with {status}; the API asks to wait {retry_after:?}")]
    Throttled {
        /// 429 or 503.
        status: u16,
        /// The last `Retry-After`, or 1 s when it named none.
        retry_after: Duration,
    },
    /// The response is not the documented shape.
    #[error(transparent)]
    Parse(#[from] ParseError),
}

/// An origin that is not an http or https URL with a host and nothing after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("an API origin is an http or https URL with a host and no credentials, path or query")]
pub struct InvalidOrigin;

/// The Data API v2 client. Clones share connections and budgets.
#[derive(Clone, Debug)]
pub struct DataApiClient {
    fetch: Fetcher,
}

impl DataApiClient {
    /// A client of the Data API at `origin` (`https://data-api.polymarket.com`, or a fake's),
    /// sending through `http` (a [`polyzing_net::http::ClientKind::Polymarket`] client), taking
    /// pages from `budget` (which must hold the Data API families) and waiting on `clock`.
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

    /// One page of `/v2/trades`, newest first, with a cache buster; `cursor` continues a
    /// keyset walk from the previous page's [`Page::next`].
    ///
    /// # Errors
    ///
    /// [`ApiError`] when the page could not be read.
    pub async fn trades(
        &self,
        query: &TradesQuery,
        cursor: Option<&DataCursor>,
    ) -> Result<Page<TradeRow>, ApiError> {
        let taker_only = match query.feed {
            TradeFeed::Taker => "true",
            TradeFeed::Full => "false",
        };
        let mut params = vec![
            ("taker_only", taker_only.to_owned()),
            ("limit", query.limit.get().to_string()),
        ];
        if let Some(user) = query.user {
            params.push(("user", user.to_string()));
        }
        if let Some(start) = query.start {
            params.push(("start", start_seconds(start).to_string()));
        }
        if let Some(cursor) = cursor {
            params.push(("cursor", cursor.as_str().to_owned()));
        }
        params.push(self.fetch.cache_buster());
        let url = self.fetch.url("/v2/trades", &params);
        let body = self.fetch.get(url, &[DATA_API, DATA_API_TRADES]).await?;
        let mut notes = ParseNotes::default();
        let parsed = parse_trades(&body, &mut notes);
        // Reported before any error: the names may say why the response did not parse.
        self.fetch.report("trades", &notes);
        let page = parsed?;
        count_rejected("trades", &page.rows);
        Ok(page)
    }

    /// What each token of `batch` belongs to; a token the API does not know is absent.
    ///
    /// # Errors
    ///
    /// [`ApiError`] when the response could not be read.
    pub async fn tokens(&self, batch: &TokenBatch) -> Result<Rows<TokenRow>, ApiError> {
        let ids = join(batch.tokens());
        let url = self.fetch.url("/v2/tokens", &[("token_id", ids)]);
        let body = self.fetch.get(url, &[DATA_API]).await?;
        let mut notes = ParseNotes::default();
        let parsed = parse_tokens(&body, &mut notes);
        // Reported before any error: the names may say why the response did not parse.
        self.fetch.report("tokens", &notes);
        let rows = parsed?;
        count_rejected("tokens", &rows);
        Ok(rows)
    }

    /// Up to `max_pages` pages of a wallet's OPEN positions (`limit=1000`), from the first page
    /// or from `resume`. [`Page::next`] is the cursor to resume from when the cap stopped the
    /// walk before its end, and `None` once the last page is read. Rejected rows are numbered
    /// across the pages of this call.
    ///
    /// # Errors
    ///
    /// [`ApiError`] when a page could not be read; the pages before it are not returned, though
    /// their rejected rows and unknown fields are already counted.
    pub async fn positions(
        &self,
        query: &PositionsQuery,
        resume: Option<&DataCursor>,
        max_pages: NonZeroU32,
    ) -> Result<Page<PositionRow>, ApiError> {
        let (wallet, conditions) = match query {
            PositionsQuery::Open(wallet) => (wallet, None),
            PositionsQuery::InMarkets { wallet, conditions } => (wallet, Some(conditions)),
        };
        let mut base = vec![
            ("user", wallet.to_string()),
            ("status", "OPEN".to_owned()),
            ("filter_amount", "0".to_owned()),
            ("limit", PageLimit::MAX.get().to_string()),
        ];
        if let Some(conditions) = conditions {
            base.push(("condition", join(conditions.conditions())));
        }
        let mut rows = Rows::new();
        let mut cursor = resume.cloned();
        for _ in 0..max_pages.get() {
            let mut params = base.clone();
            if let Some(cursor) = &cursor {
                params.push(("cursor", cursor.as_str().to_owned()));
            }
            let url = self.fetch.url("/v2/positions", &params);
            let body = self.fetch.get(url, &[DATA_API, DATA_API_POSITIONS]).await?;
            let mut notes = ParseNotes::default();
            let parsed = parse_positions(&body, &mut notes);
            // Reported before any error: the names may say why the response did not parse.
            self.fetch.report("positions", &notes);
            let page = parsed?;
            let read = rows.parsed.len().saturating_add(rows.rejected.len());
            let mut page_rows = Rows::new();
            page_rows.extend(page.rows, read);
            // Counted now: a later page's error must not lose this page's rejections.
            count_rejected("positions", &page_rows);
            rows.extend(page_rows, 0);
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(Page { rows, next: cursor })
    }

    /// The oracle state of the markets of `conditions`; a market without one is absent.
    ///
    /// # Errors
    ///
    /// [`ApiError`] when the response could not be read.
    pub async fn resolutions(
        &self,
        conditions: &ConditionBatch,
    ) -> Result<Rows<ResolutionRow>, ApiError> {
        let ids = join(conditions.conditions());
        let url = self.fetch.url("/v2/resolutions", &[("condition", ids)]);
        let body = self.fetch.get(url, &[DATA_API]).await?;
        let mut notes = ParseNotes::default();
        let parsed = parse_resolutions(&body, &mut notes);
        // Reported before any error: the names may say why the response did not parse.
        self.fetch.report("resolutions", &notes);
        let rows = parsed?;
        count_rejected("resolutions", &rows);
        Ok(rows)
    }

    /// The Data API's serving lag.
    ///
    /// # Errors
    ///
    /// [`ApiError`] when the response could not be read; 503 before the API's first snapshot.
    pub async fn status(&self) -> Result<DataApiStatus, ApiError> {
        let url = self.fetch.url("/v2/status", &[]);
        let body = self.fetch.get(url, &[DATA_API]).await?;
        let mut notes = ParseNotes::default();
        let parsed = parse_status(&body, &mut notes);
        // Reported before any error: the names may say why the response did not parse.
        self.fetch.report("status", &notes);
        let status = parsed?;
        Ok(status)
    }
}

/// `values` comma-separated, as the API's list selectors take them.
fn join<T: ToString>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Counts and logs the rows of a response that did not parse: the route, the count, and the
/// first one's index and field, never its reason, which can quote upstream values.
pub(crate) fn count_rejected<T>(route: &'static str, rows: &Rows<T>) {
    let Some(first) = rows.rejected.first() else {
        return;
    };
    let count = u64::try_from(rows.rejected.len()).unwrap_or(u64::MAX);
    metrics::counter!("api_rows_rejected_total", "route" => route).increment(count);
    tracing::warn!(
        route,
        count,
        index = first.index,
        field = first.error.field(),
        "rows that did not parse were skipped"
    );
}

/// GETs pages of a Polymarket API within the budgets, honouring `Retry-After`; shared by the
/// Data API and Gamma clients.
#[derive(Clone, Debug)]
pub(crate) struct Fetcher {
    http: HttpClient,
    origin: Url,
    budget: Arc<Budget>,
    clock: Arc<dyn Clock>,
}

/// The unknown field names that have their own metric label, shared by every client in the
/// process.
static SEEN_FIELDS: SeenFields = SeenFields::new();

/// Unknown field names with their own label, by endpoint: at most [`MAX_SEEN_FIELDS`] of them,
/// and the endpoints whose names overflowed into [`OTHER_FIELD`].
struct SeenFields(Mutex<SeenNames>);

struct SeenNames {
    named: BTreeSet<(&'static str, String)>,
    overflowed: BTreeSet<&'static str>,
}

impl SeenFields {
    const fn new() -> Self {
        Self(Mutex::new(SeenNames {
            named: BTreeSet::new(),
            overflowed: BTreeSet::new(),
        }))
    }

    /// The label `name` of `endpoint` is counted under, and whether that label is new.
    fn label_of<'n>(&self, endpoint: &'static str, name: &'n str) -> (&'n str, bool) {
        // A poisoned set is still a set of names: a panic elsewhere cannot leave it half-written.
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if name != OTHER_FIELD {
            let key = (endpoint, name.to_owned());
            if seen.named.contains(&key) {
                return (name, false);
            }
            if seen.named.len() < MAX_SEEN_FIELDS {
                seen.named.insert(key);
                return (name, true);
            }
        }
        (OTHER_FIELD, seen.overflowed.insert(endpoint))
    }
}

impl Fetcher {
    pub(crate) fn new(
        http: HttpClient,
        origin: Url,
        budget: Arc<Budget>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, InvalidOrigin> {
        let origin_only = matches!(origin.scheme(), "http" | "https")
            && origin.host_str().is_some_and(|host| !host.is_empty())
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none();
        if !origin_only {
            return Err(InvalidOrigin);
        }
        Ok(Self {
            http,
            origin,
            budget,
            clock,
        })
    }

    /// Counts what parsing a response of `endpoint` noted, and logs each unknown field name the
    /// first time the process sees it.
    pub(crate) fn report(&self, endpoint: &'static str, notes: &ParseNotes) {
        for (field, count) in notes.dropped() {
            metrics::counter!("api_values_dropped_total", "endpoint" => endpoint, "field" => field)
                .increment(count);
        }
        for name in notes.unknown_fields() {
            let (label, first) = SEEN_FIELDS.label_of(endpoint, name);
            if first {
                tracing::warn!(
                    endpoint,
                    field = label,
                    "the API sent a field this client does not know"
                );
            }
            metrics::counter!("api_unknown_fields_total", "endpoint" => endpoint, "field" => label.to_owned())
                .increment(1);
        }
    }

    /// `_cb=<now in ms>`: the CDNs in front of both APIs cache listings for up to 300 s, and a
    /// query they have not seen misses the cache (A §3.4, §3.5).
    pub(crate) fn cache_buster(&self) -> (&'static str, String) {
        ("_cb", self.clock.now().as_millis().to_string())
    }

    /// `path` on the origin with `params` as its query, in order.
    pub(crate) fn url(&self, path: &str, params: &[(&str, String)]) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        if !params.is_empty() {
            let mut query = url.query_pairs_mut();
            for (name, value) in params {
                query.append_pair(name, value);
            }
        }
        url
    }

    /// The body of a successful GET of `url`, taking one page of each of `families` per send.
    pub(crate) async fn get(&self, url: Url, families: &[Family]) -> Result<Vec<u8>, ApiError> {
        let mut jitter = Backoff::full_jitter(THROTTLE_JITTER);
        let mut retries = 0;
        loop {
            for family in families {
                self.budget.acquire(family, 1).await?;
            }
            let response = self.http.send(Request::get(url.clone())).await?;
            if response.status.is_success() {
                return Ok(response.body);
            }
            let status = response.status.as_u16();
            if !matches!(status, 429 | 503) {
                let code = serde_json::from_slice::<ErrorBody>(&response.body)
                    .ok()
                    .and_then(|body| body.code);
                return Err(ApiError::Status { status, code });
            }
            let retry_after = response
                .headers
                .get("retry-after")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| parse_retry_after(value, self.clock.now()))
                .unwrap_or(MISSING_RETRY_AFTER);
            if retries >= MAX_THROTTLE_RETRIES || retry_after > LONGEST_RETRY_AFTER {
                return Err(ApiError::Throttled {
                    status,
                    retry_after,
                });
            }
            retries += 1;
            tracing::debug!(
                status,
                ?retry_after,
                "throttled; waiting before asking again"
            );
            self.clock
                .sleep(retry_after.saturating_add(jitter.next_delay()))
                .await;
        }
    }
}

/// A `Retry-After` of delta seconds or an HTTP date, as the wait from `now`; a date already past
/// is no wait. `None` for any other text.
fn parse_retry_after(value: &str, now: UtcMillis) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = PrimitiveDateTime::parse(value, HTTP_DATE)
        .ok()?
        .assume_utc();
    let at = i64::try_from(date.unix_timestamp_nanos().div_euclid(NANOS_PER_MILLI)).ok()?;
    let wait = u64::try_from(at.saturating_sub(now.as_millis())).unwrap_or(0);
    Some(Duration::from_millis(wait))
}

/// The part of the Data API's JSON error body the client keeps.
#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: Option<String>,
}

/// `start=` in whole seconds, floored: a row at the start's own second is never cut.
const fn start_seconds(start: UtcMillis) -> i64 {
    start.as_millis().div_euclid(1_000)
}

#[cfg(test)]
mod tests {
    use polyzing_core::clock::UtcMillis;

    use super::{MAX_SEEN_FIELDS, OTHER_FIELD, SeenFields, start_seconds};

    #[test]
    fn start_seconds_floor_on_both_sides_of_the_epoch() {
        let seconds = |millis: i64| start_seconds(UtcMillis::from_millis(millis));
        assert_eq!(seconds(1_796_181_399_999), 1_796_181_399);
        assert_eq!(seconds(1_000), 1);
        assert_eq!(seconds(0), 0);
        assert_eq!(seconds(-1), -1);
        assert_eq!(seconds(-1_000), -1);
        assert_eq!(seconds(-1_001), -2);
    }

    #[test]
    fn the_seen_names_are_bounded_over_every_endpoint() {
        let seen = SeenFields::new();
        let names: Vec<String> = (0..=MAX_SEEN_FIELDS).map(|n| format!("f{n}")).collect();
        let (first, rest) = names.split_at(MAX_SEEN_FIELDS / 2);
        for name in first {
            assert_eq!(seen.label_of("trades", name), (name.as_str(), true));
        }
        let (fits, past) = rest.split_at(rest.len() - 1);
        for name in fits {
            assert_eq!(seen.label_of("gamma_markets", name), (name.as_str(), true));
        }
        assert_eq!(
            seen.label_of("trades", &first[0]),
            (first[0].as_str(), false)
        );
        assert_eq!(
            seen.label_of("gamma_markets", &past[0]),
            (OTHER_FIELD, true)
        );
        assert_eq!(
            seen.label_of("gamma_markets", "another"),
            (OTHER_FIELD, false)
        );
        assert_eq!(seen.label_of("trades", "another"), (OTHER_FIELD, true));
        assert_eq!(
            seen.label_of("trades", &first[0]),
            (first[0].as_str(), false)
        );
        assert_eq!(
            seen.label_of("tokens", &first[0]),
            (OTHER_FIELD, true),
            "names are per endpoint"
        );
    }

    #[test]
    fn a_noted_overflow_is_never_a_name_of_its_own() {
        let seen = SeenFields::new();
        assert_eq!(seen.label_of("tokens", OTHER_FIELD), (OTHER_FIELD, true));
        assert_eq!(seen.label_of("tokens", "f0"), ("f0", true));
        assert_eq!(seen.label_of("tokens", OTHER_FIELD), (OTHER_FIELD, false));
    }
}
