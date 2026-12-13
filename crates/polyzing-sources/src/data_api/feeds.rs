//! The two `/v2/trades` feeds (A §3.4, §3.8): each keyset-walked newest first back to a
//! watermark, at most 2 h, its rows grouped by `(tx, wallet, token, side)` with the feeds they
//! appeared in, and the one builder of Data API legs that the reconciler (U34b) and the failover
//! poller (U34c) share.
//!
//! - **Wallet walks.** [`walk_wallet`] reads one wallet's own trades (`user=`), asking from a
//!   second below its floor (`start=` is in whole seconds), and keeps only the wallet's rows: the
//!   user shape also serves a multi-wallet account's siblings, whose rows still show how far a
//!   page reached. [`walk_wallets`] reads several so, as one walk of the feed that covers only
//!   what every wallet's read covered; [`walk_wallets_scoped`] also keeps each wallet's blind
//!   spans with it.
//! - **Walks.** A walk reads pages until one reaches its floor (the watermark, or 2 h before the
//!   read when that is later) or the feed ends. Only then does it report what it covered: every
//!   row the API served at the read, timed after the floor and up to the read, was on a fully
//!   read page. A page that fails ends the walk with no coverage, whatever pages came before it,
//!   so a caller never advances a watermark past rows it did not read. Rows the API publishes
//!   after the read, timed before it, are not covered: callers gate rows by their own lag. The
//!   rows of the pages read before a failure are kept, but a transaction at the oldest time read
//!   may go on in the failed page, so its group is [`Fills::Partial`] and builds no leg.
//! - **Duplicates.** Rows carry no id, and a feed moving under a keyset walk can serve a row on
//!   two pages, its labels (title, slug, outcome) possibly edited in between. A fill is what a
//!   row trades: its transaction, wallet, token, side, condition, size, price and time. Rows of
//!   one fill count as many times as the page holding them most often holds them, so a repeat
//!   across pages counts once while two identical fills on one page count twice. Known limit:
//!   two identical fills split across a page boundary cannot be told from a repeat, and count
//!   once; every such merge is counted in `data_api_rows_merged_total{feed}` and
//!   [`Walk::merged`].
//! - **Blind spans.** A row that does not parse has no time, so the [`Blind`] span it may hide
//!   is inferred from its neighbours in the walk's order: from the next parsed row (or the
//!   floor) through the one before it (or the read's time), both ends included. This assumes
//!   times never increase from one row to the next, across a cursor boundary as within a page,
//!   as a newest-first keyset walk serves them; a feed that broke that order could hide a
//!   rejected row outside its span. A rejected row of the global feed names no wallet, so its
//!   span may hide any wallet's row. One in a wallet's own (`user=`) response is that wallet's
//!   or a sibling's, so its span may hide only that wallet's rows: a followed sibling's own read
//!   serves the same rows, and so has the span itself. [`group_scoped`] applies such spans to
//!   their wallet's rows alone.
//! - **Pacing.** Every page is taken from U29's page budget (the `/v2` and `/v2/trades`
//!   families) before it is sent, so a walk never outruns it: it waits instead. A read is both
//!   feeds, the full feed first (A §3.4), at the [`Cadence`] of its caller.
//! - **Legs.** A Data API row has no block, log index, exchange or role. A leg built from it is
//!   provisional, with no block hash, at a reference block (the chain cursor), with the
//!   protocol read from its ids and the exchange of that protocol, and with a role inferred from
//!   the feeds: a taker-feed row is a taker, a followed wallet's full-feed row missing from the
//!   taker feed over the same window a maker.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, Interval, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::ChainId;
use polyzing_core::event::kinds::{EventKind, MarketLink, Role, TradeLeg};
use polyzing_core::ids::{ConditionId, EventId, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{FillError, Price, Rounded, Shares, Side, notional_and_price};
use polyzing_core::seams::{ChainBlock, TradeFeed};
use polyzing_core::severity::Scope;

use crate::chain::contracts::{ContractRegistry, ContractRole};
use crate::chain::decode::{market_link_without_lookup, v2_condition};
use crate::data_api::MarketResolver;
use crate::data_api::client::{ApiError, DataApiClient, PageLimit, TradesQuery};
use crate::data_api::types::{DataCursor, Page, Rows, TradeRow};

/// The reconciler's cadence (A §3.8).
pub const RECONCILE_EVERY: Duration = Duration::from_secs(15);

/// The failover poller's cadence (A §3.8).
pub const FAILOVER_EVERY: Duration = Duration::from_secs(3);

/// How far back a walk reaches at most (A §3.4).
pub const MAX_WALK_BACK: Duration = Duration::from_secs(2 * 3_600);

/// The most rows one walk pages through: 2 h of the full feed at five times its average volume
/// (about 250 rows a second) is about 1.8 million, so this leaves more than twice that.
const MAX_WALK_ROWS: u32 = 4_000_000;

/// The most pages one walk in pages of `limit` rows reads: 4,000 pages of 1,000 rows, more of
/// smaller pages. Pages whose rows all fail to parse carry no time, so without a cap such a feed
/// would be walked past the 2 h floor without end.
#[must_use]
pub fn max_walk_pages(limit: PageLimit) -> u32 {
    MAX_WALK_ROWS.div_ceil(u32::from(limit.get()))
}

/// Micro-units in one whole share or dollar.
const MICROS: u128 = 1_000_000;

/// How often a caller reads both feeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cadence {
    /// The reconciler, every 15 s.
    Reconcile,
    /// The failover poller, every 3 s.
    Failover,
}

impl Cadence {
    /// The time between reads.
    #[must_use]
    pub const fn period(self) -> Duration {
        match self {
            Self::Reconcile => RECONCILE_EVERY,
            Self::Failover => FAILOVER_EVERY,
        }
    }

    /// Ticks at this cadence on `clock`; a read that overruns skips the ticks it missed.
    #[must_use]
    pub fn interval(self, clock: Arc<dyn Clock>) -> Interval {
        Interval::new(clock, self.period())
    }
}

/// Where a walk reads its pages: the Data API client, which takes each page from the page budget
/// before it sends it. It exists as the test seam for the page-budget proofs, which read an hour
/// of feeds from memory against the real budget.
pub trait TradePages: Send + Sync {
    /// One page of a `/v2/trades` feed, continuing from `cursor`.
    fn trades<'a>(
        &'a self,
        query: &'a TradesQuery,
        cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>>;
}

impl TradePages for DataApiClient {
    fn trades<'a>(
        &'a self,
        query: &'a TradesQuery,
        cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(Self::trades(self, query, cursor))
    }
}

/// One feed read newest first back to its floor.
#[derive(Debug)]
pub struct Walk {
    /// The feed.
    pub feed: TradeFeed,
    /// The rows of the fully read pages timed after the floor, newest first, each once (see the
    /// module doc on duplicates).
    pub rows: Vec<TradeRow>,
    /// Pages read, the failed one included.
    pub pages: u32,
    /// Rows the pages held that did not parse; U29's client counts and logs them.
    pub rejected: usize,
    /// After a page failed: the oldest time read. A transaction's rows share its time, so a row
    /// timed at or before it may have fills on the page that failed; newer rows are whole.
    pub truncated_at: Option<UtcMillis>,
    /// Where rejected rows sat, between the parsed rows around them: a row timed there may have
    /// been among them, so the walk cannot show it absent.
    pub blind: Vec<Blind>,
    /// Rows dropped as equal to a row an earlier page held, also counted as
    /// `data_api_rows_merged_total{feed}`: a repeat from a moving feed, or, past telling apart
    /// without row ids, a second identical fill on the next page.
    pub merged: usize,
    /// What the walk covered, or why it covered nothing.
    pub outcome: WalkOutcome,
}

impl Walk {
    /// What the walk covered, if it reached its floor or the feed's end.
    #[must_use]
    pub const fn covered(&self) -> Option<&Covered> {
        match &self.outcome {
            WalkOutcome::Covered(covered) => Some(covered),
            WalkOutcome::Failed(_) => None,
        }
    }

    fn failed(mut self, error: WalkError) -> Self {
        self.truncated_at = self.rows.iter().map(|row| row.at).min();
        self.outcome = WalkOutcome::Failed(error);
        self
    }

    /// Whether every fill of a transaction timed `at` was on a page this walk read.
    fn whole_at(&self, at: UtcMillis) -> Fills {
        if self.truncated_at.is_some_and(|truncated| at <= truncated) {
            Fills::Partial
        } else {
            Fills::Whole
        }
    }
}

/// How a walk ended.
#[derive(Debug)]
pub enum WalkOutcome {
    /// Every page down to the floor was read.
    Covered(Covered),
    /// A page failed: nothing counts as read.
    Failed(WalkError),
}

/// The rows a complete walk covered: every row the API served at `through`, timed after
/// `after` and at or before `through`, was on a fully read page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Covered {
    /// The floor: the watermark, or 2 h before the read when that is later.
    pub after: UtcMillis,
    /// When the first page was asked for.
    pub through: UtcMillis,
    /// What ended the walk.
    pub reached: Reached,
}

impl Covered {
    /// Whether a row timed `at` is inside the covered window.
    #[must_use]
    pub fn contains(&self, at: UtcMillis) -> bool {
        self.after < at && at <= self.through
    }
}

/// The times between the parsed rows around one or more rejected rows, both ends included:
/// rows tie on whole seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Blind {
    /// The older end: the parsed row after them, or the floor.
    pub from: UtcMillis,
    /// The newer end: the parsed row before them, or the read's time.
    pub through: UtcMillis,
}

impl Blind {
    /// Whether a row timed `at` may have been one of the rejected rows.
    #[must_use]
    pub fn contains(&self, at: UtcMillis) -> bool {
        self.from <= at && at <= self.through
    }
}

/// What ended a complete walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reached {
    /// A page reached the watermark.
    Watermark,
    /// A page reached 2 h before the read, above the watermark or with none: the rows between
    /// are never read.
    Cap,
    /// The feed had no more pages before the floor.
    FeedEnd,
}

/// Why a walk covered nothing.
#[derive(Debug, thiserror::Error)]
pub enum WalkError {
    /// A page could not be read.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The API sent back a cursor the walk had already followed, so it would never end.
    #[error("the API returned a page cursor the walk had already followed")]
    CursorCycle,
    /// The walk read [`max_walk_pages`] pages without reaching its floor.
    #[error("the walk read its most pages before its floor")]
    PageCap,
}

/// Walks `feed` newest first in pages of `limit` rows, back to `watermark` (exclusive) or 2 h
/// before now, whichever is later. Rows at or before the floor are left out.
pub async fn walk(
    client: &dyn TradePages,
    clock: &dyn Clock,
    feed: TradeFeed,
    limit: PageLimit,
    watermark: Option<UtcMillis>,
) -> Walk {
    walk_of(client, clock, feed, limit, watermark, None).await
}

/// [`walk`] over one wallet's `/v2/trades?user=` feed, asking only rows from a second below the
/// floor on (`start=`), so a quiet wallet's read is a page of its new rows rather than of its
/// history. The `user=` shape aggregates the sibling wallets of a multi-wallet account, so only
/// rows whose `proxy_wallet` is `wallet` are kept; the others still mark how far a page reached.
pub async fn walk_wallet(
    client: &dyn TradePages,
    clock: &dyn Clock,
    wallet: Wallet,
    feed: TradeFeed,
    limit: PageLimit,
    watermark: Option<UtcMillis>,
) -> Walk {
    walk_of(client, clock, feed, limit, watermark, Some(wallet)).await
}

/// [`walk_wallet`] for each of `wallets` in turn, as one walk of `feed`: their rows together,
/// newest first, covering only what every wallet's read covered. A wallet whose read fails fails
/// the walk, as a page that fails fails a walk of the whole feed, and the wallets after it are not
/// read. With no wallet it covers its floor through now, with no row. Every wallet's blind spans
/// are the walk's, which may hide any wallet's rows; [`walk_wallets_scoped`] keeps each with its
/// wallet.
pub async fn walk_wallets(
    client: &dyn TradePages,
    clock: &dyn Clock,
    wallets: &BTreeSet<Wallet>,
    feed: TradeFeed,
    limit: PageLimit,
    watermark: Option<UtcMillis>,
) -> Walk {
    let ScopedWalk {
        mut walk,
        wallet_blind,
    } = walk_wallets_scoped(client, clock, wallets, feed, limit, watermark).await;
    walk.blind = wallet_blind.into_values().flatten().collect();
    walk
}

/// A walk whose blind spans are each kept with the wallet whose own read saw them.
#[derive(Debug)]
pub struct ScopedWalk {
    /// The walk. Its own [`Walk::blind`] spans may hide any wallet's rows.
    pub walk: Walk,
    /// Spans that may hide only one wallet's rows, by that wallet; a wallet with none has no
    /// entry.
    pub wallet_blind: BTreeMap<Wallet, Vec<Blind>>,
}

/// [`walk_wallets`], each wallet's blind spans kept in [`ScopedWalk::wallet_blind`] and none in
/// the walk's own [`Walk::blind`]: a row a wallet's `user=` response rejected is that wallet's or
/// a sibling's, so it may hide only that wallet's rows (see the module doc on blind spans).
pub async fn walk_wallets_scoped(
    client: &dyn TradePages,
    clock: &dyn Clock,
    wallets: &BTreeSet<Wallet>,
    feed: TradeFeed,
    limit: PageLimit,
    watermark: Option<UtcMillis>,
) -> ScopedWalk {
    let through = clock.now();
    let mut whole = Walk {
        feed,
        rows: Vec::new(),
        pages: 0,
        rejected: 0,
        truncated_at: None,
        blind: Vec::new(),
        merged: 0,
        outcome: WalkOutcome::Covered(Covered {
            after: floor(through, watermark).0,
            through,
            reached: Reached::FeedEnd,
        }),
    };
    let mut wallet_blind: BTreeMap<Wallet, Vec<Blind>> = BTreeMap::new();
    let mut covered: Option<Covered> = None;
    for wallet in wallets {
        let walk = walk_wallet(client, clock, *wallet, feed, limit, watermark).await;
        whole.rows.extend(walk.rows);
        whole.pages = whole.pages.saturating_add(walk.pages);
        whole.rejected = whole.rejected.saturating_add(walk.rejected);
        whole.merged = whole.merged.saturating_add(walk.merged);
        if !walk.blind.is_empty() {
            wallet_blind.insert(*wallet, walk.blind);
        }
        whole.truncated_at = whole.truncated_at.max(walk.truncated_at);
        match walk.outcome {
            WalkOutcome::Covered(one) => {
                covered = Some(covered.map_or(one, |all| Covered {
                    after: all.after.max(one.after),
                    through: all.through.min(one.through),
                    reached: if all.reached == one.reached {
                        one.reached
                    } else if all.reached == Reached::Cap || one.reached == Reached::Cap {
                        Reached::Cap
                    } else {
                        Reached::Watermark
                    },
                }));
            }
            WalkOutcome::Failed(error) => {
                whole.outcome = WalkOutcome::Failed(error);
                break;
            }
        }
    }
    whole.rows.sort_by_key(|row| Reverse(row.at));
    if let (WalkOutcome::Covered(_), Some(covered)) = (&whole.outcome, covered) {
        whole.outcome = WalkOutcome::Covered(covered);
    }
    ScopedWalk {
        walk: whole,
        wallet_blind,
    }
}

/// The floor of a walk read at `through` from `watermark`: the watermark, or 2 h before
/// `through` when that is later, with what reaching it means.
fn floor(through: UtcMillis, watermark: Option<UtcMillis>) -> (UtcMillis, Reached) {
    let cap = through.saturating_sub(MAX_WALK_BACK);
    match watermark {
        Some(watermark) if watermark >= cap => (watermark, Reached::Watermark),
        Some(_) | None => (cap, Reached::Cap),
    }
}

async fn walk_of(
    client: &dyn TradePages,
    clock: &dyn Clock,
    feed: TradeFeed,
    limit: PageLimit,
    watermark: Option<UtcMillis>,
    user: Option<Wallet>,
) -> Walk {
    let through = clock.now();
    let (after, at_floor) = floor(through, watermark);
    let query = TradesQuery {
        feed,
        limit,
        user,
        start: user.map(|_| after.saturating_sub(Duration::from_secs(1))),
    };
    let mut walk = Walk {
        feed,
        rows: Vec::new(),
        pages: 0,
        rejected: 0,
        truncated_at: None,
        blind: Vec::new(),
        merged: 0,
        outcome: WalkOutcome::Covered(Covered {
            after,
            through,
            reached: Reached::FeedEnd,
        }),
    };
    let max_pages = max_walk_pages(limit);
    let mut kept: Kept = HashMap::new();
    let mut cursor: Option<DataCursor> = None;
    let mut followed: HashSet<DataCursor> = HashSet::new();
    let mut gaps = Gaps {
        newer: through,
        open: None,
    };
    loop {
        if walk.pages >= max_pages {
            return walk.failed(WalkError::PageCap);
        }
        walk.pages = walk.pages.saturating_add(1);
        let page = match client.trades(&query, cursor.as_ref()).await {
            Ok(page) => page,
            Err(error) => return walk.failed(WalkError::Api(error)),
        };
        walk.rejected = walk.rejected.saturating_add(page.rows.rejected.len());
        gaps.page(&page.rows, &mut walk.blind);
        let oldest = page.rows.parsed.iter().map(|row| row.at).min();
        let newer: Vec<TradeRow> = page
            .rows
            .parsed
            .into_iter()
            .filter(|row| row.at > after && user.is_none_or(|user| row.wallet == user))
            .collect();
        let merged = keep_once(&mut kept, &mut walk.rows, newer);
        walk.merged = walk.merged.saturating_add(merged);
        metrics::counter!("data_api_rows_merged_total", "feed" => feed_name(feed))
            .increment(u64::try_from(merged).unwrap_or(u64::MAX));
        let reached = if oldest.is_some_and(|oldest| oldest <= after) {
            at_floor
        } else {
            match page.next {
                None => Reached::FeedEnd,
                Some(next) if !followed.insert(next.clone()) => {
                    return walk.failed(WalkError::CursorCycle);
                }
                Some(next) => {
                    cursor = Some(next);
                    continue;
                }
            }
        };
        gaps.close(after, &mut walk.blind);
        walk.outcome = WalkOutcome::Covered(Covered {
            after,
            through,
            reached,
        });
        return walk;
    }
}

/// Where a walk's rejected rows sat, page after page.
struct Gaps {
    /// The time of the last parsed row, or the read's time before the first.
    newer: UtcMillis,
    /// The newer end of a gap of rejected rows whose older end is the next parsed row.
    open: Option<UtcMillis>,
}

impl Gaps {
    /// Notes the gaps of one page's rows, in the response's order (newest first).
    fn page(&mut self, rows: &Rows<TradeRow>, blind: &mut Vec<Blind>) {
        let rejected: BTreeSet<usize> = rows.rejected.iter().map(|row| row.index).collect();
        let mut parsed = rows.parsed.iter();
        for position in 0..rows.parsed.len().saturating_add(rows.rejected.len()) {
            if rejected.contains(&position) {
                self.open.get_or_insert(self.newer);
            } else if let Some(row) = parsed.next() {
                if let Some(through) = self.open.take() {
                    blind.push(Blind {
                        from: row.at,
                        through,
                    });
                }
                self.newer = row.at;
            }
        }
    }

    /// Ends a gap still open at the walk's floor.
    fn close(&mut self, floor: UtcMillis, blind: &mut Vec<Blind>) {
        if let Some(through) = self.open.take() {
            blind.push(Blind {
                from: floor,
                through,
            });
        }
    }
}

/// What tells one fill from another: everything a row trades, none of its labels (title, slug,
/// outcome text and index), which the API may edit between the pages of a walk.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FillId {
    key: RowKey,
    condition: ConditionId,
    size: Shares,
    size_rounded: Rounded,
    price: Price,
    price_rounded: Rounded,
    at: UtcMillis,
}

impl FillId {
    const fn of(row: &TradeRow) -> Self {
        Self {
            key: RowKey::of(row),
            condition: row.condition,
            size: row.size.value,
            size_rounded: row.size.rounded,
            price: row.price.value,
            price_rounded: row.price.rounded,
            at: row.at,
        }
    }
}

/// Each fill kept so far, with the most times one page held it.
type Kept = HashMap<FillId, usize>;

/// Appends the rows of one page to `rows`, each fill as many times as this page or an earlier
/// one held it at most; returns how many it dropped as repeats.
fn keep_once(kept: &mut Kept, rows: &mut Vec<TradeRow>, page: Vec<TradeRow>) -> usize {
    let mut on_page: Kept = HashMap::new();
    let mut merged = 0_usize;
    for row in page {
        let fill = FillId::of(&row);
        let seen = on_page.entry(fill).or_default();
        *seen = seen.saturating_add(1);
        let most = kept.entry(fill).or_default();
        if *most >= *seen {
            merged = merged.saturating_add(1);
        } else {
            *most = *seen;
            rows.push(row);
        }
    }
    merged
}

/// A feed's metric label.
const fn feed_name(feed: TradeFeed) -> &'static str {
    match feed {
        TradeFeed::Taker => "taker",
        TradeFeed::Full => "full",
    }
}

/// The watermarks of one read: each feed's rows are read back to its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Watermarks {
    /// The full feed's.
    pub full: Option<UtcMillis>,
    /// The taker feed's.
    pub taker: Option<UtcMillis>,
}

/// Both feeds, read one after the other.
#[derive(Debug)]
pub struct Read {
    /// The full feed (`taker_only=false`), read first.
    pub full: Walk,
    /// The taker feed (`taker_only=true`), read second, so a taker row the full read saw is
    /// in it unless the taker projection lags.
    pub taker: Walk,
}

/// Reads the full feed, then the taker feed, each back to its watermark.
pub async fn read(
    client: &dyn TradePages,
    clock: &dyn Clock,
    limit: PageLimit,
    watermarks: Watermarks,
) -> Read {
    let full = walk(client, clock, TradeFeed::Full, limit, watermarks.full).await;
    let taker = walk(client, clock, TradeFeed::Taker, limit, watermarks.taker).await;
    Read { full, taker }
}

/// What a Data API row is compared and aggregated by (A §3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RowKey {
    /// The transaction.
    pub tx: TxHash,
    /// The row's `proxy_wallet`.
    pub wallet: Wallet,
    /// The outcome token.
    pub token: TokenId,
    /// The wallet's side.
    pub side: Side,
}

impl RowKey {
    /// The key of `row`.
    #[must_use]
    pub const fn of(row: &TradeRow) -> Self {
        Self {
            tx: row.tx,
            wallet: row.wallet,
            token: row.token,
            side: row.side,
        }
    }
}

/// The rows of one key in a read, from each feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowGroup {
    /// The key.
    pub key: RowKey,
    /// Its taker-feed rows.
    pub taker: Vec<TradeRow>,
    /// Its full-feed rows, kept only for followed wallets.
    pub full: Vec<TradeRow>,
    /// Whether its taker-feed rows are all of its taker-feed fills.
    pub taker_fills: Fills,
    /// Whether its full-feed rows are all of its full-feed fills.
    pub full_fills: Fills,
    /// Which feeds it appeared in.
    pub seen: Seen,
}

/// Whether a group holds every fill a feed has of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fills {
    /// Every page that could hold its fills was read.
    Whole,
    /// A page after the one holding its rows failed, and may hold more of its fills.
    Partial,
}

/// Which feeds a key appeared in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Seen {
    /// The taker feed only.
    Taker,
    /// Both feeds.
    TakerAndFull,
    /// The full feed only, at a time the taker walk covered.
    FullOnly,
    /// The full feed only, at a time the taker walk did not cover (after it failed, or where it
    /// rejected rows that may be its wallet's), so its absence there says nothing.
    FullUnchecked,
}

impl Seen {
    /// The role the feeds imply, as only the failover infers it (A §3.4): a taker-feed row is a
    /// taker, a full-feed row missing from the taker feed a maker; `None` while it cannot be told.
    #[must_use]
    pub const fn role(self) -> Option<Role> {
        match self {
            Self::Taker | Self::TakerAndFull => Some(Role::Taker),
            Self::FullOnly => Some(Role::Maker),
            Self::FullUnchecked => None,
        }
    }
}

/// The rows of `read` by key, in first-seen order: every taker-feed row, and the full-feed rows of
/// `followed` wallets. The taker walk's blind spans may hide any wallet's rows.
#[must_use]
pub fn group(read: &Read, followed: &BTreeSet<Wallet>) -> Vec<RowGroup> {
    group_scoped(read, followed, &BTreeMap::new())
}

/// [`group`], where the taker walk's spans in `wallet_blind` (its [`ScopedWalk::wallet_blind`])
/// may hide only their own wallet's rows, and its own [`Walk::blind`] spans any wallet's.
#[must_use]
pub fn group_scoped(
    read: &Read,
    followed: &BTreeSet<Wallet>,
    wallet_blind: &BTreeMap<Wallet, Vec<Blind>>,
) -> Vec<RowGroup> {
    let mut groups: Vec<RowGroup> = Vec::new();
    let mut index: HashMap<RowKey, usize> = HashMap::new();
    let mut slot = |groups: &mut Vec<RowGroup>, key: RowKey| -> usize {
        match index.entry(key) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                groups.push(RowGroup {
                    key,
                    taker: Vec::new(),
                    full: Vec::new(),
                    taker_fills: Fills::Whole,
                    full_fills: Fills::Whole,
                    seen: Seen::FullUnchecked,
                });
                *entry.insert(groups.len().saturating_sub(1))
            }
        }
    };
    for row in &read.taker.rows {
        let at = slot(&mut groups, RowKey::of(row));
        if let Some(group) = groups.get_mut(at) {
            group.taker.push(row.clone());
        }
    }
    for row in read
        .full
        .rows
        .iter()
        .filter(|row| followed.contains(&row.wallet))
    {
        let at = slot(&mut groups, RowKey::of(row));
        if let Some(group) = groups.get_mut(at) {
            group.full.push(row.clone());
        }
    }
    let taker_window = read.taker.covered();
    for group in &mut groups {
        let partial = |walk: &Walk, rows: &[TradeRow]| {
            if rows
                .iter()
                .any(|row| walk.whole_at(row.at) == Fills::Partial)
            {
                Fills::Partial
            } else {
                Fills::Whole
            }
        };
        group.taker_fills = partial(&read.taker, &group.taker);
        group.full_fills = partial(&read.full, &group.full);
        group.seen = match (group.taker.is_empty(), group.full.is_empty()) {
            (false, true) => Seen::Taker,
            (false, false) => Seen::TakerAndFull,
            (true, _) => {
                let own: &[Blind] = wallet_blind
                    .get(&group.key.wallet)
                    .map_or(&[], Vec::as_slice);
                let checked = taker_window.is_some_and(|window| {
                    group.full.iter().all(|row| {
                        window.contains(row.at)
                            && !read
                                .taker
                                .blind
                                .iter()
                                .chain(own)
                                .any(|gap| gap.contains(row.at))
                    })
                });
                if checked {
                    Seen::FullOnly
                } else {
                    Seen::FullUnchecked
                }
            }
        };
    }
    groups
}

/// Builds Data API legs: protocol from the ids, the exchange of that protocol, markets through
/// the resolver except for combos.
#[derive(Clone)]
pub struct LegBuilder {
    /// The first `CtfV1` exchange of the registry (CTF Exchange by default): a V1 row does not
    /// say whether the CTF or the NegRisk CTF exchange matched it.
    ctf_exchange: Wallet,
    /// The `PmV2` exchange (ExchangeV3).
    v2_exchange: Wallet,
    resolver: Arc<dyn MarketResolver>,
}

impl std::fmt::Debug for LegBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegBuilder")
            .field("ctf_exchange", &self.ctf_exchange)
            .field("v2_exchange", &self.v2_exchange)
            .finish_non_exhaustive()
    }
}

/// The registry lacks an exchange of a protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the contract registry has no {0:?} exchange")]
pub struct NoExchange(pub ProtocolVersion);

/// No chain cursor yet: a Data API leg needs a reference block, and is never made at block 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("waiting for a chain cursor to reference")]
pub struct WaitingForCursor;

/// Why a group made no leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LegError {
    /// The feeds do not tell its role yet ([`Seen::FullUnchecked`]).
    #[error("the role cannot be inferred from the feeds")]
    RoleUnknown,
    /// A page that may hold more of its fills failed ([`Fills::Partial`]): it waits for a whole
    /// read rather than make a leg short of fills.
    #[error("a page that may hold more of its fills was not read")]
    Incomplete,
    /// Its rows make no price: no shares.
    #[error(transparent)]
    Fill(#[from] FillError),
    /// Its sizes or notional overflow the micro-unit range, or it has more rows than a leg counts.
    #[error("the rows overflow a leg")]
    Overflow,
}

/// A group that made no leg, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The group.
    pub key: RowKey,
    /// Why.
    pub reason: LegError,
}

/// How many rows of a leg had a value rounded to fit. The builder counts nothing, since every
/// read builds the same rows again: a caller counts a leg's with [`RoundedRows::count`] once,
/// when it sends the leg as new.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RoundedRows {
    /// Rows whose size was rounded.
    pub sizes: u64,
    /// Rows whose price was rounded.
    pub prices: u64,
}

impl RoundedRows {
    /// Adds these rows to `data_api_legs_rounded_total{field}`.
    pub fn count(&self) {
        metrics::counter!("data_api_legs_rounded_total", "field" => "size").increment(self.sizes);
        metrics::counter!("data_api_legs_rounded_total", "field" => "price").increment(self.prices);
    }
}

/// One leg a build made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltLeg {
    /// The provisional leg.
    pub envelope: Envelope,
    /// Its rows' rounded values, for the caller to count if it sends the leg as new.
    pub rounded: RoundedRows,
}

/// What one build made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Built {
    /// One leg per group that made one, in the groups' order.
    pub legs: Vec<BuiltLeg>,
    /// The groups that made none.
    pub refused: Vec<Refused>,
}

impl LegBuilder {
    /// A builder taking exchanges from `registry` and markets from `resolver`.
    ///
    /// # Errors
    ///
    /// [`NoExchange`] when the registry has no exchange of a protocol.
    pub fn new(
        registry: &ContractRegistry,
        resolver: Arc<dyn MarketResolver>,
    ) -> Result<Self, NoExchange> {
        let exchange = |protocol: ProtocolVersion| {
            registry
                .contracts()
                .iter()
                .find(|contract| contract.role == ContractRole::Exchange(protocol))
                .map(|contract| contract.address)
                .ok_or(NoExchange(protocol))
        };
        Ok(Self {
            ctf_exchange: exchange(ProtocolVersion::CtfV1)?,
            v2_exchange: exchange(ProtocolVersion::PmV2)?,
            resolver,
        })
    }

    /// One provisional leg per group, at `reference` (the chain cursor): its number stands in for
    /// the inclusion block, which a row does not carry, and the leg has no block hash. Markets
    /// not known without a lookup are resolved in one call. Observed at `now`.
    ///
    /// # Errors
    ///
    /// [`WaitingForCursor`] with no reference block.
    pub async fn build(
        &self,
        groups: &[RowGroup],
        reference: Option<ChainBlock>,
        now: UtcMillis,
    ) -> Result<Built, WaitingForCursor> {
        let reference = reference.ok_or(WaitingForCursor)?;
        let mut built = Built::default();
        let mut legs: Vec<(TradeLeg, UtcMillis, RoundedRows)> = Vec::with_capacity(groups.len());
        for group in groups {
            match self.leg(group, reference) {
                Ok(leg) => legs.push(leg),
                Err(reason) => built.refused.push(Refused {
                    key: group.key,
                    reason,
                }),
            }
        }
        let mut lookups: Vec<TokenId> = legs
            .iter()
            .filter(|(leg, ..)| leg.market == MarketLink::Unknown)
            .map(|(leg, ..)| leg.token)
            .collect();
        lookups.sort_unstable();
        lookups.dedup();
        let markets: HashMap<TokenId, MarketLink> = if lookups.is_empty() {
            HashMap::new()
        } else {
            let links = self.resolver.markets(&lookups).await;
            lookups.into_iter().zip(links).collect()
        };
        built.legs = legs
            .into_iter()
            .map(|(mut leg, occurred_at, rounded)| {
                if leg.market == MarketLink::Unknown
                    && let Some(link) = markets.get(&leg.token)
                {
                    leg.market = link.clone();
                }
                let envelope = Envelope {
                    schema: SchemaVersion::V1,
                    id: EventId::new(now),
                    fact_key: leg.fact_key(ChainId::POLYGON),
                    revision: 0,
                    scope: Scope::Public,
                    source: SourceRef::DataApi,
                    occurred_at,
                    observed_at: now,
                    finality: Finality::Provisional,
                    delayed: false,
                    kind: EventKind::TradeLeg(leg),
                };
                BuiltLeg { envelope, rounded }
            })
            .collect();
        Ok(built)
    }

    /// The leg of `group` with its time and rounded rows, its market left `Unknown` when it
    /// needs a lookup.
    fn leg(
        &self,
        group: &RowGroup,
        reference: ChainBlock,
    ) -> Result<(TradeLeg, UtcMillis, RoundedRows), LegError> {
        let role = group.seen.role().ok_or(LegError::RoleUnknown)?;
        let (rows, fills) = match role {
            Role::Taker => (&group.taker, group.taker_fills),
            Role::Maker => (&group.full, group.full_fills),
        };
        if fills == Fills::Partial {
            return Err(LegError::Incomplete);
        }
        let first = rows.first().ok_or(LegError::Fill(FillError::ZeroShares))?;
        let mut shares = Shares::ZERO;
        let mut exact: u128 = 0;
        let mut occurred_at = first.at;
        let mut rounded = RoundedRows::default();
        for row in rows {
            shares = shares
                .checked_add(row.size.value)
                .ok_or(LegError::Overflow)?;
            let product = u128::from(row.size.value.as_micros().unsigned_abs())
                .checked_mul(u128::from(row.price.value.as_micros()))
                .ok_or(LegError::Overflow)?;
            exact = exact.checked_add(product).ok_or(LegError::Overflow)?;
            occurred_at = occurred_at.max(row.at);
            rounded.sizes = rounded
                .sizes
                .saturating_add(u64::from(row.size.rounded == Rounded::Yes));
            rounded.prices = rounded
                .prices
                .saturating_add(u64::from(row.price.rounded == Rounded::Yes));
        }
        let notional =
            u64::try_from(div_half_even(exact, MICROS)).map_err(|_| LegError::Overflow)?;
        let shares_micros = u64::try_from(shares.as_micros()).map_err(|_| LegError::Overflow)?;
        let amounts = notional_and_price(Side::Buy, word(notional), word(shares_micros))?;
        let fills = u16::try_from(rows.len()).map_err(|_| LegError::Overflow)?;
        let (protocol, exchange) = if first.condition == v2_condition(&first.token) {
            (ProtocolVersion::PmV2, self.v2_exchange)
        } else {
            (ProtocolVersion::CtfV1, self.ctf_exchange)
        };
        let leg = TradeLeg {
            protocol,
            exchange,
            tx: group.key.tx,
            block: reference.number,
            block_hash: None,
            wallet: group.key.wallet,
            role,
            side: group.key.side,
            token: group.key.token,
            shares: amounts.shares,
            notional: amounts.notional,
            price: amounts.price,
            fills,
            market: market_link_without_lookup(protocol, &group.key.token)
                .unwrap_or(MarketLink::Unknown),
        };
        Ok((leg, occurred_at, rounded))
    }
}

/// `value / divisor`, rounded half-even.
fn div_half_even(value: u128, divisor: u128) -> u128 {
    let quotient = value / divisor;
    let remainder = value % divisor;
    let twice = remainder.saturating_mul(2);
    if twice > divisor || (twice == divisor && quotient % 2 == 1) {
        quotient.saturating_add(1)
    } else {
        quotient
    }
}

/// `value` as a big-endian 32-byte ABI word.
fn word(value: u64) -> [u8; 32] {
    let mut word = [0_u8; 32];
    if let Some(low) = word.get_mut(24..) {
        low.copy_from_slice(&value.to_be_bytes());
    }
    word
}
