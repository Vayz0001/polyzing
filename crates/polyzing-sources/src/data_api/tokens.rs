//! The token resolver: a token map (LRU of 200k, backed by `tokens`), misses cached 10 min,
//! pre-warmed from new-market hints, unknown tokens batched within 200 ms and answered within 2 s;
//! also the ingest `EnrichHook` (A §3.3, §5).
//!
//! A token is looked up in memory, then in the store, then through `/v2/tokens`. The first
//! caller to need the network opens a batch that closes 200 ms later; every token asked for
//! meanwhile joins it, and the batch goes out as calls of at most 50 ids at once. A caller waits
//! only for its own tokens, and never past 2 s from its call: a token still unresolved then is
//! `MarketLink::Unknown` and counted, while the lookup goes on and its answer serves later
//! callers. A token `/v2/tokens` does not know is not asked again for 10 min. A failed call
//! caches nothing, so the next caller asks again.
//!
//! Tags and end dates come from the catalogue's market, when the store holds it; the question too,
//! else `/v2/tokens`' title. Market rows are cached by condition, absent ones too, and the
//! catalogue refreshes the cache whenever it writes a market. Every market a lookup links to is
//! reported to the catalogue as in use, which reads it by id when it is not fresh.
//!
//! A connector subject naming a PositionManager combo id gets `MarketLink::Combo` of its
//! condition without any lookup: `/v2/tokens` never knows a combo.
//!
//! Frozen by U2C: the name [`TokenResolver`] and its implementations of [`MarketResolver`] and
//! `EnrichHook`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::{self, BoxFuture, Either};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::enrich::EnrichHook;
use polyzing_core::event::connector::{ConnectorEvent, MarketSubject};
use polyzing_core::event::kinds::{MarketLink, MarketRef};
use polyzing_core::ids::{ConditionId, TokenId};
use polyzing_core::seams::{CursorKey, MarketHit, MarketQuery, MarketSlug, SourceCursor};
use polyzing_store::error::StoreResult;
use polyzing_store::markets::{CatalogueMarket, MarketStore, SourceCursors, TokenEntry};
use tokio::sync::watch;

use crate::chain::decode::v2_condition;
use crate::clob::MarketHint;
use crate::data_api::MarketResolver;
use crate::data_api::client::{DataApiClient, TokenBatch};
use crate::data_api::types::TokenRow;
use crate::gamma::catalogue::Demand;

/// How many token entries the resolver keeps in memory.
pub const TOKEN_CAPACITY: usize = 200_000;

/// How many catalogue markets, or their absence, the resolver keeps in memory.
pub const MARKET_CAPACITY: usize = 50_000;

/// How long a token `/v2/tokens` did not know is not asked for again.
pub const MISS_TTL: Duration = Duration::from_secs(600);

/// How long a batch of unknown tokens collects before it is sent.
pub const BATCH_WINDOW: Duration = Duration::from_millis(200);

/// The longest a caller waits for its tokens, from its call.
pub const DEADLINE: Duration = Duration::from_secs(2);

/// The top byte of a PositionManager combo position id (module 3, A §3.3).
const COMBO_MODULE: u8 = 3;

/// The bytes of a combo id that carry its condition's hash; the rest of its condition is zero.
const COMBO_HASH_END: usize = 17;

/// What the token resolver and the catalogue need of the store, as an object: `MarketStore` and
/// `SourceCursors` return `impl Future` and so cannot be one.
pub(crate) trait DynStore: Send + Sync + 'static {
    fn upsert_markets(
        &self,
        markets: Vec<CatalogueMarket>,
        now: UtcMillis,
    ) -> BoxFuture<'_, StoreResult<()>>;
    fn markets<'a>(
        &'a self,
        conditions: &'a [ConditionId],
    ) -> BoxFuture<'a, StoreResult<Vec<CatalogueMarket>>>;
    fn put_tokens(&self, entries: Vec<TokenEntry>) -> BoxFuture<'_, StoreResult<()>>;
    fn tokens<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, StoreResult<Vec<TokenEntry>>>;
    fn search_markets<'a>(
        &'a self,
        query: &'a MarketQuery,
        limit: std::num::NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<Vec<MarketHit>>>;
    fn market_by_slug<'a>(
        &'a self,
        slug: &'a MarketSlug,
    ) -> BoxFuture<'a, StoreResult<Option<MarketHit>>>;
    fn source_cursors<'a>(
        &'a self,
        keys: &'a [CursorKey],
    ) -> BoxFuture<'a, StoreResult<Vec<SourceCursor>>>;
}

impl<S: MarketStore + SourceCursors + 'static> DynStore for S {
    fn upsert_markets(
        &self,
        markets: Vec<CatalogueMarket>,
        now: UtcMillis,
    ) -> BoxFuture<'_, StoreResult<()>> {
        Box::pin(MarketStore::upsert_markets(self, markets, now))
    }

    fn markets<'a>(
        &'a self,
        conditions: &'a [ConditionId],
    ) -> BoxFuture<'a, StoreResult<Vec<CatalogueMarket>>> {
        Box::pin(MarketStore::markets(self, conditions))
    }

    fn put_tokens(&self, entries: Vec<TokenEntry>) -> BoxFuture<'_, StoreResult<()>> {
        Box::pin(MarketStore::put_tokens(self, entries))
    }

    fn tokens<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, StoreResult<Vec<TokenEntry>>> {
        Box::pin(MarketStore::tokens(self, tokens))
    }

    fn search_markets<'a>(
        &'a self,
        query: &'a MarketQuery,
        limit: std::num::NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<Vec<MarketHit>>> {
        Box::pin(MarketStore::search_markets(self, query, limit))
    }

    fn market_by_slug<'a>(
        &'a self,
        slug: &'a MarketSlug,
    ) -> BoxFuture<'a, StoreResult<Option<MarketHit>>> {
        Box::pin(MarketStore::market_by_slug(self, slug))
    }

    fn source_cursors<'a>(
        &'a self,
        keys: &'a [CursorKey],
    ) -> BoxFuture<'a, StoreResult<Vec<SourceCursor>>> {
        Box::pin(SourceCursors::source_cursors(self, keys))
    }
}

/// What the resolver has counted since it was built.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolverStats {
    /// `/v2/tokens` calls sent.
    pub lookups: u64,
    /// Tokens answered `Unknown`: not known to `/v2/tokens`, not answered within 2 s, or its
    /// lookup failed. A combo id is never looked up and not counted.
    pub unresolved: u64,
}

/// The process's one token resolver, shared by the chain task, the pollers and the ingest
/// handler; clones share it.
#[derive(Clone, Debug)]
pub struct TokenResolver {
    inner: Arc<Inner>,
}

struct Inner {
    api: DataApiClient,
    store: Arc<dyn DynStore>,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    /// The catalogue's markets in use, once a catalogue is built on this resolver.
    demand: Mutex<Option<Arc<Demand>>>,
    lookups: AtomicU64,
    unresolved: AtomicU64,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResolver")
            .field("lookups", &self.lookups)
            .field("unresolved", &self.unresolved)
            .finish_non_exhaustive()
    }
}

struct State {
    tokens: Lru<TokenId, TokenEntry>,
    /// Catalogue markets by condition; `None` when the store holds none.
    markets: Lru<ConditionId, Option<Arc<CatalogueMarket>>>,
    /// Tokens `/v2/tokens` did not know, until when they are not asked again.
    misses: Lru<TokenId, UtcMillis>,
    /// The batch collecting now, if any.
    collecting: Option<Collecting>,
    /// Tokens whose batch is being sent, and the signal of its end.
    in_flight: HashMap<TokenId, watch::Receiver<bool>>,
}

struct Collecting {
    tokens: Vec<TokenId>,
    /// Tokens only a hint asked for: a market just listed may not be in `/v2/tokens` yet, so
    /// their misses are not cached.
    warm_only: HashSet<TokenId>,
    done: Arc<watch::Sender<bool>>,
}

/// Why a token is `Unknown`, as the counter's label.
#[derive(Clone, Copy, Debug)]
enum Unresolved {
    NotFound,
    Deadline,
    LookupFailed,
}

impl Unresolved {
    const fn label(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Deadline => "deadline",
            Self::LookupFailed => "lookup_failed",
        }
    }
}

/// How a token waits on the network.
enum Pending {
    /// Answered already: an entry or a miss.
    Settled,
    /// Waiting on a batch.
    Waiting(watch::Receiver<bool>),
}

impl TokenResolver {
    /// A resolver asking `api` for unknown tokens and keeping what it learns in `store`, timed
    /// by `clock`. Lookups run on tasks it spawns, so it must be used inside a tokio runtime.
    #[must_use]
    pub fn new<S>(api: DataApiClient, store: Arc<S>, clock: Arc<dyn Clock>) -> Self
    where
        S: MarketStore + SourceCursors + 'static,
    {
        Self::with_store(api, store, clock)
    }

    pub(crate) fn with_store(
        api: DataApiClient,
        store: Arc<dyn DynStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                api,
                store,
                clock,
                state: Mutex::new(State {
                    tokens: Lru::new(TOKEN_CAPACITY),
                    markets: Lru::new(MARKET_CAPACITY),
                    misses: Lru::new(TOKEN_CAPACITY),
                    collecting: None,
                    in_flight: HashMap::new(),
                }),
                demand: Mutex::new(None),
                lookups: AtomicU64::new(0),
                unresolved: AtomicU64::new(0),
            }),
        }
    }

    pub(crate) fn store(&self) -> Arc<dyn DynStore> {
        Arc::clone(&self.inner.store)
    }

    /// The Data API client it asks, shared with pollers that read the same API, such as the
    /// resolutions poller.
    #[must_use]
    pub fn api(&self) -> &DataApiClient {
        &self.inner.api
    }

    /// What the resolver has counted so far.
    #[must_use]
    pub fn stats(&self) -> ResolverStats {
        ResolverStats {
            lookups: self.inner.lookups.load(Ordering::Relaxed),
            unresolved: self.inner.unresolved.load(Ordering::Relaxed),
        }
    }

    /// Starts looking up the tokens of a newly listed market, so its first trades resolve at
    /// once (A §3.3). Returns without waiting; a token `/v2/tokens` does not know yet is asked
    /// again by the next caller who needs it.
    pub fn prewarm(&self, hint: &MarketHint) {
        let MarketHint::Listed { tokens, .. } = hint else {
            return;
        };
        let mut state = self.inner.lock();
        let now = self.inner.clock.now();
        for token in tokens {
            let known = state.tokens.get(token).is_some()
                || state.misses.get(token).is_some_and(|until| *until > now)
                || state.in_flight.contains_key(token);
            if !known {
                self.inner.join_batch(&mut state, *token, true);
            }
        }
    }

    /// Reports the markets lookups link to as in use to `demand`, replacing any before it.
    pub(crate) fn set_demand(&self, demand: Arc<Demand>) {
        *self
            .inner
            .demand
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(demand);
    }

    /// Takes in markets the catalogue just stored: their outcome tokens become known and their
    /// rows replace any cached ones.
    pub(crate) fn catalogued(&self, markets: &[CatalogueMarket]) {
        let mut state = self.inner.lock();
        for market in markets {
            for entry in market.token_entries() {
                state.misses.remove(&entry.token);
                if state.tokens.get(&entry.token).is_none() {
                    state.tokens.insert(entry.token, entry);
                }
            }
            state
                .markets
                .insert(market.condition_id, Some(Arc::new(market.clone())));
        }
    }

    /// The market of each of `tokens`, in order.
    async fn resolve(&self, tokens: &[TokenId]) -> Vec<MarketLink> {
        let inner = &self.inner;
        let deadline = inner.clock.now().saturating_add(DEADLINE);
        let unknown = inner.unknown_in_memory(tokens);
        let from_store = inner.stored(&unknown).await;
        let waits = inner.join(&unknown, &from_store);
        let mut receivers: Vec<watch::Receiver<bool>> = Vec::new();
        for pending in waits.values() {
            if let Pending::Waiting(receiver) = pending
                && !receivers.iter().any(|known| known.same_channel(receiver))
            {
                receivers.push(receiver.clone());
            }
        }
        if !receivers.is_empty() {
            let all_done =
                future::join_all(receivers.iter_mut().map(|receiver| async move {
                    receiver.wait_for(|done| *done).await.map(|_| ())
                }));
            let late = inner.clock.sleep_until(deadline);
            // Either way the answers are read from the state below; a batch still out by the
            // deadline leaves its tokens unresolved for this caller only.
            let _: Either<_, _> = future::select(pin!(all_done), late).await;
        }
        let entries = inner.entries(tokens, &waits);
        let markets = inner.market_rows(&entries).await;
        entries
            .into_iter()
            .map(|entry| match entry {
                Some(entry) => {
                    let market = markets.get(&entry.condition_id).cloned().flatten();
                    MarketLink::Known(market_ref(&entry, market.as_deref()))
                }
                None => MarketLink::Unknown,
            })
            .collect()
    }

    /// The link of a connector event's `subject.market`, with the resolved token links.
    async fn subject_link(
        &self,
        subject: MarketSubject,
        resolved: &HashMap<TokenId, MarketLink>,
    ) -> MarketLink {
        match subject {
            MarketSubject::Token(token) => {
                resolved.get(&token).cloned().unwrap_or(MarketLink::Unknown)
            }
            MarketSubject::ConditionAndToken {
                condition_id,
                token_id,
            } => match resolved.get(&token_id) {
                Some(link @ MarketLink::Known(_)) => link.clone(),
                // An outcome nobody knows still names a market the catalogue may hold.
                _ => self.condition_link(condition_id).await,
            },
            MarketSubject::Condition(condition_id) => self.condition_link(condition_id).await,
        }
    }

    /// The market of a condition, as a whole, from the catalogue.
    async fn condition_link(&self, condition_id: ConditionId) -> MarketLink {
        let rows = self.inner.market_rows_of(&[condition_id]).await;
        match rows.get(&condition_id).cloned().flatten() {
            Some(market) => MarketLink::Known(MarketRef {
                condition_id,
                question: market.question.clone(),
                outcome: None,
                tags: market.tags.clone(),
                end_date: market.end_date,
                protocol: market.protocol,
            }),
            None => MarketLink::Unknown,
        }
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the maps valid, so a panic elsewhere cannot leave them half-written.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count_unresolved(&self, why: Unresolved, count: usize) {
        if count == 0 {
            return;
        }
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.unresolved.fetch_add(count, Ordering::Relaxed);
        metrics::counter!("token_resolver_unresolved_total", "reason" => why.label())
            .increment(count);
    }

    /// The distinct tokens of `tokens` neither in memory nor a cached miss.
    fn unknown_in_memory(&self, tokens: &[TokenId]) -> Vec<TokenId> {
        let now = self.clock.now();
        let mut state = self.lock();
        let mut unknown: Vec<TokenId> = Vec::new();
        for token in tokens {
            if state.tokens.get(token).is_some()
                || state.misses.get(token).is_some_and(|until| *until > now)
                || unknown.contains(token)
            {
                continue;
            }
            unknown.push(*token);
        }
        unknown
    }

    /// The entries the store holds among `tokens`, now in memory too. A store failure is logged
    /// and leaves them to the network.
    async fn stored(&self, tokens: &[TokenId]) -> HashSet<TokenId> {
        if tokens.is_empty() {
            return HashSet::new();
        }
        match self.store.tokens(tokens).await {
            Ok(entries) => {
                let mut state = self.lock();
                entries
                    .into_iter()
                    .map(|entry| {
                        let token = entry.token;
                        state.tokens.insert(token, entry);
                        token
                    })
                    .collect()
            }
            Err(error) => {
                tracing::warn!(%error, "reading stored tokens failed; asking the Data API");
                HashSet::new()
            }
        }
    }

    /// Puts each of `unknown` not found in the store into a batch, or finds the batch it is in.
    /// A token another caller's batch settled while the store was read is not asked again.
    fn join(
        self: &Arc<Self>,
        unknown: &[TokenId],
        stored: &HashSet<TokenId>,
    ) -> HashMap<TokenId, Pending> {
        let now = self.clock.now();
        let mut state = self.lock();
        let mut waits = HashMap::new();
        for token in unknown.iter().filter(|token| !stored.contains(token)) {
            let pending = if state.tokens.get(token).is_some()
                || state.misses.get(token).is_some_and(|until| *until > now)
            {
                Pending::Settled
            } else {
                Pending::Waiting(self.join_batch(&mut state, *token, false))
            };
            waits.insert(*token, pending);
        }
        waits
    }

    /// The signal of the batch `token` is in, opening a batch when none is collecting.
    fn join_batch(
        self: &Arc<Self>,
        state: &mut State,
        token: TokenId,
        warm_only: bool,
    ) -> watch::Receiver<bool> {
        if let Some(receiver) = state.in_flight.get(&token) {
            return receiver.clone();
        }
        let collecting = match &mut state.collecting {
            Some(collecting) => collecting,
            slot @ None => {
                let (done, _) = watch::channel(false);
                slot.insert(Collecting {
                    tokens: Vec::new(),
                    warm_only: HashSet::new(),
                    done: Arc::new(done),
                })
            }
        };
        if collecting.tokens.is_empty() {
            // The first token of a batch starts its timer; the batch goes out 200 ms later.
            spawn_flush(self, Arc::clone(&collecting.done));
        }
        if !collecting.tokens.contains(&token) {
            collecting.tokens.push(token);
            if warm_only {
                collecting.warm_only.insert(token);
            }
        } else if !warm_only {
            collecting.warm_only.remove(&token);
        }
        collecting.done.subscribe()
    }

    /// The entry of each of `tokens` after the waits, counting each one left unresolved.
    fn entries(
        &self,
        tokens: &[TokenId],
        waits: &HashMap<TokenId, Pending>,
    ) -> Vec<Option<TokenEntry>> {
        let now = self.clock.now();
        let mut state = self.lock();
        let mut counted: HashSet<TokenId> = HashSet::new();
        let (mut not_found, mut late, mut failed) = (0, 0, 0);
        let entries = tokens
            .iter()
            .map(|token| {
                let entry = state.tokens.get(token).cloned();
                if entry.is_none() && counted.insert(*token) {
                    match waits.get(token) {
                        _ if state.misses.get(token).is_some_and(|until| *until > now) => {
                            not_found += 1;
                        }
                        Some(Pending::Waiting(receiver)) if *receiver.borrow() => failed += 1,
                        Some(Pending::Waiting(_)) => late += 1,
                        _ => not_found += 1,
                    }
                }
                entry
            })
            .collect();
        drop(state);
        self.count_unresolved(Unresolved::NotFound, not_found);
        self.count_unresolved(Unresolved::Deadline, late);
        self.count_unresolved(Unresolved::LookupFailed, failed);
        entries
    }

    /// The catalogue rows of the markets of `entries`.
    async fn market_rows(
        &self,
        entries: &[Option<TokenEntry>],
    ) -> HashMap<ConditionId, Option<Arc<CatalogueMarket>>> {
        let mut conditions: Vec<ConditionId> = entries
            .iter()
            .flatten()
            .map(|entry| entry.condition_id)
            .collect();
        conditions.sort_unstable();
        conditions.dedup();
        self.market_rows_of(&conditions).await
    }

    /// The catalogue rows of `conditions`, from memory or the store; `None` for a market the
    /// store does not hold. A store failure leaves those markets without catalogue fields.
    async fn market_rows_of(
        &self,
        conditions: &[ConditionId],
    ) -> HashMap<ConditionId, Option<Arc<CatalogueMarket>>> {
        let demand = self
            .demand
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(demand) = demand {
            demand.need(conditions);
        }
        let mut rows = HashMap::new();
        let mut missing = Vec::new();
        {
            let mut state = self.lock();
            for condition in conditions {
                match state.markets.get(condition) {
                    Some(row) => {
                        rows.insert(*condition, row.clone());
                    }
                    None => missing.push(*condition),
                }
            }
        }
        if missing.is_empty() {
            return rows;
        }
        match self.store.markets(&missing).await {
            Ok(found) => {
                let mut found: HashMap<ConditionId, Arc<CatalogueMarket>> = found
                    .into_iter()
                    .map(|market| (market.condition_id, Arc::new(market)))
                    .collect();
                let mut state = self.lock();
                for condition in missing {
                    let row = found.remove(&condition);
                    state.markets.insert(condition, row.clone());
                    rows.insert(condition, row);
                }
            }
            Err(error) => {
                tracing::warn!(%error, "reading catalogue markets failed; resolving without tags");
            }
        }
        rows
    }
}

/// Sends the batch that `done` signals once its 200 ms are up.
fn spawn_flush(inner: &Arc<Inner>, done: Arc<watch::Sender<bool>>) {
    let inner = Arc::clone(inner);
    tokio::spawn(async move {
        inner.clock.sleep(BATCH_WINDOW).await;
        flush(&inner, &done).await;
    });
}

async fn flush(inner: &Inner, done: &watch::Sender<bool>) {
    let batch = {
        let mut state = inner.lock();
        match state.collecting.take() {
            Some(batch) => {
                for token in &batch.tokens {
                    state.in_flight.insert(*token, done.subscribe());
                }
                batch
            }
            None => return,
        }
    };
    let calls = batch
        .tokens
        .chunks(TokenBatch::MAX)
        .map(|chunk| async move {
            let asked = TokenBatch::new(chunk.iter().copied());
            let answer = match &asked {
                Ok(asked) => {
                    inner.lookups.fetch_add(1, Ordering::Relaxed);
                    Some(inner.api.tokens(asked).await)
                }
                Err(error) => {
                    tracing::error!(%error, "a token batch could not be built");
                    None
                }
            };
            (chunk, answer)
        });
    let answers = future::join_all(calls).await;
    let now = inner.clock.now();
    let mut found: Vec<TokenEntry> = Vec::new();
    {
        let mut state = inner.lock();
        for (chunk, answer) in answers {
            match answer {
                Some(Ok(rows)) => {
                    let mut rows: HashMap<TokenId, TokenRow> = rows
                        .parsed
                        .into_iter()
                        .map(|row| (row.token, row))
                        .collect();
                    for token in chunk {
                        match rows.remove(token) {
                            Some(row) => {
                                let entry = token_entry(row);
                                state.misses.remove(token);
                                state.tokens.insert(*token, entry.clone());
                                found.push(entry);
                            }
                            None if !batch.warm_only.contains(token) => {
                                state.misses.insert(*token, now.saturating_add(MISS_TTL));
                            }
                            None => {}
                        }
                    }
                }
                Some(Err(error)) => {
                    metrics::counter!("token_resolver_lookup_errors_total").increment(1);
                    tracing::warn!(%error, tokens = chunk.len(), "a /v2/tokens lookup failed");
                }
                None => {}
            }
            for token in chunk {
                state.in_flight.remove(token);
            }
        }
    }
    done.send_replace(true);
    if let Err(error) = inner.store.put_tokens(found).await {
        tracing::warn!(%error, "storing resolved tokens failed; they stay in memory");
    }
}

fn token_entry(row: TokenRow) -> TokenEntry {
    TokenEntry {
        token: row.token,
        condition_id: row.condition,
        outcome: row.outcome,
        outcome_index: row.outcome_index,
        protocol: row.module.protocol(),
        question: row.title,
        slug: row.slug,
    }
}

/// The combo condition of a connector subject's token, or `None` when the token must be looked
/// up. `/v2/tokens` never knows a combo, so asking for one only spends a call and the deadline.
///
/// A V2 position id is its 31-byte condition followed by an outcome byte, and a combo condition
/// starts with module byte 3. A CTF v1 id is a keccak hash whose top byte is 3 one time in 256,
/// so the top byte alone is not enough. With the subject's condition, the id must extend it.
/// Without one, the id must have the shape every recorded combo id has: module byte, 16 hash
/// bytes, then zeros up to the outcome byte (fixtures `v2_*combo*`). A hashed id has that shape
/// with odds of 2^-112. A combo of another shape is merely looked up and left `Unknown`.
fn combo_condition(token: &TokenId, condition: Option<ConditionId>) -> Option<ConditionId> {
    let bytes = token.as_be_bytes();
    if bytes.first() != Some(&COMBO_MODULE) {
        return None;
    }
    let outcome_byte = bytes.len() - 1;
    match condition {
        Some(condition) => {
            let prefix = condition.as_bytes().get(..outcome_byte);
            (prefix.is_some() && prefix == bytes.get(..outcome_byte)).then_some(condition)
        }
        None => bytes
            .get(COMBO_HASH_END..outcome_byte)
            .is_some_and(|zeros| zeros.iter().all(|byte| *byte == 0))
            .then(|| v2_condition(token)),
    }
}

/// The link of a connector subject naming a combo id, which is never looked up.
fn combo_link(subject: &MarketSubject) -> Option<MarketLink> {
    let condition_id = match subject {
        MarketSubject::Token(token) => combo_condition(token, None),
        MarketSubject::ConditionAndToken {
            condition_id,
            token_id,
        } => combo_condition(token_id, Some(*condition_id)),
        MarketSubject::Condition(_) => None,
    }?;
    Some(MarketLink::Combo { condition_id })
}

fn market_ref(entry: &TokenEntry, market: Option<&CatalogueMarket>) -> MarketRef {
    MarketRef {
        condition_id: entry.condition_id,
        question: market
            .map(|market| market.question.clone())
            .or_else(|| entry.question.clone())
            .unwrap_or_default(),
        outcome: entry.outcome.clone(),
        tags: market.map(|market| market.tags.clone()).unwrap_or_default(),
        end_date: market.and_then(|market| market.end_date),
        protocol: entry.protocol,
    }
}

impl MarketResolver for TokenResolver {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        Box::pin(self.resolve(tokens))
    }
}

impl EnrichHook for TokenResolver {
    fn enrich<'a>(&'a self, events: &'a mut [ConnectorEvent]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let subjects: Vec<Option<(MarketSubject, Option<MarketLink>)>> = events
                .iter()
                .map(|event| {
                    let subject = event.subject().market?;
                    let combo = combo_link(&subject);
                    Some((subject, combo))
                })
                .collect();
            let mut tokens: Vec<TokenId> = subjects
                .iter()
                .flatten()
                .filter(|(_, combo)| combo.is_none())
                .filter_map(|(subject, _)| subject.token_id())
                .collect();
            tokens.sort_unstable();
            tokens.dedup();
            let links = if tokens.is_empty() {
                Vec::new()
            } else {
                self.resolve(&tokens).await
            };
            let resolved: HashMap<TokenId, MarketLink> = tokens.into_iter().zip(links).collect();
            for (event, subject) in events.iter_mut().zip(subjects) {
                let link = match subject {
                    Some((_, Some(combo))) => combo,
                    Some((subject, None)) => self.subject_link(subject, &resolved).await,
                    None => continue,
                };
                event.set_market(link);
            }
        })
    }
}

/// A map that keeps at most `capacity` entries, dropping the least recently used.
struct Lru<K, V> {
    entries: HashMap<K, (V, u64)>,
    order: BTreeMap<u64, K>,
    tick: u64,
    capacity: usize,
}

impl<K: Copy + Eq + Hash, V> Lru<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            capacity,
        }
    }

    fn touch(&mut self, key: K) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.order.insert(self.tick, key);
        self.tick
    }

    fn get(&mut self, key: &K) -> Option<&V> {
        let used = self.entries.get(key)?.1;
        self.order.remove(&used);
        let tick = self.touch(*key);
        let entry = self.entries.get_mut(key)?;
        entry.1 = tick;
        Some(&entry.0)
    }

    fn insert(&mut self, key: K, value: V) {
        if let Some((_, used)) = self.entries.remove(&key) {
            self.order.remove(&used);
        } else if self.entries.len() >= self.capacity
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.entries.remove(&oldest);
        }
        let tick = self.touch(key);
        self.entries.insert(key, (value, tick));
    }

    fn remove(&mut self, key: &K) {
        if let Some((_, used)) = self.entries.remove(key) {
            self.order.remove(&used);
        }
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::ids::{ConditionId, TokenId};

    use super::{Lru, combo_condition};

    /// A recorded combo id and its condition (fixture `v2_trades_combo_holder.json`).
    const COMBO: &str =
        "1787655744213485273510560157357555405114370074387136171179815713501110861824";
    const COMBO_CONDITION: &str =
        "0x03f3c6fcd1469ad0056e36dc42d7965c14000000000000000000000000000000";
    /// A recorded v1 id with top byte 3, and its condition (fixture `v2_positions_open_p2.json`).
    const V1: &str = "1612071696647799746112221873015073203444399360157877554840203568203831829442";
    const V1_CONDITION: &str = "0x64b33f18d6a30c1fc0928b91b52748992c50b4bd4233c0ab7f77f68421d669d8";

    fn token(id: &str) -> TokenId {
        id.parse().unwrap()
    }

    fn condition(id: &str) -> ConditionId {
        id.parse().unwrap()
    }

    #[test]
    fn a_combo_id_is_known_by_its_condition_or_its_shape() {
        let combo = token(COMBO);
        let expected = Some(condition(COMBO_CONDITION));
        assert_eq!(
            combo_condition(&combo, Some(condition(COMBO_CONDITION))),
            expected
        );
        assert_eq!(combo_condition(&combo, None), expected);
        let mut outcome_1 = *combo.as_be_bytes();
        outcome_1[31] = 1;
        let outcome_1 = TokenId::from_be_bytes(outcome_1);
        assert_eq!(
            combo_condition(&outcome_1, None),
            expected,
            "any outcome byte"
        );
    }

    #[test]
    fn a_top_byte_3_id_that_is_not_a_combo_is_looked_up() {
        let v1 = token(V1);
        assert_eq!(combo_condition(&v1, None), None);
        assert_eq!(combo_condition(&v1, Some(condition(V1_CONDITION))), None);
        let combo = token(COMBO);
        assert_eq!(
            combo_condition(&combo, Some(condition(V1_CONDITION))),
            None,
            "an id not extending its subject's condition"
        );
        let mut binary = *combo.as_be_bytes();
        binary[0] = 1;
        let binary = TokenId::from_be_bytes(binary);
        assert_eq!(combo_condition(&binary, None), None, "a binary V2 id");
        let mut hashed = *combo.as_be_bytes();
        hashed[30] = 0x77;
        let hashed = TokenId::from_be_bytes(hashed);
        assert_eq!(
            combo_condition(&hashed, None),
            None,
            "no zeros before the outcome"
        );
    }

    #[test]
    fn the_least_recently_used_entry_goes_first() {
        let mut lru = Lru::new(2);
        lru.insert(1, "one");
        lru.insert(2, "two");
        assert_eq!(lru.get(&1), Some(&"one"));
        lru.insert(3, "three");
        assert_eq!(lru.get(&2), None);
        assert_eq!(lru.get(&1), Some(&"one"));
        assert_eq!(lru.get(&3), Some(&"three"));
        lru.insert(3, "THREE");
        lru.insert(4, "four");
        assert_eq!(lru.get(&1), None);
        assert_eq!(lru.get(&3), Some(&"THREE"));
        lru.remove(&3);
        assert_eq!(lru.get(&3), None);
        assert_eq!(lru.entries.len(), lru.order.len());
    }

    #[test]
    fn a_zero_capacity_keeps_one_entry_at_most() {
        let mut lru = Lru::new(0);
        lru.insert(1, ());
        lru.insert(2, ());
        assert_eq!(lru.entries.len(), 1);
        assert_eq!(lru.get(&2), Some(&()));
    }
}
