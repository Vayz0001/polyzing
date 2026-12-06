//! RPC providers: WSS `eth_subscribe` logs and heads through the net crate's reader, HTTPS
//! `eth_getLogs` chunked per provider, `eth_call` (`balanceOfBatch`), `eth_getBlockByNumber`
//! and `eth_getTransactionReceipt`; staleness on receipt time; hot and standby roles (A §3.3,
//! §3.9).
//!
//! A [`Provider`] makes the HTTPS calls itself, each within its request budget and, for a
//! provider that bills compute units, its CU budget; a 429 or 503 holds its later calls back for
//! the answer's `Retry-After` plus jitter (A §3.10). Its socket is run by a session task that the
//! feed ([`crate::chain::failover::Feed`]) starts and steers: no socket while it only probes the
//! head over HTTPS, a socket with `newHeads` while it is watched, and `newHeads` plus the log
//! subscriptions while it carries them. The session drains its reader as frames arrive and never
//! waits for the consumer, so head times are receipt times whatever the engine is doing. A log
//! that does not fit the feed's buffer becomes a gap of its subscription, closed by a live mark
//! once its logs fit again; frames that do not fit the reader's are lost on the socket, so every
//! log subscription gets a gap and is resubscribed. Its subscribes and unsubscribes wait for the
//! request budget while reading goes on, and are billed once sent.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, Stream, StreamExt as _};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::{BlockHash, BlockNumber, TokenId, TxHash, Wallet};
use polyzing_core::seams::ChainBlock;
use polyzing_net::backoff::{Backoff, BackoffPolicy, CONNECT};
use polyzing_net::budget::{Budget, BudgetError, Family, Unit};
use polyzing_net::http::{ClientKind, HttpClient, HttpError, Request};
use polyzing_net::ws::{
    Frame, Reader, ReaderEvent, ReaderLimits, WsConnector, WsError, WsStream, connect_with_retry,
};
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};
use url::Url;

use crate::chain::failover::FeedQueue;
use crate::chain::governor::CuPlan;
use crate::chain::rpc::{
    self, BlockTag, LogFilter, MAX_BALANCES_PER_CALL, Receipt, RpcError, parse_block, parse_log,
};
use crate::chain::{ProviderName, RawLog};

/// publicnode's widest `eth_getLogs` range, in blocks (A §3.3).
pub const PUBLICNODE_LOG_RANGE: NonZeroU64 = NonZeroU64::MIN.saturating_add(999);

/// dRPC free's widest `eth_getLogs` range, in blocks (A §3.3).
pub const DRPC_FREE_LOG_RANGE: NonZeroU64 = NonZeroU64::MIN.saturating_add(99);

/// The request budget of each provider: 25% of the free tiers' limits (A §3.10).
pub const DEFAULT_REQUESTS_PER_SECOND: NonZeroU32 = NonZeroU32::MIN.saturating_add(4);

/// How long a subscribe or unsubscribe may wait for its answer before the socket counts as
/// broken.
pub const SOCKET_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// A socket that brought no head for this long is reconnected: how often a stale provider is
/// probed (A §3.3).
pub const PROBE_EVERY: Duration = Duration::from_secs(30);

/// How often a provider without a socket has its head read over HTTPS (A §3.9).
pub const POLL_EVERY: Duration = Duration::from_secs(5);

/// Heads at most this far apart keep a provider's run of fresh heads going (A §3.9).
pub const FRESH_GAP: Duration = Duration::from_secs(5);

/// A gap starts this many blocks before the newest head seen, since one block's logs can arrive
/// after its head (A §3.3: up to 496 ms apart).
pub const GAP_MARGIN_BLOCKS: u64 = 2;

/// The frames a socket's reader holds; the session drains it as frames arrive.
const READER_FRAMES: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1_023);

const TEN_SECONDS: Duration = Duration::from_secs(10);

/// One provider's configuration: its name, WSS and HTTPS endpoints, whether it is keyed, and the
/// widest `eth_getLogs` range it serves (100 blocks on dRPC free, 1,000 on publicnode).
///
/// Its `Debug` shows each endpoint as the provider's name and the endpoint's scheme only: a
/// keyed provider's URL carries its key, in the host name as well as the path or query.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    name: ProviderName,
    role: ProviderRole,
    wss: Url,
    https: Url,
    access: Access,
    log_range: NonZeroU64,
    requests_per_second: NonZeroU32,
    compute_units: Option<CuPlan>,
    /// The frames its socket reader holds.
    reader_frames: NonZeroUsize,
}

/// Whether a provider is reached with a key of the admin's (A §3.3): a keyless standby is the
/// one the CU governor watches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    /// A public endpoint without a key.
    Keyless,
    /// An endpoint with the admin's key in its URL.
    Keyed,
}

/// Why a [`ProviderConfig`] cannot be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ProviderConfigError {
    /// The socket endpoint is not ws or wss with a host.
    #[error("the provider's socket URL must be ws or wss and name a host")]
    SocketUrl,
    /// The HTTP endpoint is not http or https with a host.
    #[error("the provider's HTTP URL must be http or https and name a host")]
    HttpUrl,
}

impl ProviderConfig {
    /// A keyless provider with a 1,000-block log range, [`DEFAULT_REQUESTS_PER_SECOND`] and no
    /// compute-unit billing.
    ///
    /// # Errors
    ///
    /// [`ProviderConfigError`] when `wss` is not ws or wss, or `https` not http or https, with a
    /// host.
    pub fn new(
        name: ProviderName,
        role: ProviderRole,
        wss: Url,
        https: Url,
    ) -> Result<Self, ProviderConfigError> {
        if !matches!(wss.scheme(), "ws" | "wss") || wss.host_str().is_none() {
            return Err(ProviderConfigError::SocketUrl);
        }
        if !matches!(https.scheme(), "http" | "https") || https.host_str().is_none() {
            return Err(ProviderConfigError::HttpUrl);
        }
        Ok(Self {
            name,
            role,
            wss,
            https,
            access: Access::Keyless,
            log_range: PUBLICNODE_LOG_RANGE,
            requests_per_second: DEFAULT_REQUESTS_PER_SECOND,
            compute_units: None,
            reader_frames: READER_FRAMES,
        })
    }

    /// The configuration with a socket reader holding `frames` frames, small enough for a test
    /// to overflow.
    #[cfg(test)]
    pub(crate) fn with_reader_frames(mut self, frames: NonZeroUsize) -> Self {
        self.reader_frames = frames;
        self
    }

    /// The configuration with `access`.
    #[must_use]
    pub fn with_access(mut self, access: Access) -> Self {
        self.access = access;
        self
    }

    /// The configuration with `eth_getLogs` ranges of at most `blocks` blocks.
    #[must_use]
    pub fn with_log_range(mut self, blocks: NonZeroU64) -> Self {
        self.log_range = blocks;
        self
    }

    /// The configuration with a budget of `requests` requests a second.
    #[must_use]
    pub fn with_requests_per_second(mut self, requests: NonZeroU32) -> Self {
        self.requests_per_second = requests;
        self
    }

    /// The configuration of a provider billing compute units by `plan`.
    #[must_use]
    pub fn with_compute_units(mut self, plan: CuPlan) -> Self {
        self.compute_units = Some(plan);
        self
    }

    /// The provider's name.
    #[must_use]
    pub const fn name(&self) -> &ProviderName {
        &self.name
    }

    /// Its role.
    #[must_use]
    pub const fn role(&self) -> ProviderRole {
        self.role
    }

    /// Whether it is keyed.
    #[must_use]
    pub const fn access(&self) -> Access {
        self.access
    }

    /// The widest `eth_getLogs` range, in blocks.
    #[must_use]
    pub const fn log_range(&self) -> NonZeroU64 {
        self.log_range
    }

    /// Its compute-unit billing, if it bills any.
    #[must_use]
    pub const fn compute_units(&self) -> Option<CuPlan> {
        self.compute_units
    }
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("name", &self.name)
            .field("role", &self.role)
            .field("wss", &shown_endpoint(&self.name, &self.wss))
            .field("https", &shown_endpoint(&self.name, &self.https))
            .field("access", &self.access)
            .field("log_range", &self.log_range)
            .field("requests_per_second", &self.requests_per_second)
            .field("compute_units", &self.compute_units)
            .field("reader_frames", &self.reader_frames)
            .finish()
    }
}

/// `url` as `Debug` shows it: `name (scheme)`, the way `config check` shows the endpoints.
fn shown_endpoint<'a>(name: &'a ProviderName, url: &'a Url) -> impl fmt::Debug + 'a {
    fmt::from_fn(move |f| write!(f, "{} ({})", name.as_str(), url.scheme()))
}

/// Why a [`Provider`] cannot be made.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// The HTTP client could not be built.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The configured budgets allow nothing.
    #[error(transparent)]
    Budget(#[from] BudgetError),
}

/// A connected Polygon RPC provider: its HTTPS calls, its budgets, and what its socket session
/// needs. `Debug` shows its name, role and access, never its endpoints or the hosts its clients
/// pace, since a keyed provider's host can carry its key.
pub struct Provider {
    config: ProviderConfig,
    clock: Arc<dyn Clock>,
    http: HttpClient,
    sockets: Arc<WsConnector>,
    budget: Budget,
    requests: Family,
    compute_units: Option<(Family, CuPlan)>,
    next_id: AtomicU64,
    /// No call starts before this time: the last 429 or 503's `Retry-After` plus jitter.
    hold_until: Mutex<Option<UtcMillis>>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider")
            .field("name", &self.config.name)
            .field("role", &self.config.role)
            .field("access", &self.config.access)
            .finish_non_exhaustive()
    }
}

impl Provider {
    /// The provider of `config`, timed by `clock`, connecting its socket through `sockets`
    /// (one per process).
    ///
    /// # Errors
    ///
    /// [`ProviderError::Http`] when the HTTP client cannot be built, and
    /// [`ProviderError::Budget`] for a compute-unit plan that allows nothing.
    pub fn new(
        config: ProviderConfig,
        clock: Arc<dyn Clock>,
        sockets: Arc<WsConnector>,
    ) -> Result<Self, ProviderError> {
        let http = HttpClient::new(ClientKind::Rpc, Arc::clone(&clock))?;
        let rate = config.requests_per_second.get().saturating_mul(10);
        let requests = Family::new("rpc_requests", Unit::Requests, rate, TEN_SECONDS);
        let compute_units = config.compute_units.map(|plan| {
            let family = Family::new(
                "rpc_compute_units",
                Unit::ComputeUnits,
                plan.quota,
                plan.period,
            );
            (family, plan)
        });
        let families = std::iter::once(requests).chain(compute_units.map(|(family, _)| family));
        let budget = Budget::new(Arc::clone(&clock), families)?;
        Ok(Self {
            config,
            clock,
            http,
            sockets,
            budget,
            requests,
            compute_units,
            next_id: AtomicU64::new(1),
            hold_until: Mutex::new(None),
        })
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ProviderConfig {
        &self.config
    }

    /// The compute units billed so far, calls and notifications alike, for a provider that
    /// bills them.
    #[must_use]
    pub fn compute_units_spent(&self) -> Option<u64> {
        let (family, _) = self.compute_units.as_ref()?;
        self.budget.spent(family).ok()
    }

    /// Calls `method` with `params` over HTTPS and returns its `result`.
    ///
    /// # Errors
    ///
    /// [`RpcError`]: no answer within the RPC timeout, an HTTP error status, a JSON-RPC error,
    /// or an answer that is not JSON-RPC.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.wait_for_hold().await;
        self.budget.acquire(&self.requests, 1).await?;
        if let Some((family, plan)) = &self.compute_units {
            self.budget.acquire(family, plan.per_call).await?;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // polyzing-sources does not name reqwest's header type; it is inferred from `post`.
        let json = "application/json"
            .parse()
            .map_err(|_| HttpError::Build("the JSON content type".to_owned()))?;
        let body = rpc::request(id, method, params).into_bytes();
        let response = self
            .http
            .send(Request::post(self.config.https.clone(), json, body))
            .await?;
        let status = response.status.as_u16();
        if !response.status.is_success() {
            let retry_after = rpc::retry_after(
                response
                    .headers
                    .get("retry-after")
                    .and_then(|value| value.to_str().ok()),
            );
            if matches!(status, 429 | 503) {
                self.hold(retry_after.unwrap_or(Duration::from_secs(1)));
            }
            return Err(RpcError::Status {
                status,
                retry_after,
            });
        }
        let answer: Value =
            serde_json::from_slice(&response.body).map_err(|_| RpcError::Malformed("body"))?;
        if answer.get("id").and_then(Value::as_u64) != Some(id) {
            return Err(RpcError::Malformed("id"));
        }
        rpc::result_of(answer)
    }

    /// The logs `filter` matches in blocks `from` to `to`, both included, in ranges of at most
    /// the provider's log range. Nothing is asked when `from` is past `to`.
    ///
    /// The ranges go one at a time: they share the provider's request budget, and the first
    /// failure ends the call.
    ///
    /// # Errors
    ///
    /// [`RpcError`] from the first range that failed.
    pub async fn get_logs(
        &self,
        filter: &LogFilter,
        from: BlockNumber,
        to: BlockNumber,
    ) -> Result<Vec<RawLog>, RpcError> {
        let mut logs = Vec::new();
        for (first, last) in ranges(from.get(), to.get(), self.config.log_range) {
            let params = filter.range_params(BlockNumber::new(first), BlockNumber::new(last));
            logs.extend(rpc::parse_logs(&self.call("eth_getLogs", params).await?)?);
        }
        Ok(logs)
    }

    /// The logs `filter` matches in the block `hash`: the refetch that replaces a sequencer
    /// group (A §3.3).
    ///
    /// # Errors
    ///
    /// [`RpcError`] when the call fails.
    pub async fn get_logs_at(
        &self,
        filter: &LogFilter,
        hash: BlockHash,
    ) -> Result<Vec<RawLog>, RpcError> {
        rpc::parse_logs(
            &self
                .call("eth_getLogs", filter.block_hash_params(hash))
                .await?,
        )
    }

    /// The block at `at`, or `None` when the provider has no such block.
    ///
    /// # Errors
    ///
    /// [`RpcError`] when the call fails.
    pub async fn block(&self, at: BlockTag) -> Result<Option<ChainBlock>, RpcError> {
        let result = self.call("eth_getBlockByNumber", at.block_params()).await?;
        if result.is_null() {
            return Ok(None);
        }
        parse_block(&result).map(Some)
    }

    /// The receipt of `tx`, or `None` when the provider does not know the transaction.
    ///
    /// # Errors
    ///
    /// [`RpcError`] when the call fails.
    pub async fn receipt(&self, tx: TxHash) -> Result<Option<Receipt>, RpcError> {
        let result = self
            .call("eth_getTransactionReceipt", json!([tx.to_string()]))
            .await?;
        if result.is_null() {
            return Ok(None);
        }
        rpc::parse_receipt(&result).map(Some)
    }

    /// What calling `to` with `data` at `at` returns.
    ///
    /// # Errors
    ///
    /// [`RpcError`] when the call fails or reverts.
    pub async fn eth_call(
        &self,
        to: Wallet,
        data: &[u8],
        at: BlockTag,
    ) -> Result<Vec<u8>, RpcError> {
        rpc::bytes(
            &self.call("eth_call", at.call_params(to, data)).await?,
            "data",
        )
    }

    /// The ERC-1155 balance of each `(wallet, token)` pair on `ledger` at `at`, as big-endian
    /// uint256 words in the pairs' order, asked [`MAX_BALANCES_PER_CALL`] pairs at a time
    /// (A §3.10).
    ///
    /// # Errors
    ///
    /// [`RpcError`] from the first call that failed or answered the wrong number of balances.
    pub async fn balance_of_batch(
        &self,
        ledger: Wallet,
        holdings: &[(Wallet, TokenId)],
        at: BlockTag,
    ) -> Result<Vec<[u8; 32]>, RpcError> {
        balances_in_chunks(holdings, |data| async move {
            self.eth_call(ledger, &data, at).await
        })
        .await
    }

    /// The ERC-1155 balance of each `(wallet, token)` pair on `ledger` in the state of the block
    /// `hash` (EIP-1898), as [`Self::balance_of_batch`] reads them: every call reads that one
    /// block, whatever fork replaces it meanwhile.
    ///
    /// # Errors
    ///
    /// [`RpcError`] from the first call that failed, such as on a provider without that block's
    /// state, or answered the wrong number of balances.
    pub async fn balance_of_batch_at_hash(
        &self,
        ledger: Wallet,
        holdings: &[(Wallet, TokenId)],
        hash: BlockHash,
    ) -> Result<Vec<[u8; 32]>, RpcError> {
        balances_in_chunks(holdings, |data| async move {
            let params = json!([
                { "to": ledger.to_string(), "data": rpc::hex(&data) },
                { "blockHash": hash.to_string() },
            ]);
            rpc::bytes(&self.call("eth_call", params).await?, "data")
        })
        .await
    }

    /// Records the compute units of a socket call that went out. Its request token was taken
    /// before it was sent; its units never wait, since the session must keep reading.
    fn bill_socket_call(&self) {
        if let Some((family, plan)) = &self.compute_units
            && self.budget.charge(family, plan.per_call).is_err()
        {
            tracing::warn!(provider = %self.config.name, "a provider's budget lost a socket call");
        }
    }

    /// Records the compute units of `count` subscription notifications.
    pub(crate) fn charge_notifications(&self, count: u64) {
        if let Some((family, plan)) = &self.compute_units {
            let units = u64::from(plan.per_notification).saturating_mul(count);
            let units = u32::try_from(units).unwrap_or(u32::MAX);
            if self.budget.charge(family, units).is_err() {
                tracing::warn!(provider = %self.config.name, "a provider's budget lost a notification");
            }
        }
    }

    /// Holds later calls back for `retry_after` plus up to a second of jitter.
    fn hold(&self, retry_after: Duration) {
        let jitter = Backoff::full_jitter(BackoffPolicy {
            base: Duration::from_secs(1),
            cap: Duration::from_secs(1),
            down_after: u32::MAX,
            down_every: Duration::from_secs(1),
        })
        .next_delay();
        let until = self
            .clock
            .now()
            .saturating_add(retry_after.saturating_add(jitter));
        let mut hold = self.lock_hold();
        *hold = Some(hold.map_or(until, |held| held.max(until)));
    }

    async fn wait_for_hold(&self) {
        loop {
            let held = *self.lock_hold();
            match held {
                Some(until) if until > self.clock.now() => self.clock.sleep_until(until).await,
                _ => return,
            }
        }
    }

    fn lock_hold(&self) -> MutexGuard<'_, Option<UtcMillis>> {
        // A plain value: a poisoned lock still holds a valid one.
        self.hold_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The balances of `holdings`, asked [`MAX_BALANCES_PER_CALL`] pairs at a time: `call` returns
/// what one `balanceOfBatch` call with the data it gets answers.
async fn balances_in_chunks<Fut>(
    holdings: &[(Wallet, TokenId)],
    call: impl Fn(Vec<u8>) -> Fut,
) -> Result<Vec<[u8; 32]>, RpcError>
where
    Fut: Future<Output = Result<Vec<u8>, RpcError>>,
{
    let mut balances = Vec::with_capacity(holdings.len());
    for chunk in holdings.chunks(MAX_BALANCES_PER_CALL) {
        let data = call(rpc::balance_of_batch_data(chunk)).await?;
        balances.extend(rpc::parse_balances(&data, chunk.len())?);
    }
    Ok(balances)
}

/// The inclusive ranges of at most `width` blocks that cover `from` to `to`.
fn ranges(from: u64, to: u64, width: NonZeroU64) -> impl Iterator<Item = (u64, u64)> {
    let mut next = (from <= to).then_some(from);
    std::iter::from_fn(move || {
        let first = next?;
        let last = first.saturating_add(width.get() - 1).min(to);
        next = last.checked_add(1).filter(|after| *after <= to);
        Some((first, last))
    })
}

/// Which part a provider plays (A §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProviderRole {
    /// Carries the live subscriptions. Keyed RPCs can run two hot.
    Hot,
    /// Serves receipts and lagging sweeps, takes the subscriptions over after 10 s of hot
    /// staleness and gives them back after 60 s of fresh hot heads.
    Standby,
}

/// A log subscription, named by whoever asks for it and kept across reconnects and moves
/// between providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubscriptionId {
    /// S1, the taker trades: the one the CU governor moves off a keyless standby.
    Trades,
    /// Any other log subscription, numbered by its owner.
    Logs(u32),
}

/// One wanted log subscription: its filter, and a generation the feed gives every new filter
/// and every forced resubscribe, never the same twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Want {
    pub(crate) filter: LogFilter,
    pub(crate) generation: u64,
}

/// The wanted log subscriptions.
pub(crate) type Wanted = BTreeMap<SubscriptionId, Want>;

/// What the feed asks one provider's session to keep open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// No socket; the head is read over HTTPS every [`POLL_EVERY`].
    Poll,
    /// A socket with `newHeads` only.
    Watch,
    /// A socket with `newHeads` and these log subscriptions.
    Carry(Wanted),
}

impl Mode {
    /// The generation of `key` this mode wants, if it wants it.
    fn generation(&self, key: Key) -> Option<u64> {
        match (self, key) {
            (Self::Poll, _) => None,
            (Self::Watch | Self::Carry(_), Key::Heads) => Some(0),
            (Self::Watch, Key::Logs(_)) => None,
            (Self::Carry(wanted), Key::Logs(id)) => wanted.get(&id).map(|want| want.generation),
        }
    }

    /// Every subscription this mode wants, with its generation and `eth_subscribe` params.
    fn subscriptions(&self) -> Vec<(Key, u64, Value)> {
        let heads = (Key::Heads, 0, json!(["newHeads"]));
        match self {
            Self::Poll => Vec::new(),
            Self::Watch => vec![heads],
            Self::Carry(wanted) => std::iter::once(heads)
                .chain(wanted.iter().map(|(id, want)| {
                    (
                        Key::Logs(*id),
                        want.generation,
                        want.filter.subscribe_params(),
                    )
                }))
                .collect(),
        }
    }
}

/// How a session's link is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Link {
    /// No socket: the head is polled over HTTPS.
    Polling,
    /// Connecting or reconnecting.
    Connecting,
    /// The socket is open.
    Connected,
    /// Connecting keeps failing; retried every 30 s.
    Down,
}

/// What a session reports to the feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionStatus {
    pub(crate) link: Link,
    /// The newest head, and when it arrived.
    pub(crate) head: Option<ChainBlock>,
    pub(crate) head_at: Option<UtcMillis>,
    /// When the provider last showed it keeps up: its newest head arrived, or frames it sent
    /// were dropped here for want of room. Freshness counts from this, since a loss on this side
    /// is not the provider's silence.
    pub(crate) alive_at: Option<UtcMillis>,
    /// When the current run of signs of life at most [`FRESH_GAP`] apart began.
    pub(crate) fresh_since: Option<UtcMillis>,
    /// The log subscriptions the provider confirmed on the open socket, with the generation
    /// each runs in.
    pub(crate) live: BTreeMap<SubscriptionId, u64>,
    /// The log subscriptions the provider refused on the open socket, in the generation asked.
    pub(crate) refused: BTreeMap<SubscriptionId, u64>,
}

impl SessionStatus {
    pub(crate) const fn new() -> Self {
        Self {
            link: Link::Connecting,
            head: None,
            head_at: None,
            alive_at: None,
            fresh_since: None,
            live: BTreeMap::new(),
            refused: BTreeMap::new(),
        }
    }

    /// Records a sign of life at `at`; one more than [`FRESH_GAP`] after the last starts a new
    /// run.
    pub(crate) fn mark_alive(&mut self, at: UtcMillis) {
        let run_broke = self
            .alive_at
            .is_none_or(|last| at.saturating_duration_since(last) > FRESH_GAP);
        if run_broke {
            self.fresh_since = Some(at);
        }
        self.alive_at = Some(self.alive_at.map_or(at, |last| last.max(at)));
    }

    /// Where a gap opened now starts: [`GAP_MARGIN_BLOCKS`] before the newest head, or `None`
    /// (the subscription's coverage start) before any head.
    pub(crate) fn gap_start(&self) -> Option<BlockNumber> {
        self.head
            .map(|head| BlockNumber::new(head.number.get().saturating_sub(GAP_MARGIN_BLOCKS)))
    }
}

/// A subscription on one socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Key {
    Heads,
    Logs(SubscriptionId),
}

/// The message type of the net crate's sockets, named through [`WsStream`]'s items because this
/// crate does not depend on tokio-websockets itself.
type WsMessage = <<WsStream as Stream>::Item as SocketItem>::Message;

/// The message a socket's read result carries.
trait SocketItem {
    type Message;
}

impl<M, E> SocketItem for Result<M, E> {
    type Message = M;
}

/// One provider's socket and head watcher, steered by the feed through [`Mode`].
#[derive(Debug)]
pub(crate) struct Session {
    pub(crate) provider: Arc<Provider>,
    pub(crate) mode: watch::Receiver<Mode>,
    pub(crate) status: watch::Sender<SessionStatus>,
    pub(crate) queue: Arc<FeedQueue>,
    /// Woken on every status change, so the feed republishes its status.
    pub(crate) nudge: Arc<Notify>,
}

/// Why a session stopped using its socket or its polling.
enum Ended {
    /// The feed is gone.
    Stopped,
    /// The mode changed: start over with the new one.
    Released,
    /// The socket failed, timed out or went quiet: reconnect after a backoff.
    Broken,
}

impl Session {
    /// Runs until the feed drops its end of the mode channel.
    pub(crate) async fn run(mut self) {
        let mut connects = Backoff::full_jitter(CONNECT);
        let mut breaks = Backoff::full_jitter(CONNECT);
        loop {
            let mode = self.mode.borrow_and_update().clone();
            let ended = match mode {
                Mode::Poll => self.poll().await,
                Mode::Watch | Mode::Carry(_) => self.socket(&mut connects, &mut breaks).await,
            };
            match ended {
                Ended::Stopped => return,
                Ended::Released => {}
                Ended::Broken => {
                    self.set(|status| status.link = Link::Connecting);
                    let delay = breaks.next_delay();
                    tokio::select! {
                        biased;
                        ended = until_poll(&mut self.mode) => if matches!(ended, Ended::Stopped) { return },
                        () = self.provider.clock.sleep(delay) => {}
                    }
                }
            }
        }
    }

    /// Reads the head over HTTPS every [`POLL_EVERY`] until the mode changes.
    async fn poll(&mut self) -> Ended {
        self.set(|status| {
            status.link = Link::Polling;
            status.live.clear();
            status.refused.clear();
        });
        loop {
            let probe = tokio::select! {
                biased;
                changed = self.mode.changed() => return released(changed),
                probe = self.provider.block(BlockTag::Latest) => probe,
            };
            match probe {
                Ok(Some(head)) => self.observe_head(head, self.provider.clock.now()),
                Ok(None) => {}
                // The error's text can quote the provider, and with it a key: never logged.
                Err(err) => {
                    tracing::debug!(provider = %self.name(), kind = err.kind(), code = err.code(), "a head probe failed")
                }
            }
            tokio::select! {
                biased;
                changed = self.mode.changed() => return released(changed),
                () = self.provider.clock.sleep(POLL_EVERY) => {}
            }
        }
    }

    /// Connects, serves the socket until it ends, and opens a gap for every log subscription it
    /// carried that is still wanted.
    async fn socket(&mut self, connects: &mut Backoff, breaks: &mut Backoff) -> Ended {
        // A provider counted down stays shown down while it waits for its next attempt.
        self.set(|status| {
            if status.link != Link::Down {
                status.link = Link::Connecting;
            }
        });
        // Only a switch to polling cancels a connect: a cancelled one still used its host's turn.
        let connected = tokio::select! {
            biased;
            ended = until_poll(&mut self.mode) => return ended,
            connected = connect_with_retry(&self.provider.sockets, &self.provider.config.wss, connects) => connected,
        };
        let stream = match connected {
            Ok(stream) => stream,
            Err(WsError::Down { .. }) => {
                // Going round again waits the down period before the next attempt.
                self.set(|status| status.link = Link::Down);
                return Ended::Released;
            }
            Err(err) => {
                tracing::debug!(provider = %self.name(), kind = connect_failure(&err), "a provider socket failed to connect");
                return Ended::Broken;
            }
        };
        self.set(|status| status.link = Link::Connected);
        let (sink, stream) = stream.split();
        let clock = Arc::clone(&self.provider.clock);
        let mut socket = Socket {
            sink,
            reader: Reader::spawn(
                stream,
                Arc::clone(&clock),
                ReaderLimits::new(self.provider.config.reader_frames),
            ),
            next_id: 0,
            pending: BTreeMap::new(),
            live: BTreeMap::new(),
            remote: HashMap::new(),
            retire: Vec::new(),
            forced: BTreeSet::new(),
            refused: BTreeMap::new(),
            outbox: VecDeque::new(),
            quiet_since: clock.now(),
        };
        let ended = socket.serve(self, breaks).await;
        let mode = self.mode.borrow().clone();
        let from = self.status.borrow().gap_start();
        // The driver closes a gap as soon as a carrier's status shows its subscription live, and
        // can look from another thread at any moment: the status lets go before the gaps go in.
        self.set(|status| {
            status.live.clear();
            status.refused.clear();
        });
        for key in socket.live.keys() {
            if let Key::Logs(id) = *key
                && mode.generation(*key).is_some()
            {
                self.queue.push_gap(id, from);
            }
        }
        ended
    }

    /// Takes a head that arrived at `received_at`; the same head again is no news.
    fn observe_head(&self, head: ChainBlock, received_at: UtcMillis) {
        self.set(|status| {
            if status.head == Some(head) {
                return;
            }
            status.mark_alive(received_at);
            status.head = Some(head);
            status.head_at = Some(received_at);
        });
    }

    fn set(&self, change: impl FnOnce(&mut SessionStatus)) {
        self.status.send_modify(change);
        self.nudge.notify_one();
    }

    fn name(&self) -> &ProviderName {
        &self.provider.config.name
    }
}

/// Waits until the mode is [`Mode::Poll`].
async fn until_poll(mode: &mut watch::Receiver<Mode>) -> Ended {
    match mode.wait_for(|mode| *mode == Mode::Poll).await {
        Ok(_) => Ended::Released,
        Err(_) => Ended::Stopped,
    }
}

fn released(changed: Result<(), watch::error::RecvError>) -> Ended {
    match changed {
        Ok(()) => Ended::Released,
        Err(_) => Ended::Stopped,
    }
}

/// What kind of failure a connect was, without its text: that can quote the URL, and a keyed
/// provider's URL carries its key.
const fn connect_failure(err: &WsError) -> &'static str {
    match err {
        WsError::Tls(_) | WsError::Connector(_) => "tls",
        WsError::Scheme | WsError::InvalidUrl(_) => "url",
        WsError::Connect(_) => "connect",
        WsError::Timeout(_) => "timeout",
        WsError::Down { .. } => "down",
    }
}

/// A request on a socket awaiting its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    Subscribe { key: Key, generation: u64 },
    Unsubscribe,
}

/// A request waiting for the provider's request budget.
#[derive(Debug)]
struct Outgoing {
    method: &'static str,
    params: Value,
    asked: Asked,
}

/// A subscription the provider confirmed.
#[derive(Debug)]
struct Remote {
    id: String,
    generation: u64,
}

/// The socket is unusable.
struct Broken;

/// One open socket of a session.
struct Socket {
    sink: SplitSink<WsStream, WsMessage>,
    reader: Reader,
    next_id: u64,
    /// Requests awaiting answers, with their deadlines.
    pending: BTreeMap<u64, (Asked, UtcMillis)>,
    live: BTreeMap<Key, Remote>,
    /// The provider's subscription ids.
    remote: HashMap<String, Key>,
    /// Subscriptions to cancel on the provider.
    retire: Vec<String>,
    /// Log subscriptions to subscribe again after a gap.
    forced: BTreeSet<SubscriptionId>,
    /// Log subscriptions the provider refused, with the generation it refused: not asked again
    /// on this socket until a new generation is wanted.
    refused: BTreeMap<SubscriptionId, u64>,
    /// Requests to send, oldest first, each when the request budget has a token for it.
    outbox: VecDeque<Outgoing>,
    /// Since when no head arrived: the socket's start, its last head or its last overflow.
    quiet_since: UtcMillis,
}

impl Socket {
    async fn serve(&mut self, session: &mut Session, breaks: &mut Backoff) -> Ended {
        let mut mode = session.mode.borrow_and_update().clone();
        let mut dirty = true;
        let provider = Arc::clone(&session.provider);
        loop {
            if mode == Mode::Poll {
                return Ended::Released;
            }
            if dirty {
                self.sync(session, &mode);
                dirty = false;
            }
            let deadline = self
                .pending
                .values()
                .map(|(_, deadline)| *deadline)
                .fold(self.quiet_since.saturating_add(PROBE_EVERY), UtcMillis::min);
            tokio::select! {
                biased;
                // First, so frames that keep coming cannot hold an overdue socket open.
                () = provider.clock.sleep_until(deadline) => return Ended::Broken,
                changed = session.mode.changed() => {
                    if changed.is_err() {
                        return Ended::Stopped;
                    }
                    mode = session.mode.borrow_and_update().clone();
                    dirty = true;
                }
                // Before the reader, which is never empty for long: waits only while the budget
                // has no token, and reading goes on meanwhile.
                paced = provider.budget.acquire(&provider.requests, 1), if !self.outbox.is_empty() => {
                    if paced.is_err() {
                        tracing::warn!(provider = %session.name(), "a provider's request budget refused a socket call");
                    }
                    if self.send_next(session).await.is_err() {
                        return Ended::Broken;
                    }
                }
                event = self.reader.recv() => match event {
                    Some(ReaderEvent::Frame(frame)) => match self.on_frame(session, &mode, &frame, breaks) {
                        Ok(changed) => dirty |= changed,
                        Err(Broken) => return Ended::Broken,
                    },
                    Some(ReaderEvent::Overflow { dropped }) => {
                        self.on_overflow(session, dropped);
                        dirty = true;
                    }
                    Some(ReaderEvent::Closed | ReaderEvent::Failed(_)) | None => return Ended::Broken,
                },
            }
        }
    }

    /// Cancels what is no longer wanted or was replaced, and queues a subscribe for what is
    /// wanted and neither live in its generation, refused in it, nor asked for.
    fn sync(&mut self, session: &Session, mode: &Mode) {
        self.outbox.retain(|queued| match queued.asked {
            Asked::Subscribe { key, generation } => mode.generation(key) == Some(generation),
            Asked::Unsubscribe => true,
        });
        let refused = self.refused.len();
        self.refused
            .retain(|id, generation| mode.generation(Key::Logs(*id)) == Some(*generation));
        if self.refused.len() != refused {
            session.set(|status| status.refused.clone_from(&self.refused));
        }
        let unwanted: Vec<Key> = self
            .live
            .keys()
            .filter(|key| mode.generation(**key).is_none())
            .copied()
            .collect();
        for key in unwanted {
            if let Some(old) = self.live.remove(&key) {
                self.remote.remove(&old.id);
                self.retire.push(old.id);
            }
            if let Key::Logs(id) = key {
                session.set(|status| {
                    status.live.remove(&id);
                });
            }
        }
        for id in std::mem::take(&mut self.retire) {
            self.outbox.push_back(Outgoing {
                method: "eth_unsubscribe",
                params: json!([id]),
                asked: Asked::Unsubscribe,
            });
        }
        for (key, generation, params) in mode.subscriptions() {
            let forced = matches!(key, Key::Logs(id) if self.forced.remove(&id));
            let current = self
                .live
                .get(&key)
                .is_some_and(|live| live.generation == generation);
            let refused =
                matches!(key, Key::Logs(id) if self.refused.get(&id) == Some(&generation));
            let asked = Asked::Subscribe { key, generation };
            let waiting = self.pending.values().any(|(pending, _)| *pending == asked)
                || self.outbox.iter().any(|queued| queued.asked == asked);
            if waiting || refused || (current && !forced) {
                continue;
            }
            self.outbox.push_back(Outgoing {
                method: "eth_subscribe",
                params,
                asked,
            });
        }
    }

    /// Sends the oldest queued request, and bills it once it is out.
    async fn send_next(&mut self, session: &Session) -> Result<(), Broken> {
        let Some(Outgoing {
            method,
            params,
            asked,
        }) = self.outbox.pop_front()
        else {
            return Ok(());
        };
        self.next_id += 1;
        let id = self.next_id;
        let message = WsMessage::text(rpc::request(id, method, params));
        let clock = &session.provider.clock;
        let sent = tokio::select! {
            biased;
            () = clock.sleep(SOCKET_REQUEST_TIMEOUT) => false,
            sent = self.sink.send(message) => sent.is_ok(),
        };
        if !sent {
            return Err(Broken);
        }
        session.provider.bill_socket_call();
        let deadline = clock.now().saturating_add(SOCKET_REQUEST_TIMEOUT);
        self.pending.insert(id, (asked, deadline));
        Ok(())
    }

    /// Takes one frame; says whether the subscriptions need syncing.
    fn on_frame(
        &mut self,
        session: &Session,
        mode: &Mode,
        frame: &Frame,
        breaks: &mut Backoff,
    ) -> Result<bool, Broken> {
        let Some(text) = frame.message.as_text() else {
            return Ok(false);
        };
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            tracing::debug!(provider = %session.name(), "a provider sent a frame that is not JSON");
            return Ok(false);
        };
        if let Some(id) = value.get("id").and_then(Value::as_u64) {
            return self.on_answer(session, mode, id, value);
        }
        if value.get("method").and_then(Value::as_str) == Some("eth_subscription")
            && let Some(params) = value.get("params")
        {
            return Ok(self.on_notification(session, mode, params, frame.received_at, breaks));
        }
        Ok(false)
    }

    fn on_answer(
        &mut self,
        session: &Session,
        mode: &Mode,
        id: u64,
        answer: Value,
    ) -> Result<bool, Broken> {
        let Some((asked, _)) = self.pending.remove(&id) else {
            return Ok(false);
        };
        let result = rpc::result_of(answer);
        let Asked::Subscribe { key, generation } = asked else {
            if matches!(result, Ok(Value::Bool(true))) {
                return Ok(false);
            }
            // The provider may still run the subscription, and bill it: only closing the socket
            // surely ends it.
            tracing::warn!(provider = %session.name(), "a provider did not confirm an unsubscribe");
            return Err(Broken);
        };
        let remote = match result {
            Ok(Value::String(remote)) => remote,
            Ok(_) => return self.on_refused(session, mode, key, generation, None),
            Err(err) => return self.on_refused(session, mode, key, generation, err.code()),
        };
        if mode.generation(key) != Some(generation) {
            self.retire.push(remote);
            return Ok(true);
        }
        self.remote.insert(remote.clone(), key);
        let replaced = self.live.insert(
            key,
            Remote {
                id: remote,
                generation,
            },
        );
        if let Some(old) = replaced {
            self.remote.remove(&old.id);
            self.retire.push(old.id);
        }
        if let Key::Logs(subscription) = key {
            session.queue.push_live(session.name(), subscription);
            session.set(|status| {
                status.live.insert(subscription, generation);
            });
        }
        Ok(!self.retire.is_empty())
    }

    /// A subscribe the provider refused, with its error code if it sent one. Without `newHeads`
    /// the socket is of no use, so it is given up. A refused log filter is set aside until its
    /// next generation, with a gap, and reported, while the others run on.
    fn on_refused(
        &mut self,
        session: &Session,
        mode: &Mode,
        key: Key,
        generation: u64,
        code: Option<i64>,
    ) -> Result<bool, Broken> {
        let Key::Logs(id) = key else {
            tracing::warn!(provider = %session.name(), code, "a provider refused newHeads");
            return Err(Broken);
        };
        if mode.generation(key) != Some(generation) {
            return Ok(false);
        }
        tracing::warn!(provider = %session.name(), subscription = ?id, code, "a provider refused a log subscription");
        self.refused.insert(id, generation);
        // What runs of it is an older filter, or a renewal that did not take: not what is wanted.
        if let Some(old) = self.live.remove(&key) {
            self.remote.remove(&old.id);
            self.retire.push(old.id);
        }
        let from = session.status.borrow().gap_start();
        // Off the status before the gap goes in, as at a socket's end.
        session.set(|status| {
            status.live.remove(&id);
            status.refused.insert(id, generation);
        });
        session.queue.push_gap(id, from);
        Ok(!self.retire.is_empty())
    }

    /// The reader had no room for `dropped` frames: lost on this side, while the provider kept
    /// sending, so its socket is neither quiet nor stale. Each is billed as a notification, the
    /// most it can have cost, and every log subscription gets a gap and is subscribed again.
    fn on_overflow(&mut self, session: &Session, dropped: u64) {
        tracing::warn!(provider = %session.name(), dropped, "a provider socket's reader overflowed");
        let now = session.provider.clock.now();
        self.quiet_since = now;
        session.provider.charge_notifications(dropped);
        session.set(|status| status.mark_alive(now));
        let from = session.status.borrow().gap_start();
        for key in self.live.keys() {
            if let Key::Logs(id) = *key {
                session.queue.push_gap(id, from);
                self.forced.insert(id);
            }
        }
    }

    /// Takes one notification; says whether a malformed log opened a gap, so its subscription
    /// is renewed.
    fn on_notification(
        &mut self,
        session: &Session,
        mode: &Mode,
        params: &Value,
        received_at: UtcMillis,
        breaks: &mut Backoff,
    ) -> bool {
        session.provider.charge_notifications(1);
        let key = params
            .get("subscription")
            .and_then(Value::as_str)
            .and_then(|remote| self.remote.get(remote))
            .copied();
        let (Some(key), Some(result)) = (key, params.get("result")) else {
            return false;
        };
        match key {
            Key::Heads => match parse_block(result) {
                Ok(head) => {
                    self.quiet_since = received_at;
                    breaks.reset();
                    session.observe_head(head, received_at);
                    session.queue.push_head(session.name(), head, received_at);
                    false
                }
                Err(err) => {
                    tracing::warn!(provider = %session.name(), error = %err, "a provider sent a malformed head");
                    false
                }
            },
            Key::Logs(id) => match parse_log(result) {
                Ok(log) => {
                    let current = self
                        .live
                        .get(&key)
                        .is_some_and(|live| mode.generation(key) == Some(live.generation));
                    session
                        .queue
                        .push_log(session.name(), id, log, received_at, current);
                    false
                }
                Err(err) => {
                    // The log is lost: a gap from here, and the subscription is renewed.
                    tracing::warn!(provider = %session.name(), error = %err, "a provider sent a malformed log");
                    // No status guard is held while the queue is locked: the driver takes the
                    // queue's lock, then a session's status.
                    let from = session.status.borrow().gap_start();
                    let opened = session.queue.push_gap(id, from);
                    if opened {
                        self.forced.insert(id);
                    }
                    opened
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn covered(from: u64, to: u64, width: u64) -> Vec<(u64, u64)> {
        ranges(from, to, NonZeroU64::new(width).unwrap()).collect()
    }

    #[test]
    fn ranges_cover_exactly_in_widths() {
        assert_eq!(
            covered(1_000, 1_249, 100),
            [(1_000, 1_099), (1_100, 1_199), (1_200, 1_249)]
        );
        assert_eq!(
            covered(0, 2_500, 1_000),
            [(0, 999), (1_000, 1_999), (2_000, 2_500)]
        );
        assert_eq!(covered(5, 104, 100), [(5, 104)]);
        assert_eq!(covered(5, 5, 100), [(5, 5)]);
        assert_eq!(covered(6, 5, 100), []);
        assert_eq!(covered(0, 2, 1), [(0, 0), (1, 1), (2, 2)]);
        assert_eq!(
            covered(u64::MAX - 150, u64::MAX, 100),
            [(u64::MAX - 150, u64::MAX - 51), (u64::MAX - 50, u64::MAX)]
        );
    }

    #[test]
    fn a_config_refuses_wrong_schemes_and_hides_its_urls() {
        let name = ProviderName::new("drpc").unwrap();
        let wss = Url::parse("wss://lb.drpc.org/ogws?network=polygon&dkey=secret").unwrap();
        let https = Url::parse("https://lb.drpc.org/ogrpc?network=polygon&dkey=secret").unwrap();
        assert_eq!(
            ProviderConfig::new(
                name.clone(),
                ProviderRole::Standby,
                https.clone(),
                https.clone()
            ),
            Err(ProviderConfigError::SocketUrl)
        );
        assert_eq!(
            ProviderConfig::new(
                name.clone(),
                ProviderRole::Standby,
                wss.clone(),
                wss.clone()
            ),
            Err(ProviderConfigError::HttpUrl)
        );
        let config = ProviderConfig::new(name, ProviderRole::Standby, wss, https)
            .unwrap()
            .with_access(Access::Keyed)
            .with_log_range(DRPC_FREE_LOG_RANGE);
        let shown = format!("{config:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(!shown.contains("lb.drpc.org"), "{shown}");
        assert_eq!(config.log_range().get(), 100);
        assert_eq!(config.access(), Access::Keyed);
    }

    #[test]
    fn a_config_never_shows_a_host_since_a_host_can_carry_the_key() {
        let name = ProviderName::new("rpc-1").unwrap();
        let wss = Url::parse("wss://hostcred0451.polygon.rpc.example:8546").unwrap();
        let https = Url::parse("https://hostcred0451.polygon.rpc.example").unwrap();
        let config = ProviderConfig::new(name, ProviderRole::Hot, wss, https)
            .unwrap()
            .with_access(Access::Keyed);
        for shown in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(!shown.contains("hostcred0451"), "{shown}");
            assert!(!shown.contains("rpc.example"), "{shown}");
            assert!(!shown.contains("8546"), "{shown}");
            assert!(shown.contains("rpc-1 (wss)"), "{shown}");
            assert!(shown.contains("rpc-1 (https)"), "{shown}");
        }
    }

    mod overflow {
        use polyzing_testkit::clock::ManualClock;
        use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};

        use super::*;
        use crate::chain::ProviderState;
        use crate::chain::failover::{Feed, FeedEvent, FeedStatus};
        use crate::chain::governor::DRPC_FREE;

        pub(super) const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
        const FIRST: u64 = 98_000_000;
        pub(super) const EXCHANGE: &str = "0xe3333700ca9d93003f00f0f71f8515005f6c00aa";
        pub(super) const PATIENCE: Duration = Duration::from_secs(20);

        fn hash(n: u64) -> String {
            format!("0x{n:064x}")
        }

        fn head_json(n: u64) -> Value {
            json!({
                "number": format!("{n:#x}"),
                "hash": hash(n),
                "parentHash": hash(n - 1),
                "timestamp": format!("{:#x}", 1_764_504_000 + 2 * (n - FIRST)),
            })
        }

        fn log_json(n: u64, index: u64) -> Value {
            json!({
                "address": EXCHANGE,
                "topics": [format!("0x{:064x}", n * 1000 + index)],
                "data": "0x",
                "blockNumber": format!("{n:#x}"),
                "blockHash": hash(n),
                "transactionHash": format!("0x{n:032x}{index:032x}"),
                "transactionIndex": "0x0",
                "logIndex": format!("{index:#x}"),
                "removed": false,
            })
        }

        fn is_heads(params: &Value) -> bool {
            params[0] == "newHeads"
        }

        pub(super) fn is_logs(params: &Value) -> bool {
            params[0] == "logs"
        }

        async fn until(
            status: &mut watch::Receiver<FeedStatus>,
            what: impl Fn(&FeedStatus) -> bool,
        ) -> FeedStatus {
            tokio::time::timeout(PATIENCE, status.wait_for(|status| what(status)))
                .await
                .unwrap()
                .unwrap()
                .clone()
        }

        /// One virtual second, and the feed's decision at it.
        async fn second(
            clock: &ManualClock,
            status: &mut watch::Receiver<FeedStatus>,
        ) -> FeedStatus {
            clock.advance(Duration::from_secs(1));
            let now = clock.now();
            until(status, |status| status.checked_at >= now).await
        }

        async fn next_event(feed: &Feed) -> FeedEvent {
            tokio::time::timeout(PATIENCE, feed.next()).await.unwrap()
        }

        #[tokio::test]
        async fn frames_the_reader_drops_are_billed_renewed_and_never_count_as_silence() {
            let clock = ManualClock::new(START);
            let shared: Arc<dyn Clock> = Arc::new(clock.clone());
            let fake = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
            fake.on("eth_getBlockByNumber", |_| {
                RpcReply::Result(head_json(FIRST))
            });
            let config = ProviderConfig::new(
                ProviderName::new("hot").unwrap(),
                ProviderRole::Hot,
                Url::parse(&fake.ws_url()).unwrap(),
                Url::parse(&fake.http_url()).unwrap(),
            )
            .unwrap()
            .with_compute_units(DRPC_FREE)
            .with_reader_frames(NonZeroUsize::new(4).unwrap());
            let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
            let provider = Arc::new(Provider::new(config, Arc::clone(&shared), sockets).unwrap());
            let feed = Feed::spawn(
                shared,
                vec![Arc::clone(&provider)],
                NonZeroUsize::new(4_096).unwrap(),
            )
            .unwrap();
            let mut status = feed.status();
            let filter = LogFilter::new(vec![EXCHANGE.parse().unwrap()], Vec::new()).unwrap();
            feed.subscribe(SubscriptionId::Trades, filter);
            until(&mut status, |status| {
                status.providers[0].live.contains(&SubscriptionId::Trades)
            })
            .await;
            assert_eq!(fake.notify(is_heads, head_json(FIRST + 1)), 1);
            let heard = until(&mut status, |status| {
                status
                    .head
                    .is_some_and(|head| head.number.get() == FIRST + 1)
            })
            .await;
            let last_head = heard.providers[0].health.last_head_at.unwrap();
            for _ in 0..9 {
                second(&clock, &mut status).await;
            }
            while feed.try_next().is_some() {}
            let before = provider.compute_units_spent().unwrap();

            // Four logs fill the reader's four frames, and most of the 36 frames behind them are
            // dropped there. They repeat the last head, so the ones read are no news: only the
            // ones dropped can show the provider is still sending.
            for index in 0..4 {
                assert_eq!(fake.notify(is_logs, log_json(FIRST + 2, index)), 1);
            }
            for _ in 0..36 {
                assert_eq!(fake.notify(is_heads, head_json(FIRST + 1)), 1);
            }
            let mut events = Vec::new();
            while !events
                .iter()
                .any(|event| matches!(event, FeedEvent::Live { .. }))
            {
                events.push(next_event(&feed).await);
            }
            let gap = events.iter().position(|event| {
                matches!(
                    event,
                    FeedEvent::Gap {
                        subscription: SubscriptionId::Trades,
                        from: Some(_)
                    }
                )
            });
            assert!(gap.is_some_and(|gap| gap < events.len() - 1), "{events:?}");
            let renewed = fake
                .calls()
                .iter()
                .filter(|call| call.method == "eth_subscribe" && is_logs(&call.params))
                .count();
            assert_eq!(renewed, 2);

            // The provider kept sending: twelve seconds after its last head that arrived, it is
            // fresh still, on the socket it had.
            let mut now = second(&clock, &mut status).await;
            while now.checked_at.saturating_duration_since(last_head) < Duration::from_secs(12) {
                now = second(&clock, &mut status).await;
            }
            assert_eq!(
                now.providers[0].health.state,
                ProviderState::Fresh,
                "{now:#?}"
            );
            let sockets = fake
                .calls()
                .iter()
                .filter(|call| call.method == "eth_subscribe" && is_heads(&call.params))
                .count();
            assert_eq!(sockets, 1);
            // Billed for every frame the provider sent, read or dropped, and the renewal.
            let spent = provider.compute_units_spent().unwrap();
            assert!(spent >= before + 41 * 20, "{spent} after {before}");
        }
    }

    /// The driver gives a gap its live mark once a carrier's status shows the subscription live
    /// in the wanted generation, and on the multi-thread runtime it can look at any moment: a
    /// gap must go in only after the status stopped showing what the gap is about.
    mod gaps {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use polyzing_testkit::clock::ManualClock;
        use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
        use tokio::sync::mpsc;
        use tokio::task::JoinHandle;

        use super::overflow::{EXCHANGE, PATIENCE, START, is_logs};
        use super::*;

        const S1: SubscriptionId = SubscriptionId::Trades;
        const GENERATION: u64 = 7;

        /// For each gap queued, the generation the session's status showed its subscription
        /// live in at that moment, if any: what the driver would have read then.
        type Seen = mpsc::UnboundedReceiver<Option<u64>>;

        /// A session of its own over `fake`, carrying S1 and confirmed.
        async fn carrying(
            fake: &FakeRpc,
            clock: &ManualClock,
        ) -> (
            JoinHandle<()>,
            watch::Sender<Mode>,
            watch::Receiver<SessionStatus>,
            Seen,
        ) {
            let shared: Arc<dyn Clock> = Arc::new(clock.clone());
            let config = ProviderConfig::new(
                ProviderName::new("hot").unwrap(),
                ProviderRole::Hot,
                Url::parse(&fake.ws_url()).unwrap(),
                Url::parse(&fake.http_url()).unwrap(),
            )
            .unwrap();
            let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
            let provider = Arc::new(Provider::new(config, shared, sockets).unwrap());
            let (status, mut watched) = watch::channel(SessionStatus::new());
            let probed = watched.clone();
            let (seen_tx, seen) = mpsc::unbounded_channel();
            let queue = Arc::new(FeedQueue::with_gap_probe(
                NonZeroUsize::new(64).unwrap(),
                move |id| {
                    seen_tx
                        .send(probed.borrow().live.get(&id).copied())
                        .unwrap();
                },
            ));
            let filter = LogFilter::new(vec![EXCHANGE.parse().unwrap()], Vec::new()).unwrap();
            let want = Want {
                filter,
                generation: GENERATION,
            };
            let (mode, mode_rx) = watch::channel(Mode::Carry([(S1, want)].into()));
            let session = Session {
                provider,
                mode: mode_rx,
                status,
                queue,
                nudge: Arc::new(Notify::new()),
            };
            let task = tokio::spawn(session.run());
            tokio::time::timeout(
                PATIENCE,
                watched.wait_for(|status| status.live.contains_key(&S1)),
            )
            .await
            .unwrap()
            .unwrap();
            (task, mode, watched, seen)
        }

        async fn next_seen(seen: &mut Seen) -> Option<u64> {
            tokio::time::timeout(PATIENCE, seen.recv())
                .await
                .unwrap()
                .unwrap()
        }

        #[tokio::test]
        async fn a_closed_socket_shows_nothing_live_once_its_gaps_go_in() {
            let clock = ManualClock::new(START);
            let shared: Arc<dyn Clock> = Arc::new(clock.clone());
            let fake = FakeRpc::spawn(shared).await.unwrap();
            let (task, _mode, _status, mut seen) = carrying(&fake, &clock).await;
            fake.drop_connections();
            assert_eq!(next_seen(&mut seen).await, None);
            task.abort();
        }

        #[tokio::test]
        async fn a_refused_renewal_is_not_live_once_its_gap_goes_in() {
            let clock = ManualClock::new(START);
            let shared: Arc<dyn Clock> = Arc::new(clock.clone());
            let fake = FakeRpc::spawn(shared).await.unwrap();
            let asked = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&asked);
            // The fake's own subscribe, until a log filter is asked a second time.
            fake.on("eth_subscribe", move |params| {
                if is_logs(params) && counted.fetch_add(1, Ordering::SeqCst) > 0 {
                    RpcReply::Error {
                        code: -32_005,
                        message: "limit exceeded".to_owned(),
                    }
                } else {
                    RpcReply::Error {
                        code: -32_601,
                        message: "built in".to_owned(),
                    }
                }
            });
            let (task, _mode, mut status, mut seen) = carrying(&fake, &clock).await;
            // A malformed log opens a gap while S1 runs on, and renews it; the provider refuses
            // the renewal, so from then on nothing of S1 runs.
            assert_eq!(fake.notify(is_logs, json!({ "malformed": true })), 1);
            assert_eq!(next_seen(&mut seen).await, Some(GENERATION));
            assert_eq!(next_seen(&mut seen).await, None);
            tokio::time::timeout(
                PATIENCE,
                status.wait_for(|status| status.refused.contains_key(&S1)),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(asked.load(Ordering::SeqCst), 2);
            task.abort();
        }
    }
}

#[cfg(test)]
mod debug_tests {
    use polyzing_testkit::clock::ManualClock;

    use super::*;

    #[test]
    fn a_provider_shows_its_name_and_never_its_host() {
        let clock: Arc<dyn Clock> =
            Arc::new(ManualClock::new(UtcMillis::from_millis(1_764_504_000_000)));
        let config = ProviderConfig::new(
            ProviderName::new("keyed").unwrap(),
            ProviderRole::Hot,
            Url::parse("wss://hostcred0451.rpc.example/ws").unwrap(),
            Url::parse("https://hostcred0451.rpc.example/rpc").unwrap(),
        )
        .unwrap()
        .with_access(Access::Keyed);
        let sockets = Arc::new(WsConnector::new(Arc::clone(&clock)).unwrap());
        let provider = Provider::new(config, clock, sockets).unwrap();
        let shown = format!("{provider:?}");
        assert!(!shown.contains("hostcred0451"), "{shown}");
        assert!(shown.contains("keyed"), "{shown}");
    }
}
