//! The tracker driven through its `WalletLedger` seam: a modelled chain answers its balance and
//! receipt requests, a fake Data API its OPEN reads, and an in-memory store keeps the rows each
//! finality step commits.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use metrics::{
    Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::kinds::{PositionChange, PositionChangeKind};
use polyzing_core::ids::{BlockHash, BlockNumber, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{FillAmounts, Price, Shares, Side, Usdc};
use polyzing_core::seams::{ChainBlock, FinalizedPosition, PositionState, UnknownReason};
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::chain::backfill::FetchError;
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::{
    ChainEvent, DecodedLog, Decoder, Fill, Transfer, TransferItem,
};
use polyzing_sources::chain::pipeline::{
    DecodedReceipt, LedgerAnswer, LedgerFailure, LedgerLogs, LedgerOutput, LedgerRequest,
    LedgerRequestId, PositionFact, RecordedPosition, WalletLedger,
};
use polyzing_sources::chain::provider::ProviderRole;
use polyzing_sources::chain::rpc::{BlockTag, TxOutcome};
use polyzing_sources::chain::sequencer::{
    HeldPair, LogKey, Release, SequencedLog, Stream, Subscription,
};
use polyzing_sources::chain::{ChainHealth, ProviderHealth, ProviderName, ProviderState, RawLog};
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::positions::tracker::{PositionTracker, RETRY_AFTER};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::positions::PositionStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use serde_json::{Value, json};
use tokio::sync::watch;
use url::Url;

pub(crate) const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
/// The block before every followed wallet's coverage: where seeds are read.
pub(crate) const SEED: u64 = 1_000;
const WINDOW: u64 = 95;
/// The longest [`Harness::until`] waits while reads progress, so a walk that never ends fails.
const UNTIL_CEILING: Duration = Duration::from_secs(180);
pub(crate) const CTF_EXCHANGE: &str = "0xe111180000d2663c0091e4f400237545b87b996b";
pub(crate) const CONDITIONAL_TOKENS: &str = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";

pub(crate) fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

pub(crate) fn address(text: &str) -> Wallet {
    Wallet::from_str(text).unwrap()
}

/// CTF token `n`.
pub(crate) fn token(n: u16) -> TokenId {
    let mut bytes = [0xc7_u8; 32];
    bytes[30..].copy_from_slice(&n.to_be_bytes());
    TokenId::from_be_bytes(bytes)
}

pub(crate) fn shares(whole: i64) -> i64 {
    whole * 1_000_000
}

pub(crate) fn block_hash(n: u64) -> BlockHash {
    let mut bytes = [0x5b_u8; 32];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    BlockHash::from_bytes(bytes)
}

pub(crate) fn tx(n: u64) -> TxHash {
    let mut bytes = [0x7e_u8; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    TxHash::from_bytes(bytes)
}

pub(crate) fn hot() -> ProviderName {
    ProviderName::new("hot").unwrap()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Finalized rows as the store keeps them: each row only moves forward.
#[derive(Default)]
pub(crate) struct Rows {
    stored: Mutex<BTreeMap<(Wallet, TokenId), FinalizedPosition>>,
    /// Whether reads fail, as they do while the writer's queue is full.
    failing: AtomicBool,
    /// The reads that failed.
    failed: AtomicUsize,
}

impl Rows {
    pub(crate) fn commit(&self, rows: &[FinalizedPosition]) {
        let mut stored = lock(&self.stored);
        for row in rows {
            let key = (row.wallet, row.token);
            if stored
                .get(&key)
                .is_none_or(|known| known.applied_through <= row.applied_through)
            {
                stored.insert(key, row.clone());
            }
        }
    }

    pub(crate) fn get(&self, wallet: Wallet, token: TokenId) -> Option<FinalizedPosition> {
        lock(&self.stored).get(&(wallet, token)).cloned()
    }

    pub(crate) fn fail_reads(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    pub(crate) fn failed_reads(&self) -> usize {
        self.failed.load(Ordering::SeqCst)
    }
}

impl PositionStore for Rows {
    async fn finalized_positions(&self, wallets: &[Wallet]) -> StoreResult<Vec<FinalizedPosition>> {
        if self.failing.load(Ordering::SeqCst) {
            self.failed.fetch_add(1, Ordering::SeqCst);
            return Err(StoreError::Saturated);
        }
        Ok(lock(&self.stored)
            .values()
            .filter(|row| wallets.contains(&row.wallet))
            .cloned()
            .collect())
    }

    async fn forget_wallets(&self, wallets: Vec<Wallet>) -> StoreResult<u64> {
        let mut stored = lock(&self.stored);
        let before = stored.len();
        stored.retain(|(wallet, _), _| !wallets.contains(wallet));
        Ok(u64::try_from(before - stored.len()).unwrap())
    }
}

/// A position as the Data API lists it.
#[derive(Clone, Debug)]
pub(crate) struct OpenRow {
    pub(crate) wallet: Wallet,
    pub(crate) token: TokenId,
    /// The market; a V2 token's is its own top 31 bytes.
    pub(crate) condition: [u8; 32],
    pub(crate) size: i64,
    /// When it last changed, in seconds.
    pub(crate) last_event_at: i64,
    /// Listed with a token id that does not parse, so the client rejects the row.
    pub(crate) broken: bool,
    /// Left out of the OPEN walk, and listed only by a lookup of its market.
    pub(crate) hidden: bool,
}

impl OpenRow {
    pub(crate) fn ctf(wallet: Wallet, token: TokenId, size: i64) -> Self {
        Self {
            wallet,
            token,
            condition: [0xcd; 32],
            size,
            last_event_at: START.as_millis() / 1_000 - 86_400,
            broken: false,
            hidden: false,
        }
    }
}

fn template() -> (Value, Value) {
    let path = format!(
        "{}/../polyzing-testkit/fixtures/data_api/v2_positions_open_p1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let page: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    (page["data"][0].clone(), page["pagination"].clone())
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("0x{digits}")
}

/// `api` lists the rows `open` holds as each request comes.
pub(crate) fn serve_open(api: &FakeDataApi, open: &Arc<Mutex<Vec<OpenRow>>>) {
    let served = Arc::clone(open);
    api.on("/v2/positions", move |request| {
        pages(&lock(&served), request)
    });
}

/// `rows` as `/v2/positions` pages of 1,000.
pub(crate) fn pages(rows: &[OpenRow], request: &Request) -> Reply {
    let (row, pagination) = template();
    let page: usize = request
        .query
        .iter()
        .find(|(key, _)| key == "cursor")
        .map_or(0, |(_, value)| {
            value.trim_start_matches('p').parse().unwrap()
        });
    let user = request
        .query
        .iter()
        .find(|(key, _)| key == "user")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let lookup = request.query.iter().any(|(key, _)| key == "condition");
    let mine: Vec<&OpenRow> = rows
        .iter()
        .filter(|open| open.wallet.to_string() == user && (lookup || !open.hidden))
        .collect();
    let chunk: Vec<Value> = mine
        .iter()
        .skip(page * 1_000)
        .take(1_000)
        .map(|open| {
            let mut row = row.clone();
            row["proxy_wallet"] = json!(open.wallet.to_string());
            row["token_id"] = if open.broken {
                json!("not a token")
            } else {
                json!(open.token.to_string())
            };
            row["condition_id"] = json!(hex(&open.condition));
            row["current_size"] =
                json!(f64::from(u32::try_from(open.size / 10_000).unwrap()) / 100.0);
            row["last_event_at"] = json!(open.last_event_at);
            row
        })
        .collect();
    let more = mine.len() > (page + 1) * 1_000;
    let mut pagination = pagination;
    pagination["has_more"] = json!(more);
    pagination["next_cursor"] = if more {
        json!(format!("p{}", page + 1))
    } else {
        Value::Null
    };
    Reply::Body {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&json!({"data": chunk, "pagination": pagination})).unwrap(),
    }
}

/// The modelled chain: balances by block, and receipts.
#[derive(Default)]
pub(crate) struct Chain {
    pub(crate) head: u64,
    history: BTreeMap<(Wallet, TokenId), BTreeMap<u64, i64>>,
    pub(crate) receipts: BTreeMap<TxHash, DecodedReceipt>,
    /// Balance reads fail while set.
    pub(crate) failing: bool,
    /// The block every provider is final through, when set: a receipt asked for a later block
    /// gets no answer.
    pub(crate) final_through: Option<u64>,
    /// The ledger of each token listed: another ledger's contract reads 0 of it. An unlisted
    /// token reads the same on either.
    pub(crate) ledgers: BTreeMap<TokenId, ProtocolVersion>,
}

impl Chain {
    pub(crate) fn balance(&self, wallet: Wallet, token: TokenId, at: u64) -> i64 {
        self.history
            .get(&(wallet, token))
            .and_then(|history| history.range(..=at).next_back())
            .map_or(0, |(_, balance)| *balance)
    }

    pub(crate) fn credit(&mut self, wallet: Wallet, token: TokenId, block: u64, delta: i64) {
        let balance = self.balance(wallet, token, block) + delta;
        let history = self.history.entry((wallet, token)).or_default();
        history.insert(block, balance);
        let later: Vec<u64> = history.range(block + 1..).map(|(n, _)| *n).collect();
        for n in later {
            *history.get_mut(&n).unwrap() += delta;
        }
    }
}

/// One wallet-to-wallet move of a token, as a test writes it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Move {
    pub(crate) operator: Wallet,
    pub(crate) from: Wallet,
    pub(crate) to: Wallet,
    pub(crate) token: TokenId,
    pub(crate) amount: i64,
}

impl Move {
    /// A trade on the CTF exchange.
    pub(crate) fn trade(from: Wallet, to: Wallet, token: TokenId, amount: i64) -> Self {
        Self {
            operator: address(CTF_EXCHANGE),
            from,
            to,
            token,
            amount,
        }
    }
}

pub(crate) struct Harness {
    pub(crate) tracker: PositionTracker<Rows>,
    pub(crate) rows: Arc<Rows>,
    pub(crate) api: FakeDataApi,
    pub(crate) open: Arc<Mutex<Vec<OpenRow>>>,
    pub(crate) chain: Chain,
    pub(crate) now: UtcMillis,
    pub(crate) facts: Vec<PositionFact>,
    pub(crate) requests: Vec<(LedgerRequestId, LedgerRequest)>,
    /// Requests are answered as they come while set.
    pub(crate) answering: bool,
    pub(crate) health: watch::Sender<ChainHealth>,
    /// The last finality step.
    pub(crate) through: u64,
    next_index: u32,
    /// The Data API client's clock.
    clock: ManualClock,
    /// The tracker's Data API budget: each read task of the tracker's holds it through its
    /// client, so its count falls back once the task has ended and its future is dropped.
    pub(crate) budget: Arc<Budget>,
}

fn health(state: ProviderState, cursor: u64, now: UtcMillis) -> ChainHealth {
    ChainHealth {
        cursor: Some(ChainBlock {
            number: BlockNumber::new(cursor),
            hash: block_hash(cursor),
            time: now,
        }),
        providers: vec![ProviderHealth {
            name: hot(),
            role: ProviderRole::Hot,
            carrying: true,
            state,
            last_head_at: Some(now),
            cu_days_left: None,
            trades_moved_off: false,
        }],
        ..ChainHealth::default()
    }
}

impl Harness {
    pub(crate) async fn new() -> Self {
        let api = FakeDataApi::spawn().await.unwrap();
        let open: Arc<Mutex<Vec<OpenRow>>> = Arc::default();
        serve_open(&api, &open);
        let rows = Arc::new(Rows::default());
        let (health, _) = watch::channel(health(ProviderState::Fresh, SEED, START));
        let clock = ManualClock::new(START);
        let (tracker, budget) = tracker(&rows, &api, &health, &clock);
        Self {
            tracker,
            rows,
            api,
            open,
            chain: Chain {
                head: SEED,
                ..Chain::default()
            },
            now: START,
            facts: Vec::new(),
            requests: Vec::new(),
            answering: true,
            health,
            through: SEED,
            next_index: 0,
            clock,
            budget,
        }
    }

    /// A new tracker over the same store, as after a restart.
    pub(crate) fn restart(&mut self) {
        (self.tracker, self.budget) = tracker(&self.rows, &self.api, &self.health, &self.clock);
        self.requests.clear();
    }

    pub(crate) fn take(&mut self, out: LedgerOutput) {
        self.facts.extend(out.facts);
        self.requests.extend(out.requests);
        if self.answering {
            self.answer();
        }
    }

    /// Answers every request out, and those the answers make.
    pub(crate) fn answer(&mut self) {
        while !self.requests.is_empty() {
            let (id, request) = self.requests.remove(0);
            let answer = self.read(&request);
            let out = self.tracker.answered(id, answer);
            self.facts.extend(out.facts);
            self.requests.extend(out.requests);
        }
    }

    /// The answer the fake chain gives `request`.
    pub(crate) fn read(&self, request: &LedgerRequest) -> Result<LedgerAnswer, LedgerFailure> {
        match request {
            LedgerRequest::Balances {
                ledger,
                holdings,
                at,
            } => {
                let at = match at {
                    BlockTag::Number(n) => n.get(),
                    BlockTag::Latest | BlockTag::Finalized => self.chain.head,
                };
                // A provider keeps about 95 blocks of state.
                if self.chain.failing || at + WINDOW < self.chain.head {
                    return Err(LedgerFailure::JobEnded);
                }
                let balances = holdings
                    .iter()
                    .map(|(wallet, token)| {
                        let mut word = [0_u8; 32];
                        let elsewhere = self
                            .chain
                            .ledgers
                            .get(token)
                            .is_some_and(|held| held != ledger);
                        let balance = if elsewhere {
                            0
                        } else {
                            u64::try_from(self.chain.balance(*wallet, *token, at)).unwrap()
                        };
                        word[24..].copy_from_slice(&balance.to_be_bytes());
                        word
                    })
                    .collect();
                Ok(LedgerAnswer::Balances {
                    provider: hot(),
                    at: BlockNumber::new(at),
                    hash: block_hash(at),
                    balances,
                })
            }
            LedgerRequest::Receipt { tx, block } => match self.chain.final_through {
                Some(finalized) if finalized < block.get() => {
                    Err(LedgerFailure::Fetch(FetchError::NotFinal {
                        block: *block,
                        finalized: BlockNumber::new(finalized),
                    }))
                }
                _ => Ok(LedgerAnswer::Receipt {
                    provider: hot(),
                    receipt: self.chain.receipts.get(tx).cloned(),
                }),
            },
        }
    }

    /// One second later, a tick.
    pub(crate) fn tick(&mut self) {
        self.now = self.now.saturating_add(Duration::from_secs(1));
        let out = self.tracker.poll(self.now);
        self.take(out);
    }

    /// Ticks at the same time until `check` holds, letting the tracker's own reads run. Waits in
    /// 30 s windows and gives up after a window with no new Data API request, so a stall is
    /// reported 30 to 60 s after the last request: a seed walks every OPEN page, and eleven pages
    /// of 1,000 rows, served and parsed unoptimised, can take longer than that in all on a loaded
    /// host, while each page takes a small part of it. Gives up after [`UNTIL_CEILING`] in all.
    pub(crate) async fn until(&mut self, what: &str, check: impl Fn(&Self) -> bool) {
        let held = tokio::time::timeout(UNTIL_CEILING, async {
            let mut asked = self.api.requests().len();
            loop {
                let waited = tokio::time::timeout(Duration::from_secs(30), async {
                    loop {
                        let out = self.tracker.poll(self.now);
                        self.take(out);
                        if check(self) {
                            return;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await;
                if waited.is_ok() {
                    return true;
                }
                let since = self.api.requests().len();
                if since <= asked {
                    return false;
                }
                asked = since;
            }
        })
        .await;
        assert!(matches!(held, Ok(true)), "never: {what}");
    }

    /// Follows `wallet` from the block after the seed and waits until it is live.
    pub(crate) async fn follow(&mut self, wallet: Wallet) {
        self.tracker.covered(wallet, BlockNumber::new(SEED + 1));
        self.until("the wallet goes live", |harness| {
            harness
                .tracker
                .held_from()
                .is_none_or(|held| held.get() > SEED + 1)
        })
        .await;
    }

    /// Mines `moves` in one transaction at block `n` and returns their logs.
    pub(crate) fn mine(&mut self, n: u64, tx_n: u64, moves: &[Move]) -> Vec<DecodedLog> {
        self.chain.head = self.chain.head.max(n);
        moves
            .iter()
            .map(|moved| {
                self.chain.credit(moved.from, moved.token, n, -moved.amount);
                self.chain.credit(moved.to, moved.token, n, moved.amount);
                self.next_index += 1;
                DecodedLog {
                    key: LogKey {
                        block_hash: block_hash(n),
                        tx: tx(tx_n),
                        log_index: self.next_index,
                    },
                    block: BlockNumber::new(n),
                    removed: false,
                    event: ChainEvent::Transfer(Transfer {
                        ledger: address(CONDITIONAL_TOKENS),
                        protocol: ProtocolVersion::CtfV1,
                        operator: moved.operator,
                        from: moved.from,
                        to: moved.to,
                        items: vec![TransferItem {
                            token: moved.token,
                            amount: Shares::from_micros(moved.amount).unwrap(),
                        }],
                    }),
                }
            })
            .collect()
    }

    /// `maker`'s order filled in transaction `tx_n` at block `n`, buying or selling `amount`
    /// of `token` at 0.5.
    pub(crate) fn fill(
        &mut self,
        n: u64,
        tx_n: u64,
        maker: Wallet,
        side: Side,
        token: TokenId,
        amount: i64,
    ) -> DecodedLog {
        self.next_index += 1;
        DecodedLog {
            key: LogKey {
                block_hash: block_hash(n),
                tx: tx(tx_n),
                log_index: self.next_index,
            },
            block: BlockNumber::new(n),
            removed: false,
            event: ChainEvent::Fill(Fill {
                exchange: address(CTF_EXCHANGE),
                protocol: ProtocolVersion::CtfV1,
                maker,
                taker: address(CTF_EXCHANGE),
                side,
                token,
                amounts: FillAmounts {
                    notional: Usdc::from_micros(amount / 2).unwrap(),
                    shares: Shares::from_micros(amount).unwrap(),
                    price: Price::from_micros(500_000).unwrap(),
                },
            }),
        }
    }

    pub(crate) fn release(&mut self, logs: &[DecodedLog]) {
        let released: Vec<Release> = logs
            .iter()
            .map(|log| {
                Release::Log(SequencedLog {
                    provider: hot(),
                    subscription: Subscription {
                        stream: Stream::WalletTransfers,
                        chunk: 0,
                    },
                    log: log.clone(),
                    delayed: false,
                    observed: 0,
                })
            })
            .collect();
        self.apply_released(&released);
    }

    pub(crate) fn apply_released(&mut self, released: &[Release]) {
        let out = self.tracker.apply(LedgerLogs::Released(released));
        self.take(out);
    }

    pub(crate) fn late(&mut self, logs: &[DecodedLog]) {
        let provider = hot();
        let out = self.tracker.apply(LedgerLogs::Late {
            provider: &provider,
            logs,
        });
        self.take(out);
    }

    /// A finality step through `through`, as the chain task makes it: the recorded changes first,
    /// then the rows, committed.
    pub(crate) fn finalize_with(
        &mut self,
        recorded: &[RecordedPosition],
        through: u64,
    ) -> Vec<FinalizedPosition> {
        // The bound is capped by the ledger's hold before the recorded changes are judged, and
        // again after, as the pipeline caps it.
        let capped = |harness: &Self, through: u64| {
            let held = harness.tracker.held_from().map(|held| held.get() - 1);
            held.map_or(through, |held| held.min(through))
        };
        let bound = capped(self, through);
        let recorded: Vec<RecordedPosition> = recorded
            .iter()
            .filter(|position| position.block.get() <= bound)
            .cloned()
            .collect();
        let out = self.tracker.recorded(&recorded, BlockNumber::new(bound));
        self.take(out);
        let through = capped(self, bound);
        let rows = self.tracker.finalize(BlockNumber::new(through));
        self.rows.commit(&rows);
        self.through = self.through.max(through);
        self.health
            .send_replace(health(ProviderState::Fresh, self.through, self.now));
        let out = self.tracker.poll(self.now);
        self.take(out);
        rows
    }

    pub(crate) fn finalize(&mut self, through: u64) -> Vec<FinalizedPosition> {
        self.finalize_with(&[], through)
    }

    /// The stored size and state of a position.
    pub(crate) fn stored(&self, wallet: Wallet, token: TokenId) -> Option<(i64, PositionState)> {
        self.rows
            .get(wallet, token)
            .map(|row| (row.size.as_micros(), row.state))
    }

    /// The position changes drafted for `wallet` and `token`, in order.
    pub(crate) fn drafts(&self, wallet: Wallet, token: TokenId) -> Vec<PositionChange> {
        self.facts
            .iter()
            .filter_map(|fact| match fact {
                PositionFact::Changed(draft)
                    if draft.change.wallet == wallet && draft.change.token == token =>
                {
                    Some(draft.change.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// The kinds and sizes (whole shares) drafted for `wallet` and `token`.
    pub(crate) fn changes(
        &self,
        wallet: Wallet,
        token: TokenId,
    ) -> Vec<(PositionChangeKind, i64, i64)> {
        self.drafts(wallet, token)
            .into_iter()
            .map(|change| {
                (
                    change.change,
                    change.size_before.as_micros() / 1_000_000,
                    change.size_after.as_micros() / 1_000_000,
                )
            })
            .collect()
    }

    pub(crate) fn retracted(&self) -> usize {
        self.facts
            .iter()
            .filter(|fact| matches!(fact, PositionFact::Retracted { .. }))
            .count()
    }

    /// Lets time pass for a retry.
    pub(crate) fn wait_retry(&mut self) {
        self.now = self.now.saturating_add(RETRY_AFTER);
        let out = self.tracker.poll(self.now);
        self.take(out);
    }
}

fn tracker(
    rows: &Arc<Rows>,
    api: &FakeDataApi,
    health: &watch::Sender<ChainHealth>,
    clock: &ManualClock,
) -> (PositionTracker<Rows>, Arc<Budget>) {
    let clock: Arc<dyn Clock> = Arc::new(clock.clone());
    let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
    let budget = Arc::new(Budget::new(Arc::clone(&clock), families).unwrap());
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
    let client = DataApiClient::new(
        http,
        Url::parse(&api.origin()).unwrap(),
        Arc::clone(&budget),
        clock,
    )
    .unwrap();
    let tracker = PositionTracker::new(ContractRegistry::polygon(), Arc::clone(rows), client);
    assert!(tracker.health_link().attach(health.subscribe()));
    (tracker, budget)
}

/// A known row of `size` micro-shares applied through `through`.
pub(crate) fn row(wallet: Wallet, token: TokenId, size: i64, through: u64) -> FinalizedPosition {
    FinalizedPosition {
        wallet,
        token,
        protocol: ProtocolVersion::CtfV1,
        size: Shares::from_micros(size).unwrap(),
        cost_basis: Usdc::ZERO,
        baseline_block: BlockNumber::new(SEED),
        applied_through: BlockNumber::new(through),
        state: PositionState::Known,
    }
}

/// Every log of a recorded receipt, decoded, and the receipt itself.
pub(crate) fn fixture_receipt(name: &str) -> DecodedReceipt {
    let path = format!(
        "{}/../polyzing-testkit/fixtures/chain/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let json: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let result = &json["result"];
    let decoder = Decoder::new(ContractRegistry::polygon());
    let logs = result["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(raw_log)
        .filter_map(|raw| decoder.decode(&raw).ok())
        .collect();
    DecodedReceipt {
        tx: TxHash::from_str(result["transactionHash"].as_str().unwrap()).unwrap(),
        block: BlockNumber::new(hex_number(&result["blockNumber"])),
        block_hash: BlockHash::from_str(result["blockHash"].as_str().unwrap()).unwrap(),
        outcome: TxOutcome::Succeeded,
        logs,
        malformed: 0,
    }
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").unwrap().as_bytes();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex_number(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().strip_prefix("0x").unwrap(), 16).unwrap()
}

fn raw_log(log: &Value) -> RawLog {
    RawLog {
        address: address(log["address"].as_str().unwrap()),
        topics: log["topics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|topic| <[u8; 32]>::try_from(hex_bytes(topic.as_str().unwrap())).unwrap())
            .collect(),
        data: hex_bytes(log["data"].as_str().unwrap()),
        block: BlockNumber::new(hex_number(&log["blockNumber"])),
        block_hash: BlockHash::from_str(log["blockHash"].as_str().unwrap()).unwrap(),
        tx: TxHash::from_str(log["transactionHash"].as_str().unwrap()).unwrap(),
        log_index: u32::try_from(hex_number(&log["logIndex"])).unwrap(),
        removed: log["removed"].as_bool().unwrap(),
    }
}

/// The transfers of `receipt`.
pub(crate) fn transfers(receipt: &DecodedReceipt) -> Vec<(&DecodedLog, &Transfer)> {
    receipt
        .logs
        .iter()
        .filter_map(|log| match &log.event {
            ChainEvent::Transfer(transfer) => Some((log, transfer)),
            _ => None,
        })
        .collect()
}

pub(crate) fn unknown(reason: UnknownReason) -> PositionState {
    PositionState::Unknown(reason)
}

pub(crate) fn held(pair: HeldPair) -> Release {
    Release::Lapsed(pair)
}

/// A metrics recorder that totals the counters one thread increments, by name.
#[derive(Clone, Debug, Default)]
pub(crate) struct Counted(Arc<Mutex<BTreeMap<String, u64>>>);

impl Counted {
    /// The total of the counters `name`, whatever their labels.
    pub(crate) fn total(&self, name: &str) -> u64 {
        lock(&self.0).get(name).copied().unwrap_or(0)
    }
}

struct CountedCell {
    name: String,
    counted: Counted,
}

impl CounterFn for CountedCell {
    fn increment(&self, value: u64) {
        *lock(&self.counted.0).entry(self.name.clone()).or_default() += value;
    }

    fn absolute(&self, value: u64) {
        lock(&self.counted.0).insert(self.name.clone(), value);
    }
}

impl Recorder for Counted {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        Counter::from_arc(Arc::new(CountedCell {
            name: key.name().to_owned(),
            counted: self.clone(),
        }))
    }

    fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}
