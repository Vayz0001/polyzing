//! U31 (milestone 2): the chain pipeline: retractions, sweeps, delayed logs, finality steps, gaps
//! and watchdogs.
//!
//! The rig models one chain served by two fake providers on loopback, a hot one and a standby,
//! under a `ManualClock`: a block every two virtual seconds, `finalized` four blocks behind the
//! head, `eth_getLogs` by range and by block hash, reorgs that rehash a block and everything
//! after it, logs a provider leaves out and `eth_getLogs` failing outright. The engine is a fake
//! that commits seen facts and finality steps to a real SQLite store, the way the engine dedups
//! them, and books alerts (first sightings and reinstatements), retractions and final
//! confirmations; a fake ledger sums transfers into positions committed with each step. Each
//! step advances the clock a second and waits until the chain task has read what the fakes sent
//! and finished its jobs.
//!
//! A stop, a kill or an engine that stops ends the run: the store and its writer are dropped and
//! the next start opens SQLite again from disk, so the cursor and seen facts it resumes from are
//! the durable ones. The book is the engine's record of what it delivered (alerts, retractions,
//! final confirmations), which a real engine commits with its outbox. Its `positions` stand for
//! the position rows each `FinalityCommit` carries: until U33 fills `write_finalized`, the fake
//! engine commits its steps with no positions, so the ledger restarts from the rows the steps
//! carried. Proving non-empty positions durable across a crash is U33's gate.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink};
use polyzing_core::ids::{BlockNumber, ConditionId, ProtocolVersion, TokenId, Wallet};
use polyzing_core::money::{Shares, Usdc};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{
    ChainBlock, EngineStopped, FactSink, FactsItem, FinalizedPosition, PositionState, StopTrigger,
    UnknownReason, stop_signal,
};
use polyzing_core::seams::{ChainFilter, CursorKey, SourceCursor};
use polyzing_net::ws::WsConnector;
use polyzing_sources::chain::abi;
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::{ChainEvent, DecodedLog};
use polyzing_sources::chain::finality::leg_key;
use polyzing_sources::chain::pipeline::{self, ChainDeps, ChainStats, ChainTask, WalletLedger};
use polyzing_sources::chain::provider::{Provider, ProviderConfig, ProviderRole};
use polyzing_sources::chain::sequencer::{LogKey, Release};
use polyzing_sources::chain::{ChainHealth, ChainResolution, ProviderName};
use polyzing_sources::data_api::MarketResolver;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::chain::{ChainStore, Fill, Gap, GapReason};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::markets::SourceCursors;
use polyzing_store::seen::{SeenBlock, SeenChange, SeenFact, SeenFactWrite, SeenFacts, SeenState};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcCall, RpcReply};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::sync::{broadcast, watch};
use url::Url;

pub(crate) const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
pub(crate) const FIRST_BLOCK: u64 = 98_000_000;
/// `finalized` is this many blocks behind the head.
pub(crate) const DEPTH: u64 = 4;
pub(crate) const PATIENCE: Duration = Duration::from_secs(30);
/// How often a wait for a notification to be read looks whether the fakes' subscriptions changed,
/// which may have lost it.
const RECHECK: Duration = Duration::from_millis(50);
const SECOND: Duration = Duration::from_secs(1);
/// How many changes of the chain task's stats a wait sees at most before it gives up: a task
/// that keeps changing them without ever getting where the wait expects is stuck too.
const PROGRESS_LIMIT: u32 = 100_000;
/// How often a wait on the chain task's stats looks whether the engine took items meanwhile.
/// The task publishes its stats only between steps, and one check can feed the engine hundreds
/// of facts held back by failed reads, each committed to SQLite: on a loaded host that took over
/// 20 seconds with the stats unchanged.
const ENGINE_LOOK: Duration = Duration::from_secs(1);
/// How many [`RECHECK`]s in which the chain task's stats changed a wait for a head read sees at
/// most before it gives up: about five minutes of a task that keeps changing them, never reading
/// the head. Each recheck counts one change at most, so [`PROGRESS_LIMIT`] would allow hours.
const HEAD_READ_RECHECKS: u32 = 6_000;

pub(crate) const CTF_EXCHANGE: &str = "0xe111180000d2663c0091e4f400237545b87b996b";
pub(crate) const CONDITIONAL_TOKENS: &str = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";

pub(crate) fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

pub(crate) fn exchange() -> Wallet {
    Wallet::from_str(CTF_EXCHANGE).unwrap()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn word(value: u64) -> [u8; 32] {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn padded(address: Wallet) -> [u8; 32] {
    let mut word = [0; 32];
    word[12..].copy_from_slice(address.as_bytes());
    word
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("0x{digits}")
}

fn quantity(value: u64) -> String {
    format!("{value:#x}")
}

fn number(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// One log as the model keeps it; its block and hash come from where it is mined.
#[derive(Clone, Debug)]
pub(crate) struct Spec {
    pub(crate) address: Wallet,
    pub(crate) topics: Vec<[u8; 32]>,
    pub(crate) data: Vec<u8>,
    /// Its transaction, unique in the test: a reorg may mine it again elsewhere.
    pub(crate) tx: u64,
}

impl Spec {
    /// An `OrderFilled` of `maker`'s order buying `shares` micro-shares of `token` at 0.5; a taker
    /// fill when `taker` is None (the exchange).
    pub(crate) fn fill(
        tx: u64,
        maker: Wallet,
        taker: Option<Wallet>,
        token: u64,
        shares: u64,
    ) -> Self {
        let taker = taker.unwrap_or_else(exchange);
        let mut data = Vec::new();
        for value in [0, token, shares / 2, shares, 0, 0, 0] {
            data.extend(word(value));
        }
        Self {
            address: exchange(),
            topics: vec![abi::ORDER_FILLED, word(tx), padded(maker), padded(taker)],
            data,
            tx,
        }
    }

    /// A `TransferSingle` of `amount` micro-shares of `token` from `from` to `to`.
    pub(crate) fn transfer(tx: u64, from: Wallet, to: Wallet, token: u64, amount: u64) -> Self {
        let mut data = Vec::new();
        data.extend(word(token));
        data.extend(word(amount));
        Self {
            address: Wallet::from_str(CONDITIONAL_TOKENS).unwrap(),
            topics: vec![
                abi::TRANSFER_SINGLE,
                padded(exchange()),
                padded(from),
                padded(to),
            ],
            data,
            tx,
        }
    }

    /// A CTF `ConditionResolution` of condition `condition` paying `payouts` per outcome slot.
    pub(crate) fn resolution(tx: u64, condition: u64, payouts: &[u64]) -> Self {
        let mut data = Vec::new();
        let slots = u64::try_from(payouts.len()).unwrap();
        for value in [slots, 64, slots]
            .into_iter()
            .chain(payouts.iter().copied())
        {
            data.extend(word(value));
        }
        Self {
            address: Wallet::from_str(CONDITIONAL_TOKENS).unwrap(),
            topics: vec![
                abi::CTF_CONDITION_RESOLUTION,
                word(condition),
                padded(exchange()),
                word(condition),
            ],
            data,
            tx,
        }
    }

    /// The leg key of a fill of `maker`'s buy order on `token`.
    pub(crate) fn leg(&self) -> FactKey {
        let maker = Wallet::from_bytes(self.topics[2][12..].try_into().unwrap());
        let taker = Wallet::from_bytes(self.topics[3][12..].try_into().unwrap());
        let token = TokenId::from_be_bytes(self.data[32..64].try_into().unwrap());
        let role = if taker == exchange() {
            polyzing_core::event::kinds::Role::Taker
        } else {
            polyzing_core::event::kinds::Role::Maker
        };
        FactKey::trade_leg(
            polyzing_core::event::fact::ChainId::POLYGON,
            tx_hash(self.tx).parse().unwrap(),
            maker,
            token,
            polyzing_core::money::Side::Buy,
            role,
        )
    }
}

fn tx_hash(tx: u64) -> String {
    format!("0x{tx:064x}")
}

#[derive(Clone)]
struct Mined {
    salt: u64,
    logs: Vec<Spec>,
}

/// The modelled chain both fakes serve.
#[derive(Default)]
pub(crate) struct Model {
    blocks: BTreeMap<u64, Mined>,
    pub(crate) head: u64,
    salt: u64,
    /// `eth_getLogs` fails while set.
    pub(crate) fail_logs: bool,
    /// `eth_getLogs` fails for a one-wallet filter of this wallet reaching past `finalized`:
    /// a new wallet's backfill, not a sweep.
    pub(crate) fail_backfill_of: Option<Wallet>,
    /// Transactions `eth_getLogs` leaves out, whatever the hash.
    pub(crate) omit: HashSet<u64>,
    /// The providers that are down: every call fails and every subscription is refused there.
    pub(crate) down: Down,
    /// Transactions only the hot provider's `eth_getLogs` leaves out.
    pub(crate) hot_omit: HashSet<u64>,
    /// Blocks whose header the hot provider fails to serve by number.
    pub(crate) hot_hides: HashSet<u64>,
    /// The standby's own view, when it is on another fork.
    pub(crate) standby_fork: Option<Fork>,
    /// Blocks from the first number on are this many seconds later than the two-second rhythm.
    pub(crate) shift: Option<(u64, u64)>,
    /// Log subscriptions are refused while set.
    pub(crate) refuse_logs: bool,
    /// S1's log subscription alone is refused while set.
    pub(crate) refuse_trades: bool,
    /// S1 `eth_getLogs` by range from below this block is refused with -32005, a result limit,
    /// on both providers, while set.
    pub(crate) refuse_s1_below: Option<u64>,
    /// How many S1 `eth_getLogs` ranges `refuse_s1_below` refused.
    pub(crate) refused_s1: usize,
    /// Blocks `finalized` lags behind the head beyond `DEPTH`, on both providers.
    pub(crate) finalized_lag: u64,
    /// The hot provider leaves `eth_getLogs` by range unanswered while set.
    pub(crate) hot_hangs_ranges: bool,
    /// The hot provider answers a block header asked for by number or hash with 429 and
    /// `Retry-After: 120` while set.
    pub(crate) hot_limits_headers: bool,
    /// Block headers, by number, both providers leave unanswered while listed.
    pub(crate) hang_headers: HashSet<u64>,
    /// Block headers, by number, both providers answer under the next block's number while
    /// listed, with their own hash.
    pub(crate) misnumber_headers: HashSet<u64>,
    /// The standby fails to serve a block header asked for by hash while set.
    pub(crate) standby_hides_headers: bool,
    /// Blocks whose header both providers fail to serve, by number or by hash, while listed.
    pub(crate) hide_headers: HashSet<u64>,
    /// Blocks whose header asked for by number fails on whichever provider asks, as many times
    /// as given, then is served again.
    pub(crate) hide_header_asks: BTreeMap<u64, u32>,
    /// The standby fails `eth_getLogs` by block hash while set.
    pub(crate) standby_fails_logs_at: bool,
    /// The hot provider fails `eth_getLogs` by block hash while set.
    pub(crate) hot_fails_logs_at: bool,
    /// The hot provider answers `eth_getLogs` by block hash with no logs while set.
    pub(crate) hot_empty_logs_at: bool,
    /// Block hashes whose next `eth_getLogs` by hash fails, on whichever provider asks; each
    /// fails once, then is taken off.
    pub(crate) fail_logs_at_once: HashSet<String>,
    /// Blocks of the forks with these salts are this many seconds later than the others.
    pub(crate) late_forks: BTreeMap<u64, u64>,
    /// Logs, by block and index in it, the hot provider leaves out of `eth_getLogs`.
    pub(crate) hot_omit_logs: HashSet<(u64, usize)>,
    /// Logs, by block and index in it, both providers leave out of `eth_getLogs` by range, never
    /// out of one by block hash.
    pub(crate) range_omit_logs: HashSet<(u64, usize)>,
    /// Logs, by block and index in it, both providers leave out of every `eth_getLogs`.
    pub(crate) omit_logs: HashSet<(u64, usize)>,
    /// Logs, by block and index in it, the next `eth_getLogs` by block hash whose filter matches
    /// them leaves out, on whichever provider asks; each is left out once, then taken off.
    pub(crate) hash_omit_once: HashSet<(u64, usize)>,
    /// Logs, by block and index in it, the hot provider returns marked removed from every
    /// `eth_getLogs` by block hash whose filter matches them.
    pub(crate) hot_hash_removed: HashSet<(u64, usize)>,
    /// Logs, by block and index in it, the hot provider returns from every `eth_getLogs` by
    /// block hash whose filter matches them with their data cut in half: valid hex, no event.
    pub(crate) hot_hash_malformed: HashSet<(u64, usize)>,
    /// `eth_getLogs` fails for a range ending at or below `finalized` while set: a sweep, not a
    /// backfill.
    pub(crate) fail_sweeps: bool,
    /// The ranges, first and last block, of the sweeps' `eth_getLogs` answered, in order.
    pub(crate) swept: Vec<(u64, u64)>,
    /// The blocks from the first number on as the standby still serves them: a stale node.
    stale_standby: Option<(u64, BTreeMap<u64, Mined>)>,
}

/// Which providers are down.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Down {
    #[default]
    Neither,
    Both,
    /// The hot provider alone.
    Hot,
    /// The standby alone.
    Standby,
}

/// A provider on another fork: blocks from `from` on have other hashes there, and it counts
/// blocks only up to `finalized` as final.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fork {
    pub(crate) from: u64,
    pub(crate) finalized: u64,
}

impl Model {
    pub(crate) fn finalized(&self) -> u64 {
        self.head - DEPTH - self.finalized_lag
    }

    /// Whether the hot provider (`hot`) or the standby is down.
    fn down_on(&self, hot: bool) -> bool {
        match self.down {
            Down::Neither => false,
            Down::Both => true,
            Down::Hot => hot,
            Down::Standby => !hot,
        }
    }

    fn hash(&self, n: u64) -> Option<String> {
        self.hash_on(n, true)
    }

    /// Block `n`'s hash as the hot provider (`hot`) or the standby sees it.
    fn hash_on(&self, n: u64, hot: bool) -> Option<String> {
        let forked = !hot && self.standby_fork.is_some_and(|fork| n >= fork.from);
        let salt = |mined: &Mined| mined.salt + if forked { 1_000 } else { 0 };
        self.mined_on(n, hot)
            .map(|mined| format!("0x{:016x}{n:048x}", salt(mined)))
    }

    /// Block `n` as the hot provider (`hot`) or the standby has it.
    fn mined_on(&self, n: u64, hot: bool) -> Option<&Mined> {
        match &self.stale_standby {
            Some((from, blocks)) if !hot && n >= *from => blocks.get(&n),
            _ => self.blocks.get(&n),
        }
    }

    /// The `finalized` block of the hot provider (`hot`) or the standby.
    fn finalized_on(&self, hot: bool) -> u64 {
        match self.standby_fork {
            Some(fork) if !hot => fork.finalized,
            _ => self.finalized(),
        }
    }

    pub(crate) fn time(n: u64) -> u64 {
        1_764_504_000 + 2 * (n - FIRST_BLOCK)
    }

    /// Block `n`'s timestamp, in seconds, shift included.
    pub(crate) fn time_of(&self, n: u64) -> u64 {
        let shift = match self.shift {
            Some((from, seconds)) if n >= from => seconds,
            _ => 0,
        };
        Self::time(n) + shift
    }

    /// Block `n`'s timestamp on the fork salted `salt`, in seconds.
    fn time_at(&self, n: u64, salt: u64) -> u64 {
        self.time_of(n) + self.late_forks.get(&salt).copied().unwrap_or(0)
    }

    /// The header with `hash`, on whichever fork it is, as the hot provider (`hot`) or the
    /// standby has it: `null` for a block not mined.
    fn block_json_by_hash(&self, hash: &str, hot: bool) -> Value {
        let digits = hash.trim_start_matches("0x");
        let (Some(salt), Some(n)) = (
            digits
                .get(..16)
                .and_then(|salt| u64::from_str_radix(salt, 16).ok()),
            digits
                .get(48..)
                .and_then(|n| u64::from_str_radix(n, 16).ok()),
        ) else {
            return Value::Null;
        };
        let forked = !hot && self.standby_fork.is_some_and(|fork| n >= fork.from);
        let salt = if forked { salt - 1_000 } else { salt };
        if n > self.head || salt > self.salt {
            return Value::Null;
        }
        json!({
            "number": quantity(n),
            "hash": hash,
            "parentHash": self.hash_on(n - 1, hot).unwrap_or_else(|| format!("0x{:064x}", 0)),
            "timestamp": quantity(self.time_at(n, salt)),
        })
    }

    fn block_json(&self, n: u64) -> Value {
        self.block_json_on(n, true)
    }

    fn block_json_on(&self, n: u64, hot: bool) -> Value {
        let salt = self.mined_on(n, hot).map_or(0, |mined| mined.salt);
        match self.hash_on(n, hot) {
            None => Value::Null,
            Some(hash) => json!({
                "number": quantity(n),
                "hash": hash,
                "parentHash": self.hash_on(n - 1, hot).unwrap_or_else(|| format!("0x{:064x}", 0)),
                "timestamp": quantity(self.time_at(n, salt)),
            }),
        }
    }

    /// Mines the next block with `logs`.
    pub(crate) fn mine(&mut self, logs: Vec<Spec>) -> u64 {
        self.head += 1;
        self.blocks.insert(
            self.head,
            Mined {
                salt: self.salt,
                logs,
            },
        );
        self.head
    }

    /// The standby goes on serving blocks from `from` as they are now, whatever reorgs come, until
    /// it catches up.
    pub(crate) fn stale_standby_from(&mut self, from: u64) {
        let blocks = self
            .blocks
            .range(from..)
            .map(|(n, mined)| (*n, mined.clone()))
            .collect();
        self.stale_standby = Some((from, blocks));
    }

    pub(crate) fn standby_catches_up(&mut self) {
        self.stale_standby = None;
    }

    /// Rehashes block `from` and every later block, leaving out the transactions `dropped`.
    pub(crate) fn reorg(&mut self, from: u64, dropped: &[u64]) {
        self.salt += 1;
        for (_, mined) in self.blocks.range_mut(from..) {
            mined.salt = self.salt;
            mined.logs.retain(|log| !dropped.contains(&log.tx));
        }
    }

    pub(crate) fn hash_of(&self, n: u64) -> String {
        self.hash(n).unwrap()
    }

    pub(crate) fn log_json(
        &self,
        n: u64,
        index: usize,
        spec: &Spec,
        removed: bool,
        hash: &str,
    ) -> Value {
        let _ = self;
        json!({
            "address": spec.address.to_string(),
            "topics": spec.topics.iter().map(|topic| hex(topic)).collect::<Vec<_>>(),
            "data": hex(&spec.data),
            "blockNumber": quantity(n),
            "blockHash": hash,
            "transactionHash": tx_hash(spec.tx),
            "transactionIndex": "0x0",
            "logIndex": quantity(u64::try_from(index).unwrap()),
            "removed": removed,
        })
    }

    fn logs(&mut self, params: &Value, hot: bool) -> RpcReply {
        let filter = &params[0];
        if hot && self.hot_hangs_ranges && filter.get("blockHash").is_none() {
            return RpcReply::Hang;
        }
        if self.fail_logs || self.down_on(hot) {
            return RpcReply::Error {
                code: -32_000,
                message: "logs unavailable".to_owned(),
            };
        }
        let fails_logs_at = if hot {
            self.hot_fails_logs_at
        } else {
            self.standby_fails_logs_at
        };
        if fails_logs_at && filter.get("blockHash").is_some() {
            return RpcReply::Error {
                code: -32_000,
                message: "logs by hash unavailable".to_owned(),
            };
        }
        if hot && self.hot_empty_logs_at && filter.get("blockHash").is_some() {
            return RpcReply::Result(json!([]));
        }
        if let Some(hash) = filter.get("blockHash").and_then(Value::as_str)
            && self.fail_logs_at_once.remove(hash)
        {
            return RpcReply::Error {
                code: -32_000,
                message: "logs by hash unavailable".to_owned(),
            };
        }
        if let Some(floor) = self.refuse_s1_below
            && filter.get("blockHash").is_none()
            && is_trades_filter(filter)
            && number(&filter["fromBlock"]) < floor
        {
            self.refused_s1 += 1;
            return RpcReply::Error {
                code: -32_005,
                message: "query returned more than 10000 results".to_owned(),
            };
        }
        let range: Vec<u64> = match filter.get("blockHash") {
            Some(hash) => self
                .blocks
                .keys()
                .copied()
                .filter(|n| self.hash_on(*n, hot).as_deref() == hash.as_str())
                .collect(),
            None => {
                let to = number(&filter["toBlock"]);
                if to <= self.finalized() {
                    if self.fail_sweeps {
                        return RpcReply::Error {
                            code: -32_000,
                            message: "sweep unavailable".to_owned(),
                        };
                    }
                    self.swept.push((number(&filter["fromBlock"]), to));
                }
                if let Some(wallet) = self.fail_backfill_of {
                    let topics = filter["topics"].as_array().cloned().unwrap_or_default();
                    let one = |topic: Option<&Value>| {
                        topic.and_then(Value::as_array).is_some_and(|words| {
                            words.len() == 1 && words[0] == hex(&padded(wallet))
                        })
                    };
                    if to > self.finalized() && (one(topics.get(2)) || one(topics.get(3))) {
                        return RpcReply::Error {
                            code: -32_000,
                            message: "backfill unavailable".to_owned(),
                        };
                    }
                }
                (number(&filter["fromBlock"])..=to.min(self.head)).collect()
            }
        };
        let mut found = Vec::new();
        let mut omitted_once = Vec::new();
        for n in range {
            let Some(mined) = self.mined_on(n, hot) else {
                continue;
            };
            let Some(hash) = self.hash_on(n, hot) else {
                continue;
            };
            for (index, spec) in mined.logs.iter().enumerate() {
                let omitted = self.omit.contains(&spec.tx)
                    || self.omit_logs.contains(&(n, index))
                    || (filter.get("blockHash").is_none()
                        && self.range_omit_logs.contains(&(n, index)))
                    || (hot
                        && (self.hot_omit.contains(&spec.tx)
                            || self.hot_omit_logs.contains(&(n, index))));
                if omitted || !matches(filter, spec) {
                    continue;
                }
                if filter.get("blockHash").is_some() && self.hash_omit_once.contains(&(n, index)) {
                    omitted_once.push((n, index));
                    continue;
                }
                let removed = hot
                    && filter.get("blockHash").is_some()
                    && self.hot_hash_removed.contains(&(n, index));
                let mut log = self.log_json(n, index, spec, removed, &hash);
                if hot
                    && filter.get("blockHash").is_some()
                    && self.hot_hash_malformed.contains(&(n, index))
                {
                    log["data"] = Value::from(hex(&spec.data[..spec.data.len() / 2]));
                }
                found.push(log);
            }
        }
        for once in omitted_once {
            self.hash_omit_once.remove(&once);
        }
        RpcReply::Result(Value::Array(found))
    }
}

/// Whether the filter object `filter` (an `eth_getLogs` or `eth_subscribe` one) matches `spec`.
pub(crate) fn matches(filter: &Value, spec: &Spec) -> bool {
    let address = spec.address.to_string();
    let addressed = match &filter["address"] {
        Value::Array(addresses) => addresses.iter().any(|one| one.as_str() == Some(&address)),
        Value::String(one) => *one == address,
        _ => true,
    };
    let topics = filter["topics"].as_array().cloned().unwrap_or_default();
    addressed
        && topics
            .iter()
            .enumerate()
            .all(|(index, wanted)| match wanted {
                Value::Null => true,
                Value::Array(words) => spec.topics.get(index).is_some_and(|topic| {
                    words.iter().any(|word| word.as_str() == Some(&hex(topic)))
                }),
                _ => false,
            })
}

pub(crate) fn is_heads(params: &Value) -> bool {
    params[0] == "newHeads"
}

pub(crate) fn is_logs(params: &Value) -> bool {
    params[0] == "logs"
}

/// Whether `params` subscribe to S1: `OrderFilled` filtered on its fourth topic, the taker.
fn is_trades(params: &Value) -> bool {
    is_logs(params) && is_trades_filter(&params[1])
}

/// Whether the filter object `filter` (an `eth_getLogs` or `eth_subscribe` one) is S1's:
/// `OrderFilled` filtered on its fourth topic, the taker.
fn is_trades_filter(filter: &Value) -> bool {
    let order_filled = hex(&abi::ORDER_FILLED);
    filter["topics"].as_array().is_some_and(|topics| {
        topics.len() == 4
            && topics[0].as_array().is_some_and(|words| {
                words
                    .iter()
                    .any(|word| word.as_str() == Some(&order_filled))
            })
    })
}

/// What the fake engine booked, across restarts.
#[derive(Debug, Default)]
pub(crate) struct Book {
    /// The block and wallet of every `Release::Lapsed` the ledger got, in order.
    pub(crate) lapsed: Vec<(u64, Wallet)>,
    /// First sightings and reinstatements, per fact.
    pub(crate) alerts: BTreeMap<FactKey, u32>,
    pub(crate) retracted: Vec<FactKey>,
    pub(crate) finals: BTreeSet<FactKey>,
    pub(crate) delayed: BTreeSet<FactKey>,
    /// The `occurred_at` of each fact's first sighting.
    pub(crate) occurred: BTreeMap<FactKey, UtcMillis>,
    pub(crate) cursor: Option<ChainBlock>,
    /// The position rows committed with the finality steps.
    pub(crate) positions: BTreeMap<(Wallet, TokenId), FinalizedPosition>,
    /// Wallets the ledger was told are stalled.
    pub(crate) stalled: BTreeSet<Wallet>,
    /// Logs the ledger got at or below a block it had already finalized: the one order the
    /// chain task promises is every log of a step before the step.
    pub(crate) after_final: Vec<LogKey>,
    /// Facts sent, by the run that sent them.
    pub(crate) facts: u64,
    /// Facts the engine rejected as stale: a lower revision than it recorded.
    pub(crate) stale: Vec<FactKey>,
    /// The newest revision the engine took of each fact.
    pub(crate) revisions: BTreeMap<FactKey, u16>,
    /// The legs whose fills reached the ledger.
    pub(crate) ledger_legs: BTreeSet<FactKey>,
    /// Release batches the ledger got out of block and log index order.
    pub(crate) unordered: Vec<Vec<(u64, u64)>>,
    /// When the rules were activated: the engine records a fact that occurred before, and does
    /// not deliver it.
    pub(crate) activated_at: Option<UtcMillis>,
    /// Facts recorded, not delivered, as from before the activation.
    pub(crate) before_activation: BTreeSet<FactKey>,
    /// Live wallet logs the sequencer could not place, by block and log index.
    pub(crate) late_arrivals: Vec<(u64, u64)>,
    /// Every log the ledger took, released or late, in the order it took them.
    pub(crate) ledger_trace: Vec<LogKey>,
    /// Every log the ledger took and every removal it was told of, in order.
    pub(crate) ledger_moves: Vec<Moved>,
    /// Items the engine finished taking (facts, finality steps and cursors), across runs: what
    /// tells a chain task busy feeding the engine from a stuck one while its stats stand still.
    pub(crate) items: u64,
    /// The fill counts of the trade legs the engine recorded as new or revised, in order.
    pub(crate) leg_fills: BTreeMap<FactKey, Vec<u16>>,
    /// Per followed wallet and token, the transfers the ledger took, released or late, in the
    /// order it took them.
    pub(crate) pair_trace: BTreeMap<(Wallet, TokenId), Vec<Took>>,
    /// Every fact the engine took, in order: a retraction by the fact it retracts.
    pub(crate) taken: Vec<FactKey>,
    /// The finality of every retraction the engine took, by the fact it retracts, in order.
    pub(crate) retraction_finality: Vec<(FactKey, Finality)>,
}

/// A transfer the ledger took: its block, its log index and the balance after it, from 0.
pub(crate) type Took = (u64, u64, i64);

/// What the ledger was handed of one log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Moved {
    /// The log, released or late.
    Took(LogKey),
    /// Its removal by a reorg.
    Removed(LogKey),
}

/// A fact sink that commits like the engine: seen facts and finality steps to SQLite.
pub(crate) struct Engine {
    store: Arc<SqliteStore>,
    clock: ManualClock,
    book: Arc<Mutex<Book>>,
    /// Finality steps it takes before it stops, if limited.
    steps_left: Mutex<Option<u32>>,
    /// Whether it takes items: while not, each waits, as on a full facts lane.
    open: watch::Receiver<bool>,
}

impl Engine {
    async fn take(&self, item: FactsItem) -> Result<(), EngineStopped> {
        // The rig keeps the gate's sender for as long as any run lives.
        if self.open.clone().wait_for(|open| *open).await.is_err() {
            return Err(EngineStopped);
        }
        let now = self.clock.now();
        match &item {
            FactsItem::Fact(envelope) => self.fact(envelope, now).await,
            FactsItem::Finality(commit) => {
                {
                    let mut left = lock(&self.steps_left);
                    if let Some(left) = left.as_mut() {
                        if *left == 0 {
                            return Err(EngineStopped);
                        }
                        *left -= 1;
                    }
                }
                self.commit(vec![BatchItem::FinalityCommit {
                    through_block: commit.through_block,
                    positions: Arc::from(commit.positions.clone()),
                }])
                .await;
                let mut book = lock(&self.book);
                book.cursor = Some(commit.through_block);
                for position in &commit.positions {
                    book.positions
                        .insert((position.wallet, position.token), position.clone());
                }
            }
            FactsItem::Cursor(cursor) => self.commit(vec![BatchItem::SourceCursor(*cursor)]).await,
        }
        lock(&self.book).items += 1;
        Ok(())
    }

    async fn fact(&self, envelope: &Envelope, now: UtcMillis) {
        {
            let mut book = lock(&self.book);
            book.facts += 1;
            if let EventKind::Retraction { of, .. } = &envelope.kind {
                book.taken.push(of.clone());
                book.retraction_finality
                    .push((of.clone(), envelope.finality));
            } else {
                book.taken.push(envelope.fact_key.clone());
            }
        }
        if let EventKind::Retraction { of, .. } = &envelope.kind {
            let seen = self
                .store
                .lookup(std::slice::from_ref(of), now)
                .await
                .unwrap();
            if seen.iter().any(|fact| !fact.retracted) {
                self.seen(of, SeenChange::Retract, now).await;
                lock(&self.book).retracted.push(of.clone());
            }
            return;
        }
        let key = &envelope.fact_key;
        let payload = event_v1(envelope).unwrap();
        let hash = ContentHash::of_json(&payload["payload"]);
        let block = match &envelope.kind {
            EventKind::TradeLeg(leg) => Some(SeenBlock {
                number: leg.block,
                hash: leg.block_hash,
            }),
            _ => None,
        };
        let state = SeenState {
            revision: envelope.revision,
            content_hash: hash,
            block,
        };
        let seen = self
            .store
            .lookup(std::slice::from_ref(key), now)
            .await
            .unwrap();
        // The engine's sighting rule (dedup.rs): new, reinstated, stale, same or revised.
        let stale = seen
            .first()
            .is_some_and(|fact| !fact.retracted && envelope.revision < fact.state.revision);
        let (change, alert) = match seen.first() {
            None => (Some(SeenChange::First(state)), true),
            Some(fact) if fact.retracted => (Some(SeenChange::Update(state)), true),
            Some(_) if stale => (None, false),
            Some(fact) if fact.state.content_hash == hash => (None, false),
            Some(_) => (Some(SeenChange::Update(state)), false),
        };
        if let Some(change) = change {
            if let EventKind::TradeLeg(leg) = &envelope.kind {
                lock(&self.book)
                    .leg_fills
                    .entry(key.clone())
                    .or_default()
                    .push(leg.fills);
            }
            self.seen(key, change, now).await;
        }
        let mut book = lock(&self.book);
        if stale {
            book.stale.push(key.clone());
            return;
        }
        let before = book
            .activated_at
            .is_some_and(|activated| envelope.occurred_at < activated);
        if alert && before {
            book.before_activation.insert(key.clone());
            return;
        }
        let revision = book.revisions.entry(key.clone()).or_default();
        *revision = (*revision).max(envelope.revision);
        if alert {
            *book.alerts.entry(key.clone()).or_default() += 1;
            book.occurred
                .entry(key.clone())
                .or_insert(envelope.occurred_at);
        }
        if envelope.finality == Finality::Final {
            book.finals.insert(key.clone());
        }
        if envelope.delayed {
            book.delayed.insert(key.clone());
        }
    }

    async fn seen(&self, key: &FactKey, change: SeenChange, now: UtcMillis) {
        self.commit(vec![BatchItem::SeenFact(SeenFactWrite {
            fact_key: key.clone(),
            at: now,
            change,
        })])
        .await;
    }

    async fn commit(&self, items: Vec<BatchItem>) {
        self.store
            .commit_batch(Batch {
                items,
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
    }
}

impl FactSink for Engine {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(self.take(item))
    }
}

/// A ledger that sums followed wallets' transfers per token: pending by block, folded into the
/// committed sizes at each finality step.
pub(crate) struct Positions {
    book: Arc<Mutex<Book>>,
    followed: BTreeSet<Wallet>,
    sizes: BTreeMap<(Wallet, TokenId), i64>,
    pending: BTreeMap<BlockNumber, Vec<(LogKey, Wallet, TokenId, i64)>>,
    stalled: BTreeSet<Wallet>,
    finalized: Option<BlockNumber>,
}

impl Positions {
    fn new(book: Arc<Mutex<Book>>) -> Self {
        let sizes = lock(&book)
            .positions
            .iter()
            .map(|(key, position)| (*key, position.size.as_micros()))
            .collect();
        Self {
            book,
            followed: BTreeSet::new(),
            sizes,
            pending: BTreeMap::new(),
            stalled: BTreeSet::new(),
            finalized: None,
        }
    }

    fn add(&mut self, log: &DecodedLog) {
        lock(&self.book).ledger_trace.push(log.key);
        lock(&self.book).ledger_moves.push(Moved::Took(log.key));
        if let Some(leg) = leg_key(log) {
            lock(&self.book).ledger_legs.insert(leg);
        }
        let ChainEvent::Transfer(transfer) = &log.event else {
            return;
        };
        if self
            .finalized
            .is_some_and(|finalized| log.block <= finalized)
        {
            lock(&self.book).after_final.push(log.key);
        }
        for item in &transfer.items {
            for (wallet, sign) in [(transfer.from, -1), (transfer.to, 1)] {
                if self.followed.contains(&wallet) && !self.stalled.contains(&wallet) {
                    let delta = sign * item.amount.as_micros();
                    self.pending
                        .entry(log.block)
                        .or_default()
                        .push((log.key, wallet, item.token, delta));
                    let mut book = lock(&self.book);
                    let trace = book.pair_trace.entry((wallet, item.token)).or_default();
                    let balance = trace.last().map_or(0, |(.., balance)| *balance) + delta;
                    trace.push((log.block.get(), u64::from(log.key.log_index), balance));
                }
            }
        }
    }
}

impl WalletLedger for Positions {
    fn covered(&mut self, wallet: Wallet, _from: BlockNumber) {
        self.followed.insert(wallet);
    }

    fn dropped(&mut self, wallet: Wallet) {
        self.followed.remove(&wallet);
    }

    fn released(&mut self, released: &[Release]) -> Vec<Envelope> {
        let order: Vec<(u64, u64)> = released
            .iter()
            .filter_map(|release| match release {
                Release::Log(log) => Some((log.log.block.get(), u64::from(log.log.key.log_index))),
                Release::Removed(_) | Release::Lapsed(_) | Release::GaveUp(_) => None,
            })
            .collect();
        if !order.is_sorted() {
            lock(&self.book).unordered.push(order);
        }
        for release in released {
            match release {
                Release::Log(log) => self.add(&log.log),
                Release::Removed(log) => {
                    lock(&self.book)
                        .ledger_moves
                        .push(Moved::Removed(log.log.key));
                    if let Some(deltas) = self.pending.get_mut(&log.log.block) {
                        deltas.retain(|(key, ..)| *key != log.log.key);
                    }
                }
                Release::Lapsed(pair) => lock(&self.book)
                    .lapsed
                    .push((pair.block.get(), pair.wallet)),
                Release::GaveUp(_) => {}
            }
        }
        Vec::new()
    }

    fn late(&mut self, logs: &[DecodedLog]) -> Vec<Envelope> {
        for log in logs {
            self.add(log);
        }
        Vec::new()
    }

    fn arrived_late(&mut self, log: &DecodedLog) {
        lock(&self.book)
            .late_arrivals
            .push((log.block.get(), u64::from(log.key.log_index)));
    }

    fn stalled(&mut self, wallet: Wallet) {
        self.stalled.insert(wallet);
        for deltas in self.pending.values_mut() {
            for (_, held, token, _) in deltas.iter() {
                if *held == wallet {
                    self.sizes.entry((wallet, *token)).or_default();
                }
            }
            deltas.retain(|(_, held, ..)| *held != wallet);
        }
        lock(&self.book).stalled.insert(wallet);
    }

    fn finalize(&mut self, through: BlockNumber) -> Vec<FinalizedPosition> {
        self.finalized = self.finalized.max(Some(through));
        let later = self.pending.split_off(&BlockNumber::new(through.get() + 1));
        let mut changed = BTreeSet::new();
        for (_, deltas) in std::mem::replace(&mut self.pending, later) {
            for (_, wallet, token, delta) in deltas {
                *self.sizes.entry((wallet, token)).or_default() += delta;
                changed.insert((wallet, token));
            }
        }
        for (wallet, token) in self.sizes.keys() {
            if self.stalled.contains(wallet) {
                changed.insert((*wallet, *token));
            }
        }
        changed
            .into_iter()
            .map(|(wallet, token)| FinalizedPosition {
                wallet,
                token,
                protocol: ProtocolVersion::CtfV1,
                size: Shares::from_micros(self.sizes[&(wallet, token)]).unwrap(),
                cost_basis: Usdc::from_micros(0).unwrap(),
                baseline_block: through,
                applied_through: through,
                state: if self.stalled.contains(&wallet) {
                    PositionState::Unknown(UnknownReason::FinalityStalled)
                } else {
                    PositionState::Known
                },
            })
            .collect()
    }
}

/// Store calls the tests make fail: each call of a kind switched on fails.
#[derive(Debug, Default)]
pub(crate) struct Faults {
    pub(crate) read_coverage: bool,
    pub(crate) delete_coverage: bool,
    pub(crate) record_gap: bool,
    pub(crate) record_fills: bool,
    pub(crate) lookup: bool,
}

/// The store the chain task runs on: SQLite, failing where the test says.
pub(crate) struct Flaky {
    inner: Arc<SqliteStore>,
    faults: Arc<Mutex<Faults>>,
}

impl Flaky {
    fn fails(&self, which: impl Fn(&Faults) -> bool) -> StoreResult<()> {
        if which(&lock(&self.faults)) {
            Err(StoreError::Saturated)
        } else {
            Ok(())
        }
    }
}

impl ChainStore for Flaky {
    async fn chain_cursor(&self) -> StoreResult<Option<ChainBlock>> {
        self.inner.chain_cursor().await
    }

    async fn record_gap(&self, gap: Gap) -> StoreResult<()> {
        self.fails(|faults| faults.record_gap)?;
        self.inner.record_gap(gap).await
    }

    async fn gaps_since(&self, since: UtcMillis, limit: NonZeroU32) -> StoreResult<Vec<Gap>> {
        self.inner.gaps_since(since, limit).await
    }

    async fn record_fills(&self, fills: Vec<Fill>) -> StoreResult<()> {
        self.fails(|faults| faults.record_fills)?;
        self.inner.record_fills(fills).await
    }

    async fn fills_between(
        &self,
        wallets: &[Wallet],
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<Fill>> {
        self.inner.fills_between(wallets, from, to, limit).await
    }
}

impl SourceCursors for Flaky {
    async fn source_cursors(&self, keys: &[CursorKey]) -> StoreResult<Vec<SourceCursor>> {
        self.fails(|faults| faults.read_coverage)?;
        self.inner.source_cursors(keys).await
    }

    async fn set_coverage(&self, coverage: Vec<(ChainFilter, BlockNumber)>) -> StoreResult<()> {
        self.inner.set_coverage(coverage).await
    }

    async fn delete_source_cursors(&self, keys: Vec<CursorKey>) -> StoreResult<u64> {
        self.fails(|faults| faults.delete_coverage)?;
        self.inner.delete_source_cursors(keys).await
    }
}

impl SeenFacts for Flaky {
    async fn lookup(&self, keys: &[FactKey], now: UtcMillis) -> StoreResult<Vec<SeenFact>> {
        self.fails(|faults| faults.lookup)?;
        self.inner.lookup(keys, now).await
    }

    async fn in_blocks(
        &self,
        from: BlockNumber,
        through: BlockNumber,
    ) -> StoreResult<Vec<SeenFact>> {
        self.inner.in_blocks(from, through).await
    }
}

struct NoMarkets;

impl MarketResolver for NoMarkets {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        Box::pin(async move { vec![MarketLink::Unknown; tokens.len()] })
    }
}

pub(crate) fn interest(parts: &[SourcePart], wallets: &[Wallet]) -> SourceInterest {
    SourceInterest {
        parts: parts.iter().copied().collect(),
        wallets: wallets.iter().map(|wallet| (*wallet, 1)).collect(),
        ..SourceInterest::default()
    }
}

pub(crate) fn trades() -> SourceInterest {
    interest(&[SourcePart::TakerTrades, SourcePart::Catalogue], &[])
}

pub(crate) fn following(wallets: &[Wallet]) -> SourceInterest {
    interest(
        &[SourcePart::WalletActivity, SourcePart::Catalogue],
        wallets,
    )
}

struct Run {
    task: ChainTask,
    stop: StopTrigger,
}

/// The chain task ended by itself, as it does once its engine stops.
#[derive(Debug)]
struct Ended;

/// How a wait on the chain task's stats ended (see [`Rig::until_stats`]).
enum Waited {
    /// What was awaited holds.
    Done,
    /// The chain task ended first.
    Ended,
    /// The chain task made no progress for [`PATIENCE`], or too much without getting there.
    Stalled,
}

/// What a seam test sets in the chain task's deps beside its ledger.
#[derive(Default)]
pub(crate) struct Seam {
    /// Enriches legs and position drafts with their markets; none is known when `None`.
    pub(crate) resolver: Option<Arc<dyn MarketResolver>>,
    /// Lists the standby before the hot provider.
    pub(crate) standby_first: bool,
}

pub(crate) struct Rig {
    pub(crate) clock: ManualClock,
    pub(crate) model: Arc<Mutex<Model>>,
    pub(crate) hot: FakeRpc,
    pub(crate) standby: FakeRpc,
    pub(crate) store: Arc<SqliteStore>,
    pub(crate) book: Arc<Mutex<Book>>,
    faults: Arc<Mutex<Faults>>,
    interest: watch::Sender<Arc<SourceInterest>>,
    /// Whether the engine takes facts: see [`Rig::hold_facts`].
    facts_open: watch::Sender<bool>,
    run: Option<Run>,
    /// Where the next start sends final resolutions, if anywhere.
    pub(crate) resolutions: Option<broadcast::Sender<ChainResolution>>,
    /// Log notifications the fakes delivered in this run.
    sent: u64,
    path: PathBuf,
    _dir: TempDir,
}

fn config(name: &str, role: ProviderRole, fake: &FakeRpc) -> ProviderConfig {
    ProviderConfig::new(
        ProviderName::new(name).unwrap(),
        role,
        Url::parse(&fake.ws_url()).unwrap(),
        Url::parse(&fake.http_url()).unwrap(),
    )
    .unwrap()
    .with_requests_per_second(NonZeroU32::new(100_000).unwrap())
}

impl Rig {
    /// A chain of ten blocks, the fakes, the store, and no chain task yet.
    pub(crate) async fn new(interest: SourceInterest) -> Self {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let model = Arc::new(Mutex::new(Model {
            head: FIRST_BLOCK - 1,
            ..Model::default()
        }));
        for _ in 0..10 {
            lock(&model).mine(Vec::new());
        }
        let hot = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
        let standby = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
        for (fake, on_hot) in [(&hot, true), (&standby, false)] {
            let blocks = Arc::clone(&model);
            fake.on("eth_getBlockByNumber", move |params| {
                let mut model = lock(&blocks);
                if model.down_on(on_hot) {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "down".to_owned(),
                    };
                }
                let numbered = !matches!(params[0].as_str(), Some("latest" | "finalized"));
                if on_hot && numbered && model.hot_limits_headers {
                    return RpcReply::Status {
                        status: 429,
                        retry_after: Some(120),
                    };
                }
                let n = match params[0].as_str() {
                    Some("latest") => model.head,
                    Some("finalized") => model.finalized_on(on_hot),
                    _ => number(&params[0]),
                };
                if numbered && model.hang_headers.contains(&n) {
                    return RpcReply::Hang;
                }
                if numbered && model.misnumber_headers.contains(&n) {
                    let mut block = model.block_json_on(n, on_hot);
                    block["number"] = Value::from(format!("{:#x}", n + 1));
                    return RpcReply::Result(block);
                }
                if numbered && model.hide_headers.contains(&n) {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "header unavailable".to_owned(),
                    };
                }
                if numbered && let Some(asks) = model.hide_header_asks.get_mut(&n) {
                    *asks -= 1;
                    if *asks == 0 {
                        model.hide_header_asks.remove(&n);
                    }
                    return RpcReply::Error {
                        code: -32_000,
                        message: "header unavailable".to_owned(),
                    };
                }
                if on_hot && model.hot_hides.contains(&n) && params[0].as_str() != Some("latest") {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "header unavailable".to_owned(),
                    };
                }
                RpcReply::Result(model.block_json_on(n, on_hot))
            });
            let by_hash = Arc::clone(&model);
            fake.on("eth_getBlockByHash", move |params| {
                let model = lock(&by_hash);
                if model.down_on(on_hot) {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "down".to_owned(),
                    };
                }
                if on_hot && model.hot_limits_headers {
                    return RpcReply::Status {
                        status: 429,
                        retry_after: Some(120),
                    };
                }
                if !on_hot && model.standby_hides_headers {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "header unavailable".to_owned(),
                    };
                }
                let block =
                    model.block_json_by_hash(params[0].as_str().unwrap_or_default(), on_hot);
                let n = block.get("number").map(number);
                if n.is_some_and(|n| model.hide_headers.contains(&n)) {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "header unavailable".to_owned(),
                    };
                }
                if on_hot && n.is_some_and(|n| model.hot_hides.contains(&n)) {
                    return RpcReply::Error {
                        code: -32_000,
                        message: "header unavailable".to_owned(),
                    };
                }
                RpcReply::Result(block)
            });
            let logs = Arc::clone(&model);
            fake.on("eth_getLogs", move |params| {
                lock(&logs).logs(params, on_hot)
            });
            let subscribe = Arc::clone(&model);
            fake.on("eth_subscribe", move |params| {
                let model = lock(&subscribe);
                if model.down_on(on_hot)
                    || (model.refuse_logs && is_logs(params))
                    || (model.refuse_trades && is_trades(params))
                {
                    RpcReply::Error {
                        code: -32_000,
                        message: "down".to_owned(),
                    }
                } else {
                    RpcReply::Result(Value::Null)
                }
            });
        }
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        let store = Arc::new(SqliteStore::open(&path, Arc::clone(&shared)).await.unwrap());
        Self {
            clock,
            model,
            hot,
            standby,
            store,
            book: Arc::new(Mutex::new(Book::default())),
            faults: Arc::new(Mutex::new(Faults::default())),
            interest: watch::Sender::new(Arc::new(interest)),
            facts_open: watch::Sender::new(true),
            run: None,
            resolutions: None,
            sent: 0,
            path,
            _dir: dir,
        }
    }

    /// Drops the store, its writer with it, and opens SQLite again from disk, as a new process
    /// would; the cursor the rig shows is the one SQLite kept.
    async fn reopen(&mut self) {
        let shared: Arc<dyn Clock> = Arc::new(self.clock.clone());
        self.store = Arc::new(SqliteStore::open(&self.path, shared).await.unwrap());
        let cursor = self.store.chain_cursor().await.unwrap();
        lock(&self.book).cursor = cursor;
    }

    /// The store a chain task started outside the rig runs on: the rig's, failing where
    /// [`Rig::faults`] says.
    pub(crate) fn chain_store(&self) -> Arc<Flaky> {
        Arc::new(Flaky {
            inner: Arc::clone(&self.store),
            faults: Arc::clone(&self.faults),
        })
    }

    pub(crate) fn model(&self) -> MutexGuard<'_, Model> {
        lock(&self.model)
    }

    pub(crate) fn book(&self) -> MutexGuard<'_, Book> {
        lock(&self.book)
    }

    pub(crate) fn faults(&self) -> MutexGuard<'_, Faults> {
        lock(&self.faults)
    }

    /// The fills of `wallet` SQLite reads as current.
    pub(crate) async fn stored_fills(&self, wallet: Wallet) -> Vec<Fill> {
        self.store
            .fills_between(
                &[wallet],
                UtcMillis::from_millis(0),
                UtcMillis::from_millis(i64::MAX),
                NonZeroU32::new(1_000).unwrap(),
            )
            .await
            .unwrap()
    }

    /// The `covered_from` SQLite holds for `filter`.
    pub(crate) async fn covered_from(&self, filter: ChainFilter) -> Option<BlockNumber> {
        self.store
            .source_cursors(&[CursorKey::CoveredFrom(filter)])
            .await
            .unwrap()
            .into_iter()
            .find_map(|cursor| match cursor {
                SourceCursor::CoveredFrom { from, .. } => Some(from),
                _ => None,
            })
    }

    /// Starts a chain task over the store; its engine takes `steps` finality steps, if limited.
    pub(crate) async fn start_with(&mut self, steps: Option<u32>) {
        let ledger = Box::new(Positions::new(Arc::clone(&self.book)));
        self.start_with_ledger(steps, ledger, Seam::default()).await;
    }

    /// Starts a chain task over the store that keeps positions with `ledger`, with what `seam`
    /// sets; its engine takes `steps` finality steps, if limited.
    pub(crate) async fn start_with_ledger(
        &mut self,
        steps: Option<u32>,
        ledger: Box<dyn WalletLedger>,
        seam: Seam,
    ) {
        let shared: Arc<dyn Clock> = Arc::new(self.clock.clone());
        let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
        let mut providers = [
            config("hot", ProviderRole::Hot, &self.hot),
            config("standby", ProviderRole::Standby, &self.standby),
        ]
        .map(|config| {
            Arc::new(Provider::new(config, Arc::clone(&shared), Arc::clone(&sockets)).unwrap())
        })
        .to_vec();
        if seam.standby_first {
            providers.reverse();
        }
        let resolver: Arc<dyn MarketResolver> = match seam.resolver {
            Some(resolver) => resolver,
            None => Arc::new(NoMarkets),
        };
        let engine = Arc::new(Engine {
            store: Arc::clone(&self.store),
            clock: self.clock.clone(),
            book: Arc::clone(&self.book),
            steps_left: Mutex::new(steps),
            open: self.facts_open.subscribe(),
        });
        let (stop, signal) = stop_signal();
        let task = pipeline::spawn(
            ChainDeps {
                clock: shared,
                providers,
                registry: ContractRegistry::polygon(),
                resolver,
                facts: engine,
                store: Arc::new(Flaky {
                    inner: Arc::clone(&self.store),
                    faults: Arc::clone(&self.faults),
                }),
                interest: self.interest.subscribe(),
                ledger,
                resolutions: self.resolutions.clone(),
                feed_capacity: NonZeroUsize::new(4_096).unwrap(),
            },
            signal,
        );
        self.sent = 0;
        let mut stats = task.stats.clone();
        self.run = Some(Run { task, stop });
        let started =
            tokio::time::timeout(PATIENCE, stats.wait_for(|stats| stats.checked_at.is_some()))
                .await;
        assert!(matches!(started, Ok(Ok(_))), "the chain task never started");
    }

    pub(crate) async fn start(&mut self) {
        self.start_with(None).await;
    }

    /// Stops the chain task as a shutdown would.
    pub(crate) async fn stop(&mut self) {
        let run = self.run.take().unwrap();
        run.stop.stop();
        let ended = tokio::time::timeout(PATIENCE, run.task.task).await;
        assert!(
            matches!(ended, Ok(Ok(Ok(())))),
            "the chain task did not stop cleanly"
        );
        self.drop_sockets().await;
        self.reopen().await;
    }

    /// Kills the chain task where it stands, as kill -9 would: nothing more reaches the store,
    /// whose writer goes with it, and the next start reads SQLite from disk.
    pub(crate) async fn kill(&mut self) {
        if let Some(run) = self.run.take() {
            run.task.task.abort();
            let _ = run.task.task.await;
            drop(run.stop);
        }
        self.drop_sockets().await;
        self.reopen().await;
    }

    /// Waits for the chain task to end by itself, such as after its engine stopped.
    pub(crate) async fn ended(&mut self) {
        let run = self.run.take().unwrap();
        let ended = tokio::time::timeout(PATIENCE, run.task.task).await;
        assert!(ended.is_ok(), "the chain task did not end");
        self.drop_sockets().await;
        self.reopen().await;
    }

    async fn drop_sockets(&mut self) {
        for fake in [&self.hot, &self.standby] {
            fake.drop_connections();
        }
        eventually("the fakes' sockets close", || {
            self.hot.subscriptions().is_empty() && self.standby.subscriptions().is_empty()
        })
        .await;
    }

    /// Whether the chain task has ended by itself.
    pub(crate) fn task_ended(&self) -> bool {
        self.run
            .as_ref()
            .is_none_or(|run| run.task.task.is_finished())
    }

    /// Both providers go down for as long as `blocks` take, with the chain task running: their
    /// sockets close, every call fails and every subscription is refused, while time passes a
    /// minute at a time; then both come back at once.
    pub(crate) async fn outage(&mut self, blocks: Vec<Vec<Spec>>) {
        self.model().down = Down::Both;
        for fake in [&self.hot, &self.standby] {
            fake.drop_connections();
        }
        let minutes = blocks.len().div_ceil(30);
        for logs in blocks {
            self.model().mine(logs);
        }
        for _ in 0..minutes {
            self.clock.advance(60 * SECOND);
            self.tick().await;
        }
        self.model().down = Down::Neither;
    }

    /// Blocks pass while the chain task is down: mined, but nobody hears them.
    pub(crate) fn down(&mut self, blocks: Vec<Vec<Spec>>) {
        let count = u32::try_from(blocks.len()).unwrap();
        for logs in blocks {
            self.model().mine(logs);
        }
        self.clock.advance(2 * SECOND * count);
    }

    /// As [`Rig::tick`], once the fakes sent the current head again: while the chain stands
    /// still, a socket that hears no head for 30 seconds closes, and what is sent to its
    /// subscriptions until another carries them is lost.
    pub(crate) async fn tick_alive(&mut self) {
        let head = self.model().head;
        self.announce_head(head);
        self.tick().await;
    }

    /// Advances one virtual second and waits only until the chain task has checked at it.
    pub(crate) async fn tick(&mut self) {
        let ticked = self.tick_or_end().await;
        assert!(ticked.is_ok(), "the chain task ended");
    }

    /// As [`Rig::tick`]; says `Err` when the chain task ended instead.
    async fn tick_or_end(&mut self) -> Result<(), Ended> {
        self.clock.advance(SECOND);
        let now = self.clock.now();
        let waited = self
            .until_stats(|stats| stats.checked_at >= Some(now))
            .await;
        assert!(
            !matches!(waited, Waited::Stalled),
            "the chain task never checked at {now:?}: {:?}",
            self.stats()
        );
        match waited {
            Waited::Done => Ok(()),
            Waited::Ended | Waited::Stalled => Err(Ended),
        }
    }

    /// Waits until the chain task's stats show `done`. Virtual time stands still meanwhile, so
    /// only the task's own work is awaited, however slowly a loaded machine runs it: patience runs
    /// out after [`PATIENCE`] in which neither its stats changed nor the engine took an item, or
    /// after [`PROGRESS_LIMIT`] looks, never on how long the work takes.
    async fn until_stats(&self, done: impl Fn(&ChainStats) -> bool) -> Waited {
        let mut stats = self.run.as_ref().unwrap().task.stats.clone();
        let mut last = stats.borrow().clone();
        let mut items = self.book().items;
        let mut still = Duration::ZERO;
        for _ in 0..PROGRESS_LIMIT {
            if done(&last) {
                return Waited::Done;
            }
            let changed = tokio::time::timeout(
                ENGINE_LOOK,
                stats.wait_for(|stats| done(stats) || *stats != last),
            )
            .await;
            match changed {
                Ok(Ok(now)) => {
                    last = now.clone();
                    still = Duration::ZERO;
                }
                // A closed watch: the chain task ended.
                Ok(Err(_)) => return Waited::Ended,
                Err(_) => {
                    let taken = self.book().items;
                    if taken == items {
                        still += ENGINE_LOOK;
                        if still >= PATIENCE {
                            return Waited::Stalled;
                        }
                    } else {
                        items = taken;
                        still = Duration::ZERO;
                    }
                }
            }
        }
        Waited::Stalled
    }

    pub(crate) fn stats(&self) -> ChainStats {
        self.run.as_ref().unwrap().task.stats.borrow().clone()
    }

    /// The health the chain task publishes.
    pub(crate) fn health(&self) -> ChainHealth {
        self.run.as_ref().unwrap().task.health.borrow().clone()
    }

    /// Holds every item the engine is sent until released, as an engine behind on its facts
    /// lane does: the chain task waits on its send meanwhile.
    pub(crate) fn hold_facts(&self, held: bool) {
        self.facts_open.send_replace(!held);
    }

    pub(crate) fn set_interest(&self, interest: SourceInterest) {
        self.interest.send_replace(Arc::new(interest));
    }

    /// One virtual second, then waits until the chain task has checked at it, read every log the
    /// fakes sent and finished its jobs.
    pub(crate) async fn second(&mut self) {
        self.clock.advance(SECOND);
        self.settle().await;
    }

    pub(crate) async fn settle(&mut self) {
        let now = self.clock.now();
        let sent = self.sent;
        let settled = self
            .until_stats(|stats| {
                stats.checked_at >= Some(now) && stats.logs_read >= sent && stats.jobs == 0
            })
            .await;
        // An ended task means its engine stopped, which some tests wait for.
        assert!(
            !matches!(settled, Waited::Stalled),
            "the chain task never settled at {now:?}, {sent} logs sent: {:?}",
            self.stats()
        );
    }

    /// Sends head `n` to the fakes' heads subscriptions, each fake its own view of it, and says
    /// how many got it.
    fn announce_head(&self, n: u64) -> usize {
        let (hot, standby) = {
            let model = self.model();
            (model.block_json_on(n, true), model.block_json_on(n, false))
        };
        let to_standby = if standby.is_null() {
            0
        } else {
            self.standby.notify(is_heads, standby)
        };
        self.hot.notify(is_heads, hot) + to_standby
    }

    /// Waits until the chain task read head `n`, which went out to the fakes. A head sent on a
    /// socket the chain task is closing is lost, so one not read soon goes again, and again
    /// whenever the fakes' subscriptions changed since. While no fake carries the heads, as after
    /// a socket closed, seconds pass until one does, for at most a minute. A head read twice
    /// changes nothing. Patience runs out after [`PATIENCE`] in which the chain task's stats did
    /// not change, or after [`HEAD_READ_RECHECKS`] in which they did. Says `Err` when the chain
    /// task ended first.
    async fn until_head_read(&mut self, n: u64) -> Result<(), Ended> {
        let mut stats = self.run.as_ref().unwrap().task.stats.clone();
        let mut sent = None;
        let mut seconds = 0;
        let mut waited = Duration::ZERO;
        let mut changes = 0_u32;
        let mut last = stats.borrow().clone();
        loop {
            let read = tokio::time::timeout(
                RECHECK,
                stats.wait_for(|stats| stats.head >= Some(BlockNumber::new(n))),
            )
            .await
            .map(|read| read.is_ok());
            match read {
                Ok(true) => return Ok(()),
                // A closed watch: the chain task ended.
                Ok(false) => return Err(Ended),
                Err(_) => {}
            }
            let now_stats = stats.borrow().clone();
            if now_stats == last {
                waited += RECHECK;
            } else {
                last = now_stats;
                waited = Duration::ZERO;
                changes += 1;
            }
            assert!(
                waited < PATIENCE && changes < HEAD_READ_RECHECKS,
                "the chain task never read head {n}: {last:?}"
            );
            let now = churn(&[&self.hot, &self.standby], &is_heads);
            if sent == Some(now) {
                continue;
            }
            if now.1 == 0 {
                assert!(
                    seconds < 60,
                    "head {n} went out, then no fake carried the heads for a minute"
                );
                self.tick_or_end().await?;
                seconds += 1;
                continue;
            }
            self.announce_head(n);
            sent = Some(now);
        }
    }

    /// Sends `note` to the one live subscription of the fakes that `accepts` picks, and waits
    /// until the chain task's stats show it `read`. A note sent to a subscription the chain task
    /// is letting go, or on a socket it is closing, is lost, so it goes again whenever the fakes'
    /// subscriptions changed meanwhile. While an old and a new subscription overlap it waits for
    /// the old one to go, and fails when two go on carrying it; while no fake carries one, as
    /// after a socket closed, seconds pass until one does. Unless `read` holds already, it also
    /// fails when it holds before the note went out, or when the chain task ends.
    pub(crate) async fn notify_until(
        &mut self,
        what: &str,
        accepts: impl Fn(&Value) -> bool,
        note: &Value,
        read: impl Fn(&ChainStats) -> bool,
    ) {
        if read(&self.stats()) {
            return;
        }
        let mut stats = self.run.as_ref().unwrap().task.stats.clone();
        let mut sent = None;
        let mut seconds = 0;
        let mut waited = Duration::ZERO;
        loop {
            if read(&self.stats()) {
                assert!(sent.is_some(), "{what}: read before the note went out");
                return;
            }
            let now = churn(&[&self.hot, &self.standby], &accepts);
            if sent != Some(now) {
                match now.1 {
                    0 => {
                        assert!(seconds < 60, "never: a provider carries what {what}");
                        self.tick().await;
                        seconds += 1;
                        continue;
                    }
                    1 => {
                        let delivered = self.hot.notify(&accepts, note.clone())
                            + self.standby.notify(&accepts, note.clone());
                        assert_eq!(delivered, 1, "{what}");
                        sent = Some(now);
                    }
                    _ => {}
                }
            }
            let done = tokio::time::timeout(RECHECK, stats.wait_for(&read)).await;
            // A closed watch: the chain task ended.
            assert!(!matches!(done, Ok(Err(_))), "{what}: the chain task ended");
            if done.is_ok() {
                assert!(sent.is_some(), "{what}: read before the note went out");
                return;
            }
            waited += RECHECK;
            assert!(
                waited < PATIENCE || now.1 < 2,
                "{what}: {} live subscriptions carry it at once, never one alone",
                now.1
            );
            assert!(waited < PATIENCE, "never: {what}; {:?}", self.stats());
        }
    }

    /// Mines a block with `logs`, announces it and its logs (unless `live` is false) to the
    /// subscribers of both fakes, and lets two seconds pass.
    pub(crate) async fn block_with(&mut self, logs: Vec<Spec>, live: bool) -> u64 {
        let (n, read) = self.send_block(logs, live).await;
        assert!(read.is_ok(), "the chain task ended before it read head {n}");
        n
    }

    /// As [`Rig::block`], for a chain task meant to end by itself meanwhile, as once its engine
    /// stops: a head it ended before reading is no failure.
    pub(crate) async fn block_or_end(&mut self, logs: Vec<Spec>) -> u64 {
        self.send_block(logs, true).await.0
    }

    /// As [`Rig::block`], sending live only the logs `live` picks: a provider's socket leaves the
    /// others out.
    pub(crate) async fn block_picked(
        &mut self,
        logs: Vec<Spec>,
        live: impl Fn(&Spec) -> bool,
    ) -> u64 {
        let (n, read) = self.send_picked(logs, live).await;
        assert!(read.is_ok(), "the chain task ended before it read head {n}");
        n
    }

    /// As [`Rig::block_with`]; also says `Err` when the chain task ended before it read the
    /// block's head.
    async fn send_block(&mut self, logs: Vec<Spec>, live: bool) -> (u64, Result<(), Ended>) {
        self.send_picked(logs, |_| live).await
    }

    /// As [`Rig::send_block`], sending live only the logs `live` picks.
    async fn send_picked(
        &mut self,
        logs: Vec<Spec>,
        live: impl Fn(&Spec) -> bool,
    ) -> (u64, Result<(), Ended>) {
        let (n, notes) = self.mine_notes(&logs);
        let read = if self.announce_head(n) > 0 {
            self.until_head_read(n).await
        } else {
            Ok(())
        };
        for (spec, note) in notes.into_iter().filter(|(spec, _)| live(spec)) {
            self.sent += notify_log(&[&self.hot, &self.standby], &spec, &note).await;
        }
        self.second().await;
        self.second().await;
        (n, read)
    }

    pub(crate) async fn block(&mut self, logs: Vec<Spec>) -> u64 {
        self.block_with(logs, true).await
    }

    /// Mines a block with `logs`, and says its number and each log's notification.
    fn mine_notes(&self, logs: &[Spec]) -> (u64, Vec<(Spec, Value)>) {
        let mut model = self.model();
        let n = model.mine(logs.to_vec());
        let hash = model.hash_of(n);
        let notes = logs
            .iter()
            .enumerate()
            .map(|(index, spec)| (spec.clone(), model.log_json(n, index, spec, false, &hash)))
            .collect();
        (n, notes)
    }

    /// Mines a block with `logs` and sends them to whichever fake carries each, but not its head,
    /// as while heads are lost; then lets two seconds pass without waiting for jobs. A log sent on
    /// a socket that is closing is lost, as live.
    pub(crate) async fn block_without_head(&mut self, logs: Vec<Spec>) -> u64 {
        let (n, notes) = self.mine_notes(&logs);
        for (spec, note) in notes {
            let carries = |params: &Value| is_logs(params) && matches(&params[1], &spec);
            self.hot.notify(carries, note.clone());
            self.standby.notify(carries, note);
        }
        self.tick().await;
        self.tick().await;
        n
    }

    /// Mines a block with no logs but announces the head of the older block `shown`, as a socket
    /// that lags the chain while it still sends heads, waits until the chain task read it, and
    /// lets two seconds pass.
    pub(crate) async fn block_showing(&mut self, shown: u64) -> u64 {
        let (n, _) = self.mine_notes(&[]);
        assert!(self.announce_head(shown) > 0, "no fake carries the heads");
        let read = self.until_head_read(shown).await;
        assert!(
            read.is_ok(),
            "the chain task ended before it read head {shown}"
        );
        self.second().await;
        self.second().await;
        n
    }

    /// Mines an empty block and announces its head to whichever fake carries the heads, then
    /// lets two seconds pass without waiting for jobs, which may be held up on purpose.
    pub(crate) async fn block_quietly(&mut self) -> u64 {
        let (n, head) = {
            let mut model = self.model();
            let n = model.mine(Vec::new());
            (n, model.block_json(n))
        };
        let heard = self.hot.notify(is_heads, head.clone()) + self.standby.notify(is_heads, head);
        assert!(heard > 0, "no fake carries the heads");
        self.tick().await;
        self.tick().await;
        n
    }

    /// Mines a block with `logs` and sends its logs before its head, as a provider may, then
    /// lets two seconds pass.
    pub(crate) async fn block_logs_first(&mut self, logs: Vec<Spec>) -> u64 {
        let (n, notes) = self.mine_notes(&logs);
        let head = self.model().block_json(n);
        for (spec, note) in notes {
            self.sent += notify_log(&[&self.hot], &spec, &note).await;
        }
        self.settle().await;
        self.hot.notify(is_heads, head);
        self.second().await;
        self.second().await;
        n
    }

    /// Sends the logs of block `n` at its hash `hash` again, marked removed.
    pub(crate) async fn removed(&mut self, n: u64, hash: &str, logs: &[Spec]) {
        let indexed: Vec<(usize, Spec)> = logs.iter().cloned().enumerate().collect();
        self.removed_at(n, hash, &indexed).await;
    }

    /// As [`Rig::removed`], for logs at these indexes in the block.
    pub(crate) async fn removed_at(&mut self, n: u64, hash: &str, logs: &[(usize, Spec)]) {
        let notes: Vec<(Spec, Value)> = {
            let model = self.model();
            logs.iter()
                .map(|(index, spec)| (spec.clone(), model.log_json(n, *index, spec, true, hash)))
                .collect()
        };
        for (spec, note) in notes {
            self.sent += notify_log(&[&self.hot], &spec, &note).await;
        }
        self.settle().await;
    }

    /// As [`Rig::removed_at`], sent to whichever fake carries each log, and waiting only until
    /// the chain task read the removals, not for its jobs, which may be held up on purpose.
    pub(crate) async fn removed_quietly(&mut self, n: u64, hash: &str, logs: &[(usize, Spec)]) {
        let notes: Vec<(Spec, Value)> = {
            let model = self.model();
            logs.iter()
                .map(|(index, spec)| (spec.clone(), model.log_json(n, *index, spec, true, hash)))
                .collect()
        };
        for (spec, note) in notes {
            self.sent += notify_log(&[&self.hot, &self.standby], &spec, &note).await;
        }
        let sent = self.sent;
        let read = self.until_stats(|stats| stats.logs_read >= sent).await;
        assert!(
            matches!(read, Waited::Done),
            "the chain task never read the removals: {:?}",
            self.stats()
        );
    }

    /// Blocks pass, two seconds each, until `check` holds, for at most `blocks` blocks.
    pub(crate) async fn until(&mut self, what: &str, blocks: u32, check: impl Fn(&Self) -> bool) {
        for _ in 0..blocks {
            if check(self) {
                return;
            }
            self.block(Vec::new()).await;
        }
        assert!(check(self), "never: {what}; {:?}", self.stats());
    }

    /// Seconds pass, without blocks, until `check` holds, for at most `seconds`.
    pub(crate) async fn until_quiet(
        &mut self,
        what: &str,
        seconds: u32,
        check: impl Fn(&Self) -> bool,
    ) {
        for _ in 0..seconds {
            if check(self) {
                return;
            }
            self.second().await;
        }
        assert!(check(self), "never: {what}; {:?}", self.stats());
    }

    pub(crate) fn alerts(&self, key: &FactKey) -> u32 {
        self.book().alerts.get(key).copied().unwrap_or(0)
    }

    pub(crate) fn retractions(&self, key: &FactKey) -> usize {
        self.book()
            .retracted
            .iter()
            .filter(|retracted| *retracted == key)
            .count()
    }

    pub(crate) fn cursor(&self) -> u64 {
        self.book().cursor.map_or(0, |cursor| cursor.number.get())
    }

    pub(crate) fn subscribed_logs(&self) -> bool {
        self.hot.subscriptions().iter().any(is_logs)
    }

    /// Starts the chain task and lets it subscribe and finish its first backfills.
    pub(crate) async fn start_live(&mut self) {
        self.start().await;
        self.until("the chain task subscribes", 20, Self::subscribed_logs)
            .await;
        for _ in 0..3 {
            self.block(Vec::new()).await;
        }
    }

    pub(crate) async fn gap_reasons(&self) -> Vec<(GapReason, u64, u64)> {
        self.store
            .gaps_since(UtcMillis::from_millis(0), NonZeroU32::new(100).unwrap())
            .await
            .unwrap()
            .into_iter()
            .map(|gap| (gap.reason, gap.from.get(), gap.through.get()))
            .collect()
    }
}

/// Sends the log `note` of `spec` to every live subscription of `fakes` that carries it, and
/// says how many of those the chain task reads: one per distinct filter on each fake. While a
/// resubscribe confirms its new generation, the old one is still live on the fake with the same
/// filter, and the chain task, which lets the old one go as soon as the new one is confirmed,
/// may read the note sent to it or never. So the note waits for the old one to go first, as
/// [`Rig::notify_until`] does: then each read is the read of a copy counted, and no surplus read
/// of one note stands in for a later one a settle waits for. One that starts to overlap as the
/// note goes still counts once per filter.
async fn notify_log(fakes: &[&FakeRpc], spec: &Spec, note: &Value) -> u64 {
    let carries = |params: &Value| is_logs(params) && matches(&params[1], spec);
    let filters = |fake: &FakeRpc| -> (usize, BTreeSet<String>) {
        let carrying: Vec<String> = fake
            .subscriptions()
            .iter()
            .filter(|params| carries(params))
            .map(Value::to_string)
            .collect();
        (carrying.len(), carrying.into_iter().collect())
    };
    eventually(
        "no two generations of a subscription carry a log at once",
        || {
            fakes.iter().all(|fake| {
                let (carrying, distinct) = filters(fake);
                carrying == distinct.len()
            })
        },
    )
    .await;
    let mut read = 0;
    for fake in fakes {
        let (_, distinct) = filters(fake);
        let delivered = fake.notify(carries, note.clone());
        read += u64::try_from(delivered.min(distinct.len())).unwrap();
    }
    read
}

/// How many subscribe and unsubscribe calls `fakes` took, and how many of their live
/// subscriptions `accepts` picks. A change means a notification sent before it may have gone to
/// a subscription the chain task let go, or on a socket it closed, and been lost.
fn churn(fakes: &[&FakeRpc], accepts: &impl Fn(&Value) -> bool) -> (usize, usize) {
    let calls = fakes
        .iter()
        .flat_map(|fake| fake.calls())
        .filter(|call| call.method == "eth_subscribe" || call.method == "eth_unsubscribe")
        .count();
    let live = fakes
        .iter()
        .flat_map(|fake| fake.subscriptions())
        .filter(|params| accepts(params))
        .count();
    (calls, live)
}

/// Waits, in real time, until `check` holds.
pub(crate) async fn eventually(what: &str, check: impl Fn() -> bool) {
    let waited = tokio::time::timeout(PATIENCE, async {
        while !check() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(waited.is_ok(), "never: {what}");
}

// --- the tests ---

#[tokio::test]
async fn no_subscription_and_no_connection_while_no_rule_needs_the_chain() {
    let mut rig = Rig::new(interest(
        &[SourcePart::Catalogue, SourcePart::WalletActivity],
        &[],
    ))
    .await;
    rig.start().await;
    for _ in 0..5 {
        rig.second().await;
    }
    assert!(!rig.stats().connected);
    assert_eq!(rig.stats().subscriptions, 0);
    assert!(rig.hot.calls().is_empty() && rig.standby.calls().is_empty());

    rig.set_interest(trades());
    rig.until("S1 runs", 20, Rig::subscribed_logs).await;
    assert!(rig.stats().connected);

    rig.set_interest(SourceInterest::default());
    rig.until_quiet("the feed closes", 10, |rig| !rig.stats().connected)
        .await;
    eventually("the sockets close", || rig.hot.subscriptions().is_empty()).await;
    assert_eq!(rig.stats().subscriptions, 0);
}

#[tokio::test]
async fn a_removed_log_and_a_hash_mismatch_each_retract() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;

    let removed = Spec::fill(1, wallet(1), None, 7, 2_000_000);
    let n = rig.block(vec![removed.clone()]).await;
    assert_eq!(rig.alerts(&removed.leg()), 1);
    let old = rig.model().hash_of(n);
    rig.model().reorg(n, &[1]);
    rig.removed(n, &old, std::slice::from_ref(&removed)).await;
    assert_eq!(rig.retractions(&removed.leg()), 1, "removed: true retracts");

    let reorged = Spec::fill(2, wallet(2), None, 7, 2_000_000);
    let n = rig.block(vec![reorged.clone()]).await;
    assert_eq!(rig.alerts(&reorged.leg()), 1);
    rig.model().reorg(n, &[2]);
    rig.until("the sweep passes the reorged block", 30, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(
        rig.retractions(&reorged.leg()),
        1,
        "a hash mismatch retracts"
    );
    assert_eq!(rig.retractions(&removed.leg()), 1);
    assert_eq!(rig.alerts(&removed.leg()), 1);
}

#[tokio::test]
async fn a_sweep_re_delivers_a_canonical_block_whose_logs_were_spuriously_removed() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let fill = Spec::fill(3, wallet(3), None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    let hash = rig.model().hash_of(n);
    rig.removed(n, &hash, std::slice::from_ref(&fill)).await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
    rig.until("the sweep passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(rig.alerts(&fill.leg()), 2, "the sweep reinstates the log");
    assert!(rig.book().finals.contains(&fill.leg()));
}

#[tokio::test]
async fn a_sweep_missing_a_log_under_a_matching_hash_retracts_nothing_and_counts_it() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let fill = Spec::fill(4, wallet(4), None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    rig.model().omit.insert(4);
    rig.until("the sweep passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(rig.retractions(&fill.leg()), 0);
    assert_eq!(rig.stats().sweep_missing_total, 1);
    let asked_again = rig
        .standby
        .calls()
        .iter()
        .any(|call| call.method == "eth_getLogs" && call.params[0].get("blockHash").is_some());
    assert!(asked_again, "the other provider is asked for the block");
}

#[tokio::test]
async fn a_log_missed_live_is_emitted_delayed_at_its_block_time() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let fill = Spec::fill(5, wallet(5), None, 7, 2_000_000);
    let n = rig.block_with(vec![fill.clone()], false).await;
    assert_eq!(rig.alerts(&fill.leg()), 0);
    rig.until("the sweep passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    let book = rig.book();
    assert_eq!(book.alerts.get(&fill.leg()), Some(&1));
    assert!(book.delayed.contains(&fill.leg()));
    assert!(book.finals.contains(&fill.leg()));
    let time = i64::try_from(Model::time(n)).unwrap() * 1_000;
    assert_eq!(
        book.occurred.get(&fill.leg()),
        Some(&UtcMillis::from_millis(time))
    );
    drop(book);
    assert!(
        rig.stats().sweep_found_unseen_total >= 1,
        "{:?}",
        rig.stats()
    );
}

#[tokio::test]
async fn live_legs_are_pending_until_the_sweep_confirms_them_final() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let fill = Spec::fill(6, wallet(6), None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    assert!(!rig.book().finals.contains(&fill.leg()));
    assert!(!rig.book().delayed.contains(&fill.leg()));
    rig.until("the sweep passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    assert!(rig.book().finals.contains(&fill.leg()));
    assert_eq!(rig.alerts(&fill.leg()), 1);
    assert_eq!(rig.stats().sweep_found_unseen_total, 0);
}

#[tokio::test]
async fn a_silent_s1_with_live_heads_is_resubscribed() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let subscribes = |rig: &Rig| {
        rig.hot
            .calls()
            .iter()
            .filter(|call| call.method == "eth_subscribe" && is_logs(&call.params))
            .count()
    };
    let before = subscribes(&rig);
    for _ in 0..4 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.stats().s1_resubscribes >= 1, "{:?}", rig.stats());
    eventually("S1 is subscribed again", || subscribes(&rig) > before).await;
}

#[tokio::test]
async fn get_logs_failing_keeps_memory_bounded_marks_the_wallet_stalled_and_recovers() {
    let followed = wallet(9);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_logs = true;
    let mut tx = 100;
    let mut alerted = Vec::new();
    let mut degraded = false;
    let mut at_15_minutes = None;
    // 30 virtual minutes: 900 blocks of the wallet buying and receiving.
    for block in 0..900_u64 {
        tx += 2;
        let fill = Spec::fill(tx, followed, Some(wallet(10)), 11, 1_000_000);
        let transfer = Spec::transfer(tx + 1, wallet(10), followed, 11, 1_000_000);
        alerted.push(fill.leg());
        rig.block(vec![fill, transfer]).await;
        let stats = rig.stats();
        degraded |= stats.finality == pipeline_state::DEGRADED;
        assert!(stats.pending_blocks <= 402, "{stats:?}");
        assert!(stats.retained_keys <= 2 * 402, "{stats:?}");
        assert!(stats.retained_legs <= 402, "{stats:?}");
        assert!(stats.block_times <= 2_100, "{stats:?}");
        assert!(stats.unsent_facts <= 2 * 402, "{stats:?}");
        assert!(stats.owed_fills <= 402, "{stats:?}");
        if block == 450 {
            at_15_minutes = Some(stats);
        }
    }
    // The last block's group closes on the next head.
    rig.block(Vec::new()).await;
    let stats = rig.stats();
    let half = at_15_minutes.unwrap();
    assert!(degraded, "finality over 60 blocks behind shows Degraded");
    assert_eq!(stats.finality, pipeline_state::OTHER_PROVIDER);
    assert!(
        stats.pending_facts.abs_diff(half.pending_facts) <= 8,
        "flat: {half:?} then {stats:?}"
    );
    assert!(
        stats.retained_keys.abs_diff(half.retained_keys) <= 8,
        "flat: {half:?} then {stats:?}"
    );
    assert!(
        stats.unsent_facts.abs_diff(half.unsent_facts) <= 8,
        "flat: {half:?} then {stats:?}"
    );
    assert!(
        stats.owed_fills.abs_diff(half.owed_fills) <= 8,
        "flat: {half:?} then {stats:?}"
    );
    assert!(rig.book().stalled.contains(&followed));
    let unalerted: Vec<_> = alerted.iter().filter(|key| rig.alerts(key) != 1).collect();
    assert!(
        unalerted.is_empty(),
        "{} fills not alerted once: {unalerted:?}",
        unalerted.len()
    );

    rig.model().fail_logs = false;
    let facts_before = rig.book().facts;
    rig.until("finality catches up", 120, |rig| {
        rig.stats().finality == pipeline_state::HEALTHY
    })
    .await;
    assert!(
        alerted.iter().all(|key| rig.alerts(key) == 1),
        "no alert twice"
    );
    let replayed = rig.book().facts - facts_before;
    assert!(
        replayed <= 2 * 900 + 200,
        "bounded replay: {replayed} facts"
    );
    let book = rig.book();
    let position = book
        .positions
        .get(&(followed, TokenId::from_be_bytes(word(11))))
        .unwrap();
    assert_eq!(
        position.state,
        PositionState::Unknown(UnknownReason::FinalityStalled)
    );
    assert_eq!(
        rig.stats().sweep_found_unseen_total,
        0,
        "logs below the sequencer's floor were not missed live"
    );
}

/// 30 virtual minutes of a followed wallet's fills while the store fails one way: the gauge
/// `measure` reads stays below the 400-block cap plus a sweep's range and is flat for the last
/// minutes; once the store works again every fill is alerted once and stored.
async fn store_failing_keeps_memory_bounded(
    followed: Wallet,
    fail: fn(&mut Faults, bool),
    measure: fn(&ChainStats) -> usize,
) {
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    fail(&mut rig.faults(), true);
    let mut tx = 300;
    let mut legs = Vec::new();
    let mut at_27_minutes = None;
    for block in 0..900_u64 {
        tx += 1;
        let fill = Spec::fill(tx, followed, Some(wallet(13)), 12, 1_000_000);
        legs.push(fill.leg());
        rig.block(vec![fill]).await;
        let stats = rig.stats();
        // What released logs made goes below the cap; what a sweep's late logs made stays, and
        // holds finality below it, so it is within one sweep's range.
        assert!(measure(&stats) <= 402 + 300, "{stats:?}");
        if block == 800 {
            at_27_minutes = Some(stats);
        }
    }
    let stats = rig.stats();
    let earlier = at_27_minutes.unwrap();
    assert!(
        measure(&stats).abs_diff(measure(&earlier)) <= 8,
        "flat: {earlier:?} then {stats:?}"
    );
    assert!(rig.book().stalled.contains(&followed));

    fail(&mut rig.faults(), false);
    rig.until("finality catches up", 120, |rig| {
        rig.stats().finality == pipeline_state::HEALTHY
    })
    .await;
    assert_eq!(measure(&rig.stats()), 0);
    let unalerted: Vec<_> = legs.iter().filter(|key| rig.alerts(key) != 1).collect();
    assert!(
        unalerted.is_empty(),
        "{} fills not alerted once: {unalerted:?}",
        unalerted.len()
    );
    assert_eq!(rig.stored_fills(followed).await.len(), legs.len());
}

/// 30 virtual minutes of a followed wallet's fills while the store refuses their rows: the
/// pending state stays below the 400-block cap plus a sweep's range, but every row owed is kept,
/// one per leg, as its leg went out and nothing need make the row again; once the store works
/// again every fill is alerted once and stored.
#[tokio::test]
async fn refused_fill_rows_are_kept_past_the_cap_and_all_stored_after() {
    let followed = wallet(12);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_fills = true;
    let mut legs = Vec::new();
    for tx in 301..=1_200_u64 {
        let fill = Spec::fill(tx, followed, Some(wallet(13)), 12, 1_000_000);
        legs.push(fill.leg());
        rig.block(vec![fill]).await;
        let stats = rig.stats();
        // A log and a leg a block, below the cap.
        assert!(stats.pending_facts <= 2 * 402, "{stats:?}");
        // A block's leg is built once the next head closes its group.
        assert!(
            stats.owed_fills <= legs.len() && legs.len() <= stats.owed_fills + 1,
            "{stats:?}"
        );
    }
    assert!(rig.book().stalled.contains(&followed));

    rig.faults().record_fills = false;
    rig.until("finality catches up", 120, |rig| {
        rig.stats().finality == pipeline_state::HEALTHY
    })
    .await;
    assert_eq!(rig.stats().owed_fills, 0);
    let unalerted: Vec<_> = legs.iter().filter(|key| rig.alerts(key) != 1).collect();
    assert!(
        unalerted.is_empty(),
        "{} fills not alerted once: {unalerted:?}",
        unalerted.len()
    );
    assert_eq!(rig.stored_fills(followed).await.len(), legs.len());
}

#[tokio::test]
async fn retraction_only_batches_behind_a_blocked_queue_keep_memory_bounded() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    // The engine's recorded revisions cannot be read, so the queue waits at its first new leg.
    // Each block brings a new leg and the removal of the one before: a batch of one retraction.
    rig.faults().lookup = true;
    let mut before: Option<(u64, String, Spec)> = None;
    let mut at_27_minutes = None;
    for block in 0..900_u64 {
        let fill = Spec::fill(1_000 + block, wallet(15), None, 7, 1_000_000);
        let n = rig.block(vec![fill.clone()]).await;
        if let Some((m, hash, spec)) = before.take() {
            rig.removed(m, &hash, &[spec]).await;
        }
        before = Some((n, rig.model().hash_of(n), fill));
        let stats = rig.stats();
        // Two facts a block: what released logs made goes below the cap, what a sweep's late
        // logs made is within its range.
        assert!(stats.unsent_facts <= 2 * (402 + 300), "{stats:?}");
        if block == 800 {
            at_27_minutes = Some(stats);
        }
    }
    let stats = rig.stats();
    let earlier = at_27_minutes.unwrap();
    assert!(
        stats.unsent_facts.abs_diff(earlier.unsent_facts) <= 8,
        "flat: {earlier:?} then {stats:?}"
    );

    rig.faults().lookup = false;
    rig.until("finality catches up", 120, |rig| {
        rig.stats().finality == pipeline_state::HEALTHY
    })
    .await;
    assert_eq!(rig.stats().unsent_facts, 0);
}

#[tokio::test]
async fn a_retraction_waiting_behind_a_blocked_batch_holds_finality_below_its_block() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(1_990, wallet(18), None, 7, 1_000_000);
    let m = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    // The engine's recorded revisions cannot be read, so the next new leg's batch waits; then a
    // reorg drops the first fill, and its removal queues a batch of one retraction behind it.
    rig.faults().lookup = true;
    let n = rig
        .block(vec![Spec::fill(1_991, wallet(19), None, 7, 1_000_000)])
        .await;
    let old = rig.model().hash_of(m);
    rig.model().reorg(m, &[1_990]);
    rig.removed(m, &old, std::slice::from_ref(&fill)).await;
    for _ in 0..30 {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.cursor() < m,
        "finality waits below the queued retraction"
    );

    rig.faults().lookup = false;
    rig.until("finality passes the blocked leg", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
    assert_eq!(rig.stats().unsent_facts, 0);
}

#[tokio::test]
async fn a_refused_fill_row_past_the_cap_is_stored_although_the_sweeps_leave_its_log_out() {
    let followed = wallet(16);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_fills = true;
    let fill = Spec::fill(989, followed, Some(wallet(17)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    // Every later answer leaves the log out, under its block's own hash.
    rig.model().omit_logs.insert((n, 0));
    for _ in 0..420 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.cursor() < n, "finality stays below the owed row");
    assert!(rig.book().stalled.contains(&followed), "past the cap");

    rig.faults().record_fills = false;
    rig.until("finality passes the fill", 60, |rig| rig.cursor() >= n)
        .await;
    let stored = rig.stored_fills(followed).await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert_eq!(stored[0].shares.as_micros(), 2_000_000);
    assert_eq!(rig.alerts(&fill.leg()), 1);
}

#[tokio::test]
async fn facts_waiting_for_recorded_revisions_keep_memory_bounded_and_all_go_out_after() {
    store_failing_keeps_memory_bounded(
        wallet(14),
        |faults, on| faults.lookup = on,
        |stats| stats.unsent_facts,
    )
    .await;
}

#[tokio::test]
async fn a_header_from_a_provider_not_final_through_the_block_retracts_nothing() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let fill = Spec::fill(8, wallet(8), None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    // The hot provider's sweep lacks the log and it cannot serve the block's header, so the
    // check falls to the standby, which is on another fork and not final through the block.
    {
        let mut model = rig.model();
        model.hot_omit.insert(8);
        model.hot_hides.insert(n);
        model.standby_fork = Some(Fork {
            from: n,
            finalized: n - 1,
        });
    }
    for _ in 0..12 {
        rig.block(Vec::new()).await;
    }
    assert_eq!(
        rig.retractions(&fill.leg()),
        0,
        "no retraction on an unfinal fork"
    );
    assert!(rig.cursor() < n, "finality waits for a final header");

    rig.model().hot_hides.clear();
    rig.until("the sweep passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(rig.retractions(&fill.leg()), 0);
    assert_eq!(rig.stats().sweep_missing_total, 1, "{:?}", rig.stats());
}

#[tokio::test]
async fn a_failed_coverage_read_at_start_is_tried_again_never_reseeded_at_the_head() {
    let followed = wallet(80);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let seeded = rig.covered_from(ChainFilter::Wallet(followed)).await;
    assert!(seeded.is_some());
    rig.kill().await;
    let mut fills = Vec::new();
    let blocks: Vec<Vec<Spec>> = (0..20)
        .map(|i| {
            let fill = Spec::fill(900 + i, followed, Some(wallet(81)), 7, 2_000_000);
            fills.push(fill.clone());
            vec![fill]
        })
        .collect();
    rig.down(blocks);
    let last = rig.model().head;

    rig.faults().read_coverage = true;
    rig.start().await;
    for _ in 0..5 {
        rig.second().await;
    }
    rig.faults().read_coverage = false;
    rig.until("finality passes the fills", 40, |rig| rig.cursor() >= last)
        .await;
    assert_eq!(
        rig.covered_from(ChainFilter::Wallet(followed)).await,
        seeded
    );
    for fill in &fills {
        assert_eq!(rig.alerts(&fill.leg()), 1, "{fill:?}");
    }
}

#[tokio::test]
async fn a_failed_coverage_delete_is_tried_again() {
    let (kept, dropped) = (wallet(82), wallet(83));
    let mut rig = Rig::new(following(&[kept, dropped])).await;
    rig.start_live().await;
    assert!(
        rig.covered_from(ChainFilter::Wallet(dropped))
            .await
            .is_some()
    );
    rig.faults().delete_coverage = true;
    rig.set_interest(following(&[kept]));
    for _ in 0..3 {
        rig.second().await;
    }
    assert!(
        rig.covered_from(ChainFilter::Wallet(dropped))
            .await
            .is_some()
    );
    rig.faults().delete_coverage = false;
    for _ in 0..10 {
        if rig
            .covered_from(ChainFilter::Wallet(dropped))
            .await
            .is_none()
        {
            break;
        }
        rig.second().await;
    }
    assert_eq!(rig.covered_from(ChainFilter::Wallet(dropped)).await, None);
}

#[tokio::test]
async fn an_idle_start_stores_its_coverage_only_after_its_gap_row() {
    let followed = wallet(84);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_gap = true;
    rig.set_interest(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ));
    for _ in 0..3 {
        rig.second().await;
    }
    assert_eq!(
        rig.covered_from(ChainFilter::Trades).await,
        None,
        "S1 waits for its gap row"
    );
    rig.faults().record_gap = false;
    for _ in 0..10 {
        if rig.covered_from(ChainFilter::Trades).await.is_some() {
            break;
        }
        rig.second().await;
    }
    let covered = rig.covered_from(ChainFilter::Trades).await.unwrap();
    let gaps = rig.gap_reasons().await;
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    let (reason, from, through) = gaps[0];
    assert_eq!(reason, GapReason::IdleStart);
    assert!(from <= through);
    assert_eq!(through + 1, covered.get());
}

#[tokio::test]
async fn a_log_before_its_head_takes_its_own_block_time_across_an_activation() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    // The next block comes five seconds late, and the rules were activated in between: two
    // seconds after the last block would be before the activation, its own time is after it.
    let next = rig.model().head + 1;
    let previous = i64::try_from(Model::time(next - 1)).unwrap();
    rig.model().shift = Some((next, 5));
    rig.book().activated_at = Some(UtcMillis::from_millis((previous + 3) * 1_000));
    let fill = Spec::fill(90, wallet(90), None, 7, 2_000_000);
    let n = rig.block_logs_first(vec![fill.clone()]).await;
    assert_eq!(n, next);
    let own = UtcMillis::from_millis((previous + 7) * 1_000);
    assert_eq!(rig.book().occurred.get(&fill.leg()), Some(&own));
    assert_eq!(rig.alerts(&fill.leg()), 1);
    assert!(rig.book().before_activation.is_empty());
}

#[tokio::test]
async fn a_lifecycle_that_takes_no_resolutions_never_holds_the_chain_back() {
    let mut rig = Rig::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::Resolutions,
            SourcePart::Catalogue,
        ],
        &[],
    ))
    .await;
    // Lifecycle has room for one resolution and reads none while the chain goes on.
    let (sender, mut lifecycle) = broadcast::channel(1);
    rig.resolutions = Some(sender);
    rig.start_live().await;
    let resolved = rig
        .block(vec![
            Spec::resolution(80, 1, &[1, 0]),
            Spec::resolution(81, 2, &[0, 1]),
        ])
        .await;
    let fill = Spec::fill(82, wallet(82), None, 7, 2_000_000);
    rig.block(vec![fill.clone()]).await;
    rig.until("the fill after the resolutions is final", 100, |rig| {
        rig.book().finals.contains(&fill.leg())
    })
    .await;
    // It lagged by the first resolution and still has the second, at its block's own time.
    assert_eq!(
        lifecycle.try_recv().unwrap_err(),
        broadcast::error::TryRecvError::Lagged(1)
    );
    let second = lifecycle.try_recv().unwrap();
    assert_eq!(second.condition_id, ConditionId::from_bytes(word(2)));
    assert_eq!(second.block.number, BlockNumber::new(resolved));
    let own = i64::try_from(Model::time(resolved)).unwrap() * 1_000;
    assert_eq!(second.block.time, UtcMillis::from_millis(own));
}

#[tokio::test]
async fn a_followed_wallets_leg_a_reorg_removed_is_no_stored_fill() {
    let followed = wallet(60);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(60, followed, Some(wallet(61)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    // The block's group closes on the next head.
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await.len(), 1);
    let old = rig.model().hash_of(n);
    rig.model().reorg(n, &[60]);
    rig.removed(n, &old, std::slice::from_ref(&fill)).await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
}

#[tokio::test]
async fn a_fill_the_store_refuses_holds_finality_back_until_it_is_stored() {
    let followed = wallet(62);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_fills = true;
    let fill = Spec::fill(62, followed, Some(wallet(63)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1, "facts still go out");
    for _ in 0..20 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.cursor() < n, "finality waits below the fill");
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    assert!(rig.stats().store_errors > 0);
    rig.faults().record_fills = false;
    rig.until("finality passes the fill once it is stored", 30, |rig| {
        rig.cursor() >= n
    })
    .await;
    let stored = rig.stored_fills(followed).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].block.get(), n);
}

#[tokio::test]
async fn a_live_wallet_log_below_the_cursor_reaches_the_ledger_as_late() {
    let followed = wallet(64);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    let fill = Spec::fill(64, followed, Some(wallet(65)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.until("finality passes the fill", 30, |rig| rig.cursor() >= n)
        .await;
    // The provider sends the log again, live, after finality has pruned its key.
    let note = {
        let model = rig.model();
        let hash = model.hash_of(n);
        model.log_json(n, 0, &fill, false, &hash)
    };
    let sent = rig
        .hot
        .notify(|params| is_logs(params) && matches(&params[1], &fill), note);
    assert_eq!(sent, 1);
    eventually("the ledger hears of the late log", || {
        !rig.book().late_arrivals.is_empty()
    })
    .await;
    assert_eq!(rig.book().late_arrivals, vec![(n, 0)]);
    assert_eq!(rig.alerts(&fill.leg()), 1, "a late log is no new fact");
}

/// Calls on `fake` that subscribed to logs.
fn log_subscribes(fake: &FakeRpc) -> usize {
    fake.calls()
        .iter()
        .filter(|call| call.method == "eth_subscribe" && is_logs(&call.params))
        .count()
}

#[tokio::test]
async fn a_subscription_two_sweeps_in_a_row_find_logs_missing_from_is_resubscribed() {
    let followed = wallet(66);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let before = log_subscribes(&rig.hot);
    // The subscription stays open, but its provider sends none of its logs.
    let mut fills = Vec::new();
    for tx in 660..720 {
        let fill = Spec::fill(tx, followed, Some(wallet(67)), 7, 1_000_000);
        fills.push(fill.clone());
        rig.block_with(vec![fill], false).await;
        if rig.stats().unseen_resubscribes > 0 {
            break;
        }
    }
    let stats = rig.stats();
    assert_eq!(stats.unseen_resubscribes, 1, "{stats:?}");
    assert!(stats.sweep_found_unseen_total >= 2, "{stats:?}");
    eventually("the wallet's logs are subscribed again", || {
        log_subscribes(&rig.hot) > before
    })
    .await;
    rig.until("finality passes the fills", 30, |rig| {
        fills
            .iter()
            .all(|fill| rig.book().finals.contains(&fill.leg()))
    })
    .await;
    for fill in &fills {
        assert_eq!(rig.alerts(&fill.leg()), 1, "{fill:?}");
    }
}

#[tokio::test]
async fn a_refused_subscription_is_asked_again() {
    let followed = wallet(68);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.model().refuse_logs = true;
    rig.start().await;
    for _ in 0..3 {
        rig.block(Vec::new()).await;
    }
    assert!(!rig.subscribed_logs());
    let refused = log_subscribes(&rig.hot);
    assert!(refused > 0);
    rig.model().refuse_logs = false;
    rig.until(
        "the refused subscription is asked again",
        30,
        Rig::subscribed_logs,
    )
    .await;
    assert!(rig.stats().refused_resubscribes >= 1, "{:?}", rig.stats());
    assert!(log_subscribes(&rig.hot) > refused);
}

#[tokio::test]
async fn finality_far_behind_sweeps_on_the_standby_first() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;
    let cursor = rig.cursor();
    rig.down(vec![Vec::new(); 450]);
    let (hot_before, standby_before) = (rig.hot.calls().len(), rig.standby.calls().len());
    rig.start().await;
    rig.until("finality moves", 30, |rig| rig.cursor() > cursor)
        .await;
    let from = quantity(cursor + 1);
    let swept_from = |calls: &[RpcCall]| {
        calls
            .iter()
            .any(|call| call.method == "eth_getLogs" && call.params[0]["fromBlock"] == from)
    };
    assert!(swept_from(&rig.standby.calls()[standby_before..]));
    assert!(!swept_from(&rig.hot.calls()[hot_before..]));
}

/// How many calls on `fake` from the `from`th on asked `eth_getLogs` of `wallet` for a range
/// starting after block `after`.
pub(crate) fn ranges_of(fake: &FakeRpc, from: usize, wallet: Wallet, after: u64) -> usize {
    let word = hex(&padded(wallet));
    fake.calls()
        .get(from..)
        .unwrap_or_default()
        .iter()
        .filter(|call| {
            let filter = &call.params[0];
            call.method == "eth_getLogs"
                && filter.get("blockHash").is_none()
                && number(&filter["fromBlock"]) > after
                && filter["topics"].as_array().is_some_and(|topics| {
                    topics.iter().any(|topic| {
                        topic
                            .as_array()
                            .is_some_and(|words| words.iter().any(|w| *w == word))
                    })
                })
        })
        .count()
}

/// Whether a call on `fake` from the `from`th on asked for block `n`'s header by number.
pub(crate) fn asked_header(fake: &FakeRpc, from: usize, n: u64) -> bool {
    fake.calls()
        .get(from..)
        .unwrap_or_default()
        .iter()
        .any(|call| call.method == "eth_getBlockByNumber" && call.params[0] == quantity(n).as_str())
}

/// Whether a call on `fake` from the `from`th on asked `eth_getLogs` for a range holding `n`.
fn asked_range_with(fake: &FakeRpc, from: usize, n: u64) -> bool {
    sweeps_with(fake, from, n) > 0
}

/// The sweeps of `fake` from its `from`th call on whose ranges held `n`: their
/// `eth_getBlockByNumber("finalized")` calls each followed by a range request holding `n`.
fn sweeps_with(fake: &FakeRpc, from: usize, n: u64) -> usize {
    let calls = fake.calls();
    let mut sweeps = 0;
    let mut counted = true;
    for call in calls.get(from..).unwrap_or_default() {
        let filter = &call.params[0];
        if call.method == "eth_getBlockByNumber" && call.params[0] == "finalized" {
            counted = false;
        } else if !counted
            && call.method == "eth_getLogs"
            && filter.get("blockHash").is_none()
            && number(&filter["fromBlock"]) <= n
            && n <= number(&filter["toBlock"])
        {
            sweeps += 1;
            counted = true;
        }
    }
    sweeps
}

/// Calls on `fake` that asked `eth_getBlockByNumber` for `tag`.
fn block_calls(fake: &FakeRpc, tag: &str) -> usize {
    fake.calls()
        .iter()
        .filter(|call| call.method == "eth_getBlockByNumber" && call.params[0] == tag)
        .count()
}

/// Calls on `fake` from the `from`th on that asked `eth_getLogs` for a range.
fn range_calls(fake: &FakeRpc, from: usize) -> usize {
    fake.calls()
        .get(from..)
        .unwrap_or_default()
        .iter()
        .filter(|call| call.method == "eth_getLogs" && call.params[0].get("blockHash").is_none())
        .count()
}

#[tokio::test]
async fn a_reorg_while_a_sweep_is_out_on_a_stale_provider_ends_with_the_leg_at_its_new_hash() {
    let followed = wallet(69);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(69, followed, Some(wallet(70)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);

    // The next sweep asks the hot provider and gets no answer.
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    rig.model().hot_hangs_ranges = true;
    for _ in 0..30 {
        if range_calls(&rig.hot, hot_from) > 0 {
            break;
        }
        rig.tick().await;
    }
    assert!(range_calls(&rig.hot, hot_from) > 0, "a sweep is out");
    // Meanwhile a reorg moves the fill to another hash of the same block, and the hot provider
    // says so; the standby still serves the old fork.
    stale_reorg(&mut rig, &fill, n, true).await;
    // The hot request times out, and the sweep gets the old fork from the standby.
    for _ in 0..120 {
        if range_calls(&rig.standby, standby_from) > 0 {
            break;
        }
        rig.tick().await;
    }
    assert!(
        range_calls(&rig.standby, standby_from) > 0,
        "the standby answered"
    );
    {
        let mut model = rig.model();
        model.hot_hangs_ranges = false;
        model.standby_catches_up();
    }
    let new = rig.model().hash_of(n);
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(
        rig.alerts(&fill.leg()),
        2,
        "reinstated once, at its new hash"
    );
    let stored = rig.stored_fills(followed).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(format!("{}", stored[0].block_hash), new, "{stored:?}");
}

/// Stops the hot provider answering range requests, waits until one is out, then reorgs block
/// `n` behind a stale standby (see [`stale_reorg`]). Returns the old hash and the call counts of
/// both fakes before the hot provider stopped answering.
async fn reorg_behind_a_stale_standby(
    rig: &mut Rig,
    fill: &Spec,
    n: u64,
    moves: bool,
) -> (String, usize, usize) {
    let old = rig.model().hash_of(n);
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    rig.model().hot_hangs_ranges = true;
    for _ in 0..30 {
        if range_calls(&rig.hot, hot_from) > 0 {
            break;
        }
        rig.tick().await;
    }
    assert!(
        range_calls(&rig.hot, hot_from) > 0,
        "a range request is out"
    );
    stale_reorg(rig, fill, n, moves).await;
    (old, hot_from, standby_from)
}

/// A reorg at `n` that `moves` the followed wallet's alerted fill to a new hash of the block or
/// drops it, announced by a removal, while the standby keeps serving the old fork.
async fn stale_reorg(rig: &mut Rig, fill: &Spec, n: u64, moves: bool) {
    let old = rig.model().hash_of(n);
    {
        let mut model = rig.model();
        model.stale_standby_from(n);
        let dropped = if moves { Vec::new() } else { vec![fill.tx] };
        model.reorg(n, &dropped);
    }
    let removal = rig.model().log_json(n, 0, fill, true, &old);
    let read = rig.stats().logs_read;
    // The fills subscription may move to the standby while the hot provider hangs, and a socket
    // that hears no head closes now and then.
    rig.notify_until(
        "the removal is read",
        |params| is_logs(params) && matches(&params[1], fill),
        &removal,
        |stats| stats.logs_read > read,
    )
    .await;
    eventually("the removal retracts the leg", || {
        rig.retractions(&fill.leg()) == 1
    })
    .await;
}

#[tokio::test]
async fn a_backfill_from_a_lagging_provider_never_brings_back_a_removed_fill() {
    let followed = wallet(71);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(71, followed, Some(wallet(72)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    let (_, _, standby_from) = reorg_behind_a_stale_standby(&mut rig, &fill, n, false).await;
    // No block is mined, so no sweep reaches block n: only backfills ask the standby for it.
    for _ in 0..150 {
        rig.tick().await;
    }
    assert!(
        range_calls(&rig.standby, standby_from) > 0,
        "the standby answered"
    );
    assert_eq!(rig.alerts(&fill.leg()), 1, "the removed fill is not back");
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    {
        let mut model = rig.model();
        model.hot_hangs_ranges = false;
        model.standby_catches_up();
    }
    // The ranges the hot provider left unanswered time out on the clock: blocks settle only once
    // no job waits on one.
    for _ in 0..60 {
        if rig.stats().jobs == 0 {
            break;
        }
        rig.tick().await;
    }
    assert_eq!(rig.stats().jobs, 0, "the unanswered ranges timed out");
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    assert_eq!(rig.retractions(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
}

#[tokio::test]
async fn a_sweep_takes_nothing_of_a_block_removed_while_it_was_out_and_reinstates_once() {
    let followed = wallet(73);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(73, followed, Some(wallet(74)), 7, 2_000_000);
    // A second fill in the block never comes live: only sweeps can find it.
    let missed = Spec::fill(75, followed, Some(wallet(76)), 7, 1_000_000);
    let n = rig
        .block_with(vec![fill.clone(), missed.clone()], false)
        .await;
    let old = rig.model().hash_of(n);
    let note = rig.model().log_json(n, 0, &fill, false, &old);
    let sent = rig
        .hot
        .notify(|params| is_logs(params) && matches(&params[1], &fill), note);
    assert_eq!(sent, 1);
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    // The hot provider stops answering ranges, and blocks pass until a sweep asks it for one
    // that holds block n.
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    rig.model().hot_hangs_ranges = true;
    for _ in 0..60 {
        if asked_range_with(&rig.hot, hot_from, n) {
            break;
        }
        if rig.model().head < n + 8 {
            rig.block_quietly().await;
        } else {
            rig.tick().await;
        }
    }
    assert!(
        asked_range_with(&rig.hot, hot_from, n),
        "a sweep of block n is out"
    );
    let traced = rig.book().ledger_trace.len();
    // While it is out, a reorg moves the fill to a new hash and the removal arrives; the sweep
    // then gets the old fork from the standby, and the hot provider stays silent.
    stale_reorg(&mut rig, &fill, n, true).await;
    for _ in 0..120 {
        if asked_range_with(&rig.standby, standby_from, n) {
            break;
        }
        rig.tick().await;
    }
    assert!(
        asked_range_with(&rig.standby, standby_from, n),
        "the standby answered"
    );
    // A later sweep, out after the removal, gets the old fork from the standby too; a third one
    // starts only once the second has ended.
    for _ in 0..240 {
        if sweeps_with(&rig.standby, standby_from, n) >= 3 {
            break;
        }
        rig.tick().await;
    }
    assert!(
        sweeps_with(&rig.standby, standby_from, n) >= 3,
        "stale sweeps ended"
    );
    assert_eq!(rig.alerts(&fill.leg()), 1, "nothing at the removed hash");
    assert_eq!(rig.alerts(&missed.leg()), 0, "nothing at the removed hash");
    assert!(
        rig.book().ledger_trace[traced..]
            .iter()
            .all(|key| key.block_hash.to_string() != old),
        "the ledger took nothing at the removed hash"
    );
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    assert_eq!(
        rig.stats().sweep_found_unseen_total,
        0,
        "a log at the removed hash is not one live missed"
    );
    assert!(rig.cursor() < n, "finality stays below the block");

    {
        let mut model = rig.model();
        model.hot_hangs_ranges = false;
        model.standby_catches_up();
    }
    // Requests the hot provider left unanswered time out.
    for _ in 0..30 {
        rig.tick().await;
    }
    let new = rig.model().hash_of(n);
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(
        rig.alerts(&fill.leg()),
        2,
        "reinstated once, at its new hash"
    );
    assert_eq!(rig.alerts(&missed.leg()), 1, "found once, at its new hash");
    let stored = rig.stored_fills(followed).await;
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|fill| fill.block_hash.to_string() == new));
    let at_new = rig
        .book()
        .ledger_trace
        .iter()
        .filter(|key| key.block_hash.to_string() == new)
        .count();
    assert_eq!(at_new, 2, "the ledger took each fill once, at its new hash");
}

/// Mines a block with `spec` and sends its log, then its head, waiting for nothing but ticks:
/// the log's block header is not known when the log arrives.
async fn fill_before_its_head(rig: &mut Rig, spec: &Spec) -> u64 {
    let (n, head, note) = {
        let mut model = rig.model();
        let n = model.mine(vec![spec.clone()]);
        let hash = model.hash_of(n);
        (
            n,
            model.block_json(n),
            model.log_json(n, 0, spec, false, &hash),
        )
    };
    let sent = rig
        .hot
        .notify(|params| is_logs(params) && matches(&params[1], spec), note);
    assert_eq!(sent, 1);
    rig.tick().await;
    let what = format!("fill {} alerts", spec.tx);
    eventually(&what, || rig.alerts(&spec.leg()) == 1).await;
    assert!(rig.hot.notify(is_heads, head) > 0);
    rig.tick().await;
    n
}

#[tokio::test]
async fn a_rate_limited_header_read_never_holds_the_chain_task_back() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.model().hot_limits_headers = true;
    let first = Spec::fill(95, wallet(95), None, 7, 2_000_000);
    fill_before_its_head(&mut rig, &first).await;
    // The hot provider now holds its calls for two minutes: the task goes on ticking and the
    // standby serves the next header.
    let second = Spec::fill(96, wallet(96), None, 7, 2_000_000);
    let n = fill_before_its_head(&mut rig, &second).await;
    let own = UtcMillis::from_millis(i64::try_from(Model::time(n)).unwrap() * 1_000);
    assert_eq!(rig.book().occurred.get(&second.leg()), Some(&own));
    for _ in 0..5 {
        rig.tick().await;
    }
}

#[tokio::test]
async fn a_held_preferred_provider_delays_a_leg_but_never_the_chain_task() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    // The hot provider serves the first header, so header reads go to it first.
    let first = Spec::fill(93, wallet(93), None, 7, 2_000_000);
    fill_before_its_head(&mut rig, &first).await;
    // It answers the next one with 429 and Retry-After 120, and holds its later calls back; the
    // standby cannot serve that header, so the next read waits on the held provider.
    {
        let mut model = rig.model();
        model.hot_limits_headers = true;
        model.standby_hides_headers = true;
    }
    let second = Spec::fill(94, wallet(94), None, 7, 2_000_000);
    let (n, note) = {
        let mut model = rig.model();
        let n = model.mine(vec![second.clone()]);
        let hash = model.hash_of(n);
        (n, model.log_json(n, 0, &second, false, &hash))
    };
    let calls = rig.hot.calls().len();
    let sent = rig.hot.notify(
        |params| is_logs(params) && matches(&params[1], &second),
        note,
    );
    assert_eq!(sent, 1);
    let limited = |rig: &Rig| {
        rig.hot.calls()[calls..]
            .iter()
            .any(|call| call.method == "eth_getBlockByHash")
    };
    for _ in 0..10 {
        if limited(&rig) {
            break;
        }
        rig.tick().await;
    }
    assert!(limited(&rig), "the hot provider was asked for the header");
    rig.model().hot_limits_headers = false;
    // Every tick completes through the two-minute hold, while the leg waits for its header.
    for _ in 0..110 {
        rig.tick().await;
    }
    assert_eq!(rig.alerts(&second.leg()), 0, "the leg waits for its header");
    for _ in 0..30 {
        if rig.alerts(&second.leg()) == 1 {
            break;
        }
        rig.tick().await;
    }
    assert_eq!(
        rig.alerts(&second.leg()),
        1,
        "the leg alerts after the hold"
    );
    let own = UtcMillis::from_millis(i64::try_from(Model::time(n)).unwrap() * 1_000);
    assert_eq!(rig.book().occurred.get(&second.leg()), Some(&own));
}

#[tokio::test]
async fn a_leg_takes_its_own_forks_block_time_across_an_activation() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    // Block n is read at its head; a reorg replaces it with a block holding the fill that came
    // five seconds later. The rules were activated in between.
    let n = rig.block(Vec::new()).await;
    let first = i64::try_from(Model::time(n)).unwrap();
    rig.book().activated_at = Some(UtcMillis::from_millis((first + 3) * 1_000));
    let fill = Spec::fill(97, wallet(97), None, 7, 2_000_000);
    let hash = {
        let mut model = rig.model();
        model.reorg(n, &[]);
        let salt = model.salt;
        model.late_forks.insert(salt, 5);
        model.blocks.get_mut(&n).unwrap().logs.push(fill.clone());
        model.hash_of(n)
    };
    let note = rig.model().log_json(n, 0, &fill, false, &hash);
    let sent = rig
        .hot
        .notify(|params| is_logs(params) && matches(&params[1], &fill), note);
    assert_eq!(sent, 1);
    rig.sent += 1;
    rig.second().await;
    assert_eq!(
        rig.book().before_activation,
        BTreeSet::new(),
        "after the activation on its own fork"
    );
    assert_eq!(rig.alerts(&fill.leg()), 1);
    let own = UtcMillis::from_millis((first + 5) * 1_000);
    assert_eq!(rig.book().occurred.get(&fill.leg()), Some(&own));
}

#[tokio::test]
async fn a_failed_read_of_recorded_revisions_holds_the_facts_and_never_ends_the_task() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.faults().lookup = true;
    let fill = Spec::fill(98, wallet(98), None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
        rig.tick().await;
    }
    assert_eq!(rig.alerts(&fill.leg()), 0, "the fact waits");
    assert!(rig.stats().store_errors > 0);
    assert!(rig.cursor() < n, "finality stays below the waiting leg");
    rig.faults().lookup = false;
    rig.until("finality passes the leg", 20, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    assert!(rig.book().finals.contains(&fill.leg()));
}

/// U31k: S1 runs for one rule and a followed wallet for another. The wallet's maker leg, released
/// live while it was followed, waits on a failed read of recorded revisions; meanwhile the wallet
/// is unfollowed while S1 runs on. The leg still goes: a rule without a wallet selector may match
/// it, and no filter would bring it again.
#[tokio::test]
async fn a_released_maker_leg_goes_out_after_its_wallet_is_unfollowed_while_it_waited() {
    let followed = wallet(97);
    let mut rig = Rig::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.faults().lookup = true;
    let fill = Spec::fill(97, followed, Some(wallet(96)), 7, 2_000_000);
    rig.block(vec![fill.clone()]).await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
        rig.tick().await;
    }
    assert_eq!(rig.alerts(&fill.leg()), 0, "precondition: the leg waits");
    assert!(
        rig.stats().store_errors > 0,
        "precondition: the read failed"
    );
    assert!(
        rig.stats().unsent_facts > 0,
        "precondition: the leg waits; {:?}",
        rig.stats()
    );
    rig.set_interest(trades());
    for _ in 0..3 {
        rig.block(Vec::new()).await;
    }
    assert!(
        [&rig.hot, &rig.standby].iter().all(|fake| !fake
            .subscriptions()
            .iter()
            .any(|params| is_logs(params) && !is_trades(params))),
        "precondition: the wallet is followed no more, S1 runs on"
    );
    assert!(
        [&rig.hot, &rig.standby]
            .iter()
            .any(|fake| fake.subscriptions().iter().any(is_trades)),
        "precondition: S1 runs on"
    );
    rig.faults().lookup = false;
    rig.until("the leg goes out", 20, |rig| rig.alerts(&fill.leg()) > 0)
        .await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
}

/// U31k: as above, but the leg is the followed wallet's taker leg, held past the hour S1's cap
/// allows. Received under the wallet's coverage, it was never S1's alone: the unfollow does not
/// make it S1's to cap after the fact.
#[tokio::test]
async fn a_released_taker_leg_of_a_wallet_unfollowed_while_it_waited_past_the_hour_goes_out() {
    let (rig, fill, n) = taker_leg_held_past_the_hour(true).await;
    assert_eq!(
        rig.alerts(&fill.leg()),
        1,
        "the followed wallet's taker leg at {n} was capped once unfollowed"
    );
}

/// U31k: as above, but no wallet was followed: S1 alone brought the taker leg, so it obeys S1's
/// hour, and lies in a cap gap.
#[tokio::test]
async fn a_released_s1_taker_leg_held_past_the_hour_is_capped() {
    let (rig, fill, n) = taker_leg_held_past_the_hour(false).await;
    assert_eq!(
        rig.alerts(&fill.leg()),
        0,
        "S1 at {n} went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "S1 at {n} lies in no cap gap; gaps {gaps:?}"
    );
}

/// S1 runs, and the taker's wallet is followed too when `followed`. The taker leg, released live,
/// waits on failed reads of recorded revisions while the wallet is unfollowed and the chain goes
/// on past the hour, the standby down and the hot socket's heads lagging within the pending cap
/// of the leg, so its batch is not dropped; then the reads succeed, and finality passes the leg.
/// Returns the rig, the fill and its block.
async fn taker_leg_held_past_the_hour(followed: bool) -> (Rig, Spec, u64) {
    let taker = wallet(95);
    let wallets: &[Wallet] = if followed { &[taker] } else { &[] };
    let mut rig = Rig::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        wallets,
    ))
    .await;
    rig.start_live().await;
    rig.faults().lookup = true;
    let fill = Spec::fill(95, taker, None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
        rig.tick().await;
    }
    assert_eq!(rig.alerts(&fill.leg()), 0, "precondition: the leg waits");
    assert!(
        rig.stats().store_errors > 0,
        "precondition: the read failed"
    );
    rig.set_interest(trades());
    rig.model().down = Down::Standby;
    let mut shown = rig.model().head;
    for block in 1..=(1_800 + DEPTH + 2) {
        if block % 6 == 0 {
            shown += 1;
            rig.block_showing(shown).await;
        } else {
            rig.block_without_head(Vec::new()).await;
        }
    }
    assert!(
        rig.health()
            .head
            .is_some_and(|head| head.number.get() < n + 400),
        "precondition: the socket's head stayed within the pending cap of the leg"
    );
    assert_eq!(
        rig.stats().unsent_facts,
        1,
        "precondition: the leg still waits"
    );
    assert!(
        [&rig.hot, &rig.standby].iter().all(|fake| !fake
            .subscriptions()
            .iter()
            .any(|params| is_logs(params) && !is_trades(params))),
        "precondition: no wallet is followed"
    );
    rig.faults().lookup = false;
    rig.until_quiet("finality passes the leg", 600, |rig| rig.cursor() >= n)
        .await;
    (rig, fill, n)
}

/// U31i: as `a_released_taker_leg_of_a_wallet_unfollowed_while_it_waited_past_the_hour_goes_out`,
/// but the sockets' head goes on more than 400 blocks past the leg, so the pending cap drops its
/// batch, and the sweeps hand the leg on again late through S1 alone. It was covered by the wallet
/// when it was released: S1's hour does not cap it after the fact.
#[tokio::test]
async fn a_wallet_covered_taker_leg_the_pending_cap_dropped_goes_out_after_an_unfollow() {
    let (rig, fill, n) = taker_leg_the_pending_cap_dropped(true).await;
    assert_eq!(
        rig.alerts(&fill.leg()),
        1,
        "the followed wallet's taker leg at {n} was capped once the pending cap dropped it"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        !gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "the leg at {n} lies in a cap gap; gaps {gaps:?}"
    );
}

/// U31i: as above, but no wallet was followed: S1 alone brought the taker leg, so it obeys S1's
/// hour once the pending cap dropped it, and lies in a cap gap.
#[tokio::test]
async fn an_s1_taker_leg_the_pending_cap_dropped_is_capped_past_the_hour() {
    let (rig, fill, n) = taker_leg_the_pending_cap_dropped(false).await;
    assert_eq!(
        rig.alerts(&fill.leg()),
        0,
        "S1 at {n} went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "S1 at {n} lies in no cap gap; gaps {gaps:?}"
    );
}

/// S1 runs, and the taker's wallet is followed too when `followed`. The taker leg, released live,
/// waits on failed reads of recorded revisions while the wallet is unfollowed and the sockets'
/// heads go on past the hour, so the pending cap drops its batch; then the reads succeed, and
/// finality passes the leg. Returns the rig, the fill and its block.
async fn taker_leg_the_pending_cap_dropped(followed: bool) -> (Rig, Spec, u64) {
    let taker = wallet(94);
    let wallets: &[Wallet] = if followed { &[taker] } else { &[] };
    let mut rig = Rig::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        wallets,
    ))
    .await;
    rig.start_live().await;
    rig.faults().lookup = true;
    let fill = Spec::fill(94, taker, None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
        rig.tick().await;
    }
    assert_eq!(rig.alerts(&fill.leg()), 0, "precondition: the leg waits");
    assert!(
        rig.stats().store_errors > 0,
        "precondition: the read failed"
    );
    rig.set_interest(trades());
    for _ in 0..(1_800 + DEPTH + 2) {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.stats().head.is_some_and(|head| head.get() > n + 400),
        "precondition: the sockets' head went more than 400 blocks past the leg"
    );
    assert!(
        [&rig.hot, &rig.standby].iter().all(|fake| !fake
            .subscriptions()
            .iter()
            .any(|params| is_logs(params) && !is_trades(params))),
        "precondition: no wallet is followed"
    );
    assert_eq!(
        rig.alerts(&fill.leg()),
        0,
        "precondition: the leg still waits"
    );
    rig.faults().lookup = false;
    rig.until("finality passes the leg", 600, |rig| rig.cursor() >= n)
        .await;
    (rig, fill, n)
}

/// U31i: a followed wallet's taker legs, one a block, wait on failed reads of recorded revisions
/// while S1 runs and the sockets' heads go on, so the pending cap drops a batch each block: what
/// it keeps so that S1's cap spares them stays one record for the wallet, however long finality
/// stalls. Once the reads succeed every leg goes out once.
#[tokio::test]
async fn wallet_covered_legs_the_pending_cap_dropped_keep_memory_bounded() {
    let taker = wallet(96);
    let mut rig = Rig::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        &[taker],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    let mut legs = Vec::new();
    for block in 0..700_u64 {
        let fill = Spec::fill(96_000 + block, taker, None, 7, 2_000_000);
        legs.push(fill.leg());
        rig.block(vec![fill]).await;
        let stats = rig.stats();
        assert!(stats.covered_dropped <= 1, "at {block}: {stats:?}");
    }
    assert_eq!(
        rig.stats().covered_dropped,
        1,
        "precondition: the pending cap dropped the wallet's legs"
    );
    rig.faults().lookup = false;
    rig.until("finality catches up", 400, |rig| {
        rig.stats().finality == pipeline_state::HEALTHY
    })
    .await;
    let unalerted: Vec<_> = legs.iter().filter(|key| rig.alerts(key) != 1).collect();
    assert!(
        unalerted.is_empty(),
        "{} legs not alerted once: {unalerted:?}",
        unalerted.len()
    );
}

/// U31i: as `a_wallet_covered_taker_leg_the_pending_cap_dropped_goes_out_after_an_unfollow`, with
/// an S1 taker leg no wallet covers in the same block, and every sweep failing until both are
/// over an hour old: the first sweep that succeeds caps S1 past their block, yet the unfollowed
/// wallet's leg is still fetched and goes out once, while the S1 leg stays capped.
#[tokio::test]
async fn a_wallet_covered_and_an_s1_taker_leg_in_one_block_part_at_s1_s_cap() {
    let (taker, other) = (wallet(97), wallet(98));
    let mut rig = Rig::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        &[taker],
    ))
    .await;
    rig.start_live().await;
    rig.faults().lookup = true;
    let covered = Spec::fill(97, taker, None, 7, 2_000_000);
    let s1 = Spec::fill(98, other, None, 7, 1_000_000);
    let n = rig.block(vec![covered.clone(), s1.clone()]).await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
        rig.tick().await;
    }
    assert_eq!(rig.alerts(&covered.leg()), 0, "precondition: the leg waits");
    assert_eq!(rig.alerts(&s1.leg()), 0, "precondition: the leg waits");
    rig.model().fail_sweeps = true;
    rig.set_interest(trades());
    for _ in 0..(1_800 + DEPTH + 2) {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.stats().head.is_some_and(|head| head.get() > n + 1_800),
        "precondition: the sockets' head went over an hour past the legs"
    );
    assert!(rig.cursor() < n, "precondition: no sweep passed the legs");
    assert!(
        [&rig.hot, &rig.standby].iter().all(|fake| !fake
            .subscriptions()
            .iter()
            .any(|params| is_logs(params) && !is_trades(params))),
        "precondition: no wallet is followed"
    );
    rig.model().fail_sweeps = false;
    rig.faults().lookup = false;
    rig.until("finality passes the legs", 600, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.alerts(&covered.leg()),
        1,
        "the unfollowed wallet's taker leg at {n}"
    );
    assert_eq!(
        rig.alerts(&s1.leg()),
        0,
        "S1 at {n} went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "S1 at {n} lies in no cap gap; gaps {gaps:?}"
    );
}

/// U31i: the mixed block of `a_wallet_covered_and_an_s1_taker_leg_in_one_block_part_at_s1_s_cap`,
/// but the wallet is followed again, while the sweeps still fail, long after its leg: its new
/// coverage starts far above the leg, yet the leg is still fetched and goes out once, while the
/// S1 leg stays capped.
#[tokio::test]
async fn a_wallet_covered_leg_the_pending_cap_dropped_goes_out_after_the_wallet_is_followed_again()
{
    let (taker, other) = (wallet(99), wallet(100));
    let following_taker = || {
        interest(
            &[
                SourcePart::TakerTrades,
                SourcePart::WalletActivity,
                SourcePart::Catalogue,
            ],
            &[taker],
        )
    };
    let mut rig = Rig::new(following_taker()).await;
    rig.start_live().await;
    rig.faults().lookup = true;
    let covered = Spec::fill(99, taker, None, 7, 2_000_000);
    let s1 = Spec::fill(100, other, None, 7, 1_000_000);
    let n = rig.block(vec![covered.clone(), s1.clone()]).await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
        rig.tick().await;
    }
    rig.model().fail_sweeps = true;
    rig.set_interest(trades());
    while rig.model().head < n + 2_000 {
        rig.block(Vec::new()).await;
    }
    rig.set_interest(following_taker());
    rig.until("the wallet is followed again", 60, |rig| {
        [&rig.hot, &rig.standby].iter().any(|fake| {
            fake.subscriptions()
                .iter()
                .filter(|params| is_logs(params) && !is_trades(params))
                .count()
                >= 3
        })
    })
    .await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.cursor() < n, "precondition: no sweep passed the legs");
    assert_eq!(rig.alerts(&covered.leg()), 0, "precondition: the leg waits");
    rig.model().fail_sweeps = false;
    rig.faults().lookup = false;
    rig.until("finality passes the legs", 600, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.alerts(&covered.leg()),
        1,
        "the wallet's taker leg at {n}, covered when it was released"
    );
    assert_eq!(
        rig.alerts(&s1.leg()),
        0,
        "S1 at {n} went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "S1 at {n} lies in no cap gap; gaps {gaps:?}"
    );
}

/// U31i: one wallet's taker legs released while it is followed, then unfollowed, then followed
/// again, then unfollowed for good, with every read of recorded revisions and every sweep failing
/// until all are over an hour old: the legs its filter covered go out once, the one only S1
/// covered stays capped, and what is kept for them is one record for each time the wallet was
/// followed.
#[tokio::test]
async fn only_the_legs_a_wallet_s_filter_covered_escape_s1_s_cap_across_follows() {
    let taker = wallet(101);
    let following_taker = || {
        interest(
            &[
                SourcePart::TakerTrades,
                SourcePart::WalletActivity,
                SourcePart::Catalogue,
            ],
            &[taker],
        )
    };
    let wallet_live = |rig: &Rig| {
        [&rig.hot, &rig.standby].iter().any(|fake| {
            fake.subscriptions()
                .iter()
                .filter(|params| is_logs(params) && !is_trades(params))
                .count()
                >= 3
        })
    };
    let mut rig = Rig::new(following_taker()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    rig.model().fail_sweeps = true;
    let first = Spec::fill(101_001, taker, None, 7, 1_000_000);
    let a = rig.block(vec![first.clone()]).await;
    rig.set_interest(trades());
    rig.until("the wallet is unfollowed", 20, |rig| !wallet_live(rig))
        .await;
    let only_s1 = Spec::fill(101_002, taker, None, 7, 2_000_000);
    let b = rig.block(vec![only_s1.clone()]).await;
    rig.set_interest(following_taker());
    rig.until("the wallet is followed again", 60, wallet_live)
        .await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
    }
    let again = Spec::fill(101_003, taker, None, 7, 3_000_000);
    let c = rig.block(vec![again.clone()]).await;
    for _ in 0..DEPTH + 4 {
        rig.block(Vec::new()).await;
    }
    rig.set_interest(trades());
    rig.until("the wallet is unfollowed", 20, |rig| !wallet_live(rig))
        .await;
    while rig.model().head < c + 1_800 + DEPTH + 10 {
        rig.block(Vec::new()).await;
        let stats = rig.stats();
        assert!(stats.covered_dropped <= 2, "{stats:?}");
    }
    assert!(a < b && b < c, "precondition: {a} {b} {c}");
    assert!(rig.cursor() < a, "precondition: no sweep passed the legs");
    assert_eq!(
        rig.stats().covered_dropped,
        2,
        "precondition: the pending cap dropped the legs of both follows"
    );
    rig.model().fail_sweeps = false;
    rig.faults().lookup = false;
    rig.until("finality passes the legs", 600, |rig| rig.cursor() >= c)
        .await;
    assert_eq!(rig.alerts(&first.leg()), 1, "the followed leg at {a}");
    assert_eq!(rig.alerts(&again.leg()), 1, "the followed leg at {c}");
    assert_eq!(
        rig.alerts(&only_s1.leg()),
        0,
        "the leg at {b}, while only S1 covered the wallet, went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&b)
        }),
        "S1 at {b} lies in no cap gap; gaps {gaps:?}"
    );
}

/// U31i: as `only_the_legs_a_wallet_s_filter_covered_escape_s1_s_cap_across_follows`, with
/// `finalized` standing still across both follows, so each starts covering the wallet from the
/// same block: the two follows are still told apart, and the leg only S1 covered between them
/// stays capped.
#[tokio::test]
async fn follows_from_one_block_still_leave_the_leg_between_them_to_s1_s_cap() {
    let taker = wallet(102);
    let following_taker = || {
        interest(
            &[
                SourcePart::TakerTrades,
                SourcePart::WalletActivity,
                SourcePart::Catalogue,
            ],
            &[taker],
        )
    };
    let wallet_live = |rig: &Rig| {
        [&rig.hot, &rig.standby].iter().any(|fake| {
            fake.subscriptions()
                .iter()
                .filter(|params| is_logs(params) && !is_trades(params))
                .count()
                >= 3
        })
    };
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.until_quiet("finality reaches finalized", 60, |rig| {
        rig.cursor() == rig.model().finalized()
    })
    .await;
    let finalized = rig.model().finalized();
    rig.faults().lookup = true;
    rig.model().fail_sweeps = true;
    // Each block mined from here keeps `finalized` where it is.
    let hold = |rig: &Rig| rig.model().finalized_lag += 1;
    rig.set_interest(following_taker());
    for _ in 0..60 {
        if wallet_live(&rig) {
            break;
        }
        hold(&rig);
        rig.block(Vec::new()).await;
    }
    assert!(wallet_live(&rig), "precondition: the wallet is followed");
    for _ in 0..DEPTH + 4 {
        hold(&rig);
        rig.block(Vec::new()).await;
    }
    let first = Spec::fill(102_001, taker, None, 7, 1_000_000);
    hold(&rig);
    let a = rig.block(vec![first.clone()]).await;
    rig.set_interest(trades());
    for _ in 0..20 {
        if !wallet_live(&rig) {
            break;
        }
        hold(&rig);
        rig.block(Vec::new()).await;
    }
    assert!(!wallet_live(&rig), "precondition: the wallet is unfollowed");
    let only_s1 = Spec::fill(102_002, taker, None, 7, 2_000_000);
    hold(&rig);
    let b = rig.block(vec![only_s1.clone()]).await;
    rig.set_interest(following_taker());
    for _ in 0..60 {
        if wallet_live(&rig) {
            break;
        }
        hold(&rig);
        rig.block(Vec::new()).await;
    }
    assert!(
        wallet_live(&rig),
        "precondition: the wallet is followed again"
    );
    for _ in 0..DEPTH + 4 {
        hold(&rig);
        rig.block(Vec::new()).await;
    }
    let again = Spec::fill(102_003, taker, None, 7, 3_000_000);
    hold(&rig);
    let c = rig.block(vec![again.clone()]).await;
    for _ in 0..DEPTH + 4 {
        hold(&rig);
        rig.block(Vec::new()).await;
    }
    assert_eq!(
        rig.model().finalized(),
        finalized,
        "precondition: finalized stood still across both follows"
    );
    rig.set_interest(trades());
    rig.model().finalized_lag = 0;
    while rig.model().head < c + 1_800 + DEPTH + 10 {
        rig.block(Vec::new()).await;
        let stats = rig.stats();
        assert!(stats.covered_dropped <= 2, "{stats:?}");
    }
    assert!(a < b && b < c, "precondition: {a} {b} {c}");
    assert!(rig.cursor() < a, "precondition: no sweep passed the legs");
    assert_eq!(
        rig.stats().covered_dropped,
        2,
        "precondition: the pending cap dropped the legs of both follows"
    );
    rig.model().fail_sweeps = false;
    rig.faults().lookup = false;
    rig.until("finality passes the legs", 600, |rig| rig.cursor() >= c)
        .await;
    assert_eq!(rig.alerts(&first.leg()), 1, "the followed leg at {a}");
    assert_eq!(
        rig.alerts(&only_s1.leg()),
        0,
        "the leg at {b}, while only S1 covered the wallet, went out over an hour late"
    );
    assert_eq!(rig.alerts(&again.leg()), 1, "the followed leg at {c}");
}

/// S1 refused, so its gap stays open and every sweep reads the head over HTTPS; the hot provider
/// down, so the standby carries the wallet's sockets and serves the sweeps under the same
/// provider name; the clock one second before a sweep is due; and 406 blocks mined that no
/// socket announced, block `n` holding `logs`. Returns `n`.
async fn sockets_406_blocks_behind(rig: &mut Rig, logs: Vec<Spec>) -> u64 {
    standby_alone_before_a_sweep(rig).await;
    let before = rig.model().head;
    let n = {
        let mut model = rig.model();
        for _ in 0..404 {
            model.mine(Vec::new());
        }
        let n = model.mine(logs);
        model.mine(Vec::new());
        n
    };
    assert_eq!(rig.model().head, before + 406);
    n
}

/// S1 refused, so its gap stays open and every sweep reads the head over HTTPS; the hot provider
/// down, so the standby carries the wallet's sockets and serves the sweeps under the same
/// provider name; and the clock one second before a sweep is due.
async fn standby_alone_before_a_sweep(rig: &mut Rig) {
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.down = Down::Hot;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..15 {
        rig.block(Vec::new()).await;
    }
    assert!(
        !rig.standby.subscriptions().iter().any(is_trades),
        "S1 is refused"
    );
    let wallet_subscriptions = rig
        .standby
        .subscriptions()
        .iter()
        .filter(|params| is_logs(params) && !is_trades(params))
        .count();
    assert_eq!(
        wallet_subscriptions, 3,
        "the standby carries the wallet's three subscriptions"
    );
    // A sweep runs at the tick that reads a new `finalized` block; the next is due 10 s later.
    let mut seen = block_calls(&rig.standby, "finalized");
    let mut swept = false;
    for _ in 0..30 {
        rig.tick_alive().await;
        rig.settle().await;
        let now = block_calls(&rig.standby, "finalized");
        if now > seen {
            swept = true;
            break;
        }
        seen = now;
    }
    assert!(swept, "a sweep ran");
    for _ in 0..9 {
        rig.tick_alive().await;
        rig.settle().await;
    }
}

/// Sends `spec`, the log at `index` of block `n`, to the one socket subscription that carries
/// it, and waits until the chain task read it, without moving the clock.
async fn send_log(rig: &mut Rig, n: u64, index: usize, spec: &Spec) {
    let note = {
        let model = rig.model();
        let hash = model.hash_of(n);
        model.log_json(n, index, spec, false, &hash)
    };
    let carries = |params: &Value| is_logs(params) && matches(&params[1], spec);
    let delivered = rig.hot.notify(carries, note.clone()) + rig.standby.notify(carries, note);
    assert_eq!(delivered, 1, "one socket carries it");
    rig.sent += 1;
    rig.settle().await;
}

/// Lets the sweep due now run, with no socket head, for at most two seconds: both before the
/// fallback timer of a group opened a second ago (1 s + 1.5 s grace) closes it. Says whether a
/// sweep took `head`, read over HTTPS.
async fn sweep_took_head(rig: &mut Rig, head: u64) -> bool {
    for _ in 0..2 {
        rig.tick().await;
        rig.settle().await;
        if rig.stats().head == Some(BlockNumber::new(head)) {
            return true;
        }
    }
    false
}

/// The standby alone before a sweep (see [`standby_alone_before_a_sweep`]); block `n`, the first
/// past the sockets' head, holds a transfer into `followed`, which the range `eth_getLogs` leaves
/// out when `omitted`; 401 empty blocks follow that no socket announced. The socket brings the
/// transfer, and its group is still open when a sweep takes the HTTPS head `n + 401`: the late
/// floor passes the group, and its held transfer lapses. Returns `n`.
async fn an_open_group_lapses_at_an_https_head(
    rig: &mut Rig,
    followed: Wallet,
    omitted: bool,
) -> u64 {
    standby_alone_before_a_sweep(rig).await;
    let into = Spec::transfer(70_001, wallet(60), followed, 9, 5_000_000);
    let before = rig.model().head;
    let n = {
        let mut model = rig.model();
        let n = model.mine(vec![into.clone()]);
        for _ in 0..401 {
            model.mine(Vec::new());
        }
        n
    };
    assert_eq!(n, before + 1);
    if omitted {
        rig.model().range_omit_logs.insert((n, 0));
    }
    send_log(rig, n, 0, &into).await;
    assert!(
        sweep_took_head(rig, n + 401).await,
        "precondition: a sweep took the HTTPS head while the group was open"
    );
    assert!(
        rig.book().lapsed.contains(&(n, followed)),
        "precondition: the held transfer lapsed; {:?}",
        rig.book().lapsed
    );
    n
}

/// Asserts that the ledger took the transfer into `followed` at `n` once and in order, with
/// nothing stalled.
fn took_once_in_order(rig: &Rig, followed: Wallet, n: u64) {
    let book = rig.book();
    assert_eq!(
        book.pair_trace
            .get(&(followed, TokenId::from_be_bytes(word(9))))
            .cloned()
            .unwrap_or_default(),
        vec![(n, 0, 5_000_000)],
        "the lapsed transfer reaches the ledger once"
    );
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}

/// A group an HTTPS head lapsed is owed to the ledger: the range leaves its log out, so the check
/// asks for its block by hash and hands the log on late before finality passes the block.
#[tokio::test]
async fn an_https_head_that_lapses_an_open_group_the_range_omits_recovers_its_log() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    let n = an_open_group_lapses_at_an_https_head(&mut rig, followed, true).await;
    rig.until("finality passes block n", 400, |rig| rig.cursor() > n)
        .await;
    took_once_in_order(&rig, followed, n);
}

/// The same lapse, with a range that returns the log: the sweep hands it on late, once.
#[tokio::test]
async fn an_https_head_that_lapses_an_open_group_hands_its_log_on_late() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    let n = an_open_group_lapses_at_an_https_head(&mut rig, followed, false).await;
    rig.until("finality passes block n", 400, |rig| rig.cursor() > n)
        .await;
    took_once_in_order(&rig, followed, n);
}

/// A group an HTTPS head lapsed at `n`, the range leaving its log out, while the next block's
/// transfer of the same wallet and token is retained and comes on the socket after the lapse: the
/// ledger takes the lapsed transfer first, whenever the next one is released.
#[tokio::test]
async fn a_lapsed_transfer_reaches_the_ledger_before_the_next_block_of_its_pair() {
    let followed = wallet(46);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    standby_alone_before_a_sweep(&mut rig).await;
    let into = Spec::transfer(70_011, wallet(60), followed, 9, 5_000_000);
    let out = Spec::transfer(70_012, followed, wallet(61), 9, 5_000_000);
    let before = rig.model().head;
    let n = {
        let mut model = rig.model();
        let n = model.mine(vec![into.clone()]);
        model.mine(vec![out.clone()]);
        for _ in 0..400 {
            model.mine(Vec::new());
        }
        n
    };
    assert_eq!(n, before + 1);
    rig.model().range_omit_logs.insert((n, 0));
    send_log(&mut rig, n, 0, &into).await;
    assert!(
        sweep_took_head(&mut rig, n + 401).await,
        "precondition: a sweep took the HTTPS head while the group was open"
    );
    assert!(
        rig.book().lapsed.contains(&(n, followed)),
        "precondition: the transfer at {n} lapsed; {:?}",
        rig.book().lapsed
    );
    send_log(&mut rig, n + 1, 0, &out).await;
    rig.until("finality passes both blocks", 400, |rig| {
        rig.cursor() > n + 1
    })
    .await;
    let book = rig.book();
    assert_eq!(
        book.pair_trace
            .get(&(followed, TokenId::from_be_bytes(word(9))))
            .cloned()
            .unwrap_or_default(),
        vec![(n, 0, 5_000_000), (n + 1, 0, 0)],
        "the ledger takes the lapsed transfer before the next block's"
    );
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
}

/// A block's two transfers of one wallet and token come on two subscriptions of one socket, the
/// second after a sweep took a head it read over HTTPS: the ledger takes them in log order.
#[tokio::test]
async fn an_https_head_never_closes_a_socket_group_transfers() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    let into = Spec::transfer(70_001, wallet(60), followed, 9, 5_000_000);
    let out = Spec::transfer(70_002, followed, wallet(61), 9, 5_000_000);
    let n = sockets_406_blocks_behind(&mut rig, vec![into.clone(), out.clone()]).await;
    send_log(&mut rig, n, 1, &out).await;
    assert!(
        sweep_took_head(&mut rig, n + 1).await,
        "precondition: a sweep took the HTTPS head while the group was open"
    );
    send_log(&mut rig, n, 0, &into).await;
    for _ in 0..6 {
        rig.tick().await;
        rig.settle().await;
    }
    let trace = rig
        .book()
        .pair_trace
        .get(&(followed, TokenId::from_be_bytes(word(9))))
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        trace,
        vec![(n, 0, 5_000_000), (n, 1, 0)],
        "the ledger takes block {n}'s transfers in log order"
    );
}

/// A leg's two fills in one block come on one socket, the second after a sweep took a head it
/// read over HTTPS: the leg goes out once, whole.
#[tokio::test]
async fn an_https_head_never_closes_a_socket_group_fills() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    let first = Spec::fill(80_001, followed, Some(wallet(62)), 7, 1_000_000);
    let second = Spec::fill(80_001, followed, Some(wallet(63)), 7, 3_000_000);
    let n = sockets_406_blocks_behind(&mut rig, vec![first.clone(), second.clone()]).await;
    send_log(&mut rig, n, 0, &first).await;
    assert!(
        sweep_took_head(&mut rig, n + 1).await,
        "precondition: a sweep took the HTTPS head while the group was open"
    );
    send_log(&mut rig, n, 1, &second).await;
    for _ in 0..6 {
        rig.tick().await;
        rig.settle().await;
    }
    assert_eq!(
        rig.book().leg_fills.get(&first.leg()).cloned(),
        Some(vec![2]),
        "the leg goes out once, with both fills"
    );
}

/// A head a sweep reads over HTTPS is taken only when it is more than 400 blocks past the
/// sockets' head: 400 past is left to the sockets, 401 past is taken.
#[tokio::test]
async fn an_https_head_is_taken_only_more_than_400_blocks_past_the_sockets() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().refuse_trades = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..15 {
        rig.block(Vec::new()).await;
    }
    let socket_head = rig.model().head;
    assert_eq!(rig.stats().head, Some(BlockNumber::new(socket_head)));
    for _ in 0..400 {
        rig.model().mine(Vec::new());
    }
    let heads_read =
        |rig: &Rig| block_calls(&rig.hot, "latest") + block_calls(&rig.standby, "latest");
    let read_before = heads_read(&rig);
    for _ in 0..12 {
        rig.announce_head(socket_head);
        rig.tick().await;
        rig.settle().await;
    }
    assert!(
        heads_read(&rig) > read_before,
        "precondition: a sweep read the head over HTTPS"
    );
    assert_eq!(
        rig.stats().head,
        Some(BlockNumber::new(socket_head)),
        "a head 400 blocks past the sockets' is left to them"
    );
    rig.model().mine(Vec::new());
    for _ in 0..12 {
        rig.announce_head(socket_head);
        rig.tick().await;
        rig.settle().await;
    }
    assert_eq!(
        rig.stats().head,
        Some(BlockNumber::new(socket_head + 401)),
        "a head 401 blocks past the sockets' is taken"
    );
}

mod health;
mod late_fills;
mod seams;
mod stale_sockets;

/// The finality states, by name.
mod pipeline_state {
    use polyzing_sources::chain::finality::FinalityState;

    pub(crate) const HEALTHY: FinalityState = FinalityState::Healthy;
    pub(crate) const DEGRADED: FinalityState = FinalityState::Degraded;
    pub(crate) const OTHER_PROVIDER: FinalityState = FinalityState::OtherProvider;
}
