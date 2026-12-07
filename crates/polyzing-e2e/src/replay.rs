//! Replay of recorded live data on top of the fixtures, through the normal wiring with
//! `ManualClock` (milestone 2).
//!
//! A [`Replay`] reads a `polyzing record` recording (`polyzing_net::tap`, format and loader by
//! U45g) and plays it into fresh fakes through `run_with`, the way the recording ran: the app is
//! started once to make its tenant and the Owner, the recording's rules are saved straight into the
//! store (with a route to the fake Discord added), and the app starts again on a `ManualClock` at
//! the recording's `started_at` with the same source parts, so its sources start with their rules
//! as they did live.
//!
//! - **HTTP** is answered from the recording by request: a Polymarket request by its path and
//!   query (the cache buster aside), an RPC call by its provider, method and params. Of several
//!   recorded answers to one request (`latest`, `finalized`), the one that arrived nearest the
//!   replay's time is given: a replayed poll drifts a little either way from its live time, and
//!   taking the first answer at or after it would read the next poll's answer whenever the replay
//!   asks just after the live answer arrived. An RPC answer goes out when it arrived in the
//!   recording ([`MAX_LATENCY`] after the call at most, at once when that is past), through the
//!   fake RPC's timed answers, so a sweep takes as long in virtual time as it did live. A call the
//!   recording never saw is answered from the chain the recording shows
//!   (every log and header it holds, edited and extended as a scenario says, see below) and counted
//!   in [`Outcome::misses`]; a Polymarket request it never saw gets 404 and is counted too.
//! - **Frames** go out at their times: CLOB frames to the socket that watches the book token (the
//!   fake answers `PING` itself, so recorded `PONG`s are skipped), RPC notifications to the fake
//!   subscription that stands for the recorded one, found by what it carries: `newHeads` for heads,
//!   and for logs the one log filter that takes every log the recorded subscription brought.
//!   Subscribe answers are the fake's own.
//! - **Sync** follows the recording format's rule and U45g's review: the clock moves at most 1 s
//!   at a time, and before it moves, and before a chain frame goes out, the replay waits until
//!   the app's readers received every frame it pushed (followed per frame by content, each copy
//!   per socket it reached: an RPC notification by its result, a CLOB frame by its text; a frame
//!   a reader drops fails the replay), the app took every frame received
//!   ([`polyzing_net::tap::frame_progress`], read after), every Polymarket request ended (by URL)
//!   and every RPC answer already due reached the app (by method and params). A chain frame taken
//!   is not yet applied and a timer that fired is not yet handled, and the app acknowledges
//!   neither yet: after those the replay also waits in one place (`Replay::acknowledged`), where
//!   that acknowledgement plugs in once the requested seam lands. Until then it is a heuristic:
//!   the clock's sleepers stop changing.
//! - **Scenarios** build on the recording: [`Replay::schedule_log`] pushes a log at a time to every
//!   log subscription whose filter takes it, [`Replay::skip_live_log`] keeps a recorded log from its
//!   live delivery, [`Replay::edit_chain`] replaces or adds logs and receipts in every answer, and
//!   [`Replay::freeze_rpc`] stops every provider (a dual-provider outage) until
//!   [`Replay::thaw_rpc`].
//!
//! The recording tap is process-wide (one installed at a time), so a replay runs alone in its
//! process: [`isolated`] runs a test again in a child process of its test binary.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HTTPS, RPC_WSS, SOURCES,
};
use polyzing_app::config::webhooks::ALLOWED_CIDRS as WEBHOOK_CIDRS;
use polyzing_app::config::{Config, Env};
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{AlertId, Seq, TenantId};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::seams::SourcePart;
use polyzing_net::tap::{
    self, AlertLine, HttpEntry, HttpOutcome, HttpSource, Recording, Tap, TapGuard, TappedFrame,
    TappedHttp, TappedPayload, TappedRequest, WsKind, WsSource,
};
use polyzing_store::alerts::{AlertFilter, AlertStore as _, TransitionRow};
use polyzing_store::rules::{RuleStore as _, StoredRule};
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use polyzing_testkit::fake_discord::{FakeDiscord, Received};
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use polyzing_testkit::fake_webhook::{FakeWebhook, Received as Hooked};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Map, Value, json};

use crate::app::{Client, HarnessError, InProcess, Method, Session};
use crate::quiet::expect;
use crate::scenario::{PASSWORD, discord_url};

/// The source parts the U2F-b recording ran with (`POLYZING_SOURCES`, see the fixtures'
/// `SOURCES.md`); a replay runs with the same.
pub const RECORDED_PARTS: &str = "chain_trades,chain_wallet_fills,chain_wallet_transfers,chain_resolutions,chain_heads,positions,resolutions,clob_books,clob_lifecycle";

/// The U2F-b recording of three wallets and a book token.
pub const WALLETS_BOOK: &str = "wallets-book-2026-12-07";

/// The environment variable of a test's child process: see [`isolated`].
pub const ISOLATED: &str = "POLYZING_REPLAY_ISOLATED";

/// The Discord webhook every replayed rule routes to.
pub const DISCORD_WEBHOOK: u64 = 1_200_000_000_000_000_238;

/// Its token.
const DISCORD_TOKEN: &str = "u38-replay-token_0123456789";

/// The signed webhook's path at its fake.
const WEBHOOK_PATH: &str = "/replay";

/// The longest the replay waits, in real time, for the app to take a frame, settle or subscribe.
const PATIENCE: Duration = Duration::from_secs(60);

/// The most the clock moves in one step (the recording format's replay rule).
const STEP: Duration = Duration::from_secs(1);

/// How long, in real time, the clock's sleepers must stay unchanged for the app to count as
/// settled, sampled this often.
const SETTLE_SAMPLE: Duration = Duration::from_millis(2);

/// Samples in a row without a change that count as settled.
const SETTLE_SAMPLES: u32 = 3;

/// The longest a settle waits for the sleepers to stop changing, in real time: a task that keeps
/// re-arming a timer never stops changing them.
const SETTLE_LIMIT: Duration = Duration::from_millis(250);

/// The JSON-RPC error a call the recording cannot answer gets.
const NOT_RECORDED: i64 = -32_000;

/// What the replay itself failed on, outside the app's behaviour.
#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    /// The recording could not be read.
    #[error(transparent)]
    Load(#[from] tap::LoadError),
    /// The app or a call to it failed.
    #[error(transparent)]
    Harness(#[from] HarnessError),
    /// The store could not be read or written.
    #[error(transparent)]
    Store(#[from] polyzing_store::error::StoreError),
    /// A fake or a file could not be set up.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Another tap is installed in this process.
    #[error(transparent)]
    Tap(#[from] tap::AlreadyInstalled),
    /// The replay could not go on: what it waited for, and what it saw.
    #[error("replay stuck: {0}")]
    Stuck(String),
    /// The app lost frames the replay pushed.
    #[error("frames lost: {0}")]
    Lost(String),
    /// The app ended with an error.
    #[error("the app failed: {0}")]
    App(String),
}

/// Reads the recording in `dir` off the runtime's threads.
///
/// # Errors
///
/// [`ReplayError::Load`] as [`tap::load`] refuses it.
pub async fn load(dir: PathBuf) -> Result<Recording, ReplayError> {
    tokio::task::spawn_blocking(move || tap::load(&dir))
        .await
        .map_err(|_| ReplayError::App("the loader panicked".to_owned()))?
        .map_err(ReplayError::Load)
}

/// The directory of the recording `name` among the testkit's recorded fixtures.
#[must_use]
pub fn recorded(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../polyzing-testkit/fixtures/recorded")
        .join(name)
}

/// Runs the test `test` (its path in the test binary, such as `u38_m2::replays_agree`) again,
/// alone, in a child process of the running test binary, unless this process is that child.
/// Returns true in the child, where the caller runs the replay, and false in the parent once the
/// child passed.
///
/// # Errors
///
/// [`ReplayError::App`] with the child's output when it failed or could not start.
pub async fn isolated(test: &str) -> Result<bool, ReplayError> {
    if std::env::var(ISOLATED).is_ok_and(|named| named == test) {
        return Ok(true);
    }
    let exe = std::env::current_exe()?;
    let name = test.to_owned();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(exe)
            .args([name.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env(ISOLATED, &name)
            .output()
    })
    .await
    .map_err(|_| ReplayError::App("the child's waiter panicked".to_owned()))??;
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // A filter that names no test passes with "0 passed": that is no proof.
    if output.status.success() && shown.contains("1 passed") {
        Ok(false)
    } else {
        Err(ReplayError::App(format!(
            "{test} in its own process: {}\n{shown}",
            output.status
        )))
    }
}

/// Locks `mutex`; every update below is whole, so a poisoned one is still valid.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- the chain the recording shows ----

/// The number in the hex quantity `value`.
fn quantity(value: &Value) -> Option<u64> {
    u64::from_str_radix(value.as_str()?.trim_start_matches("0x"), 16).ok()
}

/// A log's identity: its block hash and index.
fn log_key(log: &Value) -> (String, String) {
    (
        log["blockHash"].as_str().unwrap_or_default().to_lowercase(),
        log["logIndex"].as_str().unwrap_or_default().to_lowercase(),
    )
}

/// Whether the `eth_getLogs` or `eth_subscribe` filter object `filter` takes `log`.
#[must_use]
pub fn filter_takes(filter: &Value, log: &Value) -> bool {
    let same = |wanted: &Value, ours: &Value| match (wanted.as_str(), ours.as_str()) {
        (Some(wanted), Some(ours)) => wanted.eq_ignore_ascii_case(ours),
        _ => false,
    };
    let addressed = match &filter["address"] {
        Value::Array(addresses) => addresses.iter().any(|one| same(one, &log["address"])),
        one @ Value::String(_) => same(one, &log["address"]),
        _ => true,
    };
    let topics = log["topics"].as_array().map_or(&[][..], Vec::as_slice);
    let wanted = filter["topics"].as_array().map_or(&[][..], Vec::as_slice);
    addressed
        && wanted.iter().enumerate().all(|(index, wanted)| {
            let Some(topic) = topics.get(index) else {
                return wanted.is_null();
            };
            match wanted {
                Value::Null => true,
                Value::Array(words) => {
                    words.is_empty() || words.iter().any(|word| same(word, topic))
                }
                one @ Value::String(_) => same(one, topic),
                _ => false,
            }
        })
}

/// Whether `log` lies in the block range or block of the `eth_getLogs` filter `filter`.
fn in_range(filter: &Value, log: &Value) -> bool {
    if let Some(hash) = filter.get("blockHash").and_then(Value::as_str) {
        return log["blockHash"]
            .as_str()
            .is_some_and(|ours| ours.eq_ignore_ascii_case(hash));
    }
    let Some(number) = quantity(&log["blockNumber"]) else {
        return false;
    };
    let from = quantity(&filter["fromBlock"]).unwrap_or(0);
    let to = quantity(&filter["toBlock"]).unwrap_or(u64::MAX);
    (from..=to).contains(&number)
}

/// How a scenario changes the chain the recording shows, in every RPC answer.
#[derive(Clone, Debug, Default)]
pub struct ChainEdit {
    /// Logs replaced, by transaction hash and log index (both lowercase hex): each by the logs
    /// given, none to drop it.
    pub replace: BTreeMap<(String, String), Vec<Value>>,
    /// Logs added to the chain.
    pub add: Vec<Value>,
    /// Receipts answered in place of the recording's, by lowercase transaction hash.
    pub receipts: BTreeMap<String, Value>,
    /// Block headers answered by hash besides the recorded ones, such as a reorged-out block's.
    pub headers: Vec<Value>,
    /// Block headers answered by number (and hash) in place of the recorded ones of their
    /// numbers: the chain is on their fork for as long as they stay.
    pub canonical: Vec<Value>,
}

/// An ERC-1155 balance's holder and id: the account's 40 hex digits and the id's 64, lowercase.
type Holding = (String, String);

/// Every log and header the recording holds, as the scenario edits them.
#[derive(Debug, Default)]
struct Chain {
    /// Every log, once, by block hash and index.
    logs: BTreeMap<(String, String), Value>,
    /// Headers by number, from heads and block answers.
    headers: BTreeMap<u64, Value>,
    /// Recorded `balanceOfBatch` answers: each holding's balance at the end of a block.
    anchors: HashMap<Holding, Vec<(u64, u128)>>,
    /// Each holding's transfers in and (negative) out, by block, from the recorded logs.
    transfers: HashMap<Holding, Vec<(u64, i128)>>,
    /// The scenario's edits.
    edit: ChainEdit,
}

impl Chain {
    fn of(recording: &Recording) -> Self {
        let mut chain = Self::default();
        for entry in &recording.ws {
            let Some(result) = entry
                .data
                .as_deref()
                .and_then(|data| serde_json::from_str::<Value>(data).ok())
                .filter(|frame| frame["method"] == "eth_subscription")
                .map(|frame| frame["params"]["result"].clone())
            else {
                continue;
            };
            chain.learn(&result);
        }
        for entry in &recording.http {
            let (Some(call), Some(result)) = (entry.rpc.first(), rpc_result(entry)) else {
                continue;
            };
            match call.method.as_str() {
                "eth_getLogs" => {
                    for log in result.as_array().map_or(&[][..], Vec::as_slice) {
                        chain.learn(log);
                    }
                }
                "eth_getBlockByNumber" | "eth_getBlockByHash" => chain.learn(&result),
                _ => {}
            }
        }
        for entry in &recording.http {
            let (Some(call), Some(result)) = (entry.rpc.first(), rpc_result(entry)) else {
                continue;
            };
            let (Some(data), Some(answer)) = (call.params[0]["data"].as_str(), result.as_str())
            else {
                continue;
            };
            let (Some(pairs), Some(block)) = (batch_pairs(data), chain.block_of(&call.params[1]))
            else {
                continue;
            };
            for (pair, balance) in pairs.into_iter().zip(answer_words(answer)) {
                chain
                    .anchors
                    .entry(pair)
                    .or_default()
                    .push((block, balance));
            }
        }
        for log in chain.logs.values() {
            for (holding, block, delta) in transfers_of(log) {
                chain
                    .transfers
                    .entry(holding)
                    .or_default()
                    .push((block, delta));
            }
        }
        chain
    }

    /// Takes a log or a header into the chain.
    fn learn(&mut self, value: &Value) {
        if value.get("topics").is_some() {
            self.logs
                .entry(log_key(value))
                .or_insert_with(|| value.clone());
        } else if let Some(number) = quantity(&value["number"]) {
            self.headers.entry(number).or_insert_with(|| value.clone());
        }
    }

    /// `log` as the scenario has it: itself, its replacements, or nothing.
    fn edited(&self, log: &Value) -> Vec<Value> {
        let key = (
            log["transactionHash"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase(),
            log["logIndex"].as_str().unwrap_or_default().to_lowercase(),
        );
        self.edit
            .replace
            .get(&key)
            .cloned()
            .unwrap_or_else(|| vec![log.clone()])
    }

    /// The logs `filter` asks for: the recorded `answer` when there is one, else every log the
    /// chain holds, edited, with the scenario's added logs. The blocks are checked after the
    /// edit, which can move a log to another block.
    fn logs(&self, filter: &Value, answer: Option<&Value>) -> Value {
        let mut found: Vec<Value> = match answer.and_then(Value::as_array) {
            Some(answer) => answer.iter().flat_map(|log| self.edited(log)).collect(),
            None => self
                .logs
                .values()
                .filter(|log| filter_takes(filter, log))
                .flat_map(|log| self.edited(log))
                .collect(),
        };
        found.retain(|log| in_range(filter, log));
        found.extend(
            self.edit
                .add
                .iter()
                .filter(|log| in_range(filter, log) && filter_takes(filter, log))
                .cloned(),
        );
        found.sort_by_key(|log| (quantity(&log["blockNumber"]), quantity(&log["logIndex"])));
        Value::Array(found)
    }

    /// The receipt of `tx`: the scenario's, else the recorded `answer` with its logs edited.
    fn receipt(&self, tx: &str, answer: Option<&Value>) -> Option<Value> {
        if let Some(receipt) = self.edit.receipts.get(&tx.to_lowercase()) {
            return Some(receipt.clone());
        }
        match answer {
            Some(receipt) if !receipt.is_null() => {
                let mut receipt = receipt.clone();
                if let Some(logs) = receipt["logs"].as_array() {
                    let mut edited: Vec<Value> =
                        logs.iter().flat_map(|log| self.edited(log)).collect();
                    edited.extend(
                        self.edit
                            .add
                            .iter()
                            .filter(|log| {
                                log["transactionHash"]
                                    .as_str()
                                    .is_some_and(|ours| ours.eq_ignore_ascii_case(tx))
                            })
                            .cloned(),
                    );
                    receipt["logs"] = Value::Array(edited);
                }
                Some(receipt)
            }
            _ => None,
        }
    }

    /// The block number of the EIP-1898 block `at` (by hash or number), from the headers or
    /// the logs the chain holds.
    fn block_of(&self, at: &Value) -> Option<u64> {
        if let Some(hash) = at.get("blockHash").and_then(Value::as_str) {
            let same = |value: &Value| {
                value
                    .as_str()
                    .is_some_and(|ours| ours.eq_ignore_ascii_case(hash))
            };
            return self
                .headers
                .values()
                .chain(&self.edit.headers)
                .chain(&self.edit.canonical)
                .find(|header| same(&header["hash"]))
                .or_else(|| self.logs.values().find(|log| same(&log["blockHash"])))
                .and_then(|found| quantity(found.get("number").unwrap_or(&found["blockNumber"])));
        }
        quantity(at.get("blockNumber").unwrap_or(at))
    }

    /// The answer to a `balanceOfBatch` call `params` the recording never saw: from the nearest
    /// recorded answer for each account and id (else zero before any transfer), plus the
    /// transfers the chain holds between that block and the one asked for.
    fn balances(&self, params: &Value) -> Option<String> {
        let data = params[0]["data"].as_str()?;
        let pairs = batch_pairs(data)?;
        let block = self.block_of(&params[1])?;
        let mut out = format!("{:064x}{:064x}", 32, pairs.len());
        for (account, id) in pairs {
            let (from, base) = self
                .anchors
                .get(&(account.clone(), id.clone()))
                .and_then(|anchors| anchors.iter().min_by_key(|(at, _)| at.abs_diff(block)))
                .copied()
                .unwrap_or((0, 0));
            let mut balance = i128::try_from(base).ok()?;
            for (at, delta) in self
                .transfers
                .get(&(account, id))
                .map_or(&[][..], Vec::as_slice)
            {
                if from < *at && *at <= block {
                    balance = balance.checked_add(*delta)?;
                } else if block < *at && *at <= from {
                    balance = balance.checked_sub(*delta)?;
                }
            }
            out.push_str(&format!("{:064x}", u128::try_from(balance).ok()?));
        }
        Some(format!("0x{out}"))
    }

    /// The header of the block `params[0]` names by number, or by hash for `by_hash`.
    fn header(&self, at: &Value, by_hash: bool) -> Option<Value> {
        if by_hash {
            let hash = at.as_str()?;
            return self
                .headers
                .values()
                .chain(&self.edit.headers)
                .chain(&self.edit.canonical)
                .find(|header| {
                    header["hash"]
                        .as_str()
                        .is_some_and(|ours| ours.eq_ignore_ascii_case(hash))
                })
                .cloned();
        }
        let number = quantity(at)?;
        self.edit
            .canonical
            .iter()
            .find(|header| quantity(&header["number"]) == Some(number))
            .or_else(|| self.headers.get(&number))
            .cloned()
    }
}

/// `balanceOfBatch(address[],uint256[])`'s selector.
const BALANCE_OF_BATCH: &str = "4e1273f4";

/// ERC-1155 `TransferSingle`'s topic0.
const TRANSFER_SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";

/// ERC-1155 `TransferBatch`'s topic0.
const TRANSFER_BATCH: &str = "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb";

/// The 32-byte words of the hex data `hex` (no `0x`), each as 64 lowercase hex digits.
fn words(hex: &str) -> Vec<String> {
    hex.as_bytes()
        .chunks(64)
        .filter(|chunk| chunk.len() == 64)
        .map(|chunk| String::from_utf8_lossy(chunk).to_lowercase())
        .collect()
}

/// A word read as a small number, such as an offset or a length.
fn small(word: &str) -> Option<usize> {
    usize::from_str_radix(word.get(48..)?, 16).ok()
}

/// A word read as an amount.
fn amount(word: &str) -> Option<u128> {
    if word.get(..32)?.bytes().any(|digit| digit != b'0') {
        return None;
    }
    u128::from_str_radix(word.get(32..)?, 16).ok()
}

/// The dynamic array whose offset (in bytes, from the start of `words`) is `words[at]`.
fn array(words: &[String], at: usize) -> Option<&[String]> {
    let start = small(words.get(at)?)? / 32;
    let length = small(words.get(start)?)?;
    words.get(start.checked_add(1)?..start.checked_add(1)?.checked_add(length)?)
}

/// The (account, id) pairs a `balanceOfBatch` call's data asks about.
fn batch_pairs(data: &str) -> Option<Vec<Holding>> {
    let data = data.trim_start_matches("0x");
    if data.get(..8)? != BALANCE_OF_BATCH {
        return None;
    }
    let args = words(data.get(8..)?);
    let (accounts, ids) = (array(&args, 0)?, array(&args, 1)?);
    if accounts.len() != ids.len() {
        return None;
    }
    Some(
        accounts
            .iter()
            .zip(ids)
            .map(|(account, id)| (account.get(24..).unwrap_or_default().to_owned(), id.clone()))
            .collect(),
    )
}

/// The amounts of a `balanceOfBatch` answer.
fn answer_words(answer: &str) -> Vec<u128> {
    let args = words(answer.trim_start_matches("0x"));
    array(&args, 0)
        .map(|values| {
            values
                .iter()
                .map(|word| amount(word).unwrap_or(0))
                .collect()
        })
        .unwrap_or_default()
}

/// What an ERC-1155 transfer log moves: each holding's change and its block.
fn transfers_of(log: &Value) -> Vec<(Holding, u64, i128)> {
    let topics: Vec<&str> = log["topics"]
        .as_array()
        .map(|topics| topics.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let (Some(block), [topic0, _, from, to]) = (quantity(&log["blockNumber"]), topics.as_slice())
    else {
        return Vec::new();
    };
    let data = words(
        log["data"]
            .as_str()
            .unwrap_or_default()
            .trim_start_matches("0x"),
    );
    let moved: Vec<(String, u128)> = if topic0.eq_ignore_ascii_case(TRANSFER_SINGLE) {
        match (data.first(), data.get(1).and_then(|word| amount(word))) {
            (Some(id), Some(value)) => vec![(id.clone(), value)],
            _ => Vec::new(),
        }
    } else if topic0.eq_ignore_ascii_case(TRANSFER_BATCH) {
        match (array(&data, 0), array(&data, 1)) {
            (Some(ids), Some(values)) => ids
                .iter()
                .zip(values)
                .filter_map(|(id, value)| Some((id.clone(), amount(value)?)))
                .collect(),
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let holder = |topic: &str| {
        topic
            .trim_start_matches("0x")
            .get(24..)
            .unwrap_or_default()
            .to_lowercase()
    };
    let mut changes = Vec::new();
    for (id, value) in moved {
        let Ok(value) = i128::try_from(value) else {
            continue;
        };
        changes.push(((holder(from), id.clone()), block, -value));
        changes.push(((holder(to), id), block, value));
    }
    changes
}

/// The `result` of a recorded RPC exchange, when it answered one.
fn rpc_result(entry: &HttpEntry) -> Option<Value> {
    let body: Value = serde_json::from_slice(&entry.body_bytes().ok()??).ok()?;
    body.get("result").cloned()
}

/// What a recorded RPC exchange answered, as the fake RPC answers it.
fn rpc_reply(entry: &HttpEntry) -> RpcReply {
    match entry.outcome {
        HttpOutcome::Response => {
            let body: Option<Value> = entry
                .body_bytes()
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok());
            match body {
                Some(body) if body.get("result").is_some() => {
                    RpcReply::Result(body["result"].clone())
                }
                Some(body) if body.get("error").is_some() => RpcReply::Error {
                    code: body["error"]["code"].as_i64().unwrap_or(NOT_RECORDED),
                    message: body["error"]["message"]
                        .as_str()
                        .unwrap_or("recorded error")
                        .to_owned(),
                },
                _ => RpcReply::Status {
                    status: entry.status.unwrap_or(502),
                    retry_after: entry
                        .retry_after
                        .as_deref()
                        .and_then(|text| text.parse().ok()),
                },
            }
        }
        HttpOutcome::Timeout | HttpOutcome::Reset | HttpOutcome::Failed => RpcReply::Status {
            status: 503,
            retry_after: None,
        },
    }
}

/// What a recorded Polymarket exchange answered, as the fakes answer it.
fn http_reply(entry: &HttpEntry) -> Reply {
    match entry.outcome {
        HttpOutcome::Response => {
            let headers = [
                ("retry-after", &entry.retry_after),
                ("content-type", &entry.content_type),
            ]
            .into_iter()
            .filter_map(|(name, value)| {
                value.as_ref().map(|value| (name.to_owned(), value.clone()))
            })
            .collect();
            Reply::Body {
                status: entry.status.unwrap_or(200),
                headers,
                body: entry.body_bytes().ok().flatten().unwrap_or_default(),
            }
        }
        HttpOutcome::Reset => Reply::Reset,
        HttpOutcome::Timeout | HttpOutcome::Failed => Reply::Body {
            status: 503,
            headers: Vec::new(),
            body: Vec::new(),
        },
    }
}

/// Of the answers to one request, the one for the replay's time `at` (since the recording
/// started) with its arrival: the one that arrived nearest to it, the earlier of two as near, so a
/// timer that runs a little early or late in the replay still reads the chain as it was then.
fn answer_at<T>(answers: &[(u64, T)], at: u64) -> Option<(u64, &T)> {
    answers
        .iter()
        .min_by_key(|(t, _)| (t.abs_diff(at), *t))
        .map(|(t, answer)| (*t, answer))
}

/// A Polymarket request's identity: its path and query but the cache buster.
fn request_key(path: &str, query: &[(String, String)]) -> String {
    let kept: Vec<String> = query
        .iter()
        .filter(|(name, _)| name != "_cb")
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    format!("{path}?{}", kept.join("&"))
}

/// The replay's view of time and what went unanswered, shared with the fakes' handlers.
struct Shared {
    clock: Arc<dyn Clock>,
    started: UtcMillis,
    chain: Mutex<Chain>,
    /// Requests and calls the recording had no answer to.
    misses: Mutex<Vec<String>>,
    /// Calls the recording had no answer to, answered from the chain it shows.
    modelled: Mutex<Vec<String>>,
    /// Polymarket answers a scenario added, by request key, ahead of the recording's.
    added: Mutex<BTreeMap<String, Reply>>,
    /// RPC calls answered and not yet received by the app, by [`call_key`]: when each answer
    /// is due, and the call's method and params.
    calls: Mutex<HashMap<String, (UtcMillis, String)>>,
}

impl Shared {
    /// Milliseconds since the recording started, on the replay's clock.
    fn offset(&self) -> u64 {
        u64::try_from(
            self.clock
                .now()
                .saturating_duration_since(self.started)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    /// The app received the answer to the call `key`.
    fn answered(&self, key: &str) {
        lock(&self.calls).remove(key);
    }

    /// The calls whose answers are due by now and not yet received.
    fn due_calls(&self) -> Vec<String> {
        let now = self.clock.now();
        lock(&self.calls)
            .values()
            .filter(|(due, _)| *due <= now)
            .map(|(_, call)| call.clone())
            .collect()
    }

    fn missed(&self, what: String) {
        let at = self.offset();
        lock(&self.misses).push(format!("{at} ms: {what}"));
    }

    fn modelled(&self, what: String) {
        let at = self.offset();
        lock(&self.modelled).push(format!("{at} ms: {what}"));
    }
}

/// The recorded answers to one RPC method: each params asked with every answer and its arrival.
type RecordedCalls = Vec<(Value, Vec<(u64, RpcReply)>)>;

/// A fake's handler of one Polymarket path.
type PathHandler = Box<dyn Fn(&Request) -> Reply + Send + Sync>;

/// The most a recorded RPC answer is held back to arrive when it did, in virtual time: a call
/// made earlier than recorded by more than a recorded answer's latency is not kept waiting for it.
const MAX_LATENCY: Duration = Duration::from_secs(1);

/// One recorded provider's HTTP answers: its own, then the other providers' (chain data is the
/// same whichever provider a call goes to, and the app may pick another one than live).
struct RpcAnswers {
    label: String,
    calls: BTreeMap<String, RecordedCalls>,
    others: BTreeMap<String, RecordedCalls>,
    shared: Arc<Shared>,
}

/// Every recorded RPC answer of the providers `take` accepts, by method and params.
fn recorded_calls(
    recording: &Recording,
    take: impl Fn(&str) -> bool,
) -> BTreeMap<String, RecordedCalls> {
    let mut calls: BTreeMap<String, RecordedCalls> = BTreeMap::new();
    for entry in &recording.http {
        let HttpSource::Rpc(label) = &entry.source else {
            continue;
        };
        if !take(label) {
            continue;
        }
        let Some(call) = entry.rpc.first() else {
            continue;
        };
        let method = calls.entry(call.method.clone()).or_default();
        let reply = rpc_reply(entry);
        match method.iter_mut().find(|(params, _)| *params == call.params) {
            Some((_, answers)) => answers.push((entry.t, reply)),
            None => method.push((call.params.clone(), vec![(entry.t, reply)])),
        }
    }
    calls
}

impl RpcAnswers {
    fn of(recording: &Recording, label: &str, shared: &Arc<Shared>) -> Self {
        Self {
            label: label.to_owned(),
            calls: recorded_calls(recording, |other| other == label),
            others: recorded_calls(recording, |other| other != label),
            shared: Arc::clone(shared),
        }
    }

    /// The answer to `method` with `params`, and when it arrived in the recording, since the
    /// start, when it was recorded.
    fn reply(&self, method: &str, params: &Value) -> (RpcReply, Option<u64>) {
        let shared = &self.shared;
        let at = shared.offset();
        let recorded = [&self.calls, &self.others]
            .into_iter()
            .find_map(|calls| calls.get(method)?.iter().find(|(asked, _)| asked == params))
            .and_then(|(_, answers)| answer_at(answers, at))
            .map(|(t, reply)| (t, reply.clone()));
        let arrived = recorded.as_ref().map(|(t, _)| *t);
        let chain = lock(&shared.chain);
        let label = &self.label;
        let reply = match (method, recorded.map(|(_, reply)| reply)) {
            ("eth_getLogs", Some(RpcReply::Result(answer))) => {
                RpcReply::Result(chain.logs(&params[0], Some(&answer)))
            }
            ("eth_getLogs", None) => {
                shared.modelled(format!("{label} eth_getLogs {params}"));
                RpcReply::Result(chain.logs(&params[0], None))
            }
            ("eth_getTransactionReceipt", Some(RpcReply::Result(answer))) => {
                let tx = params[0].as_str().unwrap_or_default();
                RpcReply::Result(chain.receipt(tx, Some(&answer)).unwrap_or(Value::Null))
            }
            ("eth_getTransactionReceipt", None) => {
                let tx = params[0].as_str().unwrap_or_default();
                match chain.receipt(tx, None) {
                    Some(receipt) => {
                        shared.modelled(format!("{label} eth_getTransactionReceipt {params}"));
                        RpcReply::Result(receipt)
                    }
                    None => {
                        shared.missed(format!("{label} eth_getTransactionReceipt {params}"));
                        RpcReply::Result(Value::Null)
                    }
                }
            }
            (method @ ("eth_getBlockByNumber" | "eth_getBlockByHash"), None) => {
                match chain.header(&params[0], method == "eth_getBlockByHash") {
                    Some(header) => {
                        shared.modelled(format!("{label} {method} {params}"));
                        RpcReply::Result(header)
                    }
                    None => {
                        shared.missed(format!("{label} {method} {params}"));
                        not_recorded()
                    }
                }
            }
            ("eth_call", None) => match chain.balances(params) {
                Some(answer) => {
                    shared.modelled(format!("{label} eth_call {params}"));
                    RpcReply::Result(Value::String(answer))
                }
                None => {
                    shared.missed(format!("{label} eth_call {params}"));
                    not_recorded()
                }
            },
            (_, Some(reply)) => reply,
            (method, None) => {
                shared.missed(format!("{label} {method} {params}"));
                not_recorded()
            }
        };
        drop(chain);
        (reply, arrived)
    }

    /// The answer to the call `key` of `method` with `params` and when it is due: when it
    /// arrived in the recording, [`MAX_LATENCY`] after now at most, so a sweep takes as long in
    /// virtual time as it did live.
    fn timed(&self, key: String, method: &str, params: &Value) -> (RpcReply, Option<UtcMillis>) {
        let (reply, arrived) = self.reply(method, params);
        let shared = &self.shared;
        let now = shared.clock.now();
        let due = arrived.map(|arrived| {
            shared
                .started
                .saturating_add(Duration::from_millis(arrived))
                .min(now.saturating_add(MAX_LATENCY))
        });
        lock(&shared.calls).insert(
            key,
            (due.unwrap_or(now).max(now), format!("{method} {params}")),
        );
        (reply, due)
    }
}

fn not_recorded() -> RpcReply {
    RpcReply::Error {
        code: NOT_RECORDED,
        message: "not in the recording".to_owned(),
    }
}

/// Answers every recorded Polymarket path of `source` through `on`.
fn serve_http(
    recording: &Recording,
    source: &HttpSource,
    shared: &Arc<Shared>,
    on: &dyn Fn(&str, PathHandler),
) {
    let mut by_path: BTreeMap<String, BTreeMap<String, Vec<(u64, Reply)>>> = BTreeMap::new();
    for entry in recording
        .http
        .iter()
        .filter(|entry| entry.source == *source)
    {
        let Some(path) = &entry.path else {
            continue;
        };
        by_path
            .entry(path.clone())
            .or_default()
            .entry(request_key(path, &entry.query))
            .or_default()
            .push((entry.t, http_reply(entry)));
    }
    for (path, requests) in by_path {
        let shared = Arc::clone(shared);
        let source = source.to_string();
        let rows = token_rows(&requests);
        on(
            &path,
            Box::new(move |request| {
                let key = request_key(&request.path, &request.query);
                if let Some(added) = lock(&shared.added).get(&key) {
                    return added.clone();
                }
                match requests
                    .get(&key)
                    .and_then(|answers| answer_at(answers, shared.offset()))
                {
                    Some((_, reply)) => reply.clone(),
                    None if !rows.is_empty() && request.path == "/v2/tokens" => {
                        shared.modelled(format!("{source} {key}"));
                        tokens_answer(&rows, request)
                    }
                    None => {
                        shared.missed(format!("{source} {key}"));
                        Reply::Body {
                            status: 404,
                            headers: Vec::new(),
                            body: Vec::new(),
                        }
                    }
                }
            }),
        );
    }
}

/// Every `/v2/tokens` row the recorded answers `requests` hold, by token id.
fn token_rows(requests: &BTreeMap<String, Vec<(u64, Reply)>>) -> BTreeMap<String, Value> {
    let mut rows = BTreeMap::new();
    for (_, reply) in requests.values().flatten() {
        let Reply::Body { body, .. } = reply else {
            continue;
        };
        let Ok(page) = serde_json::from_slice::<Value>(body) else {
            continue;
        };
        for row in page["data"].as_array().map_or(&[][..], Vec::as_slice) {
            if let Some(id) = row["token_id"].as_str() {
                rows.insert(id.to_owned(), row.clone());
            }
        }
    }
    rows
}

/// A `/v2/tokens` answer to a request for several tokens the recording saw asked one at a time
/// (the resolver batches what arrives within its window, which a replay's timing can change):
/// the recorded rows of those it knows.
fn tokens_answer(rows: &BTreeMap<String, Value>, request: &Request) -> Reply {
    let found: Vec<Value> = request
        .query
        .iter()
        .filter(|(name, _)| name == "token_id")
        .flat_map(|(_, ids)| ids.split(','))
        .filter_map(|id| rows.get(id).cloned())
        .collect();
    Reply::Body {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: json!({"data": found}).to_string().into_bytes(),
    }
}

// ---- the replay's tap ----

/// What the replay's tap follows: the frames it pushed until the app's readers receive them, and
/// the app's requests until they end.
struct Pushed {
    clock: Arc<dyn Clock>,
    shared: Arc<Shared>,
    /// Pushed frames not yet received, by [`frame_key`].
    frames: Mutex<HashMap<String, Expected>>,
    /// Frames a reader dropped for want of room: lost, so the replay fails.
    lost: AtomicU64,
    /// The app's Polymarket requests in flight, by URL: its cache buster makes each unique.
    requests: Mutex<HashMap<String, u64>>,
}

/// How many copies of one pushed frame are still to arrive.
#[derive(Debug, Default)]
struct Expected {
    /// Copies sent less copies received; below zero while a push is still counting its sockets.
    copies: i64,
    /// A push of it is under way: copies may arrive before it knows how many it sent.
    open: bool,
}

/// The key a pushed frame is followed by: an `eth_subscription` notification's result, which the
/// fake RPC wraps with its own subscription id, else the text as sent.
fn frame_key(text: &str) -> String {
    if text.contains("\"eth_subscription\"")
        && let Ok(notification) = serde_json::from_str::<Value>(text)
        && notification["method"] == "eth_subscription"
    {
        return notification["params"]["result"].to_string();
    }
    text.to_owned()
}

/// An RPC call's key: the provider's URL and the call's JSON-RPC id, which the app numbers
/// apart for every call to a provider. Two calls of one method and params can be in flight at
/// once, each due at another time, so the method and params are no key.
fn call_key(url: &str, id: &Value) -> String {
    format!("{} {id}", url.trim_end_matches('/'))
}

impl Pushed {
    /// A push of the frame `key` starts: copies that arrive now count.
    fn open(&self, key: &str) {
        lock(&self.frames).entry(key.to_owned()).or_default().open = true;
    }

    /// The push of `key` ended, having sent `copies`.
    fn sent(&self, key: &str, copies: usize) {
        let mut frames = lock(&self.frames);
        let expected = frames.entry(key.to_owned()).or_default();
        expected.copies = expected
            .copies
            .saturating_add(i64::try_from(copies).unwrap_or(i64::MAX));
        expected.open = false;
        if expected.copies == 0 {
            frames.remove(key);
        }
    }

    /// Pushed copies not received yet.
    fn unreceived(&self) -> i64 {
        lock(&self.frames)
            .values()
            .map(|expected| expected.copies.max(0))
            .sum()
    }
}

impl Tap for Pushed {
    fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    fn request(&self, request: &TappedRequest<'_>) {
        if !request.rpc {
            *lock(&self.requests)
                .entry(request.url.to_string())
                .or_default() += 1;
        }
    }

    fn http(&self, exchange: &TappedHttp<'_>) {
        if exchange.rpc {
            let call = exchange
                .request_body
                .and_then(|body| serde_json::from_slice::<Value>(body).ok());
            if let Some(call) = call {
                self.shared
                    .answered(&call_key(exchange.url.as_str(), &call["id"]));
            }
            return;
        }
        let mut requests = lock(&self.requests);
        let url = exchange.url.to_string();
        if let Some(count) = requests.get_mut(&url) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                requests.remove(&url);
            }
        }
    }

    fn frame(&self, frame: &TappedFrame<'_>) {
        let TappedPayload::Text(text) = frame.payload else {
            return;
        };
        let key = frame_key(text);
        let mut frames = lock(&self.frames);
        // A frame no push is waiting for is one the fakes sent by themselves (a `PONG`, an RPC
        // answer), or a copy of a pushed frame the app took already: not counted.
        if let Some(expected) = frames.get_mut(&key)
            && (expected.open || expected.copies > 0)
        {
            expected.copies -= 1;
            if expected.copies == 0 && !expected.open {
                frames.remove(&key);
            }
        }
    }

    fn reader_dropped(&self, dropped: u64) {
        self.lost.fetch_add(dropped, Ordering::AcqRel);
    }
}

// ---- the replay ----

/// What a replay adds to the recording's setup: more rules, saved the same way and routed to the
/// fake Discord too, and more source parts.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Rule bodies (`polyzing.rule/v1`) besides the recording's; their `routes` are replaced.
    pub extra_rules: Vec<Value>,
    /// Source parts besides [`RECORDED_PARTS`], such as the failover poller, which the recording
    /// ran without.
    pub extra_parts: Vec<SourcePart>,
    /// Whether every rule also routes to a signed webhook, whose payloads carry the committed
    /// `polyzing.event/v1` event ([`Replay::webhook_until`]).
    pub webhook: bool,
}

/// One alert of the replay's rules, read back after it ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replayed {
    /// The alert as the recording's `alerts.jsonl` writes it.
    pub line: AlertLine,
    /// Its transitions' types in order, such as `alert.fired`.
    pub transitions: Vec<String>,
    /// Its finality, such as `final`.
    pub finality: String,
    /// The firing transition's facts.
    pub facts: Map<String, Value>,
    /// The latest transition's facts, such as an update's.
    pub latest_facts: Map<String, Value>,
}

/// What a replay produced.
#[derive(Debug)]
pub struct Outcome {
    /// The alerts of the replayed rules (the built-in system rule's left out), sorted by line.
    pub alerts: Vec<Replayed>,
    /// Requests and calls neither the recording nor the chain it shows could answer.
    pub misses: Vec<String>,
    /// Calls the recording had no answer to, answered from the chain it shows.
    pub modelled: Vec<String>,
    /// Recorded frames that reached no socket, such as those of a frozen provider.
    pub unrouted: Vec<String>,
    /// What the fake Discord received.
    pub discord: Vec<Received>,
}

impl Outcome {
    /// The alert lines, sorted, as `alerts.jsonl` holds them.
    #[must_use]
    pub fn lines(&self) -> Vec<AlertLine> {
        let mut lines: Vec<AlertLine> =
            self.alerts.iter().map(|alert| alert.line.clone()).collect();
        lines.sort();
        lines
    }
}

/// A push a scenario scheduled: a log to every log subscription whose filter takes it.
#[derive(Clone, Debug)]
struct Scheduled {
    log: Value,
}

/// The fakes a replay plays into.
struct Fakes {
    data: FakeDataApi,
    gamma: FakeGamma,
    clob: FakeClob,
    /// One per recorded provider, in the recording's order.
    rpc: Vec<FakeRpc>,
    discord: FakeDiscord,
    webhook: FakeWebhook,
}

/// A recording replayed into fresh fakes through `run_with` (see the module docs).
pub struct Replay {
    recording: Arc<Recording>,
    manual: ManualClock,
    clock: Arc<dyn Clock>,
    shared: Arc<Shared>,
    fakes: Fakes,
    _dir: TempDir,
    pairs: Vec<(String, String)>,
    app: Option<InProcess>,
    tenant: TenantId,
    tap: Arc<Pushed>,
    guard: Option<TapGuard>,
    /// The next recorded frame.
    next: usize,
    /// Pushes a scenario scheduled, by time since the start and order.
    scheduled: BTreeMap<(u64, u64), Scheduled>,
    /// Pushes scheduled so far: the next one's order, unique even after earlier ones went out.
    scheduled_count: u64,
    /// Recorded live logs a scenario keeps back, by transaction and log index.
    skipped: BTreeSet<(String, String)>,
    /// The fake subscription's params each recorded subscription stands for.
    standing: HashMap<String, Value>,
    /// Every result each recorded subscription brought.
    brought: HashMap<String, Vec<Value>>,
    /// Frames that reached no socket.
    unrouted: Vec<String>,
    /// Whether chain frames went out since the app last settled: taken is not applied yet.
    chain_pushed: bool,
    /// Whether a timer fired since the app last settled: woken is not handled yet.
    timers_fired: bool,
    /// Recorded notifications whose subscription has no stand-in yet, in order.
    held: VecDeque<Held>,
    /// Whether every provider is frozen.
    frozen: bool,
}

/// A recorded notification held back until the app subscribes.
struct Held {
    subscription: String,
    result: Value,
    seq: u64,
}

impl Replay {
    /// Sets up fresh fakes and the app for `recording` (see the module docs) and starts it, the
    /// clock at the recording's start; nothing is replayed yet.
    ///
    /// # Errors
    ///
    /// [`ReplayError`] when a fake, the app, the setup or the tap fails.
    pub async fn start(recording: Arc<Recording>, options: &Options) -> Result<Self, ReplayError> {
        let started = UtcMillis::from_millis(recording.manifest.started_at);
        let manual = ManualClock::new(started);
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        let shared = Arc::new(Shared {
            clock: Arc::clone(&clock),
            started,
            chain: Mutex::new(Chain::of(&recording)),
            misses: Mutex::new(Vec::new()),
            modelled: Mutex::new(Vec::new()),
            added: Mutex::new(BTreeMap::new()),
            calls: Mutex::new(HashMap::new()),
        });
        let fakes = spawn_fakes(&recording, &clock, &shared).await?;
        let dir = TempDir::new()?;
        let pairs = env_pairs(&fakes, &dir.path().join("data"), &options.extra_parts);
        let made = owner_setup(&pairs, &clock, &fakes.webhook.url(WEBHOOK_PATH)).await?;
        fakes
            .webhook
            .trust(&made.secret)
            .map_err(|error| ReplayError::App(format!("the webhook secret: {error}")))?;
        let tenant = save_rules(&recording, &pairs, &clock, &made, options).await?;
        let tap = Arc::new(Pushed {
            clock: Arc::clone(&clock),
            shared: Arc::clone(&shared),
            frames: Mutex::new(HashMap::new()),
            lost: AtomicU64::new(0),
            requests: Mutex::new(HashMap::new()),
        });
        let guard = tap::install(Arc::clone(&tap) as Arc<dyn Tap>)?;
        let app = InProcess::start(pairs.clone(), Arc::clone(&clock)).await?;
        let brought = brought(&recording);
        Ok(Self {
            recording,
            manual,
            clock,
            shared,
            fakes,
            _dir: dir,
            pairs,
            app: Some(app),
            tenant,
            tap,
            guard: Some(guard),
            next: 0,
            scheduled: BTreeMap::new(),
            scheduled_count: 0,
            skipped: BTreeSet::new(),
            standing: HashMap::new(),
            brought,
            unrouted: Vec::new(),
            chain_pushed: true,
            timers_fired: true,
            held: VecDeque::new(),
            frozen: false,
        })
    }

    /// The replay's clock.
    #[must_use]
    pub const fn clock(&self) -> &ManualClock {
        &self.manual
    }

    /// The recording being replayed.
    #[must_use]
    pub fn recording(&self) -> &Recording {
        &self.recording
    }

    /// The fake Data API, for a scenario's own answers.
    #[must_use]
    pub const fn data_api(&self) -> &FakeDataApi {
        &self.fakes.data
    }

    /// The app's environment, fakes included.
    #[must_use]
    pub fn env(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// Answers the Polymarket request `path` with `query` (the cache buster aside) with
    /// `reply` from now on, ahead of the recording.
    pub fn answer(&self, path: &str, query: &[(String, String)], reply: Reply) {
        lock(&self.shared.added).insert(request_key(path, query), reply);
    }

    /// Applies `edit` to every RPC answer from now on (see [`ChainEdit`]).
    pub fn edit_chain(&self, edit: impl FnOnce(&mut ChainEdit)) {
        edit(&mut lock(&self.shared.chain).edit);
    }

    /// Keeps the recorded live log of transaction `tx` at `log_index` (hex quantity) from
    /// every socket.
    pub fn skip_live_log(&mut self, tx: &str, log_index: &str) {
        self.skipped
            .insert((tx.to_lowercase(), log_index.to_lowercase()));
    }

    /// Pushes `log` at `at` since the recording started to every log subscription whose filter
    /// takes it, after the recorded frames of that moment.
    pub fn schedule_log(&mut self, at: Duration, log: Value) {
        let at = u64::try_from(at.as_millis()).unwrap_or(u64::MAX);
        let order = self.scheduled_count;
        self.scheduled_count = self.scheduled_count.saturating_add(1);
        self.scheduled.insert((at, order), Scheduled { log });
    }

    /// The `polyzing.alert/v1` payloads the webhook received ([`Options::webhook`]), once
    /// `done` holds for them. Deliveries go out in real time whatever the replay's clock, so
    /// this waits in real time too, without moving the clock.
    ///
    /// # Errors
    ///
    /// [`ReplayError::Stuck`] when `done` never holds within the patience;
    /// [`ReplayError::App`] for a body that is not JSON.
    pub async fn webhook_until(
        &self,
        done: impl Fn(&[Value]) -> bool,
    ) -> Result<Vec<Value>, ReplayError> {
        let deadline = SystemClock.now().saturating_add(PATIENCE);
        loop {
            let received = payloads(&self.fakes.webhook.received())?;
            if done(&received) {
                return Ok(received);
            }
            if SystemClock.now() >= deadline {
                return Err(ReplayError::Stuck(format!(
                    "the webhook payloads awaited; {} came",
                    received.len()
                )));
            }
            SystemClock.sleep(SETTLE_SAMPLE).await;
        }
    }

    /// Freezes every RPC provider: sockets stay open, nothing is answered or notified (HTTP calls
    /// wait until thawed), and the recorded frames due meanwhile reach no socket.
    pub fn freeze_rpc(&mut self) {
        for rpc in &self.fakes.rpc {
            rpc.freeze();
        }
        self.frozen = true;
    }

    /// Ends [`Replay::freeze_rpc`].
    pub fn thaw_rpc(&mut self) {
        for rpc in &self.fakes.rpc {
            rpc.thaw();
        }
        self.frozen = false;
    }

    /// Every recorded live log (`eth_subscription` result with topics), with its time since the
    /// start, in arrival order.
    #[must_use]
    pub fn live_logs(&self) -> Vec<(Duration, Value)> {
        self.recording
            .ws
            .iter()
            .filter_map(|entry| {
                let result = notification(entry.data.as_deref()?)?.1;
                result.get("topics")?;
                Some((Duration::from_millis(entry.t), result))
            })
            .collect()
    }

    /// Every recorded head with its time since the start, in arrival order.
    #[must_use]
    pub fn live_heads(&self) -> Vec<(Duration, Value)> {
        self.recording
            .ws
            .iter()
            .filter_map(|entry| {
                let result = notification(entry.data.as_deref()?)?.1;
                result.get("number")?;
                Some((Duration::from_millis(entry.t), result))
            })
            .collect()
    }

    /// Replays every frame and scheduled push due within `until` since the start, then moves the
    /// clock to it.
    ///
    /// # Errors
    ///
    /// [`ReplayError::Stuck`] when the app does not take a frame or subscribe within the patience.
    pub async fn play_until(&mut self, until: Duration) -> Result<(), ReplayError> {
        let until = u64::try_from(until.as_millis()).unwrap_or(u64::MAX);
        loop {
            let recorded = self
                .recording
                .ws
                .get(self.next)
                .map(|entry| entry.t)
                .filter(|t| *t <= until);
            let scheduled = self
                .scheduled
                .first_key_value()
                .map(|((t, _), _)| *t)
                .filter(|t| *t <= until);
            match (recorded, scheduled) {
                (None, None) => break,
                (Some(t), Some(s)) if s < t => self.push_scheduled(s).await?,
                (None, Some(s)) => self.push_scheduled(s).await?,
                (Some(t), _) => {
                    self.advance_to(t).await?;
                    self.push_recorded().await?;
                }
            }
        }
        self.advance_to(until).await
    }

    /// Replays the whole recording, then lets `after` pass so the last frames' work is done.
    ///
    /// # Errors
    ///
    /// As [`Replay::play_until`].
    pub async fn play_all(&mut self, after: Duration) -> Result<(), ReplayError> {
        let end = Duration::from_millis(self.recording.manifest.duration_ms);
        self.play_until(end.saturating_add(after)).await
    }

    /// Stops the app, uninstalls the tap and reads the alerts back.
    ///
    /// # Errors
    ///
    /// [`ReplayError`] when the app ended badly or the store cannot be read.
    pub async fn finish(mut self) -> Result<Outcome, ReplayError> {
        self.settle().await?;
        let held = std::mem::take(&mut self.held);
        self.unrouted.extend(
            held.iter()
                .map(|held| format!("ws {}: no subscription took it", held.seq)),
        );
        if let Some(app) = self.app.take() {
            app.stop()
                .await?
                .map_err(|error| ReplayError::App(error.to_string()))?;
        }
        drop(self.guard.take());
        let cfg =
            Config::from_env(&Env::from_pairs(self.pairs.clone())).map_err(HarnessError::from)?;
        let store = SqliteStore::open(&cfg.core.database_path(), Arc::clone(&self.clock)).await?;
        let read = read_alerts(&store, self.tenant).await;
        let closed = store.close().await;
        let alerts = read?;
        closed?;
        let misses = lock(&self.shared.misses).clone();
        let modelled = lock(&self.shared.modelled).clone();
        Ok(Outcome {
            alerts,
            misses,
            modelled,
            unrouted: std::mem::take(&mut self.unrouted),
            discord: self.fakes.discord.received(),
        })
    }

    // --- stepping ---

    /// Moves the clock to `t` since the start, a step at a time, each once the app has settled.
    async fn advance_to(&mut self, t: u64) -> Result<(), ReplayError> {
        let due = self.shared.started.saturating_add(Duration::from_millis(t));
        loop {
            let now = self.manual.now();
            if now >= due {
                return Ok(());
            }
            self.settle().await?;
            if !self.held.is_empty() {
                self.release_held();
                self.settle().await?;
            }
            let step = due.saturating_duration_since(now).min(STEP);
            let sleeping = self.manual.pending_sleepers();
            self.manual.advance(step);
            if self.manual.pending_sleepers() < sleeping {
                self.timers_fired = true;
            }
        }
    }

    /// Waits until the app received and took every frame pushed so far, got every answer due,
    /// and, after chain frames or timers, applied and handled them ([`Replay::acknowledged`]):
    /// before the clock moves and before a chain frame goes out, since the chain task does not
    /// prefer its timers to its feed as the CLOB shard does.
    async fn settle(&mut self) -> Result<(), ReplayError> {
        let mut busy =
            std::mem::take(&mut self.chain_pushed) | std::mem::take(&mut self.timers_fired);
        loop {
            self.taken().await?;
            let answered = self.answered().await?;
            if !busy && !answered {
                return Ok(());
            }
            // What the app took or got may start more: look again once it is handled.
            self.acknowledged().await;
            busy = false;
        }
    }

    /// Waits until the app's readers received every frame pushed so far and its consumers took
    /// every frame received. A frame a reader dropped fails the replay.
    async fn taken(&self) -> Result<(), ReplayError> {
        let deadline = SystemClock.now().saturating_add(PATIENCE);
        let mut looks: u32 = 0;
        loop {
            let lost = self.tap.lost.load(Ordering::Acquire);
            if lost > 0 {
                return Err(ReplayError::Lost(format!(
                    "{lost} frames a reader had no room for"
                )));
            }
            // Received first: a reader counts a frame in the tap's progress before it reports it,
            // so once every pushed frame is reported, the progress read after covers them all.
            let unreceived = self.tap.unreceived();
            if unreceived == 0 && tap::frame_progress().caught_up() {
                return Ok(());
            }
            if SystemClock.now() >= deadline {
                return Err(ReplayError::Stuck(format!(
                    "the app to take every frame: {unreceived} pushed not received, {:?}",
                    tap::frame_progress()
                )));
            }
            looks = looks.saturating_add(1);
            if looks < 64 {
                tokio::task::yield_now().await;
            } else {
                SystemClock.sleep(SETTLE_SAMPLE).await;
            }
        }
    }

    /// Waits until every Polymarket request the app started has ended and the app got every RPC
    /// answer already due: the fakes answer the former at once, and the app's lookups wait on
    /// the clock. Whether any was outstanding. One still outstanding after [`PATIENCE`] fails
    /// the replay.
    async fn answered(&self) -> Result<bool, ReplayError> {
        let deadline = SystemClock.now().saturating_add(PATIENCE);
        let mut waited = false;
        loop {
            let requests: Vec<String> = lock(&self.tap.requests).keys().cloned().collect();
            let calls = self.shared.due_calls();
            if requests.is_empty() && calls.is_empty() {
                return Ok(waited);
            }
            if SystemClock.now() >= deadline {
                return Err(ReplayError::Stuck(format!(
                    "the app's requests to end: {requests:?}, calls {calls:?}"
                )));
            }
            waited = true;
            SystemClock.sleep(SETTLE_SAMPLE).await;
        }
    }

    /// Waits until the app has applied the chain frames it took and handled the timers that
    /// fired. The app's acknowledgement of both plugs in here (the seam amendment U38 requested);
    /// until it lands, a heuristic: the clock's sleepers stop changing for [`SETTLE_SAMPLES`]
    /// samples in a row, [`SETTLE_LIMIT`] at most, as every task that was busy is back at a wait.
    async fn acknowledged(&self) {
        let limit = SystemClock.now().saturating_add(SETTLE_LIMIT);
        let mut seen = self.manual.pending_sleepers();
        let mut still = 0;
        while still < SETTLE_SAMPLES && SystemClock.now() < limit {
            SystemClock.sleep(SETTLE_SAMPLE).await;
            let now = self.manual.pending_sleepers();
            if now == seen {
                still += 1;
            } else {
                (seen, still) = (now, 0);
            }
        }
    }

    async fn push_recorded(&mut self) -> Result<(), ReplayError> {
        let Some(entry) = self.recording.ws.get(self.next).cloned() else {
            return Ok(());
        };
        self.next += 1;
        let (WsKind::Text, Some(data)) = (entry.kind, entry.data.as_deref()) else {
            return Ok(());
        };
        match entry.source {
            WsSource::Clob if data == "PONG" => Ok(()),
            WsSource::Clob => self.push_clob(data).await,
            WsSource::Rpc => {
                let Some((subscription, result)) = notification(data) else {
                    // A subscribe answer: the fake gives its own.
                    return Ok(());
                };
                let key = (
                    result["transactionHash"]
                        .as_str()
                        .unwrap_or_default()
                        .to_lowercase(),
                    result["logIndex"]
                        .as_str()
                        .unwrap_or_default()
                        .to_lowercase(),
                );
                if result.get("topics").is_some() && self.skipped.contains(&key) {
                    return Ok(());
                }
                self.push_rpc(&subscription, result, entry.seq).await
            }
        }
    }

    async fn push_clob(&mut self, data: &str) -> Result<(), ReplayError> {
        let token = self
            .recording
            .manifest
            .inputs
            .book_token
            .clone()
            .unwrap_or_default();
        let deadline = SystemClock.now().saturating_add(PATIENCE);
        loop {
            self.tap.open(data);
            let sent = self
                .fakes
                .clob
                .send(|messages| subscribes(messages, &token), data);
            self.tap.sent(data, sent);
            if sent > 0 {
                return Ok(());
            }
            if SystemClock.now() >= deadline {
                return Err(ReplayError::Stuck(format!(
                    "a CLOB socket watching {token}: {:?}",
                    self.fakes.clob.messages()
                )));
            }
            SystemClock.sleep(SETTLE_SAMPLE).await;
        }
    }

    /// Pushes a recorded notification of `subscription` to the fake subscription standing for it,
    /// or holds it back until one stands for it: the app may subscribe later on the replay's
    /// clock than it did live, since answers come at their recorded times.
    async fn push_rpc(
        &mut self,
        subscription: &str,
        result: Value,
        seq: u64,
    ) -> Result<(), ReplayError> {
        if self.frozen() {
            self.unrouted
                .push(format!("ws {seq}: every provider frozen"));
            return Ok(());
        }
        self.settle().await?;
        if !self
            .held
            .iter()
            .any(|held| held.subscription == subscription)
        {
            if let Some(params) = self.stand_in(subscription, &result) {
                self.notify(&params, result, seq);
                return Ok(());
            }
            self.acknowledged().await;
        }
        self.held.push_back(Held {
            subscription: subscription.to_owned(),
            result,
            seq,
        });
        self.release_held();
        Ok(())
    }

    /// Pushes the held notifications whose subscription now has a stand-in, each subscription's
    /// in order.
    fn release_held(&mut self) {
        let mut waiting = BTreeSet::new();
        for held in std::mem::take(&mut self.held) {
            let params = if waiting.contains(&held.subscription) {
                None
            } else {
                self.stand_in(&held.subscription, &held.result)
            };
            match params {
                Some(params) => self.notify(&params, held.result, held.seq),
                None => {
                    waiting.insert(held.subscription.clone());
                    self.held.push_back(held);
                }
            }
        }
    }

    /// Sends `result` to every fake subscription with `params`.
    fn notify(&mut self, params: &Value, result: Value, seq: u64) {
        let key = result.to_string();
        self.tap.open(&key);
        let sent: usize = self
            .fakes
            .rpc
            .iter()
            .map(|rpc| rpc.notify(|live| live == params, result.clone()))
            .sum();
        if sent == 0 {
            self.unrouted
                .push(format!("ws {seq}: its subscription is gone"));
        }
        self.tap.sent(&key, sent);
        self.chain_pushed = true;
    }

    async fn push_scheduled(&mut self, at: u64) -> Result<(), ReplayError> {
        self.advance_to(at).await?;
        let Some((_, Scheduled { log })) = self.scheduled.pop_first() else {
            return Ok(());
        };
        if self.frozen() {
            self.unrouted
                .push(format!("scheduled log at {at} ms: every provider frozen"));
            return Ok(());
        }
        self.settle().await?;
        let key = log.to_string();
        self.tap.open(&key);
        let sent: usize = self
            .fakes
            .rpc
            .iter()
            .map(|rpc| {
                rpc.notify(
                    |live| live[0] == "logs" && filter_takes(&live[1], &log),
                    log.clone(),
                )
            })
            .sum();
        if sent == 0 {
            self.unrouted.push(format!(
                "scheduled log at {at} ms: no subscription takes it"
            ));
        }
        self.tap.sent(&key, sent);
        self.chain_pushed = true;
        Ok(())
    }

    const fn frozen(&self) -> bool {
        self.frozen
    }

    /// The live fake subscription's params standing for the recorded `subscription`, which
    /// brought `result`.
    fn stand_in(&mut self, subscription: &str, result: &Value) -> Option<Value> {
        if let Some(params) = self.standing.get(subscription) {
            return Some(params.clone());
        }
        let live: BTreeSet<String> = self
            .fakes
            .rpc
            .iter()
            .flat_map(FakeRpc::subscriptions)
            .map(|params| params.to_string())
            .collect();
        let live: Vec<Value> = live
            .iter()
            .filter_map(|text| serde_json::from_str(text).ok())
            .collect();
        let candidates: Vec<&Value> = if result.get("topics").is_some() {
            let brought = self
                .brought
                .get(subscription)
                .map_or(&[][..], Vec::as_slice);
            live.iter()
                .filter(|params| {
                    params[0] == "logs" && brought.iter().all(|log| filter_takes(&params[1], log))
                })
                .collect()
        } else {
            live.iter()
                .filter(|params| params[0] == "newHeads")
                .collect()
        };
        match candidates.as_slice() {
            [one] => {
                self.standing
                    .insert(subscription.to_owned(), (*one).clone());
                Some((*one).clone())
            }
            _ => None,
        }
    }
}

/// The subscription and result of a JSON-RPC `eth_subscription` frame.
fn notification(data: &str) -> Option<(String, Value)> {
    if !data.contains("\"eth_subscription\"") {
        return None;
    }
    let mut frame: Value = serde_json::from_str(data).ok()?;
    let subscription = frame["params"]["subscription"].as_str()?.to_owned();
    Some((subscription, frame["params"]["result"].take()))
}

/// Every result each recorded subscription brought.
fn brought(recording: &Recording) -> HashMap<String, Vec<Value>> {
    let mut brought: HashMap<String, Vec<Value>> = HashMap::new();
    for entry in &recording.ws {
        if let Some((subscription, result)) = entry.data.as_deref().and_then(notification) {
            brought.entry(subscription).or_default().push(result);
        }
    }
    brought
}

/// Whether a CLOB socket's messages so far leave `token` subscribed.
fn subscribes(messages: &[Value], token: &str) -> bool {
    let mut subscribed = false;
    for message in messages {
        let names = message["assets_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(token)));
        if names {
            subscribed = message["operation"] != "unsubscribe";
        }
    }
    subscribed
}

async fn spawn_fakes(
    recording: &Recording,
    clock: &Arc<dyn Clock>,
    shared: &Arc<Shared>,
) -> Result<Fakes, ReplayError> {
    let data = FakeDataApi::spawn().await?;
    let gamma = FakeGamma::spawn().await?;
    gamma.set_resets(false);
    let clob = FakeClob::spawn(Arc::clone(clock)).await?;
    let mut rpc = Vec::new();
    for provider in &recording.manifest.providers {
        let fake = FakeRpc::spawn(Arc::clone(clock)).await?;
        let answers = RpcAnswers::of(recording, &provider.label, shared);
        let url = fake.http_url();
        fake.on_other_http_calls(move |id, method, params| {
            answers.timed(call_key(&url, id), method, params)
        });
        rpc.push(fake);
    }
    serve_http(recording, &HttpSource::DataApi, shared, &|path, reply| {
        data.on(path, reply)
    });
    serve_http(recording, &HttpSource::Gamma, shared, &|path, reply| {
        gamma.on(path, reply)
    });
    let books: Vec<(u64, Reply)> = recording
        .http
        .iter()
        .filter(|entry| {
            entry.source == HttpSource::ClobRest && entry.path.as_deref() == Some("/books")
        })
        .map(|entry| (entry.t, http_reply(entry)))
        .collect();
    let for_books = Arc::clone(shared);
    clob.on_books(move |_| {
        answer_at(&books, for_books.offset())
            .map(|(_, reply)| reply.clone())
            .unwrap_or_else(|| {
                for_books.missed("clob_rest /books".to_owned());
                Reply::Body {
                    status: 404,
                    headers: Vec::new(),
                    body: Vec::new(),
                }
            })
    });
    let discord = FakeDiscord::spawn().await?;
    discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
    let webhook = FakeWebhook::spawn(Arc::clone(clock)).await?;
    Ok(Fakes {
        data,
        gamma,
        clob,
        rpc,
        discord,
        webhook,
    })
}

/// The app's environment: `data` as its data directory, every Polymarket URL and the RPC
/// providers at the fakes, the recorded parts and `extra`, and Discord at its fake.
fn env_pairs(fakes: &Fakes, data: &Path, extra: &[SourcePart]) -> Vec<(String, String)> {
    let join = |urls: Vec<String>| urls.join(",");
    let parts = std::iter::once(RECORDED_PARTS)
        .chain(extra.iter().map(|part| part.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    vec![
        (DATA_DIR.to_owned(), data.to_string_lossy().into_owned()),
        (BIND.to_owned(), "127.0.0.1:0".to_owned()),
        (DATA_API_URL.to_owned(), fakes.data.origin()),
        (GAMMA_URL.to_owned(), fakes.gamma.origin()),
        (CLOB_URL.to_owned(), fakes.clob.rest_origin()),
        (CLOB_WS_URL.to_owned(), fakes.clob.ws_url()),
        (
            RPC_WSS.to_owned(),
            join(fakes.rpc.iter().map(FakeRpc::ws_url).collect()),
        ),
        (
            RPC_HTTPS.to_owned(),
            join(fakes.rpc.iter().map(FakeRpc::http_url).collect()),
        ),
        (SOURCES.to_owned(), parts),
        (DISCORD_PROXY.to_owned(), fakes.discord.origin()),
        (WEBHOOK_CIDRS.to_owned(), "127.0.0.1/32".to_owned()),
    ]
}

/// The JSON bodies of the webhook requests `received`.
fn payloads(received: &[Hooked]) -> Result<Vec<Value>, ReplayError> {
    received
        .iter()
        .map(|request| {
            serde_json::from_slice(&request.body)
                .map_err(|error| ReplayError::App(format!("a webhook body: {error}")))
        })
        .collect()
}

/// The destinations every replay has: the fake Discord's webhook and the signed webhook.
struct Made {
    /// The Discord destination's id.
    chat: String,
    /// The signed webhook destination's id.
    hook: String,
    /// Its signing secret.
    secret: String,
}

/// Starts the app once to make its tenant and the Owner, creates the Discord destination and
/// the signed webhook at `hook_url`, and stops it.
async fn owner_setup(
    pairs: &[(String, String)],
    clock: &Arc<dyn Clock>,
    hook_url: &str,
) -> Result<Made, ReplayError> {
    let app = InProcess::start(pairs.to_vec(), Arc::clone(clock)).await?;
    let made = async {
        let client = Client::new(app.addr())?;
        let data = pairs
            .iter()
            .find(|(name, _)| name == DATA_DIR)
            .map(|(_, value)| PathBuf::from(value))
            .unwrap_or_default();
        let path = data.join("setup-token");
        let token = tokio::task::spawn_blocking(move || std::fs::read_to_string(path))
            .await
            .map_err(|_| ReplayError::App("the token reader panicked".to_owned()))??;
        client.setup(token.trim_end(), PASSWORD).await?;
        let session: Session = client.login(PASSWORD).await?;
        let destination = async |body: Value| {
            expect(
                &client,
                &session,
                (Method::POST, "/v1/destinations"),
                &body,
                201,
            )
            .await
        };
        let text = |made: &Value, field: &str| {
            made[field]
                .as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| ReplayError::App(format!("no {field} in {made}")))
        };
        let chat = destination(json!({
            "kind": "discord_webhook",
            "name": "Replay chat",
            "config": {"url": discord_url(DISCORD_WEBHOOK, DISCORD_TOKEN)},
        }))
        .await?;
        let hook = destination(json!({
            "kind": "webhook",
            "name": "Replay receiver",
            "config": {"url": hook_url},
        }))
        .await?;
        Ok(Made {
            chat: text(&chat, "id")?,
            hook: text(&hook, "id")?,
            secret: text(&hook, "secret")?,
        })
    }
    .await;
    let stopped = app.stop().await?;
    stopped.map_err(|error| ReplayError::App(error.to_string()))?;
    made
}

/// The recording's rules, as `polyzing record` saves them, plus the options' extra rules, each
/// routed to the Discord destination, and to the webhook with the event for
/// [`Options::webhook`].
fn rule_bodies(recording: &Recording, made: &Made, options: &Options) -> Vec<Value> {
    let rule = |name: &str, trigger: Value| {
        json!({
            "schema": "polyzing.rule/v1",
            "name": name,
            "trigger": trigger,
        })
    };
    let inputs = &recording.manifest.inputs;
    let mut rules = Vec::new();
    if !inputs.wallets.is_empty() {
        rules.push(rule(
            "Recorded wallets",
            json!({"kind": "position.changed", "wallets": {"ids": inputs.wallets}}),
        ));
    }
    if let Some(token) = &inputs.book_token {
        rules.push(rule(
            "Recorded book",
            json!({
                "kind": "book.price_move",
                "tokens": {"ids": [token]},
                "price": "best_bid",
                "direction": "either",
                "delta": "0.05",
                "window": "1m",
            }),
        ));
    }
    rules.extend(options.extra_rules.iter().cloned());
    let mut routes = vec![json!({"destination": made.chat})];
    if options.webhook {
        routes.push(json!({"destination": made.hook, "format": {"include_event": true}}));
    }
    for body in &mut rules {
        body["routes"] = json!(routes);
    }
    rules
}

/// Saves the rules active, straight into the store as `polyzing record` does, at the clock's
/// time; returns the tenant.
async fn save_rules(
    recording: &Recording,
    pairs: &[(String, String)],
    clock: &Arc<dyn Clock>,
    made: &Made,
    options: &Options,
) -> Result<TenantId, ReplayError> {
    let cfg = Config::from_env(&Env::from_pairs(pairs.to_vec())).map_err(HarnessError::from)?;
    let store = SqliteStore::open(&cfg.core.database_path(), Arc::clone(clock)).await?;
    let saved = async {
        let now = clock.now();
        let tenant = store.ensure_default_tenant(now).await?;
        for body in rule_bodies(recording, made, options) {
            let parsed: RuleBody = serde_json::from_value(body.clone())
                .map_err(|error| ReplayError::App(format!("rule {body}: {error}")))?;
            store
                .create_rule(tenant, &parsed, RuleStatus::Active, &Limits::default(), now)
                .await?;
        }
        Ok::<_, ReplayError>(tenant)
    }
    .await;
    let closed = store.close().await;
    let tenant = saved?;
    closed?;
    Ok(tenant)
}

/// Every alert of the tenant's rules but the built-in one, as [`Replayed`], sorted by line.
async fn read_alerts(store: &SqliteStore, tenant: TenantId) -> Result<Vec<Replayed>, ReplayError> {
    const PAGE: std::num::NonZeroU32 = std::num::NonZeroU32::MIN.saturating_add(499);
    let rules = store.rules(tenant).await?;
    let mut alerts: Vec<(AlertId, Vec<TransitionRow>)> = Vec::new();
    let mut places: HashMap<AlertId, usize> = HashMap::new();
    let mut after = Seq::ZERO;
    loop {
        let page = store
            .transitions_after(tenant, after, &AlertFilter::default(), PAGE)
            .await?;
        let full = page.len() == usize::try_from(PAGE.get()).unwrap_or(usize::MAX);
        let next = page.last().map(|row| row.seq);
        for row in page {
            let id = row.transition.alert_id;
            match places.get(&id).and_then(|place| alerts.get_mut(*place)) {
                Some((_, rows)) => rows.push(row),
                None => {
                    places.insert(id, alerts.len());
                    alerts.push((id, vec![row]));
                }
            }
        }
        match next {
            Some(seq) if full => after = seq,
            _ => break,
        }
    }
    let mut replayed = Vec::new();
    for (id, rows) in alerts {
        let Some(line) = alert_line(&rules, &rows) else {
            continue;
        };
        let finality = store
            .alert(tenant, id)
            .await?
            .map(|detail| detail.summary.finality.as_str().to_owned())
            .unwrap_or_default();
        replayed.push(Replayed {
            line,
            transitions: rows
                .iter()
                .map(|row| row.transition.kind.type_name().to_owned())
                .collect(),
            finality,
            facts: rows
                .first()
                .map(|row| row.transition.facts.clone())
                .unwrap_or_default(),
            latest_facts: rows
                .last()
                .map(|row| row.transition.facts.clone())
                .unwrap_or_default(),
        });
    }
    replayed.sort_by(|a, b| a.line.cmp(&b.line));
    Ok(replayed)
}

/// The `alerts.jsonl` line of the alert whose transitions are `rows`, as `polyzing record`
/// writes it: what fired, the evidence of its first transition and where its latest left it; none
/// for the built-in rule's alerts.
fn alert_line(rules: &[StoredRule], rows: &[TransitionRow]) -> Option<AlertLine> {
    let (first, latest) = (rows.first()?, rows.last()?);
    let rule = rules
        .iter()
        .find(|rule| rule.id == first.transition.rule_id)
        .filter(|rule| !rule.built_in)?;
    Some(AlertLine::of(
        &rule.current.body.name.to_string(),
        rule.current.body.trigger.kind.as_str(),
        &first.fact_key,
        &first.transition,
        &latest.transition,
    ))
}
