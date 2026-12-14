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
//!   the app's readers received every frame it pushed, the app took every frame received
//!   ([`polyzing_net::tap::frame_progress`], read after), every Polymarket request ended (by URL)
//!   and every RPC call reached its fake and got its answer once due. Each push records the fake
//!   sockets it went to, and each copy must arrive on the app socket bound to one of them: a
//!   notification (keyed by its subscription, which the fakes number apart, and its result) on
//!   the app socket that read that subscription's subscribe answer, a CLOB frame on the app
//!   socket whose reader told the tap the local address the fake CLOB sees as that socket's
//!   client, each fake socket bound to one app socket and the other way round. A copy on any other socket, a second copy on one, a frame a reader
//!   drops, fails the replay. An RPC call is followed by provider and
//!   JSON-RPC id from when its fake admits it, ahead of any freeze, until the client ends it, and
//!   the client's sends are counted by provider, so a call still on its way counts too; a frozen
//!   provider holds every answer, and a call the client gives up on fails the replay unless a
//!   freeze held it. A frame taken is not yet applied, an answer got not yet used and a timer that
//!   fired not yet handled, and the app acknowledges none of them: every settle therefore also
//!   waits in one place (`Replay::acknowledged`), and ends only when all of the above holds
//!   after it. Unless nothing reached the app and no timer fired since it last held, or only CLOB
//!   frames did and the clock's next move wakes no sleep (the app's clock follows every pending
//!   sleep's deadline to count the timers a move fires and see the next), it waits until every
//!   sleep a move made due was taken by its task and no task of the runtime runs or waits to run
//!   but the replay's own, nor, on Linux, any thread of the process outside the runtime, such as
//!   the store's writer (`quiesce`; elsewhere such threads are not seen). A task the move woke,
//!   and the work it handed on, thus read the clock before it moves again, however long a loaded
//!   machine keeps them from running. A recorded notification whose subscription the app has not
//!   made yet (no live subscription takes all its recorded subscription brought) is held, and
//!   every notification after it with it, so none overtakes another. While one is held the
//!   clock moves only toward the next RPC answer due, since the app may subscribe only once one
//!   arrives (in the recording, its log subscriptions wait for the finalized block's answer, due
//!   after the first log), so timers due on the way still fire, and only toward one due within
//!   [`HELD_LIMIT`] of the first hold; otherwise it stands still until the app subscribes or
//!   such an answer is due, failing the replay after [`PATIENCE`]. A freeze waits for the app to settle first.
//! - **Scenarios** build on the recording: [`Replay::schedule_log`] pushes a log at a time to every
//!   log subscription whose filter takes it, [`Replay::skip_live_log`] keeps a recorded log from its
//!   live delivery, [`Replay::edit_chain`] replaces or adds logs and receipts in every answer, and
//!   [`Replay::freeze_rpc`] stops every provider (a dual-provider outage) until
//!   [`Replay::thaw_rpc`].
//!
//! The recording tap is process-wide (one installed at a time), so a replay runs alone in its
//! process: [`isolated`] runs a test again in a child process of its test binary.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HTTPS, RPC_WSS, SOURCES,
};
use polyzing_app::config::webhooks::ALLOWED_CIDRS as WEBHOOK_CIDRS;
use polyzing_app::config::{Config, Env};
use polyzing_core::clock::{Clock, Interval, Sleep, SystemClock, UtcMillis};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{AlertId, Seq, TenantId};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::seams::SourcePart;
use polyzing_net::tap::{
    self, AlertLine, HttpEntry, HttpOutcome, HttpSource, Recording, Tap, TapGuard, TappedFrame,
    TappedHttp, TappedOutcome, TappedPayload, TappedRequest, WsKind, WsSource,
};
use polyzing_store::alerts::{AlertFilter, AlertStore as _, TransitionRow};
use polyzing_store::rules::{RuleStore as _, StoredRule};
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::read_pool::{ReadPool, reads_in_flight};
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
use tokio::runtime::{RuntimeFlavor, RuntimeMetrics};

use crate::app::{Client, HarnessError, InProcess, Method, Session};
use crate::quiet::expect;
use crate::scenario::{PASSWORD, discord_url, wait_for};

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

/// How often, in real time, a wait for the app looks again.
const SETTLE_SAMPLE: Duration = Duration::from_millis(2);

/// How far, in virtual time, the clock may move toward the RPC answers due while a recorded
/// notification is held for want of the app's subscription: in the recording the answer the app
/// subscribes after comes 67 ms after the first log.
const HELD_LIMIT: Duration = Duration::from_secs(1);

/// The longest a read of the app's store may take, on the replay's clock (which stands still
/// meanwhile).
const READ_LIMIT: Duration = Duration::from_secs(5);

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
    /// The app lost frames the replay pushed, or gave up on an RPC call no freeze held.
    #[error("frames or calls lost: {0}")]
    Lost(String),
    /// A pushed frame reached a socket more often than pushed to it.
    #[error("frames received more often than pushed: {0}")]
    Surplus(String),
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
    /// Reads of a moving tag answered with another provider's recorded answer in place of the
    /// provider's own ([`Answerer::Swapped`]).
    swapped: Mutex<Vec<String>>,
    /// Polymarket answers a scenario added, by request key, ahead of the recording's.
    added: Mutex<BTreeMap<String, Reply>>,
    /// The RPC calls the fakes admitted and the app's client has not ended yet.
    calls: Mutex<Calls>,
}

/// The RPC calls between the app's client and the fakes.
#[derive(Debug, Default)]
struct Calls {
    /// Calls a fake admitted and the client has not ended yet, by [`call_key`].
    admitted: HashMap<String, Call>,
    /// Whether every provider is frozen: an admitted call is held, not due.
    frozen: bool,
    /// Calls the client gave up on though no freeze held them: the replay fails.
    lost: Vec<String>,
}

/// One admitted RPC call.
#[derive(Debug)]
struct Call {
    /// Its provider's URL ([`provider_url`]).
    url: String,
    /// Its method and params.
    what: String,
    /// When its answer is due, once the fake made it.
    due: Option<UtcMillis>,
    /// Whether a freeze held it: the client may give up on it before the thaw.
    held: bool,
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

    /// The fake at `url` admitted the call `id` of `method` with `params`, frozen or not.
    fn admitted(&self, url: &str, id: &Value, method: &str, params: &Value) {
        let mut calls = lock(&self.calls);
        let held = calls.frozen;
        calls.admitted.insert(
            call_key(url, id),
            Call {
                url: provider_url(url).to_owned(),
                what: format!("{method} {params}"),
                due: None,
                held,
            },
        );
    }

    /// The fake made the answer to the call `key`, due at `due`. A call the client ended
    /// already, such as one it gave up on while frozen, stays ended.
    fn timed(&self, key: &str, due: UtcMillis) {
        if let Some(call) = lock(&self.calls).admitted.get_mut(key) {
            call.due = Some(due);
        }
    }

    /// The client ended the call `key`: with an answer, or `failed` as the tap saw it.
    fn ended(&self, key: &str, failed: Option<&TappedOutcome<'_>>) {
        let mut calls = lock(&self.calls);
        let call = calls.admitted.remove(key);
        let Some(failed) = failed else {
            return;
        };
        match call {
            Some(call) if call.held => {}
            Some(call) => calls.lost.push(format!("{key} {}: {failed:?}", call.what)),
            None => calls
                .lost
                .push(format!("{key}, never admitted: {failed:?}")),
        }
    }

    /// Freezes or thaws every provider's calls: a call admitted while frozen, or before and
    /// still open, is held.
    fn hold(&self, frozen: bool) {
        let mut calls = lock(&self.calls);
        calls.frozen = frozen;
        if frozen {
            for call in calls.admitted.values_mut() {
                call.held = true;
            }
        }
    }

    /// The calls whose answers are due by now, or about to be made, and not yet received; none
    /// while frozen, when the fakes hold every answer back.
    fn due_calls(&self) -> Vec<String> {
        let now = self.clock.now();
        let calls = lock(&self.calls);
        if calls.frozen {
            return Vec::new();
        }
        calls
            .admitted
            .values()
            .filter(|call| call.due.is_none_or(|due| due <= now))
            .map(|call| call.what.clone())
            .collect()
    }

    /// The earliest due time after `now` of an admitted call's answer.
    fn next_due_after(&self, now: UtcMillis) -> Option<UtcMillis> {
        lock(&self.calls)
            .admitted
            .values()
            .filter_map(|call| call.due)
            .filter(|due| *due > now)
            .min()
    }

    /// How many admitted calls of each provider the client has not ended yet.
    fn admitted_by_url(&self) -> HashMap<String, u64> {
        let mut by_url: HashMap<String, u64> = HashMap::new();
        for call in lock(&self.calls).admitted.values() {
            *by_url.entry(call.url.clone()).or_default() += 1;
        }
        by_url
    }

    /// The calls the client gave up on though no freeze held them.
    fn lost_calls(&self) -> Vec<String> {
        lock(&self.calls).lost.clone()
    }

    fn missed(&self, what: String) {
        let at = self.offset();
        lock(&self.misses).push(format!("{at} ms: {what}"));
    }

    fn modelled(&self, what: String) {
        let at = self.offset();
        lock(&self.modelled).push(format!("{at} ms: {what}"));
    }

    fn swapped(&self, what: String) {
        let at = self.offset();
        lock(&self.swapped).push(format!("{at} ms: {what}"));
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
        let recorded = recorded_answer(&self.calls, &self.others, method, params, at).map(
            |(t, reply, answerer)| {
                if answerer == Answerer::Swapped {
                    shared.swapped(format!(
                        "{} {method} {params}: another provider's answer of {t} ms",
                        self.label
                    ));
                }
                (t, reply.clone())
            },
        );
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
    fn timed(&self, key: &str, method: &str, params: &Value) -> (RpcReply, Option<UtcMillis>) {
        let (reply, arrived) = self.reply(method, params);
        let shared = &self.shared;
        let now = shared.clock.now();
        let due = arrived.map(|arrived| {
            shared
                .started
                .saturating_add(Duration::from_millis(arrived))
                .min(now.saturating_add(MAX_LATENCY))
        });
        shared.timed(key, due.unwrap_or(now).max(now));
        (reply, due)
    }
}

/// Whose recorded answer an RPC call got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answerer {
    /// The provider's own.
    Own,
    /// Another provider's, the provider having none to the call.
    Other,
    /// Another provider's in place of the provider's own, nearer in time to a read of a moving
    /// tag ([`reads_a_moving_tag`]).
    Swapped,
}

/// The block tags whose block moves as the chain grows.
const MOVING_TAGS: [&str; 4] = ["latest", "pending", "safe", "finalized"];

/// Whether `method` with `params` reads the chain at a block that moves as it grows: the head's
/// number, or a moving tag ([`MOVING_TAGS`]) where the method takes its block, such as a log
/// filter's bounds. Its answer depends on when it is asked, not only on what.
fn reads_a_moving_tag(method: &str, params: &Value) -> bool {
    let moving = |value: &Value| value.as_str().is_some_and(|tag| MOVING_TAGS.contains(&tag));
    let at = |index: usize| params.get(index).is_some_and(moving);
    match method {
        "eth_blockNumber" => true,
        "eth_getBlockByNumber"
        | "eth_getBlockTransactionCountByNumber"
        | "eth_getTransactionByBlockNumberAndIndex" => at(0),
        "eth_call"
        | "eth_estimateGas"
        | "eth_getBalance"
        | "eth_getCode"
        | "eth_getTransactionCount"
        | "eth_feeHistory" => at(1),
        "eth_getStorageAt" => at(2),
        "eth_getLogs" => params.get(0).is_some_and(|filter| {
            ["fromBlock", "toBlock"]
                .iter()
                .any(|bound| filter.get(bound).is_some_and(moving))
        }),
        _ => false,
    }
}

/// The recorded answer to `method` with `params` nearest `at`, when it arrived and whose it
/// is: the provider's own (`own`), or the other providers' (`others`) when it has none. A read of
/// a moving tag ([`reads_a_moving_tag`]) such as `latest`, which the recording may have asked
/// one provider for only once, at the start, takes another provider's answer nearer `at` by more
/// than [`MAX_LATENCY`] instead, so it is answered as the chain stood at `at`, not then. Any
/// other call keeps the provider's own answers, errors included.
fn recorded_answer<'a>(
    own: &'a BTreeMap<String, RecordedCalls>,
    others: &'a BTreeMap<String, RecordedCalls>,
    method: &str,
    params: &Value,
    at: u64,
) -> Option<(u64, &'a RpcReply, Answerer)> {
    let nearest = |calls: &'a BTreeMap<String, RecordedCalls>| {
        calls
            .get(method)?
            .iter()
            .find(|(asked, _)| asked == params)
            .and_then(|(_, answers)| answer_at(answers, at))
    };
    let away = |(t, _): &(u64, &RpcReply)| u128::from(t.abs_diff(at));
    match (nearest(own), nearest(others)) {
        (Some(own), Some((t, reply)))
            if reads_a_moving_tag(method, params)
                && away(&(t, reply)).saturating_add(MAX_LATENCY.as_millis()) < away(&own) =>
        {
            Some((t, reply, Answerer::Swapped))
        }
        (Some((t, reply)), _) => Some((t, reply, Answerer::Own)),
        (None, Some((t, reply))) => Some((t, reply, Answerer::Other)),
        (None, None) => None,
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
    /// The frames pushed, followed to the sockets they reach. A push holds it while it sends, so
    /// a copy that arrives meanwhile waits for the push to count it.
    frames: Mutex<Frames>,
    /// Frames a reader dropped for want of room: lost, so the replay fails.
    lost: AtomicU64,
    /// Moves with every frame but a CLOB one a reader received, and every HTTP exchange's start
    /// and end.
    activity: AtomicU64,
    /// Moves with every CLOB frame a reader received.
    clob_frames: AtomicU64,
    /// The app's Polymarket requests in flight, by URL: its cache buster makes each unique.
    requests: Mutex<HashMap<String, u64>>,
    /// The app's RPC calls in flight, by [`provider_url`]: sent and not yet ended. More than the
    /// fake admitted means a call is still on its way.
    rpc_sent: Mutex<HashMap<String, u64>>,
}

/// The frames the replay pushed, by [`frame_key`]: each push's expected recipients, matched to
/// the app's sockets that read the copies.
///
/// A recipient is a fake's socket. The app's sockets are the tap's numbers, so each fake socket
/// is bound to one app socket and each app socket to one fake socket: an RPC subscription's by
/// the app socket that read its subscribe answer, a CLOB socket's by the app socket whose reader
/// told the tap the connection's local address, which the fake CLOB sees as its client's. A copy
/// on any other socket, a second copy on one, or a copy once all were received, fails the
/// replay.
#[derive(Debug, Default)]
struct Frames {
    /// Pushes whose copies are not all received, by key, each with the recipients still waiting.
    pending: HashMap<String, Vec<Vec<Recipient>>>,
    /// Keys every push of which was received: a copy of one more is surplus.
    delivered: HashSet<String>,
    /// Copies still to arrive, over every push.
    outstanding: usize,
    /// The app socket each fake socket is bound to, and the other way round.
    app_socket: HashMap<Peer, u64>,
    fake_socket: HashMap<u64, Peer>,
    /// The app socket that read each subscription id's subscribe answer.
    subscribed: HashMap<String, u64>,
    /// The local address of each app socket whose reader told it: the CLOB's.
    locals: HashMap<u64, SocketAddr>,
    /// Copies on a socket no push was waiting for them on.
    surplus: Vec<String>,
}

/// A fake's socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Peer {
    /// The fake CLOB's socket by its number, and the address of the app's end of it.
    Clob(usize, SocketAddr),
    /// A fake RPC's socket: the fake's place in the recording's providers, and its number there.
    Rpc(usize, u64),
}

/// One expected copy of a push: the fake socket it was sent to, and for a notification the
/// subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Recipient {
    peer: Peer,
    subscription: Option<String>,
}

impl Frames {
    /// A push of the frame `key` went to `recipients`.
    fn pushed(&mut self, key: &str, recipients: Vec<Recipient>) {
        if recipients.is_empty() {
            return;
        }
        self.outstanding += recipients.len();
        self.pending
            .entry(key.to_owned())
            .or_default()
            .push(recipients);
    }

    /// The app socket `socket`'s reader starts, telling the local address of its connection.
    fn connected(&mut self, socket: u64, local: SocketAddr) {
        self.locals.insert(socket, local);
    }

    /// The app socket `socket` read the answer `result` to a socket call: a subscription id,
    /// when it answers `eth_subscribe`.
    fn answered(&mut self, result: &str, socket: u64) {
        self.subscribed.insert(result.to_owned(), socket);
    }

    /// The app socket `socket` received the frame `key`: a copy for the first push that has a
    /// recipient waiting on that socket.
    fn received(&mut self, key: &str, socket: u64) {
        let Self {
            pending,
            delivered,
            outstanding,
            app_socket,
            fake_socket,
            subscribed,
            locals,
            surplus,
        } = self;
        // A frame no push sent is one the fakes sent by themselves: a `PONG`, an RPC answer.
        let Some(pushes) = pending.get_mut(key) else {
            if delivered.contains(key) {
                surplus.push(format!("socket {socket}: {key}"));
            }
            return;
        };
        let takes = |recipient: &Recipient, bound: bool| {
            let subscribed = recipient
                .subscription
                .as_ref()
                .is_none_or(|id| subscribed.get(id) == Some(&socket));
            let connected = match recipient.peer {
                Peer::Clob(_, client) => locals.get(&socket) == Some(&client),
                Peer::Rpc(..) => true,
            };
            let bound_here = match app_socket.get(&recipient.peer) {
                Some(app) => *app == socket,
                None => !bound && !fake_socket.contains_key(&socket),
            };
            subscribed && connected && bound_here
        };
        let found = [true, false].into_iter().find_map(|bound| {
            pushes.iter().enumerate().find_map(|(push, recipients)| {
                recipients
                    .iter()
                    .position(|recipient| takes(recipient, bound))
                    .map(|at| (push, at))
            })
        });
        let Some((push, at)) = found else {
            surplus.push(format!("socket {socket}: {key}"));
            return;
        };
        let recipient = pushes[push].swap_remove(at);
        app_socket.insert(recipient.peer, socket);
        fake_socket.insert(socket, recipient.peer);
        *outstanding -= 1;
        if pushes[push].is_empty() {
            pushes.remove(push);
        }
        if pushes.is_empty() {
            pending.remove(key);
            delivered.insert(key.to_owned());
        }
    }

    /// Pushed copies not received yet.
    const fn unreceived(&self) -> usize {
        self.outstanding
    }
}

/// The key a notification's copy is followed by: the subscription it went to, which lives on one
/// socket (the fakes number theirs apart), and its result.
fn delivery_key(subscription: &str, result: &Value) -> String {
    format!("{subscription} {result}")
}

/// The key a pushed frame is followed by: an `eth_subscription` notification's
/// [`delivery_key`], else the text as sent.
fn frame_key(text: &str) -> String {
    if text.contains("\"eth_subscription\"")
        && let Ok(notification) = serde_json::from_str::<Value>(text)
        && notification["method"] == "eth_subscription"
        && let Some(subscription) = notification["params"]["subscription"].as_str()
    {
        return delivery_key(subscription, &notification["params"]["result"]);
    }
    text.to_owned()
}

/// The result a JSON-RPC answer read on a socket carries, when it is a string: a subscription
/// id, when it answers `eth_subscribe`.
fn socket_answer(text: &str) -> Option<String> {
    if !text.contains("\"jsonrpc\"") || text.contains("\"eth_subscription\"") {
        return None;
    }
    let answer: Value = serde_json::from_str(text).ok()?;
    answer.get("id")?;
    answer.get("result")?.as_str().map(str::to_owned)
}

/// A provider's URL as the replay keys it: without a trailing `/`.
fn provider_url(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// An RPC call's key: the provider's URL and the call's JSON-RPC id, which the app numbers
/// apart for every call to a provider. Two calls of one method and params can be in flight at
/// once, each due at another time, so the method and params are no key.
fn call_key(url: &str, id: &Value) -> String {
    format!("{} {id}", provider_url(url))
}

impl Pushed {
    /// The RPC calls of each provider the client sent and has not ended yet.
    fn rpc_sent(&self) -> HashMap<String, u64> {
        lock(&self.rpc_sent).clone()
    }
}

impl Tap for Pushed {
    fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    fn request(&self, request: &TappedRequest<'_>) {
        self.activity.fetch_add(1, Ordering::AcqRel);
        let (in_flight, url) = if request.rpc {
            (
                &self.rpc_sent,
                provider_url(request.url.as_str()).to_owned(),
            )
        } else {
            (&self.requests, request.url.to_string())
        };
        *lock(in_flight).entry(url).or_default() += 1;
    }

    fn http(&self, exchange: &TappedHttp<'_>) {
        self.activity.fetch_add(1, Ordering::AcqRel);
        let (in_flight, url) = if exchange.rpc {
            let failed = match exchange.outcome {
                TappedOutcome::Response { .. } => None,
                ref failure => Some(failure),
            };
            let call = exchange
                .request_body
                .and_then(|body| serde_json::from_slice::<Value>(body).ok());
            let key = call_key(
                exchange.url.as_str(),
                call.as_ref().map_or(&Value::Null, |call| &call["id"]),
            );
            // Ended before it counts as sent no more, so the call is never in neither.
            self.shared.ended(&key, failed);
            (
                &self.rpc_sent,
                provider_url(exchange.url.as_str()).to_owned(),
            )
        } else {
            (&self.requests, exchange.url.to_string())
        };
        let mut in_flight = lock(in_flight);
        if let Some(count) = in_flight.get_mut(&url) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                in_flight.remove(&url);
            }
        }
    }

    fn frame(&self, frame: &TappedFrame<'_>) {
        let TappedPayload::Text(text) = frame.payload else {
            self.activity.fetch_add(1, Ordering::AcqRel);
            return;
        };
        // Only RPC frames are JSON-RPC.
        if text.contains("\"jsonrpc\"") {
            self.activity.fetch_add(1, Ordering::AcqRel);
        } else {
            self.clob_frames.fetch_add(1, Ordering::AcqRel);
        }
        let mut frames = lock(&self.frames);
        if let Some(result) = socket_answer(text) {
            frames.answered(&result, frame.socket);
            return;
        }
        frames.received(&frame_key(text), frame.socket);
    }

    fn reader_dropped(&self, dropped: u64) {
        self.lost.fetch_add(dropped, Ordering::AcqRel);
    }

    fn socket(&self, socket: u64, local: SocketAddr) {
        lock(&self.frames).connected(socket, local);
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
    /// Reads of a moving tag, such as the `latest` block, answered with another provider's
    /// recorded answer nearer in time in place of the provider's own.
    pub swapped: Vec<String>,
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

/// The replay's clock as the app and the fakes see it: its [`ManualClock`], following the deadline
/// of every pending sleep, so moving it counts the timers it fires.
#[derive(Clone, Debug)]
struct Watched {
    manual: ManualClock,
    sleeps: Arc<Sleeps>,
}

/// The sleeps on a [`Watched`] clock.
#[derive(Debug, Default)]
struct Sleeps {
    /// Pending sleeps by deadline and number, from their first poll until they end.
    pending: Mutex<BTreeSet<(UtcMillis, u64)>>,
    next: AtomicU64,
    /// Sleeps a move of the clock made due.
    fired: AtomicU64,
}

impl Watched {
    fn new(manual: ManualClock) -> Self {
        Self {
            manual,
            sleeps: Arc::new(Sleeps::default()),
        }
    }

    /// Moves the clock on by `by`, counting the pending sleeps it makes due. The count and the
    /// move happen under the lock a sleep takes to count itself pending, which it does before
    /// it waits on the clock, so no sleep the move wakes goes uncounted.
    fn advance(&self, by: Duration) {
        let pending = lock(&self.sleeps.pending);
        let to = self.manual.now().saturating_add(by);
        let due = pending
            .iter()
            .take_while(|(deadline, _)| *deadline <= to)
            .count();
        self.sleeps
            .fired
            .fetch_add(u64::try_from(due).unwrap_or(u64::MAX), Ordering::AcqRel);
        // Waking only schedules the sleeps' tasks, so none of them takes the lock here.
        self.manual.advance(by);
        drop(pending);
    }

    /// Whether a pending sleep is due by `to`.
    fn wakes_by(&self, to: UtcMillis) -> bool {
        lock(&self.sleeps.pending)
            .first()
            .is_some_and(|(deadline, _)| *deadline <= to)
    }

    /// The sleeps moves of the clock made due so far.
    fn fired(&self) -> u64 {
        self.sleeps.fired.load(Ordering::Acquire)
    }
}

impl Clock for Watched {
    fn now(&self) -> UtcMillis {
        self.manual.now()
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        let key = (deadline, self.sleeps.next.fetch_add(1, Ordering::AcqRel));
        Box::pin(WatchedSleep {
            inner: self.manual.sleep_until(deadline),
            key,
            sleeps: Arc::clone(&self.sleeps),
            pending: false,
        })
    }

    fn interval(&self, period: Duration) -> Interval {
        Interval::new(Arc::new(self.clone()), period)
    }
}

/// A sleep on a [`Watched`] clock: pending from its first poll until it ends.
struct WatchedSleep {
    inner: Sleep,
    key: (UtcMillis, u64),
    sleeps: Arc<Sleeps>,
    pending: bool,
}

impl Future for WatchedSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Counted before it waits on the clock: a move that wakes it counts it.
        if !self.pending {
            lock(&self.sleeps.pending).insert(self.key);
            self.pending = true;
        }
        let polled = self.inner.as_mut().poll(cx);
        if polled.is_ready() {
            lock(&self.sleeps.pending).remove(&self.key);
            self.pending = false;
        }
        polled
    }
}

impl Drop for WatchedSleep {
    fn drop(&mut self) {
        if self.pending {
            lock(&self.sleeps.pending).remove(&self.key);
        }
    }
}

/// A recording replayed into fresh fakes through `run_with` (see the module docs).
pub struct Replay {
    recording: Arc<Recording>,
    manual: ManualClock,
    /// The clock as the app and the fakes see it; the replay moves it.
    watched: Watched,
    /// [`Replay::activity`] when the app last held as settled.
    acknowledged_at: AtomicU64,
    /// The CLOB frames received by then.
    acknowledged_books: AtomicU64,
    /// Where the clock moves once the app settles, while [`Replay::advance_to`] waits for it.
    next_move: Option<UtcMillis>,
    /// When the clock stood when a notification was first held, while any is.
    held_since: Option<UtcMillis>,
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
        let watched = Watched::new(manual.clone());
        let clock: Arc<dyn Clock> = Arc::new(watched.clone());
        let shared = Arc::new(Shared {
            clock: Arc::clone(&clock),
            started,
            chain: Mutex::new(Chain::of(&recording)),
            misses: Mutex::new(Vec::new()),
            modelled: Mutex::new(Vec::new()),
            swapped: Mutex::new(Vec::new()),
            added: Mutex::new(BTreeMap::new()),
            calls: Mutex::new(Calls::default()),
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
            frames: Mutex::new(Frames::default()),
            lost: AtomicU64::new(0),
            activity: AtomicU64::new(0),
            clob_frames: AtomicU64::new(0),
            requests: Mutex::new(HashMap::new()),
            rpc_sent: Mutex::new(HashMap::new()),
        });
        let guard = tap::install(Arc::clone(&tap) as Arc<dyn Tap>)?;
        let app = InProcess::start(pairs.clone(), Arc::clone(&clock)).await?;
        let brought = brought(&recording);
        Ok(Self {
            recording,
            manual,
            watched,
            acknowledged_at: AtomicU64::new(u64::MAX),
            acknowledged_books: AtomicU64::new(0),
            next_move: None,
            held_since: None,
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

    /// The `polyzing.alert/v1` payloads the webhook received so far ([`Options::webhook`]).
    ///
    /// # Errors
    ///
    /// [`ReplayError::App`] for a body that is not JSON.
    pub fn webhook_payloads(&self) -> Result<Vec<Value>, ReplayError> {
        payloads(&self.fakes.webhook.received())
    }

    /// The block of the chain cursor as the app last committed it, read from its store through
    /// a read-only connection while it runs; `None` before the first.
    ///
    /// # Errors
    ///
    /// [`ReplayError`] when the store cannot be read.
    pub async fn chain_cursor(&self) -> Result<Option<u64>, ReplayError> {
        let cfg =
            Config::from_env(&Env::from_pairs(self.pairs.clone())).map_err(HarnessError::from)?;
        let path = cfg.core.database_path();
        let clock = Arc::clone(&self.clock);
        let reads = tokio::task::spawn_blocking(move || ReadPool::open(&path, clock, READ_LIMIT))
            .await
            .map_err(|_| ReplayError::App("the store's reader panicked".to_owned()))??;
        let block = reads
            .with(|tx| {
                let mut rows = tx.prepare("SELECT block FROM chain_cursor WHERE id = 1")?;
                let mut found = rows.query_map([], |row| row.get::<_, i64>(0))?;
                found.next().transpose()
            })
            .await?;
        block
            .map(|block| {
                u64::try_from(block)
                    .map_err(|_| ReplayError::App(format!("a negative chain cursor: {block}")))
            })
            .transpose()
    }

    /// Freezes every RPC provider: sockets stay open, nothing is answered or notified (HTTP calls
    /// wait until thawed, answers made before the freeze too), and the recorded frames due
    /// meanwhile reach no socket.
    ///
    /// # Errors
    ///
    /// As [`Replay::play_until`]: the app settles first.
    pub async fn freeze_rpc(&mut self) -> Result<(), ReplayError> {
        // What the last move of the clock started is done before the providers stop.
        self.settle().await?;
        // Held first, so every call the fakes admit from now on counts as held.
        self.shared.hold(true);
        for rpc in &self.fakes.rpc {
            rpc.freeze();
        }
        self.frozen = true;
        Ok(())
    }

    /// Ends [`Replay::freeze_rpc`].
    pub fn thaw_rpc(&mut self) {
        for rpc in &self.fakes.rpc {
            rpc.thaw();
        }
        self.shared.hold(false);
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
        let swapped = lock(&self.shared.swapped).clone();
        Ok(Outcome {
            alerts,
            misses,
            modelled,
            swapped,
            unrouted: std::mem::take(&mut self.unrouted),
            discord: self.fakes.discord.received(),
        })
    }

    // --- stepping ---

    /// Moves the clock to `t` since the start, a step at a time, each once the app has settled.
    /// While a recorded notification is held for want of its subscription, a step goes no
    /// further than the next RPC answer due, and only to one due within [`HELD_LIMIT`] of the
    /// first hold ([`held_answer`]); with none the clock stands still until the app subscribes
    /// or such an answer is due ([`Replay::await_stand_ins`]).
    async fn advance_to(&mut self, t: u64) -> Result<(), ReplayError> {
        let due = self.shared.started.saturating_add(Duration::from_millis(t));
        loop {
            let now = self.manual.now();
            if now >= due {
                return Ok(());
            }
            let mut step = due.saturating_duration_since(now).min(STEP);
            self.next_move = Some(now.saturating_add(step));
            self.settle().await?;
            if !self.held.is_empty() {
                self.release_held();
                self.settle().await?;
            }
            if !self.held.is_empty() {
                // The app may subscribe only once an answer it waits for arrives (in the
                // recording, the finalized block's, before its log subscriptions): the clock moves
                // toward the next answer due by the hold's limit, timers on the way included, and
                // otherwise stands still until the app subscribes or such an answer is due.
                let since = *self.held_since.get_or_insert(now);
                match held_answer(now, since, self.shared.next_due_after(now)) {
                    Some(next) => step = step.min(next.saturating_duration_since(now)),
                    None => {
                        self.await_stand_ins(now, since).await?;
                        self.settle().await?;
                        continue;
                    }
                }
            }
            self.next_move = None;
            self.watched.advance(step);
        }
    }

    /// Waits, in real time and the clock standing still at `now`, until the app makes the
    /// subscriptions the held notifications stand for and they go out, or an RPC answer the clock
    /// may move toward ([`held_answer`], held since `since`) is due.
    ///
    /// # Errors
    ///
    /// [`ReplayError::Stuck`] when neither happens within [`PATIENCE`].
    async fn await_stand_ins(
        &mut self,
        now: UtcMillis,
        since: UtcMillis,
    ) -> Result<(), ReplayError> {
        let deadline = SystemClock.now().saturating_add(PATIENCE);
        loop {
            self.release_held();
            if self.held.is_empty()
                || held_answer(now, since, self.shared.next_due_after(now)).is_some()
            {
                return Ok(());
            }
            if SystemClock.now() >= deadline {
                return Err(self.held_stuck(&format!(
                    "with no RPC answer due within {} ms of the first hold",
                    HELD_LIMIT.as_millis()
                )));
            }
            SystemClock.sleep(SETTLE_SAMPLE).await;
        }
    }

    /// The error of a held notification whose subscription the app never made.
    fn held_stuck(&self, why: &str) -> ReplayError {
        let seqs: Vec<u64> = self.held.iter().map(|held| held.seq).collect();
        ReplayError::Stuck(format!(
            "a subscription for the held recorded notifications {seqs:?}, {why}"
        ))
    }

    /// Waits until the app received and took every frame pushed so far, got every answer due,
    /// and applied and handled what it took, got and woke for ([`Replay::acknowledged`],
    /// always), until all of that holds at once: before the clock moves and before a chain frame
    /// goes out, since the chain task does not prefer its timers to its feed as the CLOB shard
    /// does.
    async fn settle(&self) -> Result<(), ReplayError> {
        loop {
            self.taken().await?;
            self.answered().await?;
            // What the app took or got may start more: look again once it is handled.
            self.acknowledged().await?;
            self.failed()?;
            if self.untaken().is_none() && self.outstanding().is_none() {
                return Ok(());
            }
        }
    }

    /// Fails the replay for a frame a reader dropped, a copy of a frame on a socket it was not
    /// pushed to, or an RPC call the app gave up on that no freeze held.
    fn failed(&self) -> Result<(), ReplayError> {
        let lost = self.tap.lost.load(Ordering::Acquire);
        if lost > 0 {
            return Err(ReplayError::Lost(format!(
                "{lost} frames a reader had no room for"
            )));
        }
        let calls = self.shared.lost_calls();
        if !calls.is_empty() {
            return Err(ReplayError::Lost(format!("RPC calls: {calls:?}")));
        }
        let surplus = lock(&self.tap.frames).surplus.clone();
        if !surplus.is_empty() {
            return Err(ReplayError::Surplus(format!("{surplus:?}")));
        }
        Ok(())
    }

    /// What the app has yet to receive or take of the frames pushed so far, if anything.
    fn untaken(&self) -> Option<String> {
        // Received first: a reader counts a frame in the tap's progress before it reports it, so
        // once every pushed frame is reported, the progress read after covers them all.
        let unreceived = lock(&self.tap.frames).unreceived();
        let progress = tap::frame_progress();
        (unreceived > 0 || !progress.caught_up())
            .then(|| format!("{unreceived} pushed not received, {progress:?}"))
    }

    /// What the app is still waiting for, if anything: a Polymarket request not ended, an RPC
    /// call on its way to a fake, or an RPC answer already due.
    fn outstanding(&self) -> Option<String> {
        let requests: Vec<String> = lock(&self.tap.requests).keys().cloned().collect();
        // Sent first: a call is admitted after it is sent, and ended at the fake's admission
        // count before it counts as sent no more.
        let sent = self.tap.rpc_sent();
        let admitted = self.shared.admitted_by_url();
        let on_the_way: Vec<&String> = sent
            .iter()
            .filter(|(url, sent)| **sent > admitted.get(*url).copied().unwrap_or(0))
            .map(|(url, _)| url)
            .collect();
        let calls = self.shared.due_calls();
        (!requests.is_empty() || !on_the_way.is_empty() || !calls.is_empty()).then(|| {
            format!(
                "requests {requests:?}, calls on their way to {on_the_way:?}, calls due {calls:?}"
            )
        })
    }

    /// Waits until the app's readers received every frame pushed so far and its consumers took
    /// every frame received ([`Replay::untaken`]).
    async fn taken(&self) -> Result<(), ReplayError> {
        let deadline = SystemClock.now().saturating_add(PATIENCE);
        let mut looks: u32 = 0;
        loop {
            self.failed()?;
            let Some(untaken) = self.untaken() else {
                return Ok(());
            };
            if SystemClock.now() >= deadline {
                return Err(ReplayError::Stuck(format!(
                    "the app to take every frame: {untaken}"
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

    /// Waits until the app is waiting for nothing ([`Replay::outstanding`]): the fakes answer a
    /// Polymarket request at once and an RPC call when due, and the app's lookups wait on the
    /// clock. One still outstanding after [`PATIENCE`] fails the replay.
    async fn answered(&self) -> Result<(), ReplayError> {
        let deadline = SystemClock.now().saturating_add(PATIENCE);
        loop {
            self.failed()?;
            let Some(outstanding) = self.outstanding() else {
                return Ok(());
            };
            if SystemClock.now() >= deadline {
                return Err(ReplayError::Stuck(format!(
                    "the app's requests to end: {outstanding}"
                )));
            }
            SystemClock.sleep(SETTLE_SAMPLE).await;
        }
    }

    /// Waits until the app has applied the frames it took, used the answers it got and handled
    /// the timers that fired; every settle goes through here. Unless nothing reached the app and
    /// no timer fired since it last held ([`Replay::activity`]), or only CLOB frames did and the
    /// clock's next move wakes no sleep, it waits until every task that was busy is back at a wait
    /// ([`quiesce`]).
    async fn acknowledged(&self) -> Result<(), ReplayError> {
        let seen = self.activity();
        let books = self.tap.clob_frames.load(Ordering::Acquire);
        let quiet = self.acknowledged_at.load(Ordering::Acquire) == seen;
        // Nothing reached the app and no timer fired since it was last seen settled, or only
        // CLOB frames did and the clock's next move wakes no sleep: the book shard prefers its
        // timers to its feed, and no timer is due.
        let books_only = self.next_move.is_some_and(|to| !self.watched.wakes_by(to));
        if quiet && (self.acknowledged_books.load(Ordering::Acquire) == books || books_only) {
            // CLOB frames skipped here stay unsampled, so the next move that wakes a sleep
            // samples them.
            return Ok(());
        }
        quiesce(&self.watched).await?;
        self.acknowledged_at.store(seen, Ordering::Release);
        self.acknowledged_books.store(books, Ordering::Release);
        Ok(())
    }

    /// A count that moves whenever something but a CLOB frame reaches the app: an RPC frame, an
    /// HTTP exchange's start or end, a timer the clock fired.
    fn activity(&self) -> u64 {
        self.tap
            .activity
            .load(Ordering::Acquire)
            .wrapping_add(self.watched.fired())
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
            let sent = {
                let mut frames = lock(&self.tap.frames);
                let sockets = self
                    .fakes
                    .clob
                    .send_to(|messages| subscribes(messages, &token), data);
                let sent = sockets.len();
                frames.pushed(
                    data,
                    sockets
                        .into_iter()
                        .map(|(socket, client)| Recipient {
                            peer: Peer::Clob(socket, client),
                            subscription: None,
                        })
                        .collect(),
                );
                sent
            };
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
        if self.held.is_empty() {
            if let Some(params) = self.stand_in(subscription, &result) {
                self.notify(&params, &result, seq);
                return Ok(());
            }
            self.acknowledged().await?;
        }
        self.held.push_back(Held {
            subscription: subscription.to_owned(),
            result,
            seq,
        });
        self.release_held();
        Ok(())
    }

    /// Pushes the held notifications in order up to the first whose subscription has no
    /// stand-in yet, so that none overtakes another.
    fn release_held(&mut self) {
        while let Some(held) = self.held.pop_front() {
            let Some(params) = self.stand_in(&held.subscription, &held.result) else {
                self.held.push_front(held);
                return;
            };
            self.notify(&params, &held.result, held.seq);
        }
        self.held_since = None;
    }

    /// Sends `result` to every fake subscription with `params`.
    fn notify(&mut self, params: &Value, result: &Value, seq: u64) {
        if self.notify_where(|live| live == params, result) == 0 {
            self.unrouted
                .push(format!("ws {seq}: its subscription is gone"));
        }
    }

    /// Sends `result` to every fake subscription whose params `matches` takes, each copy
    /// followed to its subscription's socket; how many went.
    fn notify_where(&self, matches: impl Fn(&Value) -> bool, result: &Value) -> usize {
        let mut frames = lock(&self.tap.frames);
        let mut sent = 0;
        for (fake, rpc) in self.fakes.rpc.iter().enumerate() {
            for (socket, subscription) in rpc.notify_to(&matches, result.clone()) {
                frames.pushed(
                    &delivery_key(&subscription, result),
                    vec![Recipient {
                        peer: Peer::Rpc(fake, socket),
                        subscription: Some(subscription),
                    }],
                );
                sent += 1;
            }
        }
        sent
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
        let sent = self.notify_where(
            |live| live[0] == "logs" && filter_takes(&live[1], &log),
            &log,
        );
        if sent == 0 {
            self.unrouted.push(format!(
                "scheduled log at {at} ms: no subscription takes it"
            ));
        }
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

/// Waits until every task the app had busy is back at a wait: every sleep the clock made due has
/// been taken by its task, no thread of the process but the caller's runs or waits to run
/// ([`busy_threads`]), and no task of the runtime but the caller runs or waits to run
/// ([`idle_workers`]), alike in two looks a yield apart, so the caller's own worker ran what it
/// had queued in between. A task kept busy, as on a loaded machine, keeps its worker unparked for
/// as long as it takes, and a task waiting on a thread outside the runtime, such as the store's
/// writer, is busy for as long as that thread is (on Linux only, see [`busy_threads`]).
///
/// A known gap, accepted: a thread asleep in the middle of a job looks at a wait all the same,
/// and SQLite can put the writer to sleep inside a job. Its WAL retry when it takes a read mark
/// (`walTryBeginRead`, `WAL_RETRY`, `sqlite3OsSleep`) sleeps the writer within `BEGIN IMMEDIATE`
/// while a reader holds the slot's lock, read-only readers included, since they open the `-shm`
/// file read-write. The clock may then move before the job is done. No store exposes when a job
/// is done to wait on instead. The gap is accepted because it is rare (not seen in 96 runs of
/// `two_replays` and 24 of the u38_m2 suite under load) and can only fail a replay, never pass
/// one wrongly: the replayed alerts must equal the recording's.
///
/// # Errors
///
/// [`ReplayError::Stuck`] when the app is not back at a wait within [`PATIENCE`].
async fn quiesce(watched: &Watched) -> Result<(), ReplayError> {
    let quiet = || !watched.wakes_by(watched.now()) && busy_threads().is_empty();
    if idle_within(PATIENCE, quiet).await {
        return Ok(());
    }
    let due = watched.wakes_by(watched.now());
    let busy = busy_threads();
    Err(ReplayError::Stuck(format!(
        "the app to be back at a wait: a sleep due not taken {due}, threads busy {busy:?}, {}",
        runtime_state()
    )))
}

/// The current runtime's global queue depth and its workers' park and unpark counts, for a wait
/// that gave up.
fn runtime_state() -> String {
    let metrics = tokio::runtime::Handle::current().metrics();
    let queued = metrics.global_queue_depth();
    let counts: Vec<u64> = (0..metrics.num_workers())
        .map(|worker| metrics.worker_park_unpark_count(worker))
        .collect();
    format!(
        "tasks in the global queue {queued}, workers' park and unpark counts {counts:?} (odd: \
         parked)"
    )
}

/// Waits until an app run in this process looks idle while other tests share the process: no task
/// of the current runtime but the caller runs or waits to run ([`idle_workers`]), no store
/// writer thread runs or waits on the disk ([`writer_threads`]) and no store pool read is in
/// flight ([`reads_in_flight`]), alike in two looks a yield apart. Other tests' writers and pool
/// reads are waited for too, as they cannot be told apart; their jobs are short.
///
/// A heuristic, not a completion barrier: it paces a test to a loaded app, and what the app was
/// doing may still be unfinished when it returns. It cannot see another blocking read, such as
/// the engine reader's (its thread cannot be told from other runtimes' workers, so a task waiting
/// on one counts as at a wait), a socket event the kernel has not yet handed to the runtime, or a
/// writer asleep in the middle of a transaction, as SQLite's busy retry puts it.
///
/// # Errors
///
/// [`HarnessError::Unexpected`] when that does not hold within `limit`, or when no writer thread
/// is found.
pub async fn in_process_idle(limit: Duration) -> Result<(), HarnessError> {
    let writers = writer_threads().map_err(HarnessError::Unexpected)?;
    // While a writer is busy or a read in flight, the looks between two pauses of `idle_within`
    // read no thread again: tests sharing the process would otherwise lose a core to reading
    // `/proc`.
    let mut busy_until = SystemClock.now();
    let quiet = || {
        let now = SystemClock.now();
        if now < busy_until {
            return false;
        }
        let quiet = reads_in_flight() == 0 && busy_threads_of(&writers).is_empty();
        if !quiet {
            busy_until = now.saturating_add(SETTLE_SAMPLE);
        }
        quiet
    };
    if idle_within(limit, quiet).await {
        return Ok(());
    }
    Err(HarnessError::Unexpected(format!(
        "the app to look idle within {limit:?}: busy writers {:?}, pool reads in flight {}, {}",
        busy_threads_of(&writers),
        reads_in_flight(),
        runtime_state()
    )))
}

/// Waits until no store pool read is in flight in this process ([`reads_in_flight`]), for a test
/// that moves a manual clock less than the store's read time limit at a time: a read that started
/// before one move then ends before the next, so it never runs out its limit on time the test
/// moved. Unlike [`in_process_idle`] it needs no store open, so it also paces an app between runs.
///
/// # Errors
///
/// [`HarnessError::Unexpected`] when a read is still in flight after `limit`.
pub async fn reads_ended(limit: Duration) -> Result<(), HarnessError> {
    wait_for(limit, "the store's pool reads to end", async || {
        let reads = reads_in_flight();
        Ok(if reads == 0 {
            Ok(())
        } else {
            Err(format!("{reads} in flight"))
        })
    })
    .await
}

/// Whether, within `limit`, `quiet` holds and no task of the runtime but the caller runs or
/// waits to run ([`idle_workers`]), alike in two looks a yield apart, so the caller's own worker
/// ran what it had queued in between.
async fn idle_within(limit: Duration, mut quiet: impl FnMut() -> bool) -> bool {
    let metrics = tokio::runtime::Handle::current().metrics();
    let deadline = SystemClock.now().saturating_add(limit);
    let mut last = None;
    let mut looks: u32 = 0;
    loop {
        tokio::task::yield_now().await;
        // `quiet` may be the dearer look: it is taken only while the runtime is idle.
        let look = idle_workers(&metrics).filter(|_| quiet());
        if look.is_some() && look == last {
            return true;
        }
        last = look;
        if SystemClock.now() >= deadline {
            return false;
        }
        looks = looks.wrapping_add(1);
        if looks.is_multiple_of(64) {
            // A pause for the busy tasks; the caller's worker may park meanwhile, so the looks
            // start again.
            SystemClock.sleep(SETTLE_SAMPLE).await;
            last = None;
        }
    }
}

/// Each worker's park and unpark count, when no task of the runtime runs or waits to run but the
/// caller: the global queue empty and every worker parked but the caller's own, if it runs on
/// one (as a spawned task, or on a current-thread runtime) rather than in `block_on`. A worker
/// parks only once its own queue is empty; the caller's own queue is not visible, which a yield
/// before the look takes care of.
fn idle_workers(metrics: &RuntimeMetrics) -> Option<Vec<u64>> {
    if metrics.global_queue_depth() > 0 {
        return None;
    }
    let counts: Vec<u64> = (0..metrics.num_workers())
        .map(|worker| metrics.worker_park_unpark_count(worker))
        .collect();
    let own = tokio::task::try_id().is_some()
        || tokio::runtime::Handle::current().runtime_flavor() == RuntimeFlavor::CurrentThread;
    // An odd count is a parked worker.
    let running = counts.iter().filter(|count| *count % 2 == 0).count();
    (running <= usize::from(own)).then_some(counts)
}

/// The threads of this process but the caller's that run, wait to run or wait on the disk, each
/// by name and state: the runtime's workers and blocking threads, and threads of their own such
/// as the store's writer. A thread that cannot be looked at, as one that just ended, is listed
/// too, as busy until the next look. Read on the caller's thread, not off the runtime: a thread
/// doing the read would itself be one that runs.
#[cfg(target_os = "linux")]
fn busy_threads() -> Vec<String> {
    let (own, threads) = match (
        std::fs::read_link("/proc/thread-self"),
        std::fs::read_dir("/proc/self/task"),
    ) {
        (Ok(own), Ok(threads)) => (own, threads),
        (Err(error), _) | (_, Err(error)) => return vec![format!("threads unreadable: {error}")],
    };
    threads
        .filter_map(|thread| match thread {
            Ok(thread) if own.file_name() == Some(thread.file_name().as_os_str()) => None,
            Ok(thread) => busy(&thread.path()),
            Err(error) => Some(format!("a thread unreadable: {error}")),
        })
        .collect()
}

/// The name and state of the thread at `thread` (its directory under `/proc`) when it runs,
/// waits to run or waits on the disk, or cannot be read.
#[cfg(target_os = "linux")]
fn busy(thread: &Path) -> Option<String> {
    let stat = match std::fs::read_to_string(thread.join("stat")) {
        Ok(stat) => stat,
        Err(error) => return Some(format!("{}: {error}", thread.display())),
    };
    match name_and_state(&stat) {
        Some((_, Some(state))) if !matches!(state, 'R' | 'D') => None,
        Some((name, Some(state))) => Some(format!("{name} {state}")),
        _ => Some(format!("{}: {stat}", thread.display())),
    }
}

/// A thread's name and state from its `stat` file.
#[cfg(target_os = "linux")]
fn name_and_state(stat: &str) -> Option<(&str, Option<char>)> {
    // The state follows the name, which is in parentheses and may itself hold any character.
    stat.split_once('(')
        .and_then(|(_, after)| after.rsplit_once(')'))
        .map(|(name, rest)| (name, rest.trim_start().chars().next()))
}

/// Elsewhere threads outside the runtime are not seen: only the runtime's own tasks are waited
/// for ([`idle_workers`]), and a task waiting on such a thread counts as at a wait.
#[cfg(not(target_os = "linux"))]
fn busy_threads() -> Vec<String> {
    Vec::new()
}

/// The name `polyzing-store-sqlite` gives the writer thread of each store.
#[cfg(target_os = "linux")]
const WRITER_THREAD: &str = "polyzing-writer";

/// The store writer threads of this process, each by its directory under `/proc`. An error when
/// none is found, so a renamed writer thread fails the wait instead of going unseen; a thread
/// that cannot be read, as one that just ended, is skipped.
#[cfg(target_os = "linux")]
fn writer_threads() -> Result<Vec<PathBuf>, String> {
    let threads = std::fs::read_dir("/proc/self/task")
        .map_err(|error| format!("threads unreadable: {error}"))?;
    let writers: Vec<PathBuf> = threads
        .flatten()
        .map(|thread| thread.path())
        .filter(|thread| {
            std::fs::read_to_string(thread.join("stat"))
                .is_ok_and(|stat| matches!(name_and_state(&stat), Some((WRITER_THREAD, _))))
        })
        .collect();
    if writers.is_empty() {
        return Err(format!("no thread named {WRITER_THREAD}"));
    }
    Ok(writers)
}

/// Elsewhere threads outside the runtime are not seen: a task waiting on the writer counts as at
/// a wait.
#[cfg(not(target_os = "linux"))]
fn writer_threads() -> Result<Vec<PathBuf>, String> {
    Ok(Vec::new())
}

/// Those of `threads` (directories under `/proc`) that run, wait to run or wait on the disk, by
/// name and state; one that has ended since is skipped.
#[cfg(target_os = "linux")]
fn busy_threads_of(threads: &[PathBuf]) -> Vec<String> {
    threads
        .iter()
        .filter(|thread| thread.exists())
        .filter_map(|thread| busy(thread))
        .collect()
}

/// Elsewhere no thread is seen.
#[cfg(not(target_os = "linux"))]
fn busy_threads_of(_threads: &[PathBuf]) -> Vec<String> {
    Vec::new()
}

/// While a recorded notification has been held since `since`, the RPC answer the clock may move
/// toward from `now`: `next_due`, the next one due, if it is due by `since` plus
/// [`HELD_LIMIT`], so no timer past that limit fires while a notification is held.
fn held_answer(now: UtcMillis, since: UtcMillis, next_due: Option<UtcMillis>) -> Option<UtcMillis> {
    next_due.filter(|due| *due > now && *due <= since.saturating_add(HELD_LIMIT))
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
    for (index, provider) in recording.manifest.providers.iter().enumerate() {
        let fake = FakeRpc::spawn(Arc::clone(clock)).await?;
        // Subscription ids no other fake gives, and no small number another socket answer may
        // hold, so a notification's id names its one socket and the answer that made it.
        fake.number_subscriptions_after(
            u64::try_from(index)
                .unwrap_or(u64::MAX)
                .saturating_add(1)
                .saturating_mul(1 << 32),
        );
        let answers = RpcAnswers::of(recording, &provider.label, shared);
        let url = fake.http_url();
        let for_admission = Arc::clone(shared);
        let admitted_at = url.clone();
        fake.on_http_admission(move |id, method, params| {
            for_admission.admitted(&admitted_at, id, method, params);
        });
        fake.on_other_http_calls(move |id, method, params| {
            answers.timed(&call_key(&url, id), method, params)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The address of the app's end of the fake CLOB's socket `socket`.
    fn client(socket: usize) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 40_000 + u16::try_from(socket).unwrap()))
    }

    fn clob(socket: usize) -> Recipient {
        Recipient {
            peer: Peer::Clob(socket, client(socket)),
            subscription: None,
        }
    }

    fn rpc(socket: u64, subscription: &str) -> Recipient {
        Recipient {
            peer: Peer::Rpc(0, socket),
            subscription: Some(subscription.to_owned()),
        }
    }

    #[test]
    fn two_copies_on_one_socket_are_not_two_sockets_copies() {
        let mut frames = Frames::default();
        frames.connected(7, client(0));
        frames.connected(8, client(1));
        frames.pushed("book", vec![clob(0), clob(1)]);
        frames.received("book", 7);
        frames.received("book", 7);
        assert_eq!(frames.unreceived(), 1);
        assert_eq!(frames.surplus, ["socket 7: book"]);
        frames.received("book", 8);
        assert_eq!(frames.unreceived(), 0);
    }

    #[test]
    fn a_copy_more_than_pushed_is_surplus_and_a_later_push_counts_anew() {
        let mut frames = Frames::default();
        frames.answered("0x1", 3);
        frames.pushed("0x1 {}", vec![rpc(1, "0x1")]);
        frames.received("0x1 {}", 3);
        assert!(frames.surplus.is_empty());
        frames.received("0x1 {}", 4);
        assert_eq!(frames.surplus, ["socket 4: 0x1 {}"]);
        frames.pushed("0x1 {}", vec![rpc(1, "0x1")]);
        frames.received("0x1 {}", 3);
        assert_eq!(frames.unreceived(), 0);
        assert_eq!(frames.surplus.len(), 1);
    }

    #[test]
    fn a_copy_once_every_push_arrived_is_surplus() {
        let mut frames = Frames::default();
        frames.connected(7, client(0));
        frames.pushed("book", vec![clob(0)]);
        frames.received("book", 7);
        frames.received("book", 7);
        assert_eq!(frames.surplus, ["socket 7: book"]);
    }

    #[test]
    fn a_book_on_a_socket_it_was_not_pushed_to_fails_though_the_count_matches() {
        let mut frames = Frames::default();
        // The fake's sockets 0 and 1 are the app's sockets 10 and 11.
        frames.connected(10, client(0));
        frames.connected(11, client(1));
        frames.connected(12, client(2));
        frames.pushed("first", vec![clob(0), clob(1)]);
        frames.received("first", 10);
        frames.received("first", 11);
        assert!(frames.surplus.is_empty());
        // Pushed to both again, read on 10 and on 12: two copies, but one on the wrong socket.
        frames.pushed("second", vec![clob(0), clob(1)]);
        frames.received("second", 10);
        frames.received("second", 12);
        assert_eq!(frames.surplus, ["socket 12: second"]);
        assert_eq!(frames.unreceived(), 1);
    }

    #[test]
    fn a_first_book_on_a_socket_it_was_not_pushed_to_fails_though_the_count_matches() {
        let mut frames = Frames::default();
        // The fake's sockets 0, 1 and 2 are the app's sockets 10, 11 and 12; nothing was read yet.
        frames.connected(10, client(0));
        frames.connected(11, client(1));
        frames.connected(12, client(2));
        frames.pushed("first", vec![clob(0), clob(1)]);
        frames.received("first", 10);
        frames.received("first", 12);
        assert_eq!(frames.surplus, ["socket 12: first"]);
        assert_eq!(frames.unreceived(), 1);
    }

    #[test]
    fn first_books_read_in_the_other_order_bind_each_socket_to_its_own() {
        let mut frames = Frames::default();
        frames.connected(10, client(0));
        frames.connected(11, client(1));
        frames.pushed("first", vec![clob(0), clob(1)]);
        frames.received("first", 11);
        frames.received("first", 10);
        assert!(frames.surplus.is_empty());
        assert_eq!(frames.unreceived(), 0);
        // Each pair stays bound: the fake's socket 1 to the app's 11.
        frames.pushed("second", vec![clob(1)]);
        frames.received("second", 10);
        assert_eq!(frames.surplus, ["socket 10: second"]);
        frames.received("second", 11);
        assert_eq!(frames.unreceived(), 0);
    }

    #[test]
    fn a_book_on_a_socket_whose_reader_told_no_address_fails() {
        let mut frames = Frames::default();
        frames.pushed("first", vec![clob(0)]);
        frames.received("first", 10);
        assert_eq!(frames.surplus, ["socket 10: first"]);
        assert_eq!(frames.unreceived(), 1);
    }

    #[test]
    fn two_subscriptions_notifications_on_one_socket_fail_though_the_count_matches() {
        let mut frames = Frames::default();
        frames.answered("0xa", 20);
        frames.answered("0xb", 21);
        frames.pushed("0xa {}", vec![rpc(1, "0xa")]);
        frames.pushed("0xb {}", vec![rpc(2, "0xb")]);
        frames.received("0xa {}", 20);
        frames.received("0xb {}", 20);
        assert_eq!(frames.surplus, ["socket 20: 0xb {}"]);
        assert_eq!(frames.unreceived(), 1);
    }

    #[test]
    fn a_notification_before_its_subscribe_answer_fails() {
        let mut frames = Frames::default();
        frames.pushed("0xa {}", vec![rpc(1, "0xa")]);
        frames.received("0xa {}", 20);
        assert_eq!(frames.surplus, ["socket 20: 0xa {}"]);
    }

    #[test]
    fn a_frame_no_push_sent_is_not_followed() {
        let mut frames = Frames::default();
        frames.received("PONG", 1);
        assert_eq!(frames.unreceived(), 0);
        assert!(frames.surplus.is_empty());
    }

    #[test]
    fn while_held_the_clock_moves_only_toward_an_answer_due_within_the_limit() {
        let at = UtcMillis::from_millis;
        let limit = i64::try_from(HELD_LIMIT.as_millis()).unwrap();
        // Held at 0, now at 900: an answer due just past the limit is no move, even though the
        // limit itself is not reached yet.
        assert_eq!(held_answer(at(900), at(0), Some(at(limit + 1))), None);
        assert_eq!(held_answer(at(900), at(0), Some(at(limit + 500))), None);
        assert_eq!(
            held_answer(at(900), at(0), Some(at(limit))),
            Some(at(limit))
        );
        assert_eq!(held_answer(at(900), at(0), Some(at(950))), Some(at(950)));
        assert_eq!(held_answer(at(900), at(0), None), None);
        // At the limit, nothing more is due within it.
        assert_eq!(held_answer(at(limit), at(0), Some(at(limit + 1))), None);
    }

    #[test]
    fn a_moving_tag_is_answered_from_the_provider_whose_answer_is_nearest_in_time() {
        let head = |n: u64| RpcReply::Result(json!({ "number": format!("0x{n:x}") }));
        let params = json!(["latest", false]);
        let calls = |answers: Vec<(u64, RpcReply)>| {
            BTreeMap::from([(
                "eth_getBlockByNumber".to_owned(),
                vec![(params.clone(), answers)],
            )])
        };
        let pick = |own: &BTreeMap<String, RecordedCalls>,
                    others: &BTreeMap<String, RecordedCalls>,
                    at: u64| {
            recorded_answer(own, others, "eth_getBlockByNumber", &params, at)
                .map(|(t, reply, _)| (t, reply.clone()))
        };
        // The recording asked this provider for its head once, at the start; another provider
        // all along. Six minutes in, the head is the other provider's of that moment.
        let own = calls(vec![(342, head(1))]);
        let others = calls(vec![(361_268, head(2)), (366_337, head(3))]);
        assert_eq!(pick(&own, &others, 365_381), Some((366_337, head(3))));
        // The provider's own answer stays when another's is no nearer by more than a latency.
        let own = calls(vec![(364_800, head(4))]);
        let others = calls(vec![(365_400, head(5))]);
        assert_eq!(pick(&own, &others, 365_381), Some((364_800, head(4))));
        // With no answer of its own, another provider's; with none at all, none.
        assert_eq!(pick(&BTreeMap::new(), &others, 1), Some((365_400, head(5))));
        assert_eq!(pick(&BTreeMap::new(), &BTreeMap::new(), 1), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_quiet_wait_ends_only_once_the_task_a_timer_woke_is_done() {
        // Alone in a process of its own: no other test's threads to wait for.
        if !isolated("replay::tests::a_quiet_wait_ends_only_once_the_task_a_timer_woke_is_done")
            .await
            .unwrap()
        {
            return;
        }
        let start = UtcMillis::from_millis(1_000_000);
        let second = Duration::from_secs(1);
        let watched = Watched::new(ManualClock::new(start));
        let clock: Arc<dyn Clock> = Arc::new(watched.clone());
        let seen = Arc::new(Mutex::new(None));
        let task = tokio::spawn({
            let clock = Arc::clone(&clock);
            let seen = Arc::clone(&seen);
            async move {
                clock.sleep(second).await;
                // Busy for longer than a few samples of the sleepers take, as a task on a
                // loaded machine can be before it reads the clock.
                let busy_until = SystemClock.now().saturating_add(Duration::from_millis(50));
                while SystemClock.now() < busy_until {
                    std::hint::spin_loop();
                }
                *lock(&seen) = Some(clock.now());
            }
        });
        while !watched.wakes_by(start.saturating_add(second)) {
            tokio::task::yield_now().await;
        }
        watched.advance(second);
        quiesce(&watched).await.unwrap();
        watched.advance(second);
        task.await.unwrap();
        assert_eq!(*lock(&seen), Some(start.saturating_add(second)));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_quiet_wait_ends_only_once_a_thread_a_woken_task_waits_on_is_done() {
        // Alone in a process of its own: no other test's threads to wait for.
        if !isolated(
            "replay::tests::a_quiet_wait_ends_only_once_a_thread_a_woken_task_waits_on_is_done",
        )
        .await
        .unwrap()
        {
            return;
        }
        let start = UtcMillis::from_millis(1_000_000);
        let second = Duration::from_secs(1);
        let watched = Watched::new(ManualClock::new(start));
        let clock: Arc<dyn Clock> = Arc::new(watched.clone());
        // A thread of its own, as the store's writer is: the runtime's workers all park while a
        // task waits for its answer.
        let (jobs, inbox) = std::sync::mpsc::channel::<tokio::sync::oneshot::Sender<()>>();
        let writer = std::thread::spawn(move || {
            for done in inbox {
                let busy_until = SystemClock.now().saturating_add(Duration::from_millis(50));
                while SystemClock.now() < busy_until {
                    std::hint::spin_loop();
                }
                let _ = done.send(());
            }
        });
        let seen = Arc::new(Mutex::new(None));
        let task = tokio::spawn({
            let clock = Arc::clone(&clock);
            let seen = Arc::clone(&seen);
            async move {
                clock.sleep(second).await;
                let (done, answer) = tokio::sync::oneshot::channel();
                jobs.send(done).unwrap();
                answer.await.unwrap();
                *lock(&seen) = Some(clock.now());
            }
        });
        while !watched.wakes_by(start.saturating_add(second)) {
            tokio::task::yield_now().await;
        }
        watched.advance(second);
        quiesce(&watched).await.unwrap();
        watched.advance(second);
        task.await.unwrap();
        writer.join().unwrap();
        assert_eq!(*lock(&seen), Some(start.saturating_add(second)));
    }

    /// A sleep a quiet wait's caller made due, and the time its task reads once it took it. The
    /// task is a thread of its own that polls the sleep and then waits, asleep, before it looks
    /// again, as a task a loaded machine keeps from running does: nothing runs meanwhile, and only
    /// the sleep, due and not taken, tells the app is not back at a wait.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_quiet_wait_ends_only_once_a_sleep_made_due_is_taken() {
        // Alone in a process of its own: no other test's threads to wait for.
        if !isolated("replay::tests::a_quiet_wait_ends_only_once_a_sleep_made_due_is_taken")
            .await
            .unwrap()
        {
            return;
        }
        let start = UtcMillis::from_millis(1_000_000);
        let second = Duration::from_secs(1);
        let watched = Watched::new(ManualClock::new(start));
        let clock: Arc<dyn Clock> = Arc::new(watched.clone());
        let (polled, first_poll) = std::sync::mpsc::channel();
        let (_awake, asleep) = std::sync::mpsc::channel::<()>();
        let taker = std::thread::spawn(move || {
            let mut sleep = clock.sleep(second);
            let mut context = Context::from_waker(std::task::Waker::noop());
            assert!(sleep.as_mut().poll(&mut context).is_pending());
            polled.send(()).unwrap();
            loop {
                let _ = asleep.recv_timeout(Duration::from_millis(50));
                if sleep.as_mut().poll(&mut context).is_ready() {
                    return clock.now();
                }
            }
        });
        first_poll.recv().unwrap();
        watched.advance(second);
        quiesce(&watched).await.unwrap();
        watched.advance(second);
        assert_eq!(taker.join().unwrap(), start.saturating_add(second));
    }

    /// A task a timer woke that then blocks its worker in a sleeping wait, as one waiting on a
    /// lock or a thread synchronously does: no thread runs, but the worker is not parked.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_quiet_wait_ends_only_once_a_task_blocking_its_worker_is_done() {
        // Alone in a process of its own: no other test's threads to wait for.
        if !isolated(
            "replay::tests::a_quiet_wait_ends_only_once_a_task_blocking_its_worker_is_done",
        )
        .await
        .unwrap()
        {
            return;
        }
        let start = UtcMillis::from_millis(1_000_000);
        let second = Duration::from_secs(1);
        let watched = Watched::new(ManualClock::new(start));
        let clock: Arc<dyn Clock> = Arc::new(watched.clone());
        let seen = Arc::new(Mutex::new(None));
        let task = tokio::spawn({
            let clock = Arc::clone(&clock);
            let seen = Arc::clone(&seen);
            async move {
                clock.sleep(second).await;
                let (awake, asleep) = std::sync::mpsc::channel::<()>();
                let _ = asleep.recv_timeout(Duration::from_millis(50));
                drop(awake);
                *lock(&seen) = Some(clock.now());
            }
        });
        while !watched.wakes_by(start.saturating_add(second)) {
            tokio::task::yield_now().await;
        }
        watched.advance(second);
        quiesce(&watched).await.unwrap();
        watched.advance(second);
        task.await.unwrap();
        assert_eq!(*lock(&seen), Some(start.saturating_add(second)));
    }

    #[test]
    fn a_fixed_request_keeps_the_providers_own_answer_though_another_is_nearer() {
        let receipt = json!(["0xabc"]);
        let calls = |answers: Vec<(u64, RpcReply)>| {
            BTreeMap::from([(
                "eth_getTransactionReceipt".to_owned(),
                vec![(receipt.clone(), answers)],
            )])
        };
        let failed = RpcReply::Error {
            code: -32_000,
            message: "header not found".to_owned(),
        };
        let found = RpcReply::Result(json!({ "status": "0x1" }));
        let own = calls(vec![(342, failed.clone())]);
        let others = calls(vec![(366_337, found)]);
        let picked = recorded_answer(
            &own,
            &others,
            "eth_getTransactionReceipt",
            &receipt,
            365_381,
        )
        .map(|(t, reply, answerer)| (t, reply.clone(), answerer));
        assert_eq!(picked, Some((342, failed, Answerer::Own)));
        // A read of a moving tag takes the nearer answer, and says so.
        let latest = json!(["latest", false]);
        let heads = |answers: Vec<(u64, RpcReply)>| {
            BTreeMap::from([(
                "eth_getBlockByNumber".to_owned(),
                vec![(latest.clone(), answers)],
            )])
        };
        let head = RpcReply::Result(json!({ "number": "0x3" }));
        let picked = recorded_answer(
            &heads(vec![(342, RpcReply::Result(json!({ "number": "0x1" })))]),
            &heads(vec![(366_337, head.clone())]),
            "eth_getBlockByNumber",
            &latest,
            365_381,
        )
        .map(|(t, reply, answerer)| (t, reply.clone(), answerer));
        assert_eq!(picked, Some((366_337, head, Answerer::Swapped)));
    }

    #[test]
    fn a_moving_tag_is_a_tag_whose_block_moves_as_the_chain_grows() {
        assert!(reads_a_moving_tag("eth_blockNumber", &json!([])));
        assert!(reads_a_moving_tag(
            "eth_getBlockByNumber",
            &json!(["finalized", false])
        ));
        assert!(reads_a_moving_tag(
            "eth_call",
            &json!([{ "to": "0x1" }, "latest"])
        ));
        assert!(reads_a_moving_tag(
            "eth_getLogs",
            &json!([{ "fromBlock": "0x1", "toBlock": "safe" }])
        ));
        assert!(!reads_a_moving_tag(
            "eth_getBlockByNumber",
            &json!(["0x5e11fec", false])
        ));
        assert!(!reads_a_moving_tag(
            "eth_getBlockByNumber",
            &json!(["earliest", false])
        ));
        assert!(!reads_a_moving_tag(
            "eth_getTransactionReceipt",
            &json!(["0xabc"])
        ));
        assert!(!reads_a_moving_tag(
            "eth_getLogs",
            &json!([{ "fromBlock": "0x1", "toBlock": "0x2" }])
        ));
        // Only where the method takes its block: a tag anywhere else is data.
        assert!(!reads_a_moving_tag(
            "eth_call",
            &json!(["latest", "0x5e11fec"])
        ));
        assert!(!reads_a_moving_tag(
            "eth_sendRawTransaction",
            &json!(["latest"])
        ));
    }

    #[test]
    fn a_subscribe_answer_names_its_subscription_and_a_notification_is_none() {
        assert_eq!(
            socket_answer(r#"{"id":3,"jsonrpc":"2.0","result":"0x100000001"}"#).as_deref(),
            Some("0x100000001")
        );
        assert_eq!(
            socket_answer(r#"{"id":4,"jsonrpc":"2.0","result":true}"#),
            None
        );
        assert_eq!(
            socket_answer(
                r#"{"jsonrpc":"2.0","method":"eth_subscription","params":{"subscription":"0x1","result":"0x2"}}"#
            ),
            None
        );
    }

    #[test]
    fn a_notification_is_keyed_by_its_subscription_and_result() {
        let text = r#"{"jsonrpc":"2.0","method":"eth_subscription","params":{"subscription":"0x100000001","result":{"number":"0x1"}}}"#;
        assert_eq!(
            frame_key(text),
            delivery_key("0x100000001", &json!({"number": "0x1"}))
        );
        assert_ne!(
            frame_key(text),
            delivery_key("0x1", &json!({"number": "0x1"}))
        );
    }
}
