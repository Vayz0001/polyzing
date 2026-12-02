//! JSON-RPC requests and responses for the providers: batching limits, error codes, `Retry-After`,
//! the request and CU budgets of `polyzing-net` (A §3.10).
//!
//! Everything a provider sends is parsed here into typed values ([`RawLog`], [`ChainBlock`],
//! [`Receipt`]) before it goes further. A field that is missing or malformed fails the whole
//! answer, so a half-read log never reaches the sequencer; fields this crate does not read are
//! ignored, since providers add their own (publicnode's `blockTimestamp`). Errors name the field,
//! never a value or a URL, because a keyed provider's URL carries its key.

use std::str::FromStr;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{BlockHash, BlockNumber, TokenId, TxHash, Wallet};
use polyzing_core::seams::ChainBlock;
use polyzing_net::budget::BudgetError;
use polyzing_net::http::HttpError;
use serde_json::{Map, Value, json};

use crate::chain::RawLog;

/// The most `(wallet, token)` pairs one `balanceOfBatch` call asks for (A §3.10).
pub const MAX_BALANCES_PER_CALL: usize = 200;

/// The JSON-RPC error code providers answer a log range or result set they refuse with.
pub const LIMIT_EXCEEDED: i64 = -32005;

/// The most topics a log has: the event signature and three indexed arguments.
pub const MAX_TOPICS: usize = 4;

/// ERC-1155 `balanceOfBatch(address[],uint256[])`.
const BALANCE_OF_BATCH: [u8; 4] = [0x4e, 0x12, 0x73, 0xf4];

/// One ABI word.
const WORD: usize = 32;

/// Why a call to a provider failed.
#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    /// The request did not get an HTTP answer: timeout, connect failure, body too large.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The provider answered with an HTTP error status. A 429 or 503 holds the provider's
    /// later calls back for `retry_after` (A §3.10).
    #[error("the provider answered HTTP {status}")]
    Status {
        /// The status code.
        status: u16,
        /// Its `Retry-After`, in whole seconds, when it sent one.
        retry_after: Option<Duration>,
    },
    /// The provider answered with a JSON-RPC error, such as [`LIMIT_EXCEEDED`].
    #[error("the provider answered JSON-RPC error {code}: {message}")]
    Rpc {
        /// The error code.
        code: i64,
        /// The provider's message.
        message: String,
    },
    /// The answer lacks the named part, or it is not what the method returns.
    #[error("the provider's answer has no valid {0}")]
    Malformed(&'static str),
    /// The provider's budget refused the call: a wiring bug.
    #[error(transparent)]
    Budget(#[from] BudgetError),
}

impl RpcError {
    /// The kind of failure, in a word that is safe to log: unlike the error's text, never the
    /// provider's own message, which may echo a keyed URL.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Http(_) => "http",
            Self::Status { .. } => "status",
            Self::Rpc { .. } => "rpc",
            Self::Malformed(_) => "malformed",
            Self::Budget(_) => "budget",
        }
    }

    /// The HTTP status or the JSON-RPC error code, when the provider sent one.
    #[must_use]
    pub fn code(&self) -> Option<i64> {
        match self {
            Self::Status { status, .. } => Some(i64::from(*status)),
            Self::Rpc { code, .. } => Some(*code),
            Self::Http(_) | Self::Malformed(_) | Self::Budget(_) => None,
        }
    }
}

/// The block a call reads at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockTag {
    /// The newest block the provider has.
    Latest,
    /// The newest block the provider counts as finalized.
    Finalized,
    /// One block.
    Number(BlockNumber),
}

impl BlockTag {
    fn param(self) -> Value {
        match self {
            Self::Latest => Value::from("latest"),
            Self::Finalized => Value::from("finalized"),
            Self::Number(number) => Value::from(quantity(number.get())),
        }
    }
}

/// One topic position of a [`LogFilter`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TopicMatch {
    /// Any value, or no topic at this position.
    Any,
    /// Any one of these values.
    OneOf(Vec<[u8; 32]>),
}

/// The logs of `eth_subscribe("logs")` and `eth_getLogs`: those emitted by any of the addresses
/// whose topics match position by position. It always names an address, so no filter can ask
/// for every log on the chain.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogFilter {
    addresses: Vec<Wallet>,
    topics: Vec<TopicMatch>,
}

/// Why a [`LogFilter`] cannot be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum InvalidFilter {
    /// No address: the filter would match every contract.
    #[error("a log filter names at least one address")]
    NoAddress,
    /// More than [`MAX_TOPICS`] positions.
    #[error("a log has at most four topics")]
    TooManyTopics,
    /// A [`TopicMatch::OneOf`] with nothing in it, which no log matches.
    #[error("a topic position lists no value")]
    EmptyTopic,
}

impl LogFilter {
    /// Logs of any of `addresses` whose topics match `topics`, position by position.
    ///
    /// # Errors
    ///
    /// [`InvalidFilter`] for no address, more than four positions or an empty position.
    pub fn new(addresses: Vec<Wallet>, topics: Vec<TopicMatch>) -> Result<Self, InvalidFilter> {
        if addresses.is_empty() {
            return Err(InvalidFilter::NoAddress);
        }
        if topics.len() > MAX_TOPICS {
            return Err(InvalidFilter::TooManyTopics);
        }
        let empty =
            |topic: &TopicMatch| matches!(topic, TopicMatch::OneOf(values) if values.is_empty());
        if topics.iter().any(empty) {
            return Err(InvalidFilter::EmptyTopic);
        }
        Ok(Self { addresses, topics })
    }

    /// The emitting contracts.
    #[must_use]
    pub fn addresses(&self) -> &[Wallet] {
        &self.addresses
    }

    /// The topic positions, topic0 first.
    #[must_use]
    pub fn topics(&self) -> &[TopicMatch] {
        &self.topics
    }

    /// The filter object of `eth_subscribe` and `eth_getLogs`, without trailing wildcards.
    fn object(&self) -> Map<String, Value> {
        let addresses = self
            .addresses
            .iter()
            .map(|address| Value::from(address.to_string()));
        let matched = self
            .topics
            .iter()
            .rposition(|topic| matches!(topic, TopicMatch::OneOf(_)))
            .map_or(0, |last| last + 1);
        let topics = self.topics.iter().take(matched).map(|topic| match topic {
            TopicMatch::Any => Value::Null,
            TopicMatch::OneOf(values) => {
                values.iter().map(|value| Value::from(hex(value))).collect()
            }
        });
        let mut object = Map::new();
        object.insert("address".to_owned(), addresses.collect());
        if matched > 0 {
            object.insert("topics".to_owned(), topics.collect());
        }
        object
    }

    /// The `eth_subscribe` params.
    pub(crate) fn subscribe_params(&self) -> Value {
        json!(["logs", Value::Object(self.object())])
    }

    /// The `eth_getLogs` params for blocks `from` to `to`, both included.
    pub(crate) fn range_params(&self, from: BlockNumber, to: BlockNumber) -> Value {
        let mut object = self.object();
        object.insert("fromBlock".to_owned(), quantity(from.get()).into());
        object.insert("toBlock".to_owned(), quantity(to.get()).into());
        json!([object])
    }

    /// The `eth_getLogs` params for the block `hash`.
    pub(crate) fn block_hash_params(&self, hash: BlockHash) -> Value {
        let mut object = self.object();
        object.insert("blockHash".to_owned(), hash.to_string().into());
        json!([object])
    }
}

/// Whether a transaction succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TxOutcome {
    /// Status 1: its logs are in the chain.
    Succeeded,
    /// Status 0: it reverted and left no logs.
    Reverted,
}

/// A transaction receipt: where the transaction landed and the logs it emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The transaction.
    pub tx: TxHash,
    /// Its block.
    pub block: BlockNumber,
    /// Its block's hash.
    pub block_hash: BlockHash,
    /// Whether it succeeded.
    pub outcome: TxOutcome,
    /// Its logs, in log index order.
    pub logs: Vec<RawLog>,
}

impl BlockTag {
    /// The params of `eth_getBlockByNumber` without transactions.
    pub(crate) fn block_params(self) -> Value {
        json!([self.param(), false])
    }

    /// The params of an `eth_call` of `data` to `to` at this block.
    pub(crate) fn call_params(self, to: Wallet, data: &[u8]) -> Value {
        json!([{ "to": to.to_string(), "data": hex(data) }, self.param()])
    }
}

/// The body of JSON-RPC request `id`.
pub(crate) fn request(id: u64, method: &str, params: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string()
}

/// The `result` of the answer `answer`, or the JSON-RPC error it carries.
pub(crate) fn result_of(mut answer: Value) -> Result<Value, RpcError> {
    if let Some(error) = answer.get("error") {
        let code = error.get("code").and_then(Value::as_i64);
        let message = error.get("message").and_then(Value::as_str);
        return match (code, message) {
            (Some(code), Some(message)) => Err(RpcError::Rpc {
                code,
                message: message.to_owned(),
            }),
            _ => Err(RpcError::Malformed("error")),
        };
    }
    answer
        .get_mut("result")
        .map(Value::take)
        .ok_or(RpcError::Malformed("result"))
}

/// A log from `eth_getLogs`, a log subscription or a receipt.
///
/// # Errors
///
/// [`RpcError::Malformed`] naming the first field that is missing or invalid.
pub fn parse_log(value: &Value) -> Result<RawLog, RpcError> {
    let topics = field(value, "topics")?
        .as_array()
        .filter(|topics| topics.len() <= MAX_TOPICS)
        .ok_or(RpcError::Malformed("topics"))?;
    Ok(RawLog {
        address: id(value, "address")?,
        topics: topics
            .iter()
            .map(|topic| word(topic, "topics"))
            .collect::<Result<_, _>>()?,
        data: bytes(field(value, "data")?, "data")?,
        block: BlockNumber::new(number(value, "blockNumber")?),
        block_hash: id(value, "blockHash")?,
        tx: id(value, "transactionHash")?,
        log_index: u32::try_from(number(value, "logIndex")?)
            .map_err(|_| RpcError::Malformed("logIndex"))?,
        removed: field(value, "removed")?
            .as_bool()
            .ok_or(RpcError::Malformed("removed"))?,
    })
}

/// A block header from `newHeads` or `eth_getBlockByNumber`.
///
/// # Errors
///
/// [`RpcError::Malformed`] naming the first field that is missing or invalid.
pub fn parse_block(value: &Value) -> Result<ChainBlock, RpcError> {
    let seconds = i64::try_from(number(value, "timestamp")?)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1000))
        .ok_or(RpcError::Malformed("timestamp"))?;
    Ok(ChainBlock {
        number: BlockNumber::new(number(value, "number")?),
        hash: id(value, "hash")?,
        time: UtcMillis::from_millis(seconds),
    })
}

/// A transaction receipt.
///
/// # Errors
///
/// [`RpcError::Malformed`] naming the first field that is missing or invalid, in the receipt or
/// one of its logs.
pub fn parse_receipt(value: &Value) -> Result<Receipt, RpcError> {
    let outcome = match number(value, "status")? {
        1 => TxOutcome::Succeeded,
        0 => TxOutcome::Reverted,
        _ => return Err(RpcError::Malformed("status")),
    };
    Ok(Receipt {
        tx: id(value, "transactionHash")?,
        block: BlockNumber::new(number(value, "blockNumber")?),
        block_hash: id(value, "blockHash")?,
        outcome,
        logs: field(value, "logs")?
            .as_array()
            .ok_or(RpcError::Malformed("logs"))?
            .iter()
            .map(parse_log)
            .collect::<Result<_, _>>()?,
    })
}

/// The logs of an `eth_getLogs` result.
pub(crate) fn parse_logs(value: &Value) -> Result<Vec<RawLog>, RpcError> {
    value
        .as_array()
        .ok_or(RpcError::Malformed("logs"))?
        .iter()
        .map(parse_log)
        .collect()
}

/// The `eth_call` data of ERC-1155 `balanceOfBatch(accounts, ids)`.
pub(crate) fn balance_of_batch_data(holdings: &[(Wallet, TokenId)]) -> Vec<u8> {
    let count = holdings.len();
    let mut data = Vec::with_capacity(4 + WORD * (4 + 2 * count));
    data.extend_from_slice(&BALANCE_OF_BATCH);
    // Two dynamic arrays: their offsets, then each as its length and its words.
    data.extend_from_slice(&uint_word(2 * WORD));
    data.extend_from_slice(&uint_word(WORD * (3 + count)));
    data.extend_from_slice(&uint_word(count));
    for (wallet, _) in holdings {
        let mut word = [0u8; WORD];
        for (slot, byte) in word.iter_mut().skip(WORD - 20).zip(wallet.as_bytes()) {
            *slot = *byte;
        }
        data.extend_from_slice(&word);
    }
    data.extend_from_slice(&uint_word(count));
    for (_, token) in holdings {
        data.extend_from_slice(token.as_be_bytes());
    }
    data
}

/// The `uint256[]` a `balanceOfBatch` returned, which must hold `expected` words.
pub(crate) fn parse_balances(data: &[u8], expected: usize) -> Result<Vec<[u8; 32]>, RpcError> {
    let malformed = RpcError::Malformed("balances");
    let words: Vec<[u8; WORD]> = data
        .chunks(WORD)
        .map(|chunk| <[u8; WORD]>::try_from(chunk).map_err(|_| RpcError::Malformed("balances")))
        .collect::<Result<_, _>>()?;
    let offset = words
        .first()
        .map(word_value)
        .ok_or(RpcError::Malformed("balances"))?;
    if offset != Some(WORD) {
        return Err(malformed);
    }
    let length = words
        .get(1)
        .map(word_value)
        .ok_or(RpcError::Malformed("balances"))?;
    if length != Some(expected) || words.len() != 2 + expected {
        return Err(malformed);
    }
    Ok(words.into_iter().skip(2).collect())
}

/// `value` as a 32-byte big-endian ABI word.
fn uint_word(value: usize) -> [u8; WORD] {
    let mut word = [0u8; WORD];
    let bytes = u64::try_from(value).unwrap_or(u64::MAX).to_be_bytes();
    for (slot, byte) in word.iter_mut().skip(WORD - 8).zip(bytes) {
        *slot = byte;
    }
    word
}

/// The value of an ABI word, when it fits a `usize`.
fn word_value(word: &[u8; WORD]) -> Option<usize> {
    let (high, low) = word.split_at(WORD - 8);
    if high.iter().any(|byte| *byte != 0) {
        return None;
    }
    let low = <[u8; 8]>::try_from(low).ok()?;
    usize::try_from(u64::from_be_bytes(low)).ok()
}

/// The `Retry-After` of a 429 or 503 in whole seconds; an HTTP date or anything else is none.
pub(crate) fn retry_after(value: Option<&str>) -> Option<Duration> {
    value?.trim().parse::<u64>().ok().map(Duration::from_secs)
}

/// A JSON-RPC quantity: `0x` and lowercase hex without leading zeros.
pub(crate) fn quantity(value: u64) -> String {
    format!("{value:#x}")
}

/// `0x` and the lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(2 + 2 * bytes.len());
    text.push_str("0x");
    for byte in bytes {
        text.push(nibble(byte >> 4));
        text.push(nibble(byte & 0x0f));
    }
    text
}

fn nibble(value: u8) -> char {
    char::from_digit(u32::from(value), 16).unwrap_or('0')
}

/// The field `name` of the object `value`.
fn field<'a>(value: &'a Value, name: &'static str) -> Result<&'a Value, RpcError> {
    value.get(name).ok_or(RpcError::Malformed(name))
}

/// The quantity in field `name`.
fn number(value: &Value, name: &'static str) -> Result<u64, RpcError> {
    field(value, name)?
        .as_str()
        .and_then(parse_quantity)
        .ok_or(RpcError::Malformed(name))
}

/// A quantity: `0x` and 1 to 16 hex digits of either case.
pub(crate) fn parse_quantity(text: &str) -> Option<u64> {
    let digits = text.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// A hex id (address or hash) in field `name`.
fn id<T: FromStr>(value: &Value, name: &'static str) -> Result<T, RpcError> {
    field(value, name)?
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or(RpcError::Malformed(name))
}

/// One 32-byte word, as a topic is written.
fn word(value: &Value, name: &'static str) -> Result<[u8; 32], RpcError> {
    bytes(value, name)?
        .try_into()
        .map_err(|_| RpcError::Malformed(name))
}

/// `0x` and an even number of hex digits.
pub(crate) fn bytes(value: &Value, name: &'static str) -> Result<Vec<u8>, RpcError> {
    let malformed = || RpcError::Malformed(name);
    let digits = value
        .as_str()
        .and_then(|text| text.strip_prefix("0x"))
        .ok_or_else(malformed)?
        .as_bytes();
    if digits.len() % 2 != 0 {
        return Err(malformed());
    }
    digits
        .chunks(2)
        .map(|pair| {
            let high = char::from(*pair.first()?).to_digit(16)?;
            let low = char::from(*pair.get(1)?).to_digit(16)?;
            u8::try_from(high * 16 + low).ok()
        })
        .collect::<Option<_>>()
        .ok_or_else(malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let path = format!(
            "{}/../polyzing-testkit/fixtures/chain/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(path).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn sample_log() -> Value {
        json!({
            "address": "0xE3333700cA9d93003F00f0F71f8515005F6c00Aa",
            "topics": [format!("0x{}", "11".repeat(32))],
            "data": "0x00ff",
            "blockNumber": "0x5dc348e",
            "blockHash": format!("0x{}", "aa".repeat(32)),
            "transactionHash": format!("0x{}", "bb".repeat(32)),
            "logIndex": "0x2a",
            "removed": false
        })
    }

    #[test]
    fn the_recorded_s1_logs_parse_whole() {
        let answer = fixture("logs_v2_block_taker_legs.json");
        let logs = parse_logs(&result_of(answer).unwrap()).unwrap();
        assert_eq!(logs.len(), 26);
        let first = logs.first().unwrap();
        assert_eq!(first.block, BlockNumber::new(98_317_454));
        assert_eq!(first.log_index, 42);
        assert_eq!(first.topics.len(), 4);
        assert_eq!(
            first.tx.to_string(),
            "0x33df0aa03dc8fcf369eeafbb41999a5027a74653f9fbc9d961b59b029bf6dc2b"
        );
        assert!(
            logs.iter()
                .all(|log| !log.removed && log.block == first.block)
        );
    }

    #[test]
    fn the_recorded_receipt_parses_with_its_logs() {
        let receipt = parse_receipt(&result_of(fixture("receipt_v2_fill.json")).unwrap()).unwrap();
        assert_eq!(receipt.outcome, TxOutcome::Succeeded);
        assert_eq!(receipt.block, BlockNumber::new(98_317_454));
        assert!(receipt.logs.iter().any(|log| log.log_index == 42));
        assert!(receipt.logs.iter().all(|log| log.tx == receipt.tx));
    }

    #[test]
    fn removed_passes_through() {
        let mut log = sample_log();
        assert!(!parse_log(&log).unwrap().removed);
        log["removed"] = Value::Bool(true);
        let parsed = parse_log(&log).unwrap();
        assert!(parsed.removed);
        assert_eq!(parsed.log_index, 42);
        assert_eq!(parsed.data, [0x00, 0xff]);
    }

    #[test]
    fn a_log_missing_or_breaking_a_field_is_refused_by_name() {
        for (name, bad) in [
            ("address", json!("0x1234")),
            ("topics", json!([format!("0x{}", "11".repeat(31))])),
            ("topics", json!(vec![format!("0x{}", "11".repeat(32)); 5])),
            ("data", json!("0xabc")),
            ("data", json!("00ff")),
            ("blockNumber", json!("0x")),
            ("blockNumber", json!("0x10000000000000000")),
            ("blockHash", json!(null)),
            ("transactionHash", json!(7)),
            ("logIndex", json!("0x100000000")),
            ("removed", json!("false")),
        ] {
            let mut log = sample_log();
            log[name] = bad;
            assert!(
                matches!(parse_log(&log), Err(RpcError::Malformed(field)) if field == name),
                "{name}"
            );
            let mut log = sample_log();
            log.as_object_mut().unwrap().remove(name);
            assert!(matches!(parse_log(&log), Err(RpcError::Malformed(field)) if field == name));
        }
    }

    #[test]
    fn quantities_take_zero_and_the_largest_u64_only() {
        assert_eq!(parse_quantity("0x0"), Some(0));
        assert_eq!(parse_quantity("0xFFffFFffFFffFFff"), Some(u64::MAX));
        for bad in [
            "",
            "0x",
            "1a",
            "0x-1",
            "0x1g",
            "0x10000000000000000",
            " 0x1",
        ] {
            assert_eq!(parse_quantity(bad), None, "{bad}");
        }
        assert_eq!(quantity(0), "0x0");
        assert_eq!(quantity(255), "0xff");
        assert_eq!(hex(&[]), "0x");
        assert_eq!(hex(&[0x0a, 0xff]), "0x0aff");
    }

    #[test]
    fn a_header_parses_with_its_time_and_refuses_an_overflowing_one() {
        let head = json!({
            "number": "0x5dc348e",
            "hash": format!("0x{}", "aa".repeat(32)),
            "timestamp": "0x6b0f8ea1"
        });
        let block = parse_block(&head).unwrap();
        assert_eq!(block.number, BlockNumber::new(98_317_454));
        assert_eq!(block.time, UtcMillis::from_millis(0x6b0f_8ea1 * 1000));
        let mut far = head;
        far["timestamp"] = json!("0xffffffffffffffff");
        assert!(matches!(
            parse_block(&far),
            Err(RpcError::Malformed("timestamp"))
        ));
    }

    #[test]
    fn answers_carry_their_result_or_their_error() {
        assert_eq!(
            result_of(json!({"id": 1, "result": null})).unwrap(),
            Value::Null
        );
        let refused = result_of(json!({"id": 1, "error": {"code": -32005, "message": "too many"}}));
        assert!(matches!(
            refused,
            Err(RpcError::Rpc { code: LIMIT_EXCEEDED, ref message }) if message == "too many"
        ));
        assert!(matches!(
            result_of(json!({"id": 1, "error": {"message": "no code"}})),
            Err(RpcError::Malformed("error"))
        ));
        assert!(matches!(
            result_of(json!({"id": 1})),
            Err(RpcError::Malformed("result"))
        ));
    }

    #[test]
    fn filters_refuse_what_no_provider_should_be_asked() {
        let exchange: Wallet = "0xe3333700ca9d93003f00f0f71f8515005f6c00aa"
            .parse()
            .unwrap();
        assert_eq!(
            LogFilter::new(Vec::new(), Vec::new()),
            Err(InvalidFilter::NoAddress)
        );
        assert_eq!(
            LogFilter::new(vec![exchange], vec![TopicMatch::Any; 5]),
            Err(InvalidFilter::TooManyTopics)
        );
        assert_eq!(
            LogFilter::new(vec![exchange], vec![TopicMatch::OneOf(Vec::new())]),
            Err(InvalidFilter::EmptyTopic)
        );
        let filter = LogFilter::new(
            vec![exchange],
            vec![
                TopicMatch::OneOf(vec![[0x11; 32]]),
                TopicMatch::Any,
                TopicMatch::Any,
                TopicMatch::OneOf(vec![[0x22; 32], [0x33; 32]]),
            ],
        )
        .unwrap();
        let params = filter.range_params(BlockNumber::new(16), BlockNumber::new(31));
        assert_eq!(params[0]["fromBlock"], "0x10");
        assert_eq!(params[0]["toBlock"], "0x1f");
        assert_eq!(params[0]["topics"][1], Value::Null);
        assert_eq!(params[0]["topics"][3][1], format!("0x{}", "33".repeat(32)));
        let wildcards = LogFilter::new(vec![exchange], vec![TopicMatch::Any; 2]).unwrap();
        assert_eq!(
            wildcards.subscribe_params(),
            json!(["logs", {"address": ["0xe3333700ca9d93003f00f0f71f8515005f6c00aa"]}])
        );
    }

    #[test]
    fn balance_of_batch_round_trips_its_abi() {
        let wallet: Wallet = "0x891270ab71cfa3b7820641dd3cae08ab2a45e003"
            .parse()
            .unwrap();
        let token = TokenId::from_be_bytes([0x07; 32]);
        let data = balance_of_batch_data(&[(wallet, token), (wallet, token)]);
        assert_eq!(data.get(..4), Some(&BALANCE_OF_BATCH[..]));
        assert_eq!(data.len(), 4 + WORD * 8);
        assert_eq!(data.get(4..4 + WORD), Some(&uint_word(2 * WORD)[..]));
        assert_eq!(
            data.get(4 + WORD..4 + 2 * WORD),
            Some(&uint_word(5 * WORD)[..])
        );
        assert_eq!(
            data.get(4 + WORD * 3 + 12..4 + WORD * 4),
            Some(&wallet.as_bytes()[..])
        );
        assert_eq!(data.get(4 + WORD * 7..), Some(&token.as_be_bytes()[..]));
        let empty = balance_of_batch_data(&[]);
        assert_eq!(empty.len(), 4 + WORD * 4);

        let mut answer = Vec::new();
        answer.extend_from_slice(&uint_word(WORD));
        answer.extend_from_slice(&uint_word(2));
        answer.extend_from_slice(&[0xff; WORD]);
        answer.extend_from_slice(&uint_word(5));
        let balances = parse_balances(&answer, 2).unwrap();
        assert_eq!(balances, [[0xff; WORD], uint_word(5)]);
        assert!(parse_balances(&answer, 3).is_err());
        assert!(parse_balances(answer.get(..WORD * 3).unwrap(), 2).is_err());
        assert!(parse_balances(&answer[..answer.len() - 1], 2).is_err());
        assert_eq!(
            parse_balances(&[uint_word(WORD), uint_word(0)].concat(), 0).unwrap(),
            Vec::<[u8; 32]>::new()
        );
    }

    #[test]
    fn retry_after_reads_whole_seconds_only() {
        assert_eq!(retry_after(Some("7")), Some(Duration::from_secs(7)));
        assert_eq!(retry_after(Some(" 0 ")), Some(Duration::ZERO));
        assert_eq!(retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")), None);
        assert_eq!(retry_after(Some("-1")), None);
        assert_eq!(retry_after(None), None);
    }
}
