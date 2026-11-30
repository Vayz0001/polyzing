//! Fact keys and content hashes (A §3.7).
//!
//! A fact key names one fact whichever source reports it and however often: a chain leg and the
//! same leg from the failover poller share `leg:...`, and a revision keeps its key. Keys are
//! built from typed parts whose text forms contain no `:`, except the group key of `sig:`,
//! which is followed only by a number, so every key is unambiguous.

use std::fmt;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::clock::UtcMillis;
use crate::event::json::{canonical, canonical_object};
use crate::event::kinds::{GroupKey, MarketStageKind, Role, side_name};
use crate::ids::{ConditionId, EventId, RuleId, TokenId, TxHash, Wallet};
use crate::money::Side;

/// An EVM chain id, the `<chain>` part of a trade leg's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainId(u64);

impl ChainId {
    /// Polygon PoS mainnet.
    pub const POLYGON: Self = Self(137);

    /// The chain with this id.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The id.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The identity of a fact across sources, replays and revisions: `leg:...`, `pos:...`,
/// `evt:<event_id>`, `mkt:...` or `sig:...` (A §3.7). Its text form is the stored form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FactKey(String);

/// The prefixes of the fact key rows of A §3.7.
const PREFIXES: [&str; 5] = ["leg:", "pos:", "evt:", "mkt:", "sig:"];

impl FactKey {
    /// A trade leg: `leg:<chain>:<tx>:<wallet>:<token>:<side>:<role>`. No block, so a
    /// failover leg and its chain leg share it.
    #[must_use]
    pub fn trade_leg(
        chain: ChainId,
        tx: TxHash,
        wallet: Wallet,
        token: TokenId,
        side: Side,
        role: Role,
    ) -> Self {
        Self(format!(
            "leg:{}:{tx}:{wallet}:{token}:{}:{}",
            chain.get(),
            side_name(side),
            role.as_str()
        ))
    }

    /// A position change, one per transaction per token: `pos:<wallet>:<token>:<tx>`.
    #[must_use]
    pub fn position_change(wallet: Wallet, token: TokenId, tx: TxHash) -> Self {
        Self(format!("pos:{wallet}:{token}:{tx}"))
    }

    /// A connector or system event: `evt:<event_id>`, such as `evt:evt_0190...`.
    #[must_use]
    pub fn event(id: EventId) -> Self {
        Self(format!("evt:{id}"))
    }

    /// A market lifecycle stage: `mkt:<condition_id>:<stage>:<revision>`.
    #[must_use]
    pub fn market_stage(condition: ConditionId, stage: MarketStageKind, revision: u16) -> Self {
        Self(format!("mkt:{condition}:{}:{revision}", stage.as_str()))
    }

    /// A market listing, the first stage of the market lifecycle row: `mkt:<condition_id>:listed:0`.
    #[must_use]
    pub fn market_listed(condition: ConditionId) -> Self {
        Self(format!("mkt:{condition}:listed:0"))
    }

    /// A detector edge: `sig:<rule_id>:<group>:<edge_ts_ms>`.
    #[must_use]
    pub fn signal_edge(rule: RuleId, group: &GroupKey, edge_at: UtcMillis) -> Self {
        Self(format!("sig:{rule}:{group}:{}", edge_at.as_millis()))
    }

    /// The key's text, as stored.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A stored fact key that does not start with a known prefix or has nothing after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("not a fact key: expected leg:, pos:, evt:, mkt: or sig: and an identity")]
pub struct BadFactKey;

impl FromStr for FactKey {
    type Err = BadFactKey;

    /// Checks the prefix only: a key is read back from storage, never from users.
    fn from_str(text: &str) -> Result<Self, BadFactKey> {
        let known = PREFIXES.iter().any(|prefix| {
            text.strip_prefix(prefix)
                .is_some_and(|identity| !identity.is_empty())
        });
        if known {
            Ok(Self(text.to_owned()))
        } else {
            Err(BadFactKey)
        }
    }
}

impl fmt::Display for FactKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for FactKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for FactKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(D::Error::custom)
    }
}

/// A hash of a fact's content that leaves out finality and receive-time defaults, so a
/// confirmation or a retried minimal request hashes the same (A §3.7, §6.7).
///
/// It is the SHA-256 of the content's canonical JSON ([`canonical`]): object keys sorted, no
/// whitespace, so key order and formatting never change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    /// The hash of `value`'s canonical JSON.
    #[must_use]
    pub fn of_json(value: &Value) -> Self {
        Self::of_canonical(&canonical(value))
    }

    /// The hash of the canonical JSON of the object `fields`.
    #[must_use]
    pub fn of_object(fields: &Map<String, Value>) -> Self {
        Self::of_canonical(&canonical_object(fields))
    }

    fn of_canonical(bytes: &[u8]) -> Self {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut hash = [0u8; 32];
        for (slot, byte) in hash.iter_mut().zip(digest.as_ref()) {
            *slot = *byte;
        }
        Self(hash)
    }

    /// A stored hash.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The hash's bytes, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ContentHash {
    /// Lowercase hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
