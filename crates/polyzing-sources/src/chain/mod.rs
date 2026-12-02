//! Polygon chain ingest (A §3.3, §3.9): one hot WSS provider and a standby, subscriptions S1 to
//! S5 while rules need them, a sequencer keyed by `(block_hash, tx_hash, log_index)`, legs,
//! finality sweeps, backfill and coverage.
//!
//! Filled by U2C: the types every chain unit shares, [`RawLog`], [`ProviderName`],
//! [`ChainHealth`] with [`ProviderHealth`] and [`ProviderState`], and [`ChainResolution`].
//! The submodules are stubs for the units they name.

pub mod abi;
pub mod backfill;
pub mod blocktime;
pub mod contracts;
pub mod coverage;
pub mod decode;
pub mod failover;
pub mod finality;
pub mod governor;
pub mod legs;
pub mod pipeline;
pub mod provider;
pub mod rpc;
pub mod sequencer;
pub mod subscriptions;

use std::fmt;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{BlockHash, BlockNumber, ConditionId, ProtocolVersion, TxHash, Wallet};
use polyzing_core::seams::ChainBlock;

use crate::chain::provider::ProviderRole;

/// One log as a provider returned it, parsed at the boundary (U27) and decoded by U28: from a
/// live subscription, `eth_getLogs` or a receipt.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RawLog {
    /// The emitting contract.
    pub address: Wallet,
    /// The topics, topic0 (the event signature) first; at most four.
    pub topics: Vec<[u8; 32]>,
    /// The non-indexed data.
    pub data: Vec<u8>,
    /// The block number.
    pub block: BlockNumber,
    /// The block hash.
    pub block_hash: BlockHash,
    /// The transaction.
    pub tx: TxHash,
    /// The log's index in its block.
    pub log_index: u32,
    /// `removed: true`: the provider says a reorg took the log out of the chain.
    pub removed: bool,
}

/// A provider's configured name, such as `publicnode`: 1 to 32 lowercase letters, digits,
/// `-` and `_`. It names the provider in `SourceRef::Chain`, metric labels and the health
/// page, so it never holds a URL or a key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProviderName(String);

/// Text that is not a provider name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("a provider name is 1 to 32 lowercase letters, digits, '-' and '_'")]
pub struct InvalidProviderName;

impl ProviderName {
    /// The longest name, in characters.
    pub const MAX_CHARS: usize = 32;

    /// `text` as a provider name.
    ///
    /// # Errors
    ///
    /// [`InvalidProviderName`] when `text` is empty, too long or has another character.
    pub fn new(text: &str) -> Result<Self, InvalidProviderName> {
        let allowed =
            |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_';
        if (1..=Self::MAX_CHARS).contains(&text.len()) && text.chars().all(allowed) {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidProviderName)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the chain task reports about itself, published on a `watch` for the health page (U37),
/// the failover poller (U34, which starts when every provider is stale) and `max_age`'s age
/// reference (A §3.9). Built by the pipeline (U31) from the providers (U27) and the sequencer
/// (U28).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainHealth {
    /// The newest head any provider delivered.
    pub head: Option<ChainBlock>,
    /// When that head arrived, on the reader's clock: staleness is measured on receipt time.
    pub head_received_at: Option<UtcMillis>,
    /// The newest `finalized` block a provider reported.
    pub finalized: Option<BlockNumber>,
    /// The chain cursor as last committed.
    pub cursor: Option<ChainBlock>,
    /// Every configured provider, in configuration order.
    pub providers: Vec<ProviderHealth>,
    /// The age of the oldest open S2/S3 block group; over 10 s is Degraded.
    pub oldest_open_group: Option<Duration>,
    /// When S1 last delivered a log, while S1 runs: silence while heads advance resubscribes.
    pub last_trade_log_at: Option<UtcMillis>,
    /// The chain task is waiting on a full facts lane (`engine_backpressure`). Never a reason
    /// for a takeover or the failover.
    pub engine_backpressure: bool,
    /// Sweeps that found logs the live subscriptions missed (`sweep_found_unseen_total`).
    pub sweep_found_unseen_total: u64,
}

/// One provider's health (A §3.3, §3.9, §3.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderHealth {
    /// The provider.
    pub name: ProviderName,
    /// Its configured role.
    pub role: ProviderRole,
    /// Whether it carries the live subscriptions now: the hot one, or the standby after a
    /// takeover.
    pub carrying: bool,
    /// How it is doing.
    pub state: ProviderState,
    /// When its last head arrived.
    pub last_head_at: Option<UtcMillis>,
    /// Projected days until a keyless quota runs out, for providers that bill compute units.
    pub cu_days_left: Option<u32>,
    /// Whether the CU governor moved S1 off it (`system.feed_degraded`).
    pub trades_moved_off: bool,
}

/// How one provider is doing (A §3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProviderState {
    /// Connecting or reconnecting.
    Connecting,
    /// Heads arrive within 5 s.
    Fresh,
    /// No head for over 10 s on a connected socket.
    Stale,
    /// Connecting keeps failing: backing off, then retried every 30 s.
    Down,
}

/// A condition resolution the chain task saw on S4 (CTF `ConditionResolution`, V2
/// `ConditionResolved`), sent once its block is finalized, so it is never retracted. Lifecycle
/// (U36) turns it into a stage when `/v2/resolutions` has not already (A §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainResolution {
    /// The resolved condition.
    pub condition_id: ConditionId,
    /// The generation that resolved it.
    pub protocol: ProtocolVersion,
    /// The payout numerator of each outcome slot, in slot order.
    pub payouts: Vec<PayoutNumerator>,
    /// The transaction.
    pub tx: TxHash,
    /// The block, with its time.
    pub block: ChainBlock,
}

/// One outcome slot's payout numerator: the ABI's `uint256` word, big-endian, kept whole.
/// Numerators are small in practice, but nothing in the ABI bounds them, and a value cut to fit
/// would name the wrong winner. Ordered numerically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PayoutNumerator([u8; 32]);

impl PayoutNumerator {
    /// The numerator in the 32-byte big-endian ABI word `word`.
    #[must_use]
    pub const fn from_be_bytes(word: [u8; 32]) -> Self {
        Self(word)
    }

    /// The 32-byte big-endian ABI word.
    #[must_use]
    pub const fn as_be_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether the slot pays nothing: a losing outcome.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The word of `value` shifted left by `bytes` whole bytes.
    fn word(value: u64, bytes: usize) -> [u8; 32] {
        let mut word = [0u8; 32];
        let end = 32 - bytes;
        word[end - 8..end].copy_from_slice(&value.to_be_bytes());
        word
    }

    #[test]
    fn payout_numerators_keep_the_whole_uint256() {
        let zero = PayoutNumerator::from_be_bytes([0; 32]);
        let one = PayoutNumerator::from_be_bytes(word(1, 0));
        let max_u64 = PayoutNumerator::from_be_bytes(word(u64::MAX, 0));
        // 2^64: one more than u64::MAX, which a u64 cannot hold.
        let above = PayoutNumerator::from_be_bytes(word(1, 8));
        let max = PayoutNumerator::from_be_bytes([0xff; 32]);
        assert!(zero.is_zero());
        for paying in [one, max_u64, above, max] {
            assert!(!paying.is_zero(), "{paying:?}");
        }
        assert_eq!(above.as_be_bytes(), &word(1, 8));
        assert_eq!(above.as_be_bytes()[23], 1);
        assert!(above.as_be_bytes()[24..].iter().all(|byte| *byte == 0));
        let mut ordered = vec![max, above, zero, max_u64, one];
        ordered.sort();
        assert_eq!(ordered, [zero, one, max_u64, above, max]);
    }

    #[test]
    fn a_resolution_keeps_a_payout_above_u64_max() {
        let above = PayoutNumerator::from_be_bytes(word(1, 8));
        let resolution = ChainResolution {
            condition_id: ConditionId::from_bytes([0xcc; 32]),
            protocol: ProtocolVersion::PmV2,
            payouts: vec![PayoutNumerator::from_be_bytes([0; 32]), above],
            tx: TxHash::from_bytes([0xaa; 32]),
            block: ChainBlock {
                number: BlockNumber::new(98_000_000),
                hash: BlockHash::from_bytes([0xbb; 32]),
                time: UtcMillis::from_millis(1_764_504_000_000),
            },
        };
        let winners: Vec<usize> = resolution
            .payouts
            .iter()
            .enumerate()
            .filter(|(_, payout)| !payout.is_zero())
            .map(|(slot, _)| slot)
            .collect();
        assert_eq!(winners, [1]);
        assert_eq!(resolution.payouts[1].as_be_bytes(), &word(1, 8));
        assert!(resolution.payouts[1] > PayoutNumerator::from_be_bytes(word(u64::MAX, 0)));
    }

    #[test]
    fn provider_names_are_short_lowercase_labels() {
        for good in ["publicnode", "drpc", "alchemy-1", "my_node", "a"] {
            assert_eq!(ProviderName::new(good).unwrap().as_str(), good);
            assert_eq!(ProviderName::new(good).unwrap().to_string(), good);
        }
        let longest = "a".repeat(ProviderName::MAX_CHARS);
        assert!(ProviderName::new(&longest).is_ok());
        for bad in [
            "",
            "PublicNode",
            "public node",
            "https://polygon.drpc.org",
            "key=secret",
            "é",
            &"a".repeat(ProviderName::MAX_CHARS + 1),
        ] {
            assert_eq!(ProviderName::new(bad), Err(InvalidProviderName), "{bad}");
        }
    }
}
