//! The CLOB market WebSocket and the market-state task: a token-less lifecycle socket, book
//! shards of at most 300 tokens with books and detectors inside the shard's task, and REST
//! resnapshots (A §3.6).
//!
//! Filled by U2C: [`MarketHint`], what the lifecycle socket (U35) hands lifecycle (U36). The
//! submodules are stubs for U35.

pub mod market_state;
pub mod resnapshot;
pub mod shards;
pub mod subscriptions;
pub mod ws;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ConditionId, TokenId};

/// An unconfirmed lifecycle hint from the CLOB socket's `new_market` and `market_resolved`
/// frames (A §3.6). Lifecycle confirms a listing with Gamma before it emits `MarketListed`; the
/// token resolver pre-warms from it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MarketHint {
    /// A market was listed.
    Listed {
        /// Its condition.
        condition_id: ConditionId,
        /// Its outcome tokens.
        tokens: Vec<TokenId>,
        /// The frame's server time.
        at: UtcMillis,
    },
    /// A market resolved.
    Resolved {
        /// Its condition.
        condition_id: ConditionId,
        /// The winning token, when the frame names one.
        winner: Option<TokenId>,
        /// The frame's server time.
        at: UtcMillis,
    },
}
