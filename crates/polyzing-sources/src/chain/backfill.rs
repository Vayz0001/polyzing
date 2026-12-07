//! Backfill on start, on a runtime add and after a feed gap: from `max(chain_cursor + 1,
//! covered_from)` up to the feed's current head, chunked per provider (A §3.3).
//!
//! A backfill only reaches [`BACKFILL_WINDOW`] blocks below the head. The sequencer forgets a
//! log's key [`RETAINED_BLOCKS`] blocks below the newest head, so an older log could not be told
//! from one it already released; those blocks are the finality sweep's, which takes them in block
//! order as late logs, each once. A followed wallet is paused in the sequencer while its backfill
//! runs, so its live logs wait for the older ones, and stays paused until a sweep has delivered
//! every block below the backfill's range, so they wait for the sweeps' too. A backfill that keeps
//! failing is given up: the sweep still delivers its blocks once they are final, delayed, and the
//! wallet stays paused until it has. S1's one-hour cap is a coverage cap the pipeline applies
//! before each sweep, recorded as a gap.
//!
//! A held log the sequencer lets lapse, its block [`RETAINED_BLOCKS`] below the head while its
//! wallet waited ([`Release::Lapsed`]), was never released, so nothing of it reached the ledger,
//! and finality stayed below its block while it was held. The chain task keeps the log owed to
//! the ledger, and finality below its block, until it arrives. Its key forgotten, the sweep of its
//! block takes it as a late log, once and in block order with the other late logs, as any log
//! below the floor, and the position stays exact. A range that leaves it out does not settle it:
//! the sweep's check asks the providers for its block by hash, and what they return goes on late
//! the same way. When none returns it under the block's canonical hash, its followed wallets are
//! stalled (`Unknown(finality_stalled)`) and finality goes on; another hash there means a reorg
//! took it, and nothing is owed. The ledger also records each lapsed wallet, token and block, and
//! clears it when [`LedgerLogs::Late`] hands that pair's log at that block; a finality step at or
//! past the block that still finds it makes the position `Unknown(finality_stalled)`, so a missed
//! log never leaves a wrong size `Known`. Pending state the cap drops is different: those logs
//! were released, so a late copy could not be told from them, and their wallets are stalled.
//!
//! [`Release::Lapsed`]: crate::chain::sequencer::Release::Lapsed
//! [`LedgerLogs::Late`]: crate::chain::pipeline::LedgerLogs::Late

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::ids::{BlockHash, BlockNumber, Wallet};
use polyzing_core::seams::{ChainBlock, ChainFilter};
use polyzing_store::error::StoreError;
use tracing::warn;

use crate::chain::ProviderName;
use crate::chain::RawLog;
use crate::chain::provider::Provider;
use crate::chain::rpc::{BlockTag, LogFilter, RpcError, parse_block};
use crate::chain::sequencer::{RETAINED_BLOCKS, Subscription};
use crate::chain::subscriptions::Carried;

/// How far below the head a backfill reaches at most (see the module docs).
pub const BACKFILL_WINDOW: u64 = RETAINED_BLOCKS / 2;

/// How long a failed backfill waits before it is tried again.
pub const BACKFILL_RETRY: Duration = Duration::from_secs(5);

/// How often a backfill is tried before it is given up.
pub const BACKFILL_TRIES: u32 = 6;

/// Why a fetch from the providers failed.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// No provider is configured.
    #[error("no chain provider is configured")]
    NoProvider,
    /// The provider failed.
    #[error(transparent)]
    Rpc(#[from] RpcError),
    /// The provider does not have the block.
    #[error("the provider has no block {0:?}")]
    NoBlock(BlockTag),
    /// The provider does not have the block with this hash.
    #[error("the provider has no block {0}")]
    NoHeader(BlockHash),
    /// The provider does not count the block as final yet.
    #[error("the provider is final only through block {}, not {}", finalized.get(), block.get())]
    NotFinal {
        /// The block asked for.
        block: BlockNumber,
        /// The provider's `finalized` block.
        finalized: BlockNumber,
    },
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What a backfill makes whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Owing {
    /// A filter started at runtime or resumed at start: S1, or one followed wallet.
    Filter(ChainFilter),
    /// A live subscription's feed gap.
    Gap(Carried),
}

/// One backfill: its filters, each with the sequencer subscription its logs go in under.
#[derive(Clone, Debug)]
pub struct Backfill {
    /// What it makes whole.
    pub owing: Owing,
    /// The filters.
    pub filters: Vec<(Subscription, LogFilter)>,
    /// The first block owed. `from` is above it when the window clamped the range: the sweeps
    /// deliver the blocks between.
    pub start: BlockNumber,
    /// The first block.
    pub from: BlockNumber,
    /// The last block: the feed's head when it was dispatched.
    pub to: BlockNumber,
    /// The wallets paused in the sequencer until it ends.
    pub wallets: Vec<Wallet>,
    /// How often it was tried.
    pub tries: u32,
}

/// Logs a backfill fetched, by the subscription they go in under, and the provider they came from.
pub type BackfillLogs = (ProviderName, Vec<(Subscription, Vec<RawLog>)>);

/// The result of `call` on the first of `providers` that serves it; every failure before it is
/// logged.
///
/// # Errors
///
/// The last provider's error, or [`FetchError::NoProvider`] when there is none.
pub async fn on_first<T, Fut>(
    providers: &[Arc<Provider>],
    call: impl Fn(Arc<Provider>) -> Fut,
) -> Result<(ProviderName, T), FetchError>
where
    Fut: Future<Output = Result<T, FetchError>>,
{
    let mut last = FetchError::NoProvider;
    for provider in providers {
        let name = provider.config().name().clone();
        match call(Arc::clone(provider)).await {
            Ok(value) => return Ok((name, value)),
            Err(error) => {
                warn!(provider = %name, %error, "a chain fetch failed on this provider");
                last = error;
            }
        }
    }
    Err(last)
}

/// The header of the block `hash` from `provider`, on whichever fork the block is.
///
/// # Errors
///
/// [`FetchError`] when the call fails, or the provider does not have the block.
pub async fn header(provider: &Provider, hash: BlockHash) -> Result<ChainBlock, FetchError> {
    let result = provider
        .call(
            "eth_getBlockByHash",
            serde_json::json!([hash.to_string(), false]),
        )
        .await?;
    if result.is_null() {
        return Err(FetchError::NoHeader(hash));
    }
    let block = parse_block(&result)?;
    if block.hash != hash {
        return Err(RpcError::Malformed("a block by hash with another hash").into());
    }
    Ok(block)
}

/// Fetches `backfill`'s filters over its range from the first provider that serves them all.
///
/// # Errors
///
/// [`FetchError`] when every provider failed.
pub async fn fetch(
    providers: &[Arc<Provider>],
    backfill: &Backfill,
) -> Result<BackfillLogs, FetchError> {
    on_first(providers, |provider| async move {
        let mut logs = Vec::with_capacity(backfill.filters.len());
        for (subscription, filter) in &backfill.filters {
            let found = provider
                .get_logs(filter, backfill.from, backfill.to)
                .await?;
            logs.push((*subscription, found));
        }
        Ok(logs)
    })
    .await
}
