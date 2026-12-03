//! The tracker: finalized rows plus the in-memory pending suffix, recomputed at start and after
//! every retraction; position changes as facts; finalized rows for each finality step; `Unknown`
//! reasons (A §5).
//!
//! Stub: U33 (milestone 2), except [`chain_down`].
//!
//! **`Unknown(chain_down)` is a display state, never a stored one.** While the failover runs
//! (A §3.8), the tracker shows every followed position as `Unknown(chain_down)`, and never
//! writes that reason into a `FinalizedPosition` row; once [`chain_down`] is false again the
//! positions show their own state without a re-baseline. Re-baselining after an outage would
//! only reproduce what the logs already give: the backfill and the sweeps deliver every S2 and
//! S3 log of the outage in block order, and a wallet stays paused until they have (A §3.3), so
//! the sizes stay exact. The outages that do lose order already store their own reason and are
//! re-baselined: `finality_stalled` when the 400-block cap drops pending state, `late_log` for a
//! log below the cursor, `gap` for coverage the backfill could not close. A stored `chain_down`
//! could only be written by a `FinalityCommit`, which runs only once a provider is back, so it
//! would record a state that had already ended and cost a `balanceOfBatch` re-baseline of every
//! followed position after each outage.

use std::time::Duration;

use polyzing_core::clock::UtcMillis;

use crate::chain::{ChainHealth, ProviderState};

/// How old the newest head must be, with every provider stale or down, before the chain counts
/// as down (A §3.8: both providers stale for 10 s).
pub const CHAIN_DOWN_AFTER: Duration = Duration::from_secs(10);

/// Whether the chain is down for positions at `now` (A §3.8): every configured provider is
/// stale or down and the newest head arrived more than [`CHAIN_DOWN_AFTER`] ago, or never. Read
/// from the chain task's `ChainTask::health` watch; staleness is on receipt time, the reader's
/// clock (A §3.9). With no provider listed, no feed runs and nothing is down. A provider still
/// connecting is not given up yet, so it keeps the chain up.
#[must_use]
pub fn chain_down(health: &ChainHealth, now: UtcMillis) -> bool {
    let all_failing = !health.providers.is_empty()
        && health
            .providers
            .iter()
            .all(|provider| matches!(provider.state, ProviderState::Stale | ProviderState::Down));
    let cutoff = now.saturating_sub(CHAIN_DOWN_AFTER);
    all_failing && health.head_received_at.is_none_or(|at| at < cutoff)
}
