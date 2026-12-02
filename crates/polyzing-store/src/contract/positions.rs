//! The positions contract suite (milestone 2).
//!
//! U2C declared `run_positions`; U33 filled it.

use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{BlockHash, BlockNumber, ProtocolVersion, TokenId, Wallet};
use polyzing_core::money::{Shares, Usdc};
use polyzing_core::seams::{ChainBlock, FinalizedPosition, PositionState, UnknownReason};

use crate::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use crate::chain::ChainStore;
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::positions::PositionStore;
use crate::seen::{SeenChange, SeenFactWrite, SeenState};

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

fn block(n: u64) -> ChainBlock {
    let mut hash = [0_u8; 32];
    hash[..8].copy_from_slice(&n.to_be_bytes());
    ChainBlock {
        number: BlockNumber::new(n),
        hash: BlockHash::from_bytes(hash),
        time: NOW.saturating_add(Duration::from_secs(2 * n)),
    }
}

fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

/// Token `n` as a big-endian uint256, so token 256 sorts after token 2 only numerically.
fn token(n: u16) -> TokenId {
    let mut bytes = [0_u8; 32];
    bytes[30..].copy_from_slice(&n.to_be_bytes());
    TokenId::from_be_bytes(bytes)
}

/// The row of `wallet` in `token`: `size` whole shares that cost half that in USDC, baselined
/// at block 100 and applied through `through`.
fn row(
    wallet_n: u8,
    token_n: u16,
    size: i64,
    through: u64,
    state: PositionState,
) -> Option<FinalizedPosition> {
    Some(FinalizedPosition {
        wallet: wallet(wallet_n),
        token: token(token_n),
        protocol: if token_n.is_multiple_of(2) {
            ProtocolVersion::PmV2
        } else {
            ProtocolVersion::CtfV1
        },
        size: Shares::from_micros(size.checked_mul(1_000_000)?)?,
        cost_basis: Usdc::from_micros(size.checked_mul(500_000)?)?,
        baseline_block: BlockNumber::new(100),
        applied_through: BlockNumber::new(through),
        state,
    })
}

fn unknown(reason: UnknownReason) -> PositionState {
    PositionState::Unknown(reason)
}

/// The rows of `specs` (`wallet`, `token`, `size`, `through`, `state`).
fn rows(
    suite: &Suite,
    specs: &[(u8, u16, i64, u64, PositionState)],
) -> Result<Vec<FinalizedPosition>, ContractFailure> {
    specs
        .iter()
        .map(|&(wallet, token, size, through, state)| {
            row(wallet, token, size, through, state)
                .ok_or_else(|| suite.failure("a valid row", format_args!("{specs:?}")))
        })
        .collect()
}

fn finality(through: u64, positions: Vec<FinalizedPosition>) -> BatchItem {
    BatchItem::FinalityCommit {
        through_block: block(through),
        positions: Arc::from(positions),
    }
}

async fn commit<S: BatchCommitter>(
    store: &S,
    through: u64,
    positions: Vec<FinalizedPosition>,
) -> Result<(), String> {
    let batch = Batch {
        items: vec![finality(through, positions)],
        lane: BatchLane::Facts,
    };
    store
        .commit_batch(batch)
        .await
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
}

/// Commits `positions` at block `through` and checks that it succeeded.
async fn committed<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    through: u64,
    positions: Vec<FinalizedPosition>,
) -> Result<(), ContractFailure> {
    let result = commit(store, through, positions).await;
    suite.eq("the commit", &Ok(()), &result)
}

/// Checks that the rows stored for `wallets` are `expected`.
async fn stored<S: PositionStore>(
    suite: &Suite,
    store: &S,
    wallets: &[Wallet],
    expected: &[FinalizedPosition],
) -> Result<(), ContractFailure> {
    let found = suite.ok(
        "finalized_positions",
        store.finalized_positions(wallets).await,
    )?;
    suite.eq("the stored rows", expected, found.as_slice())
}

/// The forward-only cases of `FinalizedPosition` that hold after a reopen as well, each on its
/// own wallet: an older row is ignored, also below the cursor; a same-block row replaces.
async fn forward_only<S>(
    suite: &mut Suite,
    store: &S,
    older: &'static str,
    same_block: &'static str,
    wallet_n: u8,
) -> Result<(), ContractFailure>
where
    S: BatchCommitter + ChainStore + PositionStore,
{
    let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
    let base = cursor.map_or(0, |cursor| cursor.number.get());
    let at = base + 10;
    let known = PositionState::Known;

    suite.case(older);
    let current = rows(suite, &[(wallet_n, 1, 7, at, known)])?;
    committed(suite, store, at, current.clone()).await?;
    for through in [at + 1, base] {
        let stale = rows(
            suite,
            &[(wallet_n, 1, 3, at - 1, unknown(UnknownReason::Gap))],
        )?;
        committed(suite, store, through, stale).await?;
        stored(suite, store, &[wallet(wallet_n)], &current).await?;
    }

    suite.case(same_block);
    let token_2 = |size, state| rows(suite, &[(wallet_n, 2, size, at + 1, state)]);
    committed(
        suite,
        store,
        at + 1,
        token_2(4, unknown(UnknownReason::AuditMismatch))?,
    )
    .await?;
    let rebaselined = rows(suite, &[(wallet_n, 2, 5, at + 1, known)])?
        .into_iter()
        .map(|position| FinalizedPosition {
            baseline_block: BlockNumber::new(at + 1),
            ..position
        })
        .collect::<Vec<_>>();
    committed(suite, store, at + 1, rebaselined.clone()).await?;
    let mut expected = current;
    expected.extend(rebaselined);
    stored(suite, store, &[wallet(wallet_n)], &expected).await
}

/// Runs the positions suite against `backend`: rows written by a `FinalityCommit` round-trip
/// with their state and `Unknown` reason, after a reopen too, ordered by wallet and token; a
/// later commit with a newer or equal `applied_through` replaces a wallet-token's row and leaves
/// the others; positions and cursor commit together or not at all, so a batch that rolls back
/// leaves both; reads of no wallet, an unknown wallet and a repeated wallet; `forget_wallets`
/// deletes only the wallets named. The rows are global, so there is no tenant to isolate.
///
/// The forward-only rule of `FinalizedPosition` is specified by these cases, which U33 makes
/// pass under these names:
/// - `older_applied_through_is_ignored`: a commit whose row has an older `applied_through` than
///   the stored row leaves the stored row, even when its `through_block` is below the cursor;
/// - `same_block_rebaseline_replaces`: a row with the same `applied_through` replaces the stored
///   one (`Unknown` back to `Known` with a new size and `baseline_block`);
/// - `newer_applied_through_replaces`: a newer row replaces the stored one;
/// - `same_block_rows_apply_in_write_order`: `Unknown` at B, then `Known` at B, then the first
///   `Unknown` row again leaves `Unknown` stored: last write wins, which is why the tracker never
///   replays a superseded row (`FinalizedPosition`'s producer invariant);
/// - `older_applied_through_is_ignored_after_reopen` and
///   `same_block_rebaseline_replaces_after_reopen`: the same two cases against a reopened store.
pub async fn run_positions<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + ChainStore + PositionStore,
{
    let mut suite = Suite::new("positions");
    let store = suite.ok("open", backend.open().await)?;
    let known = PositionState::Known;

    suite.case("no rows before the first commit");
    stored(&suite, &store, &[wallet(1), wallet(2)], &[]).await?;

    suite.case("rows round-trip with their state and reason, ordered by wallet and token");
    let mut written = rows(
        &suite,
        &[
            (2, 256, 9, 110, known),
            (1, 256, 0, 110, known),
            (2, 2, 1, 110, unknown(UnknownReason::ChainDown)),
            (1, 3, 2, 110, unknown(UnknownReason::LateLog)),
            (1, 2, 3, 110, unknown(UnknownReason::AuditMismatch)),
            (1, 4, 4, 110, unknown(UnknownReason::FinalityStalled)),
            (1, 5, 5, 110, unknown(UnknownReason::BaselineFailed)),
            (1, 1, 6, 110, unknown(UnknownReason::Gap)),
        ],
    )?;
    if let Some(first) = written.first_mut() {
        first.size = Shares::from_micros(i64::MAX).unwrap_or(Shares::ZERO);
        first.cost_basis = Usdc::from_micros(i64::MAX).unwrap_or(Usdc::ZERO);
        first.baseline_block = BlockNumber::new(105);
    }
    committed(&suite, &store, 110, written.clone()).await?;
    let mut ordered = written.clone();
    ordered.sort_by_key(|position| (position.wallet, position.token));
    stored(&suite, &store, &[wallet(2), wallet(1)], &ordered).await?;
    let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
    suite.eq("the cursor", &Some(block(110)), &cursor)?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    stored(&suite, &store, &[wallet(1), wallet(2)], &ordered).await?;

    suite.case("reads of no wallet, an unknown wallet and a repeated wallet");
    stored(&suite, &store, &[], &[]).await?;
    stored(&suite, &store, &[wallet(9)], &[]).await?;
    let only_1: Vec<FinalizedPosition> = ordered
        .iter()
        .filter(|position| position.wallet == wallet(1))
        .cloned()
        .collect();
    stored(&suite, &store, &[wallet(1), wallet(9), wallet(1)], &only_1).await?;

    suite.case("newer_applied_through_replaces");
    let newer = rows(&suite, &[(1, 1, 8, 111, known)])?;
    committed(&suite, &store, 111, newer.clone()).await?;
    let mut expected: Vec<FinalizedPosition> = ordered
        .iter()
        .map(|position| {
            newer
                .iter()
                .find(|row| (row.wallet, row.token) == (position.wallet, position.token))
                .unwrap_or(position)
                .clone()
        })
        .collect();
    stored(&suite, &store, &[wallet(1), wallet(2)], &expected).await?;

    suite.case("same_block_rows_apply_in_write_order");
    let at_112 = |state| rows(&suite, &[(3, 1, 2, 112, state)]);
    let first = at_112(unknown(UnknownReason::FinalityStalled))?;
    committed(&suite, &store, 112, first.clone()).await?;
    committed(&suite, &store, 112, at_112(known)?).await?;
    stored(&suite, &store, &[wallet(3)], &at_112(known)?).await?;
    committed(&suite, &store, 112, first.clone()).await?;
    stored(&suite, &store, &[wallet(3)], &first).await?;

    suite.case("positions and cursor commit together or not at all");
    let fact_key: FactKey = "evt:positions-conflict"
        .parse()
        .map_err(|_| suite.failure("a fact key", "none"))?;
    let sighting = BatchItem::SeenFact(SeenFactWrite {
        fact_key,
        at: NOW,
        change: SeenChange::First(SeenState {
            revision: 0,
            content_hash: ContentHash::from_bytes([7; 32]),
            block: None,
        }),
    });
    let first_sighting = store
        .commit_batch(Batch {
            items: vec![sighting.clone()],
            lane: BatchLane::Facts,
        })
        .await
        .map(|_| ())
        .map_err(|error| format!("{error:?}"));
    suite.eq("the first sighting", &Ok(()), &first_sighting)?;
    let rolled_back = store
        .commit_batch(Batch {
            items: vec![
                finality(
                    120,
                    rows(&suite, &[(1, 1, 99, 120, known), (4, 1, 1, 120, known)])?,
                ),
                sighting,
            ],
            lane: BatchLane::Facts,
        })
        .await;
    let index = match rolled_back {
        Err(CommitError::Conflict(index)) => Some(index),
        _ => None,
    };
    suite.eq("the conflicting item", &Some(1), &index)?;
    let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
    suite.eq("the cursor", &Some(block(112)), &cursor)?;
    stored(
        &suite,
        &store,
        &[wallet(1), wallet(2), wallet(4)],
        &expected,
    )
    .await?;

    forward_only(
        &mut suite,
        &store,
        "older_applied_through_is_ignored",
        "same_block_rebaseline_replaces",
        5,
    )
    .await?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    forward_only(
        &mut suite,
        &store,
        "older_applied_through_is_ignored_after_reopen",
        "same_block_rebaseline_replaces_after_reopen",
        6,
    )
    .await?;

    suite.case("forget_wallets deletes only the wallets named");
    let none = suite.ok("forget_wallets", store.forget_wallets(Vec::new()).await)?;
    suite.eq("rows of no wallet deleted", &0, &none)?;
    let forgotten = suite.ok(
        "forget_wallets",
        store
            .forget_wallets(vec![wallet(1), wallet(9), wallet(1)])
            .await,
    )?;
    suite.eq("wallet 1's rows deleted", &6, &forgotten)?;
    expected.retain(|position| position.wallet != wallet(1));
    stored(&suite, &store, &[wallet(1), wallet(2)], &expected).await?;
    stored(&suite, &store, &[wallet(3)], &first).await?;
    let again = suite.ok(
        "forget_wallets",
        store.forget_wallets(vec![wallet(1)]).await,
    )?;
    suite.eq("rows deleted the second time", &0, &again)?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    stored(&suite, &store, &[wallet(1), wallet(2)], &expected).await?;

    Ok(suite.passed())
}
