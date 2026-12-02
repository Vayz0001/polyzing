//! The chain contract suite (milestone 2).
//!
//! U2C declared `run_chain`; U31 filled it.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::kinds::Role;
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Price, Shares, Side, Usdc};
use polyzing_core::seams::{ChainBlock, ChainFilter};

use crate::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use crate::chain::{ChainStore, Fill, FillState, Gap, GapReason};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::StoreError;
use crate::seen::{SeenBlock, SeenChange, SeenFactWrite, SeenFacts, SeenState};

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

fn at(seconds: u64) -> UtcMillis {
    NOW.saturating_add(Duration::from_secs(seconds))
}

fn hash(n: u64, fork: u8) -> BlockHash {
    let mut bytes = [fork; 32];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    BlockHash::from_bytes(bytes)
}

fn block(n: u64, fork: u8) -> ChainBlock {
    ChainBlock {
        number: BlockNumber::new(n),
        hash: hash(n, fork),
        time: at(2 * n),
    }
}

fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

fn limit(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN)
}

fn finality(through: ChainBlock) -> BatchItem {
    BatchItem::FinalityCommit {
        through_block: through,
        positions: Arc::from(Vec::new()),
    }
}

fn seen(key: &str, number: Option<u64>) -> Result<BatchItem, String> {
    let fact_key: FactKey = key.parse().map_err(|_| format!("a fact key: {key}"))?;
    Ok(BatchItem::SeenFact(SeenFactWrite {
        fact_key,
        at: NOW,
        change: SeenChange::First(SeenState {
            revision: 0,
            content_hash: ContentHash::from_bytes([7; 32]),
            block: number.map(|n| SeenBlock {
                number: BlockNumber::new(n),
                hash: Some(hash(n, 0)),
            }),
        }),
    }))
}

fn gap(filter: ChainFilter, from: u64, reason: GapReason, seconds: u64) -> Gap {
    Gap {
        filter,
        from: BlockNumber::new(from),
        through: BlockNumber::new(from + 9),
        reason,
        recorded_at: at(seconds),
    }
}

/// A buy leg of `wallet` in transaction `tx` at `seconds`, revision `revision`.
fn fill(wallet_n: u8, tx: u8, seconds: u64, revision: u16) -> Option<Fill> {
    let mut token = [0_u8; 32];
    token[0] = 1;
    token[31] = tx;
    let scale = i64::from(revision) + 1;
    Some(Fill {
        tx: TxHash::from_bytes([tx; 32]),
        wallet: wallet(wallet_n),
        token: TokenId::from_be_bytes(token),
        side: Side::Buy,
        role: if tx.is_multiple_of(2) {
            Role::Taker
        } else {
            Role::Maker
        },
        revision,
        protocol: ProtocolVersion::PmV2,
        exchange: wallet(0xe3),
        block: BlockNumber::new(seconds / 2),
        block_hash: hash(seconds / 2, 0),
        occurred_at: at(seconds),
        shares: Shares::from_micros(10_000_000 * scale)?,
        notional: Usdc::from_micros(5_000_000 * scale)?,
        price: Price::from_micros(500_000)?,
        fill_count: revision.checked_add(1)?,
        condition_id: (!tx.is_multiple_of(3)).then(|| ConditionId::from_bytes([tx; 32])),
        state: FillState::Current,
    })
}

/// The fills of `specs` (`wallet`, `tx`, `seconds`, `revision`).
fn fills(suite: &Suite, specs: &[(u8, u8, u64, u16)]) -> Result<Vec<Fill>, ContractFailure> {
    specs
        .iter()
        .map(|&(wallet, tx, seconds, revision)| {
            fill(wallet, tx, seconds, revision)
                .ok_or_else(|| suite.failure("a valid fill", format_args!("{specs:?}")))
        })
        .collect()
}

async fn commit<S: BatchCommitter>(store: &S, items: Vec<BatchItem>) -> Result<(), String> {
    let batch = Batch {
        items,
        lane: BatchLane::Facts,
    };
    store
        .commit_batch(batch)
        .await
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
}

/// Runs the chain suite against `backend`: no cursor before the first `FinalityCommit`; a
/// `FinalityCommit` with no positions advances it with its hash and time, after a reopen too;
/// a commit at or below the stored cursor leaves it; a batch whose other item conflicts leaves
/// the cursor where it was; seen facts recorded with blocks are found by `in_blocks`; gaps and
/// fills round-trip, newest gaps first and fills oldest first within their limits, a fill's newer
/// revision replaces it, fills are read only for the wallets asked, and a retracted leg is not
/// read while a retraction of a block the leg has left changes nothing. The rows are global, so
/// there is no tenant to isolate.
pub async fn run_chain<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + ChainStore + SeenFacts,
{
    let mut suite = Suite::new("chain");
    let store = suite.ok("open", backend.open().await)?;

    suite.case("no cursor before the first finality commit");
    let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
    suite.eq("the cursor", &None, &cursor)?;

    suite.case("a finality commit advances the cursor with its hash and time");
    let committed = commit(&store, vec![finality(block(10, 0))]).await;
    suite.eq("the commit", &Ok(()), &committed)?;
    let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
    suite.eq("the cursor", &Some(block(10, 0)), &cursor)?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let cursor = suite.ok("chain_cursor after a reopen", store.chain_cursor().await)?;
    suite.eq("the cursor after a reopen", &Some(block(10, 0)), &cursor)?;

    suite.case("a commit at or below the cursor leaves it");
    for older in [block(9, 0), block(10, 1), block(0, 0)] {
        let committed = commit(&store, vec![finality(older)]).await;
        suite.eq("the commit", &Ok(()), &committed)?;
        let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
        suite.eq("the cursor", &Some(block(10, 0)), &cursor)?;
    }
    let committed = commit(&store, vec![finality(block(11, 2))]).await;
    suite.eq("the commit", &Ok(()), &committed)?;
    let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
    suite.eq("the cursor", &Some(block(11, 2)), &cursor)?;

    suite.case("a batch whose other item conflicts leaves the cursor");
    let first = seen("leg:137:conflict", Some(11)).map_err(|key| suite.failure(&key, "none"))?;
    let committed = commit(&store, vec![first.clone()]).await;
    suite.eq("the first sighting", &Ok(()), &committed)?;
    let conflicted = store
        .commit_batch(Batch {
            items: vec![finality(block(12, 0)), first],
            lane: BatchLane::Facts,
        })
        .await;
    let index = match conflicted {
        Err(CommitError::Conflict(index)) => Some(index),
        _ => None,
    };
    suite.eq("the conflicting item", &Some(1), &index)?;
    let cursor = suite.ok("chain_cursor", store.chain_cursor().await)?;
    suite.eq("the cursor", &Some(block(11, 2)), &cursor)?;

    suite.case("seen facts with blocks are found by in_blocks");
    let mut items = Vec::new();
    for (key, number) in [
        ("leg:137:a", Some(100)),
        ("leg:137:b", Some(105)),
        ("leg:137:c", Some(106)),
        ("evt:none", None),
    ] {
        items.push(seen(key, number).map_err(|key| suite.failure(&key, "none"))?);
    }
    let committed = commit(&store, items).await;
    suite.eq("the sightings", &Ok(()), &committed)?;
    let found = suite.ok(
        "in_blocks",
        store
            .in_blocks(BlockNumber::new(100), BlockNumber::new(105))
            .await,
    )?;
    let found: Vec<(String, Option<SeenBlock>)> = found
        .into_iter()
        .map(|fact| (fact.fact_key.as_str().to_owned(), fact.state.block))
        .collect();
    let expected: Vec<(String, Option<SeenBlock>)> = [100, 105]
        .into_iter()
        .zip(["leg:137:a", "leg:137:b"])
        .map(|(n, key)| {
            (
                key.to_owned(),
                Some(SeenBlock {
                    number: BlockNumber::new(n),
                    hash: Some(hash(n, 0)),
                }),
            )
        })
        .collect();
    suite.eq("the facts in blocks 100 to 105", &expected, &found)?;
    let none = suite.ok(
        "in_blocks",
        store
            .in_blocks(BlockNumber::new(107), BlockNumber::new(1_000))
            .await,
    )?;
    suite.eq("the facts past block 106", &0, &none.len())?;

    suite.case("gaps round-trip, newest first within the limit");
    let gaps = [
        gap(ChainFilter::Trades, 1_000, GapReason::BackfillCap, 1),
        gap(
            ChainFilter::Wallet(wallet(3)),
            2_000,
            GapReason::IdleStart,
            2,
        ),
        gap(ChainFilter::Resolutions, 3_000, GapReason::IdleStart, 3),
    ];
    for one in &gaps {
        suite.ok("record_gap", store.record_gap(one.clone()).await)?;
    }
    let newest = suite.ok("gaps_since", store.gaps_since(at(1), limit(2)).await)?;
    suite.eq(
        "the newest two gaps",
        &vec![gaps[2].clone(), gaps[1].clone()],
        &newest,
    )?;
    let later = suite.ok("gaps_since", store.gaps_since(at(3), limit(10)).await)?;
    suite.eq("the gaps since the last", &vec![gaps[2].clone()], &later)?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let all = suite.ok("gaps_since", store.gaps_since(at(0), limit(10)).await)?;
    suite.eq("every gap after a reopen", &3, &all.len())?;

    suite.case("fills round-trip, oldest first within the limit");
    let written = fills(&suite, &[(1, 30, 30, 0), (2, 20, 20, 0), (1, 10, 10, 0)])?;
    suite.ok("record_fills", store.record_fills(written).await)?;
    let wallets = [wallet(1), wallet(2)];
    let read = suite.ok(
        "fills_between",
        store
            .fills_between(&wallets, at(10), at(31), limit(10))
            .await,
    )?;
    let expected = fills(&suite, &[(1, 10, 10, 0), (2, 20, 20, 0), (1, 30, 30, 0)])?;
    suite.eq("every fill, oldest first", &expected, &read)?;
    let first_two = suite.ok(
        "fills_between",
        store
            .fills_between(&wallets, at(0), at(100), limit(2))
            .await,
    )?;
    suite.eq("the oldest two", &expected[..2].to_vec(), &first_two)?;
    let before_to = suite.ok(
        "fills_between",
        store
            .fills_between(&wallets, at(11), at(30), limit(10))
            .await,
    )?;
    suite.eq(
        "the fills in [11, 30)",
        &expected[1..2].to_vec(),
        &before_to,
    )?;

    suite.case("a fill's newer revision replaces it, an older one does not");
    let newer = fills(&suite, &[(1, 10, 10, 2)])?;
    suite.ok("record_fills", store.record_fills(newer.clone()).await)?;
    let older = fills(&suite, &[(1, 10, 10, 1)])?;
    suite.ok("record_fills", store.record_fills(older).await)?;
    let read = suite.ok(
        "fills_between",
        store
            .fills_between(&[wallet(1)], at(0), at(11), limit(10))
            .await,
    )?;
    suite.eq("the newest revision", &newer, &read)?;

    suite.case("fills are read only for the wallets asked");
    let only = suite.ok(
        "fills_between",
        store
            .fills_between(&[wallet(2)], at(0), at(100), limit(10))
            .await,
    )?;
    suite.eq("wallet 2's fills", &expected[1..2].to_vec(), &only)?;
    let nobody = suite.ok(
        "fills_between",
        store.fills_between(&[], at(0), at(100), limit(10)).await,
    )?;
    suite.eq("no wallet's fills", &Vec::<Fill>::new(), &nobody)?;
    let stranger = suite.ok(
        "fills_between",
        store
            .fills_between(&[wallet(9)], at(0), at(100), limit(10))
            .await,
    )?;
    suite.eq("an unknown wallet's fills", &Vec::<Fill>::new(), &stranger)?;

    suite.case("a retracted leg is not read; a retraction of a block it left changes nothing");
    let wallet_3 = |tx| fill(3, tx, 40, 0).ok_or_else(|| suite.failure("a valid fill", tx));
    let (gone, moved) = (wallet_3(41)?, wallet_3(42)?);
    let moved_on = Fill {
        revision: 1,
        block_hash: hash(20, 1),
        ..moved
    };
    // Its old block's retraction, at the revision the leg has now.
    let stale = Fill {
        block_hash: hash(20, 0),
        state: FillState::Retracted,
        ..moved_on.clone()
    };
    let retracted = Fill {
        state: FillState::Retracted,
        ..gone.clone()
    };
    suite.ok(
        "record_fills",
        store
            .record_fills(vec![gone.clone(), moved_on.clone()])
            .await,
    )?;
    suite.ok(
        "record_fills",
        store.record_fills(vec![retracted, stale]).await,
    )?;
    let read = suite.ok(
        "fills_between",
        store
            .fills_between(&[wallet(3)], at(0), at(100), limit(10))
            .await,
    )?;
    suite.eq(
        "only the leg that moved, at its new block",
        &vec![moved_on.clone()],
        &read,
    )?;
    let back = Fill {
        revision: 1,
        ..gone
    };
    suite.ok("record_fills", store.record_fills(vec![back.clone()]).await)?;
    let read = suite.ok(
        "fills_between",
        store
            .fills_between(&[wallet(3)], at(0), at(100), limit(10))
            .await,
    )?;
    suite.eq(
        "a retracted leg back at a newer revision",
        &vec![back, moved_on],
        &read,
    )?;

    suite.case(
        "a retraction names its row by leg, hash and revision, inserts nothing, and is refused \
         under a newer current row at its hash",
    );
    let wallet_4 = |tx| fill(4, tx, 50, 1).ok_or_else(|| suite.failure("a valid fill", tx));
    let (kept, absent) = (wallet_4(51)?, wallet_4(52)?);
    // A retraction carries nothing of its row but the leg, the hash and the revision.
    let mark = |row: &Fill, revision| Fill {
        revision,
        occurred_at: at(0),
        shares: Shares::ZERO,
        notional: Usdc::ZERO,
        fill_count: 0,
        condition_id: None,
        state: FillState::Retracted,
        ..row.clone()
    };
    suite.ok("record_fills", store.record_fills(vec![kept.clone()]).await)?;
    suite.ok(
        "record_fills",
        store.record_fills(vec![mark(&absent, 5)]).await,
    )?;
    // Retracting an older revision than the current row at the hash marks nothing; it is a
    // conflict, not a retraction done.
    match store.record_fills(vec![mark(&kept, 0)]).await {
        Err(StoreError::Conflict) => {}
        other => {
            return Err(suite.failure("StoreError::Conflict", format_args!("{other:?}")));
        }
    }
    suite.ok(
        "record_fills",
        store.record_fills(vec![absent.clone()]).await,
    )?;
    let read = suite.ok(
        "fills_between",
        store
            .fills_between(&[wallet(4)], at(0), at(100), limit(10))
            .await,
    )?;
    suite.eq(
        "a refused retraction leaves the row; one of no row makes none",
        &vec![kept.clone(), absent.clone()],
        &read,
    )?;
    suite.ok(
        "record_fills",
        store.record_fills(vec![mark(&kept, 1)]).await,
    )?;
    let read = suite.ok(
        "fills_between",
        store
            .fills_between(&[wallet(4)], at(0), at(100), limit(10))
            .await,
    )?;
    suite.eq(
        "a retraction at the row's revision marks it",
        &vec![absent],
        &read,
    )?;
    suite.ok(
        "record_fills",
        store.record_fills(vec![mark(&kept, 1)]).await,
    )?;

    Ok(suite.passed())
}
