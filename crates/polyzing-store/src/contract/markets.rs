//! The markets contract suite (milestone 2).
//!
//! U2C declared `run_markets`; U30 filled it.

use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::kinds::MarketStageKind;
use polyzing_core::ids::{BlockNumber, ConditionId, EventId, ProtocolVersion, TokenId, Wallet};
use polyzing_core::seams::{
    ChainFilter, CursorKey, GammaOrder, MarketHit, MarketQuery, MarketSlug, OutcomeHit,
    SourceCursor, TradeFeed,
};

use crate::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::markets::{CatalogueMarket, MarketStore, SourceCursors, TokenEntry};
use crate::seen::{SeenChange, SeenFactWrite, SeenState};

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

fn condition(n: u8) -> ConditionId {
    ConditionId::from_bytes([n; 32])
}

fn token(n: u8) -> TokenId {
    let mut bytes = [0_u8; 32];
    bytes[0] = 0x10;
    bytes[31] = n;
    TokenId::from_be_bytes(bytes)
}

fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

/// Market `n` with outcomes Yes and No on tokens `2n` and `2n + 1`.
fn market(n: u8, question: &str, slug: Option<&str>) -> CatalogueMarket {
    CatalogueMarket {
        condition_id: condition(n),
        question: question.to_owned(),
        slug: slug.and_then(|slug| MarketSlug::new(slug).ok()),
        outcomes: vec![
            OutcomeHit {
                label: "Yes".to_owned(),
                token: token(n.wrapping_mul(2)),
            },
            OutcomeHit {
                label: "No".to_owned(),
                token: token(n.wrapping_mul(2).wrapping_add(1)),
            },
        ],
        tags: ["politics", "elections"]
            .iter()
            .filter_map(|tag| tag.parse().ok())
            .collect(),
        end_date: Some(NOW.saturating_add(std::time::Duration::from_secs(86_400))),
        protocol: ProtocolVersion::CtfV1,
        closed: false,
        updated_at: NOW,
    }
}

fn entry(token_n: u8, condition_n: u8, outcome: Option<&str>) -> TokenEntry {
    TokenEntry {
        token: token(token_n),
        condition_id: condition(condition_n),
        outcome: outcome.map(str::to_owned),
        outcome_index: outcome.map(|_| 0),
        protocol: ProtocolVersion::PmV2,
        question: Some("From the Data API".to_owned()),
        slug: None,
    }
}

fn sorted_markets(mut markets: Vec<CatalogueMarket>) -> Vec<CatalogueMarket> {
    markets.sort_by_key(|market| market.condition_id);
    markets
}

fn sorted_tokens(mut entries: Vec<TokenEntry>) -> Vec<TokenEntry> {
    entries.sort_by_key(|entry| entry.token);
    entries
}

fn sorted_cursors(mut cursors: Vec<SourceCursor>) -> Vec<SourceCursor> {
    cursors.sort_by_key(SourceCursor::key);
    cursors
}

fn conditions(hits: &[MarketHit]) -> Vec<ConditionId> {
    hits.iter().map(|hit| hit.condition_id).collect()
}

fn limit(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN)
}

fn query(suite: &Suite, text: &str) -> Result<MarketQuery, ContractFailure> {
    MarketQuery::new(text).map_err(|error| suite.failure("a valid query", error))
}

async fn commit<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    items: Vec<BatchItem>,
) -> Result<(), ContractFailure> {
    let batch = Batch {
        items,
        lane: BatchLane::Facts,
    };
    store
        .commit_batch(batch)
        .await
        .map(|_| ())
        .map_err(|error| suite.failure("the batch to commit", format_args!("{error:?}")))
}

/// Every cursor kind, valued from `base`.
fn every_cursor(base: u64) -> Vec<SourceCursor> {
    let at = UtcMillis::from_millis(i64::try_from(base).unwrap_or(i64::MAX));
    vec![
        SourceCursor::CoveredFrom {
            filter: ChainFilter::Trades,
            from: BlockNumber::new(base),
        },
        SourceCursor::CoveredFrom {
            filter: ChainFilter::Resolutions,
            from: BlockNumber::new(base.saturating_add(1)),
        },
        SourceCursor::CoveredFrom {
            filter: ChainFilter::Wallet(wallet(7)),
            from: BlockNumber::new(base.saturating_add(2)),
        },
        SourceCursor::ReconciledThrough {
            feed: TradeFeed::Taker,
            through: at,
        },
        SourceCursor::ReconciledThrough {
            feed: TradeFeed::Full,
            through: at,
        },
        SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: at,
        },
        SourceCursor::GammaWatermark {
            order: GammaOrder::CreatedAt,
            newest: at,
        },
        SourceCursor::GammaWatermark {
            order: GammaOrder::ClosedTime,
            newest: at,
        },
        SourceCursor::ResolutionStage {
            condition: condition(9),
            stage: MarketStageKind::ResolutionDisputed,
            revision: 1,
        },
    ]
}

fn keys(cursors: &[SourceCursor]) -> Vec<CursorKey> {
    cursors.iter().map(SourceCursor::key).collect()
}

/// Runs the markets suite against `backend`: catalogue markets and token entries round-trip,
/// after a reopen too, and an upsert replaces a market while a stored token entry is kept;
/// batched reads return only what is stored, for empty, duplicate and unknown keys; search finds
/// by question and slug, best first, within its limit, and reads `%` and `_` in a query as
/// text; `covered_from` set directly round-trips and a later set replaces it, all or nothing
/// for several filters; every cursor kind committed as `BatchItem::SourceCursor` round-trips, a
/// later commit replaces it and a batch that rolls back writes none; cursors are deleted by key.
/// The rows are global, so there is no tenant to isolate.
///
/// # Errors
///
/// The first failed case.
pub async fn run_markets<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + MarketStore + SourceCursors,
{
    let mut suite = Suite::new("markets");
    let store = suite.ok("open", backend.open().await)?;
    catalogue_cases(&mut suite, backend, store).await?;
    search_cases(&mut suite, backend).await?;
    cursor_cases(&mut suite, backend).await?;
    Ok(suite.passed())
}

async fn catalogue_cases<B>(
    suite: &mut Suite,
    backend: &B,
    store: B::Store,
) -> Result<(), ContractFailure>
where
    B: Backend,
    B::Store: MarketStore,
{
    suite.case("markets and their tokens round-trip, after a reopen too");
    let first = market(1, "Will it rain?", Some("will-it-rain"));
    let mut second = market(2, "Will it snow?", None);
    second.protocol = ProtocolVersion::PmV2;
    second.tags = Vec::new();
    second.end_date = None;
    second.closed = true;
    suite.ok(
        "upsert",
        store
            .upsert_markets(vec![first.clone(), second.clone()], NOW)
            .await,
    )?;
    let stored = suite.ok(
        "markets",
        store.markets(&[condition(1), condition(2)]).await,
    )?;
    let expected = sorted_markets(vec![first.clone(), second.clone()]);
    suite.eq("the markets", &expected, &sorted_markets(stored))?;
    let catalogued = [first.token_entries(), second.token_entries()].concat();
    let tokens: Vec<TokenId> = catalogued.iter().map(|entry| entry.token).collect();
    let stored = suite.ok("tokens", store.tokens(&tokens).await)?;
    suite.eq(
        "the outcome tokens",
        &sorted_tokens(catalogued.clone()),
        &sorted_tokens(stored),
    )?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let stored = suite.ok(
        "markets",
        store.markets(&[condition(1), condition(2)]).await,
    )?;
    suite.eq(
        "the markets after a reopen",
        &expected,
        &sorted_markets(stored),
    )?;
    let stored = suite.ok("tokens", store.tokens(&tokens).await)?;
    suite.eq(
        "the tokens after a reopen",
        &sorted_tokens(catalogued.clone()),
        &sorted_tokens(stored),
    )?;

    suite.case("an upsert replaces the market and keeps its stored token entries");
    let mut changed = first.clone();
    changed.question = "Will it rain tomorrow?".to_owned();
    changed.closed = true;
    changed.updated_at = NOW.saturating_add(std::time::Duration::from_secs(60));
    if let Some(outcome) = changed.outcomes.first_mut() {
        outcome.label = "Rain".to_owned();
    }
    suite.ok(
        "upsert",
        store.upsert_markets(vec![changed.clone()], NOW).await,
    )?;
    let stored = suite.ok("markets", store.markets(&[condition(1)]).await)?;
    suite.eq("the replaced market", &vec![changed], &stored)?;
    let stored = suite.ok("tokens", store.tokens(&[token(2)]).await)?;
    suite.eq(
        "the first entry of the token",
        &first
            .token_entries()
            .into_iter()
            .take(1)
            .collect::<Vec<_>>(),
        &stored,
    )?;

    suite.case("tokens put directly round-trip, and an entry already stored is kept");
    let direct = vec![entry(100, 50, Some("Yes")), entry(101, 50, None)];
    suite.ok("put", store.put_tokens(direct.clone()).await)?;
    let mut again = entry(100, 51, Some("No"));
    again.protocol = ProtocolVersion::CtfV1;
    suite.ok("put again", store.put_tokens(vec![again]).await)?;
    let stored = suite.ok("tokens", store.tokens(&[token(100), token(101)]).await)?;
    suite.eq("the first entries", &direct, &sorted_tokens(stored))?;

    suite.case("batched reads return only what is stored, once per key");
    suite.eq(
        "no markets for no keys",
        &Vec::new(),
        &suite.ok("markets", store.markets(&[]).await)?,
    )?;
    suite.eq(
        "no tokens for no keys",
        &Vec::new(),
        &suite.ok("tokens", store.tokens(&[]).await)?,
    )?;
    let stored = suite.ok(
        "markets",
        store
            .markets(&[condition(2), condition(2), condition(77)])
            .await,
    )?;
    suite.eq("one market for a repeated key", &vec![second], &stored)?;
    let stored = suite.ok(
        "tokens",
        store.tokens(&[token(101), token(101), token(200)]).await,
    )?;
    suite.eq(
        "one token for a repeated key",
        &direct.into_iter().skip(1).collect::<Vec<_>>(),
        &stored,
    )?;
    suite.ok(
        "an empty upsert",
        store.upsert_markets(Vec::new(), NOW).await,
    )?;
    suite.ok("an empty put", store.put_tokens(Vec::new()).await)?;
    Ok(())
}

async fn search_cases<B>(suite: &mut Suite, backend: &B) -> Result<(), ContractFailure>
where
    B: Backend,
    B::Store: MarketStore,
{
    let store = suite.ok("open", backend.open().await)?;
    let mut closed = market(1, "Rain in Paris this week?", Some("rain-paris"));
    closed.closed = true;
    let contains = market(2, "Will there be rain in London?", Some("london-weather"));
    let prefix = market(3, "Rain in London tomorrow?", Some("london-tomorrow"));
    let exact = market(4, "Tokyo rainfall", Some("rain"));
    let slug_prefix = market(5, "Snow in Oslo?", Some("rain-or-snow-oslo"));
    let percent = market(6, "Will BTC rise 50% by Friday?", Some("btc-50-percent"));
    let underscore = market(7, "Is snake_case winning?", None);
    let other = market(
        8,
        "Will BTC rise 5000 points before the race closes?",
        Some("btc-5"),
    );
    suite.ok(
        "upsert",
        store
            .upsert_markets(
                vec![
                    closed.clone(),
                    contains.clone(),
                    prefix.clone(),
                    exact.clone(),
                    slug_prefix.clone(),
                    percent.clone(),
                    underscore.clone(),
                    other,
                ],
                NOW,
            )
            .await,
    )?;

    suite.case("search finds by question and slug, best match first");
    let found = suite.ok(
        "search",
        store
            .search_markets(&query(suite, "RAIN")?, limit(10))
            .await,
    )?;
    suite.eq(
        "the matches in rank order",
        &vec![
            exact.condition_id,
            prefix.condition_id,
            closed.condition_id,
            slug_prefix.condition_id,
            contains.condition_id,
        ],
        &conditions(&found),
    )?;
    suite.eq(
        "a hit carries the market",
        &Some(&exact.hit()),
        &found.first(),
    )?;

    suite.case("search stops at its limit and finds nothing for an unknown text");
    let found = suite.ok(
        "search",
        store.search_markets(&query(suite, "rain")?, limit(2)).await,
    )?;
    suite.eq(
        "the best two",
        &vec![exact.condition_id, prefix.condition_id],
        &conditions(&found),
    )?;
    let found = suite.ok(
        "search",
        store
            .search_markets(&query(suite, "zebra")?, limit(10))
            .await,
    )?;
    suite.eq("no match", &Vec::new(), &conditions(&found))?;

    suite.case("search reads % and _ as text");
    let found = suite.ok(
        "search",
        store.search_markets(&query(suite, "50%")?, limit(10)).await,
    )?;
    suite.eq(
        "a literal %",
        &vec![percent.condition_id],
        &conditions(&found),
    )?;
    let found = suite.ok(
        "search",
        store.search_markets(&query(suite, "e_c")?, limit(10)).await,
    )?;
    suite.eq(
        "a literal _",
        &vec![underscore.condition_id],
        &conditions(&found),
    )?;

    suite.case("a market is found by its slug");
    let slug =
        MarketSlug::new("london-tomorrow").map_err(|error| suite.failure("a slug", error))?;
    let found = suite.ok("by slug", store.market_by_slug(&slug).await)?;
    suite.eq("the market", &Some(prefix.hit()), &found)?;
    let slug = MarketSlug::new("no-such-market").map_err(|error| suite.failure("a slug", error))?;
    let found = suite.ok("by slug", store.market_by_slug(&slug).await)?;
    suite.eq("no market", &None, &found)?;
    Ok(())
}

async fn cursor_cases<B>(suite: &mut Suite, backend: &B) -> Result<(), ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + SourceCursors,
{
    let store = suite.ok("open", backend.open().await)?;
    let all = every_cursor(1_000);

    suite.case("no cursor is stored before one is set");
    let stored = suite.ok("cursors", store.source_cursors(&keys(&all)).await)?;
    suite.eq("no cursors", &Vec::new(), &stored)?;
    suite.eq(
        "no cursors for no keys",
        &Vec::new(),
        &suite.ok("cursors", store.source_cursors(&[]).await)?,
    )?;

    suite.case("coverage set directly round-trips, and a later set replaces it");
    let trades = ChainFilter::Trades;
    let followed = ChainFilter::Wallet(wallet(3));
    suite.ok(
        "set",
        store
            .set_coverage(vec![
                (trades, BlockNumber::new(10)),
                (followed, BlockNumber::new(20)),
            ])
            .await,
    )?;
    suite.ok(
        "set again",
        store
            .set_coverage(vec![(followed, BlockNumber::new(25))])
            .await,
    )?;
    let coverage_keys = [
        CursorKey::CoveredFrom(trades),
        CursorKey::CoveredFrom(followed),
    ];
    let stored = suite.ok("cursors", store.source_cursors(&coverage_keys).await)?;
    let expected = sorted_cursors(vec![
        SourceCursor::CoveredFrom {
            filter: trades,
            from: BlockNumber::new(10),
        },
        SourceCursor::CoveredFrom {
            filter: followed,
            from: BlockNumber::new(25),
        },
    ]);
    suite.eq("the coverage", &expected, &sorted_cursors(stored))?;
    suite.ok("an empty set", store.set_coverage(Vec::new()).await)?;

    suite.case("a coverage set that fails writes none of its filters");
    let failed = store
        .set_coverage(vec![
            (ChainFilter::Resolutions, BlockNumber::new(30)),
            (trades, BlockNumber::new(u64::MAX)),
        ])
        .await;
    if failed.is_ok() {
        return Err(suite.failure("a block past i64::MAX to fail", "Ok"));
    }
    let stored = suite.ok(
        "cursors",
        store
            .source_cursors(&[
                CursorKey::CoveredFrom(ChainFilter::Resolutions),
                CursorKey::CoveredFrom(trades),
            ])
            .await,
    )?;
    suite.eq(
        "the coverage before the failed set",
        &expected.iter().take(1).cloned().collect::<Vec<_>>(),
        &stored,
    )?;

    suite.case("every cursor kind committed in a batch round-trips, after a reopen too");
    commit(
        suite,
        &store,
        all.iter().copied().map(BatchItem::SourceCursor).collect(),
    )
    .await?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let stored = suite.ok("cursors", store.source_cursors(&keys(&all)).await)?;
    suite.eq(
        "every cursor",
        &sorted_cursors(all.clone()),
        &sorted_cursors(stored),
    )?;

    suite.case("a later commit replaces a cursor");
    let later = every_cursor(2_000);
    let mut items: Vec<BatchItem> = later.iter().copied().map(BatchItem::SourceCursor).collect();
    let stage = SourceCursor::ResolutionStage {
        condition: condition(9),
        stage: MarketStageKind::Resolved,
        revision: 0,
    };
    items.push(BatchItem::SourceCursor(stage));
    commit(suite, &store, items).await?;
    let stored = suite.ok("cursors", store.source_cursors(&keys(&later)).await)?;
    let mut expected: Vec<SourceCursor> = later
        .iter()
        .copied()
        .filter(|cursor| cursor.key() != stage.key())
        .collect();
    expected.push(stage);
    suite.eq(
        "the latest cursors",
        &sorted_cursors(expected.clone()),
        &sorted_cursors(stored),
    )?;

    suite.case("a batch that rolls back writes no cursor");
    let seen = SeenFactWrite {
        fact_key: FactKey::event(EventId::new(NOW)),
        at: NOW,
        change: SeenChange::First(SeenState {
            revision: 0,
            content_hash: ContentHash::from_bytes([1; 32]),
            block: None,
        }),
    };
    let rolled_back = every_cursor(3_000);
    let mut items: Vec<BatchItem> = rolled_back
        .iter()
        .copied()
        .map(BatchItem::SourceCursor)
        .collect();
    items.push(BatchItem::SeenFact(seen.clone()));
    items.push(BatchItem::SeenFact(seen));
    let conflict = items.len().saturating_sub(1);
    let batch = Batch {
        items,
        lane: BatchLane::Facts,
    };
    match store.commit_batch(batch).await {
        Err(CommitError::Conflict(index)) if index == conflict => {}
        other => {
            return Err(suite.failure(
                format_args!("CommitError::Conflict({conflict})"),
                format_args!("{other:?}"),
            ));
        }
    }
    let stored = suite.ok("cursors", store.source_cursors(&keys(&later)).await)?;
    suite.eq(
        "the cursors before the batch",
        &sorted_cursors(expected),
        &sorted_cursors(stored),
    )?;

    suite.case("cursors are deleted by key");
    let deleted = suite.ok(
        "delete",
        store
            .delete_source_cursors(vec![
                CursorKey::CoveredFrom(ChainFilter::Wallet(wallet(7))),
                CursorKey::CoveredFrom(ChainFilter::Wallet(wallet(7))),
                CursorKey::GammaWatermark(GammaOrder::CreatedAt),
                CursorKey::CoveredFrom(ChainFilter::Wallet(wallet(99))),
            ])
            .await,
    )?;
    suite.eq("how many were deleted", &2_u64, &deleted)?;
    let stored = suite.ok(
        "cursors",
        store
            .source_cursors(&[
                CursorKey::CoveredFrom(ChainFilter::Wallet(wallet(7))),
                CursorKey::GammaWatermark(GammaOrder::CreatedAt),
                CursorKey::GammaWatermark(GammaOrder::UpdatedAt),
            ])
            .await,
    )?;
    suite.eq(
        "only the other cursor",
        &vec![SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: UtcMillis::from_millis(2_000),
        }],
        &stored,
    )?;
    suite.eq(
        "nothing deleted for no keys",
        &0_u64,
        &suite.ok("delete", store.delete_source_cursors(Vec::new()).await)?,
    )?;
    Ok(())
}
