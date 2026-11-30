//! Seen public facts on SQLite: the `seen_facts` table of migration 0002 and `SeenFacts` on
//! `SqliteStore`.

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{BlockHash, BlockNumber};
use polyzing_store::error::StoreResult;
use polyzing_store::seen::{
    SEEN_HORIZON, SeenBlock, SeenChange, SeenFact, SeenFactWrite, SeenFacts, SeenState,
};
use rusqlite::{Row, Transaction, params};

use crate::batch::TxError;
use crate::batch::col::{self, CHUNK, Query};
use crate::store::SqliteStore;

const SEEN_COLUMNS: &str =
    "fact_key, revision, content_hash, block_number, block_hash, retracted, seen_at";

/// Applies one change to `seen_facts` of a batch (`BatchItem::SeenFact`).
///
/// A first sighting carries the batch time: it replaces a row seen before that time minus 2 h
/// (expired, though maybe not pruned yet) and is `TxError::Conflict` only when a live row
/// exists. U08 tests the boundary with the expired row still on disk.
///
/// # Errors
///
/// [`TxError::Conflict`] as above, and [`TxError::Sqlite`] for any SQLite failure.
pub fn write_seen_fact(tx: &Transaction<'_>, write: &SeenFactWrite) -> Result<(), TxError> {
    let key = write.fact_key.as_str();
    let at = write.at.as_millis();
    let upsert = |state: &SeenState, live_conflicts: bool| -> Result<usize, TxError> {
        let (number, hash) = block_columns(state.block)?;
        // A first sighting may only replace a row older than its horizon; an update replaces
        // whatever is there.
        let horizon = if live_conflicts {
            write.at.saturating_sub(SEEN_HORIZON).as_millis()
        } else {
            i64::MAX
        };
        Ok(tx
            .prepare_cached(&format!(
                "INSERT INTO seen_facts ({SEEN_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)
                 ON CONFLICT (fact_key) DO UPDATE SET revision = excluded.revision,
                     content_hash = excluded.content_hash, block_number = excluded.block_number,
                     block_hash = excluded.block_hash, retracted = 0, seen_at = excluded.seen_at
                 WHERE seen_facts.seen_at < ?7"
            ))?
            .execute(params![
                key,
                state.revision,
                state.content_hash.as_bytes(),
                number,
                hash,
                at,
                horizon
            ])?)
    };
    match &write.change {
        SeenChange::First(state) => {
            if upsert(state, true)? == 0 {
                return Err(TxError::Conflict);
            }
        }
        SeenChange::Update(state) => {
            upsert(state, false)?;
        }
        SeenChange::Retract => {
            tx.prepare_cached(
                "UPDATE seen_facts SET retracted = 1, seen_at = ?2 WHERE fact_key = ?1",
            )?
            .execute(params![key, at])?;
        }
    }
    Ok(())
}

fn block_columns(block: Option<SeenBlock>) -> rusqlite::Result<(Option<i64>, Option<[u8; 32]>)> {
    let Some(block) = block else {
        return Ok((None, None));
    };
    let number = col::signed(block.number.get())?;
    Ok((Some(number), block.hash.map(|hash| *hash.as_bytes())))
}

/// A row of `SEEN_COLUMNS`.
fn seen_fact(row: &Row<'_>) -> rusqlite::Result<SeenFact> {
    let number: Option<u64> = col::opt_int(row, 3)?;
    let hash: Option<[u8; 32]> = row.get(4)?;
    Ok(SeenFact {
        fact_key: col::parsed(row, 0)?,
        state: SeenState {
            revision: col::int(row, 1)?,
            content_hash: col::hash(row, 2)?,
            block: number.map(|number| SeenBlock {
                number: BlockNumber::new(number),
                hash: hash.map(BlockHash::from_bytes),
            }),
        },
        retracted: row.get(5)?,
        seen_at: col::millis(row, 6)?,
    })
}

fn lookup(
    tx: &Transaction<'_>,
    keys: &[FactKey],
    now: UtcMillis,
) -> rusqlite::Result<Vec<SeenFact>> {
    let horizon = now.saturating_sub(SEEN_HORIZON).as_millis();
    // A key twice would otherwise be returned twice when the copies land in two chunks.
    let mut keys: Vec<&FactKey> = keys.iter().collect();
    keys.sort_unstable();
    keys.dedup();
    let mut facts = Vec::new();
    for chunk in keys.chunks(CHUNK) {
        let mut query = Query::new(&format!(
            "SELECT {SEEN_COLUMNS} FROM seen_facts WHERE seen_at >= "
        ));
        query
            .bind(horizon)
            .any_of("fact_key", chunk.iter().map(|key| key.as_str().to_owned()));
        facts.extend(query.rows(tx, seen_fact)?);
    }
    Ok(facts)
}

impl SeenFacts for SqliteStore {
    async fn lookup(&self, keys: &[FactKey], now: UtcMillis) -> StoreResult<Vec<SeenFact>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let keys = keys.to_vec();
        self.engine_reader()
            .with(move |tx| lookup(tx, &keys, now))
            .await
    }

    async fn in_blocks(
        &self,
        from: BlockNumber,
        through: BlockNumber,
    ) -> StoreResult<Vec<SeenFact>> {
        // Block numbers above i64::MAX cannot be stored, so clamping the range loses nothing.
        let from = i64::try_from(from.get()).unwrap_or(i64::MAX);
        let through = i64::try_from(through.get()).unwrap_or(i64::MAX);
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(&format!(
                    "SELECT {SEEN_COLUMNS} FROM seen_facts WHERE block_number BETWEEN ?1 AND ?2
                     ORDER BY block_number, fact_key"
                ))?;
                rows.query_map(params![from, through], seen_fact)?.collect()
            })
            .await
    }
}
