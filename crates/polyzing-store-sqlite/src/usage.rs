//! Usage counters on SQLite: the `usage_daily` table of migration 0002 and `UsageStore` on
//! `SqliteStore`. Any job that does metered work calls `incr` inside its own transaction.

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::usage::UsageMetric;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::usage::{GaugeSample, UsageIncrement, UsageRow, UsageStore, UtcDay};
use rusqlite::{Transaction, params};

use crate::batch::TxError;
use crate::batch::col;
use crate::store::{SqliteStore, store_error};
use crate::tenancy::tenant_key;
use crate::writer::WriteLane;

/// Adds a flow increment to its tenant, UTC day and metric (`BatchItem::Usage`, delivery
/// bookkeeping, API request flushes).
///
/// # Errors
///
/// [`TxError::Sqlite`] for any SQLite failure.
pub fn incr(tx: &Transaction<'_>, increment: &UsageIncrement) -> Result<(), TxError> {
    add_flow(
        tx,
        increment.tenant(),
        increment.metric(),
        increment.day(),
        increment.count(),
    )?;
    Ok(())
}

/// Adds `count` to the flow `metric` of `tenant` on `day`. Callers pass flow metrics only.
pub(crate) fn add_flow(
    tx: &Transaction<'_>,
    tenant: TenantId,
    metric: UsageMetric,
    day: UtcDay,
    count: u32,
) -> rusqlite::Result<()> {
    tx.prepare_cached(
        "INSERT INTO usage_daily (tenant_id, day, metric, value) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (tenant_id, day, metric) DO UPDATE SET value = value + excluded.value",
    )?
    .execute(params![
        tenant_key(tenant),
        day.number(),
        metric.as_str(),
        count
    ])?;
    Ok(())
}

/// Records a gauge sample, keeping the day's maximum (the pruner's daily sample, U24).
///
/// # Errors
///
/// [`TxError::Sqlite`] for any SQLite failure.
pub fn sample_gauge(tx: &Transaction<'_>, sample: &GaugeSample) -> Result<(), TxError> {
    tx.prepare_cached(
        "INSERT INTO usage_daily (tenant_id, day, metric, value) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (tenant_id, day, metric) DO UPDATE SET value = max(value, excluded.value)",
    )?
    .execute(params![
        tenant_key(sample.tenant()),
        sample.day().number(),
        sample.metric().as_str(),
        sample.value()
    ])?;
    Ok(())
}

impl UsageStore for SqliteStore {
    async fn add(&self, increments: &[UsageIncrement]) -> StoreResult<()> {
        if increments.is_empty() {
            return Ok(());
        }
        let increments = increments.to_vec();
        self.writer()
            .run(WriteLane::Facts, move |tx, _| {
                increments.iter().try_for_each(|increment| {
                    incr(tx, increment).map_err(|error| match error {
                        TxError::Conflict => StoreError::Conflict,
                        TxError::Sqlite(error) => store_error(error),
                    })
                })
            })
            .await
    }

    async fn usage(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
    ) -> StoreResult<Vec<UsageRow>> {
        if to <= from {
            return Ok(Vec::new());
        }
        let first = UtcDay::of(from).number();
        let last = UtcDay::of(UtcMillis::from_millis(to.as_millis().saturating_sub(1))).number();
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare_cached(
                    "SELECT day, metric, value FROM usage_daily
                     WHERE tenant_id = ?1 AND day BETWEEN ?2 AND ?3 ORDER BY day, metric",
                )?;
                rows.query_map(params![tenant_key(tenant), first, last], |row| {
                    Ok(UsageRow {
                        day: UtcDay::from_number(row.get(0)?),
                        metric: col::parsed(row, 1)?,
                        value: col::int(row, 2)?,
                    })
                })?
                .collect()
            })
            .await
    }
}
