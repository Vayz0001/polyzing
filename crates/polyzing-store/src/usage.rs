//! Usage metering per tenant and UTC day (A §11).
//!
//! Stub: U08 fills the types and the SQLite implementation. Flows are counted inside the writer
//! transaction that does the work (`BatchItem::Usage`, delivery bookkeeping), so a counted
//! delivery is a committed one.

use std::future::Future;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;

use crate::error::StoreResult;

/// Adds a count to one flow metric of one tenant on the UTC day of a time. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageIncrement {}

/// One gauge's value for a tenant and UTC day; the row keeps the day's maximum (A §11, U24).
/// Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GaugeSample {}

/// One stored `(day, metric, value)` row of a tenant. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageRow {}

/// Usage counters outside the engine's batches, and their reads.
pub trait UsageStore: Send + Sync {
    /// Adds flow increments counted in memory outside any batch (API request counts flushed
    /// every few seconds), in one writer job.
    fn add(&self, increments: &[UsageIncrement]) -> impl Future<Output = StoreResult<()>> + Send;

    /// The tenant's rows for the UTC days that overlap `[from, to)`, oldest first.
    fn usage(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<UsageRow>>> + Send;
}
