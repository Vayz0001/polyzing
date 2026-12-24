//! Rules, rule state, lists, destinations, mutes, schedules and tenant settings on SQLite:
//! migration 0004 and the rules-store traits on `SqliteStore`, including the three transaction
//! functions `commit_batch` calls.
//!
//! Ids are stored as their UUID's 16 bytes and times as Unix milliseconds; rule bodies, mute
//! subjects, schedules, formats and allowed mentions as their serde JSON. Every save is one
//! writer job on the control lane that bumps the tenant's config revision; reads go through the
//! read pool, each in one read transaction.

mod destinations;
mod lists;
mod mutes;
pub(crate) mod save;
mod schedules;

use std::error::Error;
use std::num::NonZeroU32;
use std::str::FromStr;

use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::{LimitExceeded, Limits};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::GroupKey;
use polyzing_core::ids::{ConfigRevision, RuleId, RuleVersion, StateGeneration, TenantId};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::rules::firing::{GroupState, StateKey, Suppression};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::rules::{
    ConfigSnapshot, GuardedStatus, NewSuppression, RuleCounters, RuleCountersIncrement,
    RuleStateRow, RuleStateStore, RuleStateWrite, RuleStatusChange, RuleStore,
    SUPPRESSIONS_PER_RULE, SavedRule, StateChange, StateEntry, StoredRule, StoredRuleVersion,
    SuppressionRow,
};
use rusqlite::types::Type;
use rusqlite::{OptionalExtension, Row, Transaction, ffi, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::batch::TxError;
use crate::store::{SqliteStore, store_error};
use crate::tenancy::{bump_config_revision, tenant_key};
use crate::writer::WriteLane;

/// Replaces the stored state of one `(rule, state_generation, group)` (`BatchItem::RuleState`).
/// A write for a rule that is not the tenant's live rule, such as one deleted meanwhile, changes
/// nothing.
///
/// # Errors
///
/// [`TxError::Sqlite`] when SQLite fails; it never conflicts.
pub fn write_rule_state(tx: &Transaction<'_>, write: &RuleStateWrite) -> Result<(), TxError> {
    let key = &write.key;
    let group = key.group.as_ref().map_or("", GroupKey::as_str);
    match write.change {
        StateChange::Replace(entry) => {
            tx.prepare_cached(
                "INSERT INTO rule_state (tenant_id, rule_id, state_generation, group_key, fires,
                     last_fired_at, expires_at, open_alert)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
                 WHERE EXISTS (
                     SELECT 1 FROM rules WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL)
                 ON CONFLICT (rule_id, state_generation, group_key) DO UPDATE SET
                     fires = excluded.fires, last_fired_at = excluded.last_fired_at,
                     expires_at = excluded.expires_at, open_alert = excluded.open_alert",
            )?
            .execute(params![
                tenant_key(write.tenant),
                uuid_key(key.rule.as_uuid()),
                key.generation.get(),
                group,
                entry.state.fires,
                entry.state.last_fired_at.as_millis(),
                entry.expires_at.map(UtcMillis::as_millis),
                entry.holds_open_alert,
            ])?;
        }
        StateChange::Remove => {
            tx.prepare_cached(
                "DELETE FROM rule_state WHERE tenant_id = ?1 AND rule_id = ?2
                     AND state_generation = ?3 AND group_key = ?4",
            )?
            .execute((
                tenant_key(write.tenant),
                uuid_key(key.rule.as_uuid()),
                key.generation.get(),
                group,
            ))?;
        }
    }
    Ok(())
}

/// Records a stopped fire (`BatchItem::Suppression`), keeping at most 1,000 per rule. A
/// suppression of a rule that is not the tenant's is not recorded.
///
/// # Errors
///
/// [`TxError::Sqlite`] when SQLite fails; it never conflicts.
pub fn insert_suppression(
    tx: &Transaction<'_>,
    suppression: &NewSuppression,
) -> Result<(), TxError> {
    let rule = uuid_key(suppression.rule.as_uuid());
    let inserted = tx
        .prepare_cached(
            "INSERT INTO suppressions (tenant_id, rule_id, rule_version, fact_key, reason, at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6
             WHERE EXISTS (
                 SELECT 1 FROM rules WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL)",
        )?
        .execute((
            tenant_key(suppression.tenant),
            rule,
            suppression.version.get(),
            suppression.fact.as_str(),
            suppression.reason.as_str(),
            suppression.at.as_millis(),
        ))?;
    if inserted > 0 {
        tx.prepare_cached(
            "DELETE FROM suppressions WHERE rule_id = ?1 AND id <= (
                 SELECT id FROM suppressions WHERE rule_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)",
        )?
        .execute((rule, i64::try_from(SUPPRESSIONS_PER_RULE).unwrap_or(i64::MAX)))?;
    }
    Ok(())
}

/// Adds to a rule's counters for one UTC day (`BatchItem::RuleCounters`). Counters of a rule
/// that is not the tenant's are not recorded.
///
/// # Errors
///
/// [`TxError::Sqlite`] when SQLite fails; it never conflicts.
pub fn add_rule_counters(
    tx: &Transaction<'_>,
    counters: &RuleCountersIncrement,
) -> Result<(), TxError> {
    tx.prepare_cached(
        "INSERT INTO rule_counters (tenant_id, rule_id, day, matches, fires, suppressions)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6
         WHERE EXISTS (
                     SELECT 1 FROM rules WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL)
         ON CONFLICT (rule_id, day) DO UPDATE SET
             matches = matches + excluded.matches, fires = fires + excluded.fires,
             suppressions = suppressions + excluded.suppressions",
    )?
    .execute((
        tenant_key(counters.tenant),
        uuid_key(counters.rule.as_uuid()),
        day_of(counters.at),
        counters.matches,
        counters.fires,
        counters.suppressions,
    ))?;
    Ok(())
}

/// Milliseconds in a UTC day.
const DAY_MILLIS: i64 = 86_400_000;

/// State groups one prune job deletes at most, so the writer is never held long: the pruner's
/// batch.
const PRUNE_BATCH: u32 = polyzing_store::retention::PRUNE_BATCH.get();

/// The UTC day of `at`, in days since the Unix epoch.
const fn day_of(at: UtcMillis) -> i64 {
    at.as_millis().div_euclid(DAY_MILLIS)
}

/// A rules job's failure before it becomes a [`StoreError`]: one decided already, or a SQLite
/// error that [`store_error`] classifies.
#[derive(Debug)]
pub(crate) enum Fail {
    Store(StoreError),
    Sqlite(rusqlite::Error),
}

impl From<StoreError> for Fail {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for Fail {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<LimitExceeded> for Fail {
    fn from(exceeded: LimitExceeded) -> Self {
        Self::Store(StoreError::Limit(exceeded))
    }
}

impl From<Fail> for StoreError {
    fn from(fail: Fail) -> Self {
        match fail {
            Fail::Store(error) => error,
            Fail::Sqlite(error) => store_error(error),
        }
    }
}

/// Runs `job` on the writer's control lane, where web saves go.
async fn control<T, F>(store: &SqliteStore, job: F) -> StoreResult<T>
where
    F: FnOnce(&Transaction<'_>) -> Result<T, Fail> + Send + 'static,
    T: Send + 'static,
{
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| job(tx))
        .await
        .map_err(StoreError::from)
}

/// Bumps the tenant's config revision; an unknown tenant is `StoreError::NotFound`.
fn bump(tx: &Transaction<'_>, tenant: TenantId) -> Result<ConfigRevision, Fail> {
    bump_config_revision(tx, tenant).map_err(|error| match error {
        TxError::Sqlite(rusqlite::Error::QueryReturnedNoRows) => Fail::Store(StoreError::NotFound),
        TxError::Sqlite(error) => Fail::Sqlite(error),
        TxError::Conflict => Fail::Store(StoreError::Conflict),
    })
}

/// `result`, with a foreign-key failure as `instead`: `NotFound` when a write names another
/// tenant's row, `Conflict` when a delete would leave a reference dangling.
fn on_foreign_key<T>(result: rusqlite::Result<T>, instead: StoreError) -> Result<T, Fail> {
    result.map_err(|error| {
        if error.sqlite_error().map(|e| e.extended_code) == Some(ffi::SQLITE_CONSTRAINT_FOREIGNKEY)
        {
            Fail::Store(instead)
        } else {
            Fail::Sqlite(error)
        }
    })
}

/// The count the query `sql` returns.
fn count<P: rusqlite::Params>(tx: &Transaction<'_>, sql: &str, params: P) -> Result<u32, Fail> {
    let counted: i64 = tx.query_row(sql, params, |row| row.get(0))?;
    u32::try_from(counted)
        .map_err(|_| Fail::Sqlite(rusqlite::Error::IntegralValueOutOfRange(0, counted)))
}

/// `changed` rows, or `StoreError::NotFound` when none was.
fn found(changed: usize) -> Result<(), Fail> {
    if changed == 0 {
        Err(Fail::Store(StoreError::NotFound))
    } else {
        Ok(())
    }
}

/// The stored form of a UUID id.
const fn uuid_key(uuid: Uuid) -> [u8; 16] {
    *uuid.as_bytes()
}

/// A stored value that does not parse as its type.
fn invalid(idx: usize, error: impl Into<Box<dyn Error + Send + Sync>>) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, error.into())
}

/// The UUID in column `idx`.
fn uuid_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Uuid> {
    Ok(Uuid::from_bytes(row.get(idx)?))
}

/// The optional UUID in column `idx`.
fn opt_uuid_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<Uuid>> {
    Ok(row.get::<_, Option<[u8; 16]>>(idx)?.map(Uuid::from_bytes))
}

/// The time in column `idx`.
fn millis_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<UtcMillis> {
    Ok(UtcMillis::from_millis(row.get(idx)?))
}

/// The optional time in column `idx`.
fn opt_millis_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<UtcMillis>> {
    Ok(row.get::<_, Option<i64>>(idx)?.map(UtcMillis::from_millis))
}

/// The text in column `idx` parsed as `T`.
fn parsed_at<T>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T>
where
    T: FromStr,
    T::Err: Error + Send + Sync + 'static,
{
    let text: String = row.get(idx)?;
    text.parse().map_err(|error: T::Err| invalid(idx, error))
}

/// The optional text in column `idx` parsed as `T`.
fn opt_parsed_at<T>(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<T>>
where
    T: FromStr,
    T::Err: Error + Send + Sync + 'static,
{
    row.get::<_, Option<String>>(idx)?
        .map(|text| text.parse().map_err(|error: T::Err| invalid(idx, error)))
        .transpose()
}

/// The JSON in column `idx` read as `T`.
fn json_at<T: DeserializeOwned>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T> {
    let text: String = row.get(idx)?;
    serde_json::from_str(&text).map_err(|error| invalid(idx, error))
}

/// The optional JSON in column `idx` read as `T`.
fn opt_json_at<T: DeserializeOwned>(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<T>> {
    row.get::<_, Option<String>>(idx)?
        .map(|text| serde_json::from_str(&text).map_err(|error| invalid(idx, error)))
        .transpose()
}

/// `value` as JSON text to store.
fn to_json<T: Serialize + ?Sized>(value: &T) -> rusqlite::Result<String> {
    serde_json::to_string(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))
}

/// The count in column `idx`, never negative.
fn u64_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    let stored: i64 = row.get(idx)?;
    u64::try_from(stored).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(idx, stored))
}

/// The counter from one in column `idx`, such as a `RuleVersion`.
fn counter_at<T>(row: &Row<'_>, idx: usize, new: fn(u32) -> Option<T>) -> rusqlite::Result<T> {
    let stored: i64 = row.get(idx)?;
    u32::try_from(stored)
        .ok()
        .and_then(new)
        .ok_or(rusqlite::Error::IntegralValueOutOfRange(idx, stored))
}

/// The name a status is stored under, parsed back.
fn rule_status_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<RuleStatus> {
    let text: String = row.get(idx)?;
    [
        RuleStatus::Active,
        RuleStatus::Paused,
        RuleStatus::Shadow,
        RuleStatus::Suspended,
    ]
    .into_iter()
    .find(|status| status.as_str() == text)
    .ok_or_else(|| invalid(idx, format!("unknown rule status {text:?}")))
}

/// The columns [`rule_row`] reads: a rule joined with its current version.
const RULE_COLUMNS: &str = "r.id, r.status, r.status_reason, r.built_in, r.created_at,
    v.version, v.state_generation, v.body_json, v.saved_at, v.activated_at
    FROM rules r JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.current_version";

/// A row of [`RULE_COLUMNS`].
fn rule_row(row: &Row<'_>) -> rusqlite::Result<StoredRule> {
    Ok(StoredRule {
        id: RuleId::from_uuid(uuid_at(row, 0)?),
        status: rule_status_at(row, 1)?,
        status_reason: opt_parsed_at(row, 2)?,
        built_in: row.get(3)?,
        created_at: millis_at(row, 4)?,
        current: version_row(row, 5)?,
    })
}

/// The version, generation, body, save and activation times from column `first` on.
fn version_row(row: &Row<'_>, first: usize) -> rusqlite::Result<StoredRuleVersion> {
    Ok(StoredRuleVersion {
        version: counter_at(row, first, RuleVersion::new)?,
        generation: counter_at(row, first + 1, StateGeneration::new)?,
        body: json_at(row, first + 2)?,
        saved_at: millis_at(row, first + 3)?,
        activated_at: opt_millis_at(row, first + 4)?,
    })
}

/// The tenant's rules, oldest first; with `running`, only the active and shadow ones.
fn read_rules(
    tx: &Transaction<'_>,
    tenant: TenantId,
    running: bool,
) -> rusqlite::Result<Vec<StoredRule>> {
    let mut rows = tx.prepare(&format!(
        "SELECT {RULE_COLUMNS} WHERE r.tenant_id = ?1 AND r.deleted_at IS NULL
             AND (NOT ?2 OR r.status IN (?3, ?4))
         ORDER BY r.created_at, r.id"
    ))?;
    rows.query_map(
        (
            tenant_key(tenant),
            running,
            RuleStatus::Active.as_str(),
            RuleStatus::Shadow.as_str(),
        ),
        rule_row,
    )?
    .collect()
}

/// The suppression reason stored as `name`.
fn suppression_at(row: &Row<'_>, idx: usize) -> rusqlite::Result<Suppression> {
    let text: String = row.get(idx)?;
    [
        Suppression::Expired,
        Suppression::MaxAge,
        Suppression::Unknown,
        Suppression::Shadow,
        Suppression::Once,
        Suppression::MaxFires,
        Suppression::Cooldown,
    ]
    .into_iter()
    .find(|reason| reason.as_str() == text)
    .ok_or_else(|| invalid(idx, format!("unknown suppression reason {text:?}")))
}

/// A row of `rule_version, fact_key, reason, at`.
fn suppression_row(row: &Row<'_>) -> rusqlite::Result<SuppressionRow> {
    Ok(SuppressionRow {
        version: counter_at(row, 0, RuleVersion::new)?,
        fact: parsed_at::<FactKey>(row, 1)?,
        reason: suppression_at(row, 2)?,
        at: millis_at(row, 3)?,
    })
}

/// A row of `rule_id, state_generation, group_key, fires, last_fired_at, expires_at,
/// open_alert`.
fn state_row(row: &Row<'_>) -> rusqlite::Result<RuleStateRow> {
    let group: String = row.get(2)?;
    let group = if group.is_empty() {
        None
    } else {
        Some(
            group
                .parse::<GroupKey>()
                .map_err(|error| invalid(2, error))?,
        )
    };
    Ok(RuleStateRow {
        key: StateKey {
            rule: RuleId::from_uuid(uuid_at(row, 0)?),
            generation: counter_at(row, 1, StateGeneration::new)?,
            group,
        },
        entry: StateEntry {
            state: GroupState {
                fires: row.get(3)?,
                last_fired_at: millis_at(row, 4)?,
            },
            expires_at: opt_millis_at(row, 5)?,
            holds_open_alert: row.get(6)?,
        },
    })
}

impl RuleStore for SqliteStore {
    async fn create_rule(
        &self,
        tenant: TenantId,
        body: &RuleBody,
        status: RuleStatus,
        limits: &Limits,
        now: UtcMillis,
    ) -> StoreResult<SavedRule> {
        let body = body.clone();
        let limits = limits.clone();
        control(self, move |tx| {
            save::create(tx, tenant, &body, status, &save::Owner::User(&limits), now)
        })
        .await
    }

    async fn save_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
        body: &RuleBody,
        limits: &Limits,
        now: UtcMillis,
    ) -> StoreResult<SavedRule> {
        let body = body.clone();
        let limits = limits.clone();
        control(self, move |tx| {
            save::save(tx, tenant, rule, &body, &limits, now)
        })
        .await
    }

    async fn set_rule_status(
        &self,
        tenant: TenantId,
        rule: RuleId,
        change: &RuleStatusChange,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        let change = change.clone();
        control(self, move |tx| {
            found(tx.execute(
                "UPDATE rules SET status = ?3, status_reason = ?4, updated_at = ?5
                 WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL",
                (
                    tenant_key(tenant),
                    uuid_key(rule.as_uuid()),
                    change.status.as_str(),
                    change.reason.as_ref().map(|reason| reason.as_str()),
                    now.as_millis(),
                ),
            )?)?;
            bump(tx, tenant)
        })
        .await
    }

    async fn save_rule_as(
        &self,
        tenant: TenantId,
        rule: RuleId,
        body: &RuleBody,
        status: &GuardedStatus,
        limits: &Limits,
        now: UtcMillis,
    ) -> StoreResult<SavedRule> {
        let body = body.clone();
        let GuardedStatus { expected, change } = status.clone();
        let limits = limits.clone();
        control(self, move |tx| {
            let (version, status, built_in): (u32, String, bool) = tx
                .query_row(
                    "SELECT current_version, status, built_in FROM rules
                     WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL",
                    (tenant_key(tenant), uuid_key(rule.as_uuid())),
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?
                .ok_or(Fail::Store(StoreError::NotFound))?;
            // A suspension is the plan's: no save lifts it, whatever the caller read.
            let suspended = status == RuleStatus::Suspended.as_str();
            let changed = version != expected.version.get() || status != expected.status.as_str();
            if built_in || suspended || changed {
                return Err(Fail::Store(StoreError::Conflict));
            }
            tx.execute(
                "UPDATE rules SET status = ?3, status_reason = ?4, updated_at = ?5
                 WHERE tenant_id = ?1 AND id = ?2",
                (
                    tenant_key(tenant),
                    uuid_key(rule.as_uuid()),
                    change.status.as_str(),
                    change.reason.as_ref().map(|reason| reason.as_str()),
                    now.as_millis(),
                ),
            )?;
            save::save(tx, tenant, rule, &body, &limits, now)
        })
        .await
    }

    async fn delete_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
        now: UtcMillis,
    ) -> StoreResult<ConfigRevision> {
        control(self, move |tx| {
            let key = (tenant_key(tenant), uuid_key(rule.as_uuid()));
            let built_in: Option<bool> = tx
                .query_row(
                    "SELECT built_in FROM rules
                     WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL",
                    key,
                    |row| row.get(0),
                )
                .optional()?;
            match built_in {
                None => return Err(Fail::Store(StoreError::NotFound)),
                Some(true) => return Err(Fail::Store(StoreError::Conflict)),
                Some(false) => {}
            }
            // The row and its versions stay, so retrying deliveries still render from
            // (rule_id, rule_version); only what the rule runs with goes.
            tx.execute(
                "UPDATE rules SET deleted_at = ?3, updated_at = ?3 WHERE tenant_id = ?1 AND id = ?2",
                (key.0, key.1, now.as_millis()),
            )?;
            for table in ["rule_state", "rule_lists", "suppressions", "rule_counters"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE tenant_id = ?1 AND rule_id = ?2"),
                    key,
                )?;
            }
            bump(tx, tenant)
        })
        .await
    }

    async fn rule(&self, tenant: TenantId, rule: RuleId) -> StoreResult<Option<StoredRule>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    &format!(
                        "SELECT {RULE_COLUMNS}
                         WHERE r.tenant_id = ?1 AND r.id = ?2 AND r.deleted_at IS NULL"
                    ),
                    (tenant_key(tenant), uuid_key(rule.as_uuid())),
                    rule_row,
                )
                .optional()
            })
            .await
    }

    async fn rules(&self, tenant: TenantId) -> StoreResult<Vec<StoredRule>> {
        self.reads()
            .with(move |tx| read_rules(tx, tenant, false))
            .await
    }

    async fn rule_versions(
        &self,
        tenant: TenantId,
        rule: RuleId,
    ) -> StoreResult<Vec<StoredRuleVersion>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(
                    "SELECT version, state_generation, body_json, saved_at, activated_at
                     FROM rule_versions WHERE tenant_id = ?1 AND rule_id = ?2 ORDER BY version",
                )?;
                rows.query_map((tenant_key(tenant), uuid_key(rule.as_uuid())), |row| {
                    version_row(row, 0)
                })?
                .collect()
            })
            .await
    }

    async fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> StoreResult<Option<StoredRuleVersion>> {
        self.reads()
            .with(move |tx| {
                tx.query_row(
                    "SELECT version, state_generation, body_json, saved_at, activated_at
                     FROM rule_versions WHERE tenant_id = ?1 AND rule_id = ?2 AND version = ?3",
                    (tenant_key(tenant), uuid_key(rule.as_uuid()), version.get()),
                    |row| version_row(row, 0),
                )
                .optional()
            })
            .await
    }

    async fn ensure_system_rule(&self, tenant: TenantId, now: UtcMillis) -> StoreResult<RuleId> {
        control(self, move |tx| {
            let existing: Option<[u8; 16]> = tx
                .query_row(
                    "SELECT id FROM rules WHERE tenant_id = ?1 AND built_in = 1 AND deleted_at IS NULL",
                    [tenant_key(tenant)],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(id) = existing {
                return Ok(RuleId::from_uuid(Uuid::from_bytes(id)));
            }
            let body = save::system_rule_body()?;
            save::create(
                tx,
                tenant,
                &body,
                RuleStatus::Active,
                &save::Owner::System,
                now,
            )
            .map(|saved| saved.rule)
        })
        .await
    }

    async fn record_activation(
        &self,
        tenant: TenantId,
        versions: &[(RuleId, RuleVersion)],
        at: UtcMillis,
    ) -> StoreResult<()> {
        let versions = versions.to_vec();
        control(self, move |tx| {
            let mut update = tx.prepare(
                "UPDATE rule_versions SET activated_at = ?4
                 WHERE tenant_id = ?1 AND rule_id = ?2 AND version = ?3 AND activated_at IS NULL",
            )?;
            for (rule, version) in versions {
                update.execute((
                    tenant_key(tenant),
                    uuid_key(rule.as_uuid()),
                    version.get(),
                    at.as_millis(),
                ))?;
            }
            Ok(())
        })
        .await
    }

    async fn snapshot(&self, tenant: TenantId) -> StoreResult<ConfigSnapshot> {
        self.reads()
            .with(move |tx| {
                let Some(revision) = tx
                    .query_row(
                        "SELECT config_revision FROM tenants WHERE id = ?1",
                        [tenant_key(tenant)],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?
                else {
                    return Ok(None);
                };
                let revision = u64::try_from(revision)
                    .map(ConfigRevision::new)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, revision))?;
                Ok(Some(ConfigSnapshot {
                    revision,
                    rules: read_rules(tx, tenant, true)?,
                    lists: lists::read_lists(tx, tenant, None)?,
                    destinations: destinations::read_destinations(tx, tenant, None)?,
                    mutes: mutes::read_mutes(tx, tenant, None)?,
                    schedules: schedules::read_schedules(tx, tenant, None)?,
                    settings: schedules::read_settings(tx, tenant)?
                        .ok_or(rusqlite::Error::QueryReturnedNoRows)?,
                }))
            })
            .await?
            .ok_or(StoreError::NotFound)
    }
}

impl RuleStateStore for SqliteStore {
    async fn load_rule_state(
        &self,
        tenant: TenantId,
        rules: &[(RuleId, StateGeneration)],
    ) -> StoreResult<Vec<RuleStateRow>> {
        if rules.is_empty() {
            return Ok(Vec::new());
        }
        // One query for every wanted (rule, generation), passed as a JSON array of pairs.
        let wanted: Vec<(String, u32)> = rules
            .iter()
            .map(|(rule, generation)| (rule.as_uuid().simple().to_string(), generation.get()))
            .collect();
        let wanted = to_json(&wanted).map_err(store_error)?;
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(
                    "SELECT s.rule_id, s.state_generation, s.group_key, s.fires,
                         s.last_fired_at, s.expires_at, s.open_alert
                     FROM json_each(?2) w JOIN rule_state s
                         ON s.rule_id = unhex(json_extract(w.value, '$[0]'))
                         AND s.state_generation = json_extract(w.value, '$[1]')
                     WHERE s.tenant_id = ?1
                     ORDER BY s.rule_id, s.state_generation, s.group_key",
                )?;
                rows.query_map((tenant_key(tenant), wanted), state_row)?
                    .collect()
            })
            .await
    }

    async fn prune_rule_state(&self, now: UtcMillis) -> StoreResult<u64> {
        let mut pruned = 0_u64;
        loop {
            let deleted = self
                .writer()
                .run(WriteLane::Facts, move |tx, _| {
                    tx.execute(
                        "DELETE FROM rule_state WHERE rowid IN (
                             SELECT s.rowid FROM rule_state s
                             WHERE s.open_alert = 0 AND (
                                 s.expires_at <= ?1
                                 OR s.state_generation < (
                                     SELECT v.state_generation FROM rules r
                                     JOIN rule_versions v
                                         ON v.rule_id = r.id AND v.version = r.current_version
                                     WHERE r.id = s.rule_id))
                             LIMIT ?2)",
                        (now.as_millis(), PRUNE_BATCH),
                    )
                    .map_err(Fail::from)
                })
                .await
                .map_err(StoreError::from)?;
            let deleted = u64::try_from(deleted).unwrap_or(u64::MAX);
            pruned = pruned.saturating_add(deleted);
            if deleted < u64::from(PRUNE_BATCH) {
                return Ok(pruned);
            }
        }
    }

    async fn rule_counters(
        &self,
        tenant: TenantId,
        rule: RuleId,
        from: UtcMillis,
        to: UtcMillis,
    ) -> StoreResult<Vec<RuleCounters>> {
        if to <= from {
            return Ok(Vec::new());
        }
        let last = UtcMillis::from_millis(to.as_millis().saturating_sub(1));
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(
                    "SELECT day, matches, fires, suppressions FROM rule_counters
                     WHERE tenant_id = ?1 AND rule_id = ?2 AND day BETWEEN ?3 AND ?4
                     ORDER BY day",
                )?;
                rows.query_map(
                    (
                        tenant_key(tenant),
                        uuid_key(rule.as_uuid()),
                        day_of(from),
                        day_of(last),
                    ),
                    |row| {
                        let day: i64 = row.get(0)?;
                        Ok(RuleCounters {
                            day: UtcMillis::from_millis(day.saturating_mul(DAY_MILLIS)),
                            matches: u64_at(row, 1)?,
                            fires: u64_at(row, 2)?,
                            suppressions: u64_at(row, 3)?,
                        })
                    },
                )?
                .collect()
            })
            .await
    }

    async fn suppressions(
        &self,
        tenant: TenantId,
        rule: RuleId,
        limit: NonZeroU32,
    ) -> StoreResult<Vec<SuppressionRow>> {
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(
                    "SELECT rule_version, fact_key, reason, at FROM suppressions
                     WHERE tenant_id = ?1 AND rule_id = ?2 ORDER BY id DESC LIMIT ?3",
                )?;
                rows.query_map(
                    (tenant_key(tenant), uuid_key(rule.as_uuid()), limit.get()),
                    suppression_row,
                )?
                .collect()
            })
            .await
    }

    async fn suppressions_for_fact(
        &self,
        tenant: TenantId,
        rule: RuleId,
        fact: &FactKey,
    ) -> StoreResult<Vec<SuppressionRow>> {
        let fact = fact.as_str().to_owned();
        self.reads()
            .with(move |tx| {
                let mut rows = tx.prepare(
                    "SELECT rule_version, fact_key, reason, at FROM suppressions
                     WHERE tenant_id = ?1 AND rule_id = ?2 AND fact_key = ?3 ORDER BY id DESC",
                )?;
                rows.query_map(
                    (tenant_key(tenant), uuid_key(rule.as_uuid()), fact),
                    suppression_row,
                )?
                .collect()
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, PoisonError};

    use polyzing_store::contract::{self, Backend, SuiteReport};
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    /// Fresh stores, each in its own directory kept until the backend is dropped.
    #[derive(Default)]
    struct Stores {
        dirs: Mutex<Vec<TempDir>>,
    }

    impl Stores {
        async fn open_at(path: PathBuf) -> StoreResult<SqliteStore> {
            SqliteStore::open(&path, Arc::new(ManualClock::new(NOW))).await
        }
    }

    impl Backend for Stores {
        type Store = SqliteStore;

        async fn open(&self) -> StoreResult<SqliteStore> {
            let dir = TempDir::new().map_err(|error| StoreError::Backend(error.into()))?;
            let path = dir.path().join("polyzing.db");
            self.dirs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(dir);
            Self::open_at(path).await
        }

        async fn reopen(&self, store: SqliteStore) -> StoreResult<SqliteStore> {
            let path = store.path().to_owned();
            store.close().await?;
            Self::open_at(path).await
        }
    }

    #[tokio::test]
    async fn the_rule_save_as_suite_passes() {
        let report = contract::run_rule_save_as(&Stores::default()).await;
        let expected = SuiteReport {
            suite: "rule_save_as",
            cases: 5,
        };
        assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
    }
}
