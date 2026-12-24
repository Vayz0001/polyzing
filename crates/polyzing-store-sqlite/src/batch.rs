//! `commit_batch` on SQLite: one writer job that applies a batch's items in order (A §6.7), and
//! the column codecs and query builder U08's modules share.
//!
//! U2C added the `FinalityCommit` arm. Frozen by U00b2: `TxError` and `apply_batch`'s signature.

use polyzing_core::ids::Seq;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError, Committed};
use rusqlite::Transaction;

use crate::store::{SqliteStore, store_error};
use crate::writer::{SeqAlloc, WriteLane};
use crate::{alerts, chain, events, markets, positions, rules, seen, usage};

/// Why a transaction function failed on one item.
#[derive(Debug, thiserror::Error)]
pub enum TxError {
    /// The insert hit an existing row. In `commit_batch` that row should have been seen by the
    /// engine's queries: the whole batch rolls back with `CommitError::Conflict` naming the item.
    #[error("the row already exists")]
    Conflict,
    /// SQLite failed.
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
}

/// Applies every item of `batch` in order inside `tx`, each through its module's transaction
/// function: `events::insert_event`, `alerts::insert_alert`, `alerts::insert_transition`,
/// `alerts::set_alert_finality`, `seen::write_seen_fact`, `rules::write_rule_state`,
/// `rules::insert_suppression`, `rules::add_rule_counters`, `usage::incr`,
/// `markets::write_source_cursor`, and for a `FinalityCommit` `positions::write_finalized` then
/// `chain::write_chain_cursor`. The first
/// `TxError::Conflict` at item `i` is `CommitError::Conflict(i)`, and the job's savepoint rolls
/// back whole.
///
/// # Errors
///
/// [`CommitError::Conflict`] as above, and [`CommitError::Store`] for any SQLite failure or an
/// item that is invalid as written (such as a digested delivery without its window).
pub fn apply_batch(
    tx: &Transaction<'_>,
    seq: &mut SeqAlloc,
    batch: &Batch,
) -> Result<Committed, CommitError> {
    let before = highest_seq(tx).map_err(store_error)?;
    for (index, item) in batch.items.iter().enumerate() {
        apply_item(tx, seq, item).map_err(|error| match error {
            TxError::Conflict => CommitError::Conflict(index),
            TxError::Sqlite(error) => CommitError::Store(store_error(error)),
        })?;
    }
    let after = highest_seq(tx).map_err(store_error)?;
    Ok(Committed {
        last_seq: (after > before).then_some(after),
    })
}

fn apply_item(tx: &Transaction<'_>, seq: &mut SeqAlloc, item: &BatchItem) -> Result<(), TxError> {
    match item {
        BatchItem::Event(event) => events::insert_event(tx, seq, event),
        BatchItem::Alert(alert) => alerts::insert_alert(tx, seq, alert),
        BatchItem::Transition(transition) => alerts::insert_transition(tx, seq, transition),
        BatchItem::AlertFinality(change) => alerts::set_alert_finality(tx, change),
        BatchItem::SeenFact(write) => seen::write_seen_fact(tx, write),
        BatchItem::RuleState(write) => rules::write_rule_state(tx, write),
        BatchItem::Suppression(suppression) => rules::insert_suppression(tx, suppression),
        BatchItem::RuleCounters(counters) => rules::add_rule_counters(tx, counters),
        BatchItem::Usage(increment) => usage::incr(tx, increment),
        BatchItem::FinalityCommit {
            through_block,
            positions,
        } => {
            // A commit that only advances the cursor touches no position row.
            if !positions.is_empty() {
                positions::write_finalized(tx, positions)?;
            }
            chain::write_chain_cursor(tx, through_block)
        }
        BatchItem::SourceCursor(cursor) => markets::write_source_cursor(tx, cursor),
    }
}

/// The highest `seq` of an event or transition visible in `tx`, or zero. Both columns are
/// unique, so each `max` is one index lookup.
fn highest_seq(tx: &Transaction<'_>) -> rusqlite::Result<Seq> {
    tx.prepare_cached(
        "SELECT max(coalesce((SELECT max(seq) FROM events), 0),
                    coalesce((SELECT max(seq) FROM alert_transitions), 0))",
    )?
    .query_row([], |row| col::seq(row, 0))
}

impl BatchCommitter for SqliteStore {
    async fn commit_batch(&self, batch: Batch) -> Result<Committed, CommitError> {
        let lane = match batch.lane {
            BatchLane::Control => WriteLane::Control,
            BatchLane::Facts => WriteLane::Facts,
        };
        self.writer()
            .run(lane, move |tx, seq| apply_batch(tx, seq, &batch))
            .await
    }
}

/// Column codecs and a small query builder shared by the events, alerts, outbox, seen and usage
/// modules. Stored names are the API names where one exists.
pub(crate) mod col {
    use std::error::Error;
    use std::num::NonZeroU32;
    use std::str::FromStr;

    use polyzing_core::clock::UtcMillis;
    use polyzing_core::destination::DestinationKind;
    use polyzing_core::entitlements::LimitKind;
    use polyzing_core::event::alert::{AlertTransition, TransitionKind};
    use polyzing_core::event::envelope::Finality;
    use polyzing_core::event::fact::ContentHash;
    use polyzing_core::ids::{AlertId, RuleId, RuleVersion, Seq, TransitionId};
    use polyzing_core::rules::policy::{DigestCause, Notify};
    use polyzing_core::severity::Severity;
    use rusqlite::types::{Type, Value as SqlValue};
    use rusqlite::{Row, Transaction, params_from_iter};
    use serde_json::{Map, Value};
    use uuid::Uuid;

    use super::TxError;

    /// Keys per statement in a batched lookup, far below SQLite's limit on bound parameters.
    pub(crate) const CHUNK: usize = 300;

    /// A stored text that names nothing this build knows.
    #[derive(Debug, thiserror::Error)]
    #[error("unknown stored name {0:?}")]
    pub(crate) struct UnknownName(pub(crate) String);

    /// A value a transaction function refuses to write.
    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    pub(crate) struct Invalid(pub(crate) &'static str);

    /// `TxError` for an item that is invalid as written.
    pub(crate) fn invalid(reason: &'static str) -> TxError {
        TxError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(Invalid(
            reason,
        ))))
    }

    /// The error for column `idx` holding a value that does not decode.
    pub(crate) fn undecodable(
        idx: usize,
        error: impl Into<Box<dyn Error + Send + Sync + 'static>>,
    ) -> rusqlite::Error {
        rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, error.into())
    }

    pub(crate) fn uuid(row: &Row<'_>, idx: usize) -> rusqlite::Result<Uuid> {
        Ok(Uuid::from_bytes(row.get(idx)?))
    }

    pub(crate) fn opt_uuid(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<Uuid>> {
        Ok(row.get::<_, Option<[u8; 16]>>(idx)?.map(Uuid::from_bytes))
    }

    pub(crate) fn hash(row: &Row<'_>, idx: usize) -> rusqlite::Result<ContentHash> {
        Ok(ContentHash::from_bytes(row.get(idx)?))
    }

    /// A text column parsed with `FromStr`.
    pub(crate) fn parsed<T>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T>
    where
        T: FromStr,
        T::Err: Error + Send + Sync + 'static,
    {
        let text: String = row.get(idx)?;
        text.parse().map_err(|error| undecodable(idx, error))
    }

    pub(crate) fn opt_parsed<T>(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<T>>
    where
        T: FromStr,
        T::Err: Error + Send + Sync + 'static,
    {
        row.get::<_, Option<String>>(idx)?
            .map(|text| text.parse().map_err(|error| undecodable(idx, error)))
            .transpose()
    }

    /// An integer column that must fit `T`.
    pub(crate) fn int<T: TryFrom<i64>>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T> {
        let stored: i64 = row.get(idx)?;
        T::try_from(stored).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(idx, stored))
    }

    /// A nullable integer column that must fit `T` when present.
    pub(crate) fn opt_int<T: TryFrom<i64>>(
        row: &Row<'_>,
        idx: usize,
    ) -> rusqlite::Result<Option<T>> {
        row.get::<_, Option<i64>>(idx)?
            .map(|stored| {
                T::try_from(stored)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(idx, stored))
            })
            .transpose()
    }

    pub(crate) fn nonzero(row: &Row<'_>, idx: usize) -> rusqlite::Result<NonZeroU32> {
        let stored: i64 = row.get(idx)?;
        u32::try_from(stored)
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or(rusqlite::Error::IntegralValueOutOfRange(idx, stored))
    }

    pub(crate) fn rule_version(row: &Row<'_>, idx: usize) -> rusqlite::Result<RuleVersion> {
        let stored: i64 = row.get(idx)?;
        u32::try_from(stored)
            .ok()
            .and_then(RuleVersion::new)
            .ok_or(rusqlite::Error::IntegralValueOutOfRange(idx, stored))
    }

    pub(crate) fn seq(row: &Row<'_>, idx: usize) -> rusqlite::Result<Seq> {
        let stored: i64 = row.get(idx)?;
        Seq::new(stored).ok_or(rusqlite::Error::IntegralValueOutOfRange(idx, stored))
    }

    pub(crate) fn millis(row: &Row<'_>, idx: usize) -> rusqlite::Result<UtcMillis> {
        Ok(UtcMillis::from_millis(row.get(idx)?))
    }

    pub(crate) fn opt_millis(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<UtcMillis>> {
        Ok(row.get::<_, Option<i64>>(idx)?.map(UtcMillis::from_millis))
    }

    pub(crate) fn json(row: &Row<'_>, idx: usize) -> rusqlite::Result<Value> {
        let text: String = row.get(idx)?;
        serde_json::from_str(&text).map_err(|error| undecodable(idx, error))
    }

    pub(crate) fn object(row: &Row<'_>, idx: usize) -> rusqlite::Result<Map<String, Value>> {
        match json(row, idx)? {
            Value::Object(fields) => Ok(fields),
            _ => Err(undecodable(idx, UnknownName("a JSON object".to_owned()))),
        }
    }

    /// `value` as stored JSON text.
    pub(crate) fn json_text<T: serde::Serialize>(value: &T) -> rusqlite::Result<String> {
        serde_json::to_string(value)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    }

    /// An unsigned value as SQLite's signed integer.
    pub(crate) fn signed(value: u64) -> rusqlite::Result<i64> {
        i64::try_from(value)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    }

    /// The one of `all` whose name is `text`.
    fn named<T: Copy>(all: &[T], name: fn(T) -> &'static str, text: &str) -> Option<T> {
        all.iter().copied().find(|value| name(*value) == text)
    }

    /// A text column naming one of `all`.
    pub(crate) fn name_of<T: Copy>(
        row: &Row<'_>,
        idx: usize,
        all: &[T],
        name: fn(T) -> &'static str,
    ) -> rusqlite::Result<T> {
        let text: String = row.get(idx)?;
        named(all, name, &text).ok_or_else(|| undecodable(idx, UnknownName(text)))
    }

    pub(crate) const FINALITIES: [Finality; 4] = [
        Finality::Pending,
        Finality::Provisional,
        Finality::Final,
        Finality::NotApplicable,
    ];

    pub(crate) const fn transition_kind_name(kind: TransitionKind) -> &'static str {
        match kind {
            TransitionKind::Fired => "fired",
            TransitionKind::Updated => "updated",
            TransitionKind::Cleared => "cleared",
            TransitionKind::Retracted => "retracted",
        }
    }

    pub(crate) const fn destination_kind_name(kind: DestinationKind) -> &'static str {
        match kind {
            DestinationKind::Webhook => "webhook",
            DestinationKind::DiscordWebhook => "discord_webhook",
            DestinationKind::DiscordBotChannel => "discord_bot_channel",
        }
    }

    pub(crate) const DESTINATION_KINDS: [DestinationKind; 3] = [
        DestinationKind::Webhook,
        DestinationKind::DiscordWebhook,
        DestinationKind::DiscordBotChannel,
    ];

    pub(crate) const fn digest_cause_name(cause: DigestCause) -> &'static str {
        match cause {
            DigestCause::Route => "route",
            DigestCause::Quiet => "quiet",
            DigestCause::Flood => "flood",
            DigestCause::Correction => "correction",
        }
    }

    pub(crate) const DIGEST_CAUSES: [DigestCause; 4] = [
        DigestCause::Route,
        DigestCause::Quiet,
        DigestCause::Flood,
        DigestCause::Correction,
    ];

    pub(crate) const fn notify_name(notify: Notify) -> &'static str {
        match notify {
            Notify::Push => "push",
            Notify::Silent => "silent",
        }
    }

    pub(crate) const NOTIFIES: [Notify; 2] = [Notify::Push, Notify::Silent];

    /// The stored name of a limit that held a delivery.
    pub(crate) fn limit_name(limit: LimitKind) -> String {
        let name = match limit {
            LimitKind::Rules => "rules",
            LimitKind::AnyRules => "any_rules",
            LimitKind::Wallets => "wallets",
            LimitKind::Markets => "markets",
            LimitKind::BookTokens => "book_tokens",
            LimitKind::DetectorsPerToken => "detectors_per_token",
            LimitKind::Destinations => "destinations",
            LimitKind::DestinationKind(kind) => {
                return format!("destination_kind:{}", destination_kind_name(kind));
            }
            LimitKind::Sources => "sources",
            LimitKind::Members => "members",
            LimitKind::DeliveriesPerDay => "deliveries_per_day",
            LimitKind::InstanceCapacity => "instance_capacity",
        };
        name.to_owned()
    }

    pub(crate) fn limit_from(text: &str) -> Result<LimitKind, UnknownName> {
        const PLAIN: [LimitKind; 11] = [
            LimitKind::Rules,
            LimitKind::AnyRules,
            LimitKind::Wallets,
            LimitKind::Markets,
            LimitKind::BookTokens,
            LimitKind::DetectorsPerToken,
            LimitKind::Destinations,
            LimitKind::Sources,
            LimitKind::Members,
            LimitKind::DeliveriesPerDay,
            LimitKind::InstanceCapacity,
        ];
        let unknown = || UnknownName(text.to_owned());
        if let Some(kind) = text.strip_prefix("destination_kind:") {
            return named(&DESTINATION_KINDS, destination_kind_name, kind)
                .map(LimitKind::DestinationKind)
                .ok_or_else(unknown);
        }
        PLAIN
            .into_iter()
            .find(|limit| limit_name(*limit) == text)
            .ok_or_else(unknown)
    }

    /// The claim order of a row at `severity`: critical first.
    pub(crate) const fn priority(severity: Severity) -> i64 {
        match severity {
            Severity::Critical => 0,
            Severity::Error => 1,
            Severity::Warn => 2,
            Severity::Info => 3,
        }
    }

    /// The transition columns every reader selects, in this order, aliased `t` for
    /// `alert_transitions` and `a` for `alerts`; [`transition`] decodes them.
    pub(crate) const TRANSITION_COLUMNS: &str = "t.alert_id, t.id, t.n, t.kind, t.at, a.rule_id, \
        t.rule_version, t.severity, t.facts_json, t.corrects";

    /// The transition whose [`TRANSITION_COLUMNS`] start at column `at`.
    pub(crate) fn transition(row: &Row<'_>, at: usize) -> rusqlite::Result<AlertTransition> {
        let kinds = TransitionKind::ALL;
        Ok(AlertTransition {
            alert_id: AlertId::from_uuid(uuid(row, at)?),
            id: TransitionId::from_uuid(uuid(row, at + 1)?),
            n: nonzero(row, at + 2)?,
            kind: name_of(row, at + 3, &kinds, transition_kind_name)?,
            at: millis(row, at + 4)?,
            rule_id: RuleId::from_uuid(uuid(row, at + 5)?),
            rule_version: rule_version(row, at + 6)?,
            severity: parsed(row, at + 7)?,
            facts: object(row, at + 8)?,
            corrects: opt_uuid(row, at + 9)?.map(TransitionId::from_uuid),
        })
    }

    /// A statement built from parts with anonymous `?` parameters, for filters whose shape
    /// depends on the request.
    #[derive(Debug, Default)]
    pub(crate) struct Query {
        sql: String,
        params: Vec<SqlValue>,
    }

    impl Query {
        pub(crate) fn new(sql: &str) -> Self {
            Self {
                sql: sql.to_owned(),
                params: Vec::new(),
            }
        }

        /// Appends SQL text.
        pub(crate) fn sql(&mut self, sql: &str) -> &mut Self {
            self.sql.push_str(sql);
            self
        }

        /// Appends one `?` bound to `value`.
        pub(crate) fn bind(&mut self, value: impl Into<SqlValue>) -> &mut Self {
            self.sql.push('?');
            self.params.push(value.into());
            self
        }

        /// Appends ` AND <column> IN (?, ...)` unless `values` is empty.
        pub(crate) fn any_of<V: Into<SqlValue>>(
            &mut self,
            column: &str,
            values: impl IntoIterator<Item = V>,
        ) -> &mut Self {
            let mut values = values.into_iter().peekable();
            if values.peek().is_some() {
                self.sql(" AND ").sql(column).sql(" IN (");
                for (index, value) in values.enumerate() {
                    if index > 0 {
                        self.sql(", ");
                    }
                    self.bind(value);
                }
                self.sql(")");
            }
            self
        }

        /// Runs the statement and maps every row. Not cached: shapes vary with the request,
        /// and would push the fixed statements out of the connection's small cache.
        pub(crate) fn rows<T>(
            &self,
            tx: &Transaction<'_>,
            map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
        ) -> rusqlite::Result<Vec<T>> {
            let mut statement = tx.prepare(&self.sql)?;
            let rows = statement.query_map(params_from_iter(self.params.iter()), map)?;
            rows.collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::destination::DestinationKind;
    use polyzing_core::entitlements::LimitKind;

    use super::col;

    #[test]
    fn every_limit_round_trips_through_its_stored_name() {
        let mut limits = vec![
            LimitKind::Rules,
            LimitKind::AnyRules,
            LimitKind::Wallets,
            LimitKind::Markets,
            LimitKind::BookTokens,
            LimitKind::DetectorsPerToken,
            LimitKind::Destinations,
            LimitKind::Sources,
            LimitKind::Members,
            LimitKind::DeliveriesPerDay,
            LimitKind::InstanceCapacity,
        ];
        limits.extend(col::DESTINATION_KINDS.map(LimitKind::DestinationKind));
        let mut names: Vec<String> = limits.iter().map(|limit| col::limit_name(*limit)).collect();
        for (limit, name) in limits.iter().zip(&names) {
            assert_eq!(col::limit_from(name).ok(), Some(*limit), "{name}");
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), limits.len());
        assert!(col::limit_from("destination_kind:fax").is_err());
        assert!(col::limit_from("rule").is_err());
        assert_eq!(
            col::limit_name(LimitKind::DestinationKind(DestinationKind::DiscordWebhook)),
            "destination_kind:discord_webhook"
        );
    }
}
