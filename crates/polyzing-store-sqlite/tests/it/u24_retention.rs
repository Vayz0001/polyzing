//! U24: the retention contract suite on SQLite, and what the pruner does to the tables no trait
//! reads back: delivery rows and digest windows, destination tombstones, the audit log, daily
//! rows, public facts and flood assignments, and one writer commit per batch.

use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::contract::alerts::T0;
use polyzing_store::contract::events::connector;
use polyzing_store::contract::retention::run_retention;
use polyzing_store::contract::{Backend, SuiteReport};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::retention::{
    PRUNE_BATCH, PruneBatch, PruneCursor, PruneTarget, RetentionPeriods, RetentionStore, prune_pass,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;

use crate::u06b_tenancy::SqliteBackend;

const DAY: i64 = 86_400_000;

#[tokio::test]
async fn the_retention_suite_passes() {
    let report = run_retention(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "retention",
        cases: 10,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

/// A store with two tenants.
async fn two_tenants() -> StoreResult<(SqliteBackend, SqliteStore, TenantId, TenantId)> {
    let backend = SqliteBackend::default();
    let store = backend.open().await?;
    let a = store.ensure_default_tenant(T0).await?;
    let slug = TenantSlug::new("b").map_err(|error| StoreError::Backend(error.into()))?;
    let b = store.create_tenant(&slug, T0).await?;
    Ok((backend, store, a, b))
}

/// The tenant's id as an SQL blob literal.
fn key(tenant: TenantId) -> String {
    format!("X'{}'", tenant.as_uuid().simple())
}

/// A 16-byte id literal ending in `n`.
fn id(n: u8) -> String {
    format!("X'{:032x}'", n)
}

async fn exec(store: &SqliteStore, sql: String) -> StoreResult<()> {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.execute_batch(&sql)
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
}

async fn count(store: &SqliteStore, sql: &str) -> StoreResult<i64> {
    let sql = sql.to_owned();
    store
        .reads()
        .with(move |tx| tx.query_row(&sql, [], |row| row.get(0)))
        .await
}

/// Every batch of `target` before `before`; the rows removed.
async fn drain(store: &SqliteStore, target: PruneTarget, before: UtcMillis) -> StoreResult<u32> {
    let mut from = PruneCursor::START;
    let mut removed = 0;
    loop {
        let batch = PruneBatch {
            target,
            before,
            from,
            limit: PRUNE_BATCH,
        };
        let pruned = store.prune(batch).await?;
        removed += pruned.removed;
        match pruned.next {
            Some(next) => from = next,
            None => return Ok(removed),
        }
    }
}

fn day(n: i64) -> UtcMillis {
    UtcMillis::from_millis(T0.as_millis() + n * DAY)
}

/// A delivery row of a digest window: `row`, of `window`, in `status`.
fn digest_row(tenant: TenantId, row: u8, window: u8, status: &str, created: i64) -> String {
    let next = if status == "pending" {
        created.to_string()
    } else {
        "NULL".to_owned()
    };
    format!(
        "INSERT INTO deliveries (tenant_id, id, destination_id, destination_kind,
             destination_generation, digest_id, seq, priority, status, render_spec, created_at,
             next_attempt_at)
         VALUES ({}, {}, {}, 'webhook', 1, {}, 1, 1, '{status}', '{{}}', {created}, {next});",
        key(tenant),
        id(row),
        id(200),
        id(window)
    )
}

/// A digest window `window` closed at `closed` (open when `None`), sent by row `row`.
fn window(tenant: TenantId, window: u8, closed: Option<i64>, row: Option<u8>) -> String {
    let (closed_at, next, next_closes) = match closed {
        Some(at) => (at.to_string(), id(window + 100), (at + DAY).to_string()),
        None => ("NULL".to_owned(), "NULL".to_owned(), "NULL".to_owned()),
    };
    let delivery = row.map_or_else(|| "NULL".to_owned(), id);
    format!(
        "INSERT INTO digests (tenant_id, id, destination_id, closes_at, closed_at, delivery_id,
             next_id, next_closes_at)
         VALUES ({}, {}, {}, {}, {closed_at}, {delivery}, {next}, {next_closes});",
        key(tenant),
        id(window),
        id(200),
        T0.as_millis()
    )
}

/// Rows of `tables`, together.
async fn rows(store: &SqliteStore, tables: &[&str]) -> StoreResult<i64> {
    let mut total = 0;
    for table in tables {
        total += count(store, &format!("SELECT count(*) FROM {table}")).await?;
    }
    Ok(total)
}

/// Runs batches of `target` before `before` of at most `limit` rows, checking that each one
/// changes at most `limit` rows of `tables`, and committing `between` after the first; the
/// batches run.
async fn bounded(
    store: &SqliteStore,
    target: PruneTarget,
    before: UtcMillis,
    limit: u32,
    tables: &[&str],
    between: Option<Batch>,
) -> StoreResult<u64> {
    let limit = NonZeroU32::new(limit).ok_or(StoreError::NotFound)?;
    let mut between = between;
    let mut from = PruneCursor::START;
    let mut batches = 0;
    loop {
        let before_rows = rows(store, tables).await?;
        let pruned = store
            .prune(PruneBatch {
                target,
                before,
                from,
                limit,
            })
            .await?;
        let changed = before_rows - rows(store, tables).await?;
        assert!(
            changed <= i64::from(limit.get()),
            "a batch removed {changed} rows"
        );
        assert_eq!(
            changed,
            i64::from(pruned.removed),
            "the batch counts every row it removed"
        );
        batches += 1;
        if let Some(batch) = between.take() {
            store
                .commit_batch(batch)
                .await
                .map_err(|error| StoreError::Backend(error.to_string().into()))?;
        }
        match pruned.next {
            Some(next) => from = next,
            None => return Ok(batches),
        }
    }
}

/// An alert in `state` with transitions 1 to `transitions` at `T0` (`seq` onwards) and, for
/// each, a row to each of destinations 1 to `destinations`, digested into `digest` when given.
struct AlertRows<'a> {
    tenant: TenantId,
    alert: u8,
    fact_key: &'a str,
    state: &'a str,
    transitions: u8,
    destinations: u8,
    digest: Option<u8>,
    seq: i64,
}

impl AlertRows<'_> {
    fn sql(&self) -> String {
        let t0 = T0.as_millis();
        let tenant = key(self.tenant);
        let alert = id(self.alert);
        let last_seq = self.seq + i64::from(self.transitions) - 1;
        let mut sql = format!(
            "INSERT INTO alerts (tenant_id, id, rule_id, rule_version, fact_key, fact_revision,
                 content_hash, finality, severity, state, origin, created_at, last_n, last_seq)
             VALUES ({tenant}, {alert}, {alert}, 1, '{fact_key}', 0, zeroblob(32), 'final',
                 'warn', '{state}', 'rule', {t0}, {last_n}, {last_seq});",
            fact_key = self.fact_key,
            state = self.state,
            last_n = self.transitions,
        );
        for n in 1..=self.transitions {
            let kind = if n == 1 { "fired" } else { "updated" };
            let transition = format!("X'{:02x}{:030x}'", self.alert, n);
            sql.push_str(&format!(
                "INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at,
                     rule_version, severity, facts_json)
                 VALUES ({tenant}, {transition}, {alert}, {n}, '{kind}', {seq}, {t0}, 1, 'warn',
                     '{{}}');",
                seq = self.seq + i64::from(n) - 1,
            ));
            for destination in 1..=self.destinations {
                let (status, digest_id) = match self.digest {
                    Some(window) => ("digested", id(window)),
                    None => ("filtered", "NULL".to_owned()),
                };
                sql.push_str(&format!(
                    "INSERT INTO deliveries (tenant_id, id, destination_id, destination_kind,
                         destination_generation, transition_id, alert_id, transition_n,
                         digest_id, seq, priority, status, render_spec, created_at)
                     VALUES ({tenant}, X'{owner:02x}{n:02x}{destination:028x}', {to}, 'webhook',
                         1, {transition}, {alert}, {n}, {digest_id}, 1, 1, '{status}', '{{}}',
                         {t0});",
                    owner = self.alert,
                    to = id(destination),
                ));
            }
        }
        sql
    }
}

/// `AlertRows` of one transition at seq 1 and one destination, filtered.
fn one_alert<'a>(tenant: TenantId, alert: u8, fact_key: &'a str, state: &'a str) -> AlertRows<'a> {
    AlertRows {
        tenant,
        alert,
        fact_key,
        state,
        transitions: 1,
        destinations: 1,
        digest: None,
        seq: 1,
    }
}

#[tokio::test]
async fn a_digest_holding_a_correctable_firing_stays_past_its_period() {
    let (_backend, store, a, _b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    let sql = [
        window(a, 1, Some(t0), Some(11)),
        digest_row(a, 11, 1, "sent", t0),
        AlertRows {
            digest: Some(1),
            ..one_alert(a, 21, "sig:live", "open")
        }
        .sql(),
        window(a, 2, Some(t0), Some(12)),
        digest_row(a, 12, 2, "sent", t0),
        AlertRows {
            digest: Some(2),
            seq: 2,
            ..one_alert(a, 22, "sig:done", "cleared")
        }
        .sql(),
    ]
    .concat();
    exec(&store, sql).await.unwrap();
    // The window of the cleared signal: its member, its row and itself.
    assert_eq!(
        drain(&store, PruneTarget::Digests(a), day(30))
            .await
            .unwrap(),
        3
    );
    let kept = format!("SELECT count(*) FROM digests WHERE id = {}", id(1));
    assert_eq!(count(&store, &kept).await.unwrap(), 1);
    let member = format!(
        "SELECT count(*) FROM deliveries WHERE alert_id = {}",
        id(21)
    );
    assert_eq!(
        count(&store, &member).await.unwrap(),
        1,
        "the firing row a clear routes by"
    );
}

#[tokio::test]
async fn a_large_digest_goes_over_several_batches_with_other_commits_between_them() {
    let (_backend, store, a, _b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    let sql = [
        window(a, 1, Some(t0), Some(11)),
        digest_row(a, 11, 1, "sent", t0),
        AlertRows {
            destinations: 10,
            digest: Some(1),
            ..one_alert(a, 21, "evt:wide", "open")
        }
        .sql(),
    ]
    .concat();
    exec(&store, sql).await.unwrap();
    let fact = connector(
        a,
        polyzing_core::ids::SourceId::new(T0),
        "between".parse().unwrap(),
        "app.deploy",
        T0,
    );
    let between = Batch {
        items: vec![BatchItem::Event(fact)],
        lane: BatchLane::Facts,
    };
    let commits = store.writer().stats().commits;
    let batches = bounded(
        &store,
        PruneTarget::Digests(a),
        day(30),
        3,
        &["deliveries", "digests"],
        Some(between),
    )
    .await
    .unwrap();
    assert!(
        batches >= 4,
        "10 members, a row and a window at 3 a batch: {batches}"
    );
    assert_eq!(store.writer().stats().commits - commits, batches + 1);
    assert_eq!(rows(&store, &["digests"]).await.unwrap(), 0);
    assert_eq!(
        count(&store, "SELECT count(*) FROM events").await.unwrap(),
        1,
        "the fact queued between batches committed"
    );
}

#[tokio::test]
async fn a_large_alert_goes_over_several_batches_and_moves_the_mark_with_its_transitions() {
    let (_backend, store, a, _b) = two_tenants().await.unwrap();
    exec(
        &store,
        AlertRows {
            transitions: 3,
            destinations: 4,
            ..one_alert(a, 21, "evt:wide", "cleared")
        }
        .sql(),
    )
    .await
    .unwrap();
    let tables = ["alerts", "alert_transitions", "deliveries"];
    let batches = bounded(&store, PruneTarget::Alerts(a), day(90), 3, &tables, None)
        .await
        .unwrap();
    assert!(batches >= 6, "16 rows at 3 a batch: {batches}");
    assert_eq!(rows(&store, &tables).await.unwrap(), 0);
    let mark = format!(
        "SELECT pruned_through_seq FROM retention_marks WHERE tenant_id = {} AND topic = 'alerts'",
        key(a)
    );
    assert_eq!(count(&store, &mark).await.unwrap(), 3);
}

#[tokio::test]
async fn a_deleted_rule_with_many_versions_goes_over_several_batches() {
    let (_backend, store, a, _b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    let mut sql = format!(
        "INSERT INTO rules (tenant_id, id, status, built_in, current_version, created_at,
             updated_at, deleted_at)
         VALUES ({a}, {rule}, 'active', 0, 6, {t0}, {t0}, {t0});",
        a = key(a),
        rule = id(1),
    );
    for version in 1..=6 {
        sql.push_str(&format!(
            "INSERT INTO rule_versions (tenant_id, rule_id, version, state_generation, body_json,
                 trigger_kind, any_subject, saved_at)
             VALUES ({a}, {rule}, {version}, 1, '{{}}', 'trade', 0, {t0});",
            a = key(a),
            rule = id(1),
        ));
    }
    exec(&store, sql).await.unwrap();
    let tables = ["rules", "rule_versions"];
    let batches = bounded(
        &store,
        PruneTarget::DeletedRules(a),
        day(1),
        2,
        &tables,
        None,
    )
    .await
    .unwrap();
    assert!(batches >= 4, "7 rows at 2 a batch: {batches}");
    assert_eq!(rows(&store, &tables).await.unwrap(), 0);
}

#[tokio::test]
async fn a_tombstone_stays_while_a_delivery_row_or_a_digest_names_it() {
    let (_backend, store, a, _b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    // Every window and digest row of these helpers goes to destination 200.
    let sql = format!(
        "INSERT INTO deleted_destinations (tenant_id, destination_id, deleted_at)
         VALUES ({a}, {named}, {t0}), ({a}, {by_row}, {t0});
         {window}{row}",
        a = key(a),
        named = id(200),
        by_row = id(1),
        window = window(a, 1, None, None),
        row = one_alert(a, 21, "evt:one", "cleared").sql(),
    );
    exec(&store, sql).await.unwrap();
    assert_eq!(
        drain(&store, PruneTarget::DeletedDestinations(a), day(1))
            .await
            .unwrap(),
        0,
        "a digest window names one, a delivery row the other"
    );
    let free = format!(
        "DELETE FROM digests; DELETE FROM deliveries WHERE tenant_id = {};",
        key(a)
    );
    exec(&store, free).await.unwrap();
    let at = UtcMillis::from_millis(t0 + 1);
    assert_eq!(
        drain(&store, PruneTarget::DeletedDestinations(a), at)
            .await
            .unwrap(),
        2,
        "deleted just before the cut-off"
    );
}

#[tokio::test]
async fn sent_digest_windows_go_with_their_rows_and_unsent_ones_stay() {
    let (_backend, store, a, b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    let sql = [
        window(a, 1, Some(t0), Some(11)),
        digest_row(a, 11, 1, "sent", t0),
        window(a, 2, Some(t0), Some(12)),
        digest_row(a, 12, 2, "pending", t0),
        window(a, 3, None, None),
        window(a, 4, Some(t0), None),
        window(a, 5, Some(day(40).as_millis()), Some(15)),
        digest_row(a, 15, 5, "failed", day(40).as_millis()),
        window(b, 6, Some(t0), Some(16)),
        digest_row(b, 16, 6, "sent", t0),
    ]
    .concat();
    exec(&store, sql).await.unwrap();
    assert_eq!(
        drain(&store, PruneTarget::Digests(a), day(30))
            .await
            .unwrap(),
        3
    );
    let windows = format!("SELECT count(*) FROM digests WHERE tenant_id = {}", key(a));
    assert_eq!(
        count(&store, &windows).await.unwrap(),
        3,
        "pending, open and young windows stay"
    );
    let rows = format!(
        "SELECT count(*) FROM deliveries WHERE tenant_id = {}",
        key(a)
    );
    assert_eq!(count(&store, &rows).await.unwrap(), 2);
    let theirs = format!("SELECT count(*) FROM digests WHERE tenant_id = {}", key(b));
    assert_eq!(count(&store, &theirs).await.unwrap(), 1);
    assert_eq!(
        drain(&store, PruneTarget::Digests(a), day(30))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn finished_delivery_rows_go_after_their_period_and_unsent_ones_stay() {
    let (_backend, store, a, b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    let mut sql = String::new();
    // Rows of digest windows stand in for alert rows here: the target leaves digest rows alone.
    sql.push_str(&window(a, 1, None, None));
    for (n, status) in [(1, "sent"), (2, "failed"), (3, "pending"), (4, "expired")] {
        sql.push_str(&format!(
            "INSERT INTO alerts (tenant_id, id, rule_id, rule_version, fact_key, fact_revision,
                 content_hash, finality, severity, state, origin, created_at, last_n, last_seq)
             VALUES ({tenant}, {alert}, {rule}, 1, 'evt:{n}', 0, zeroblob(32), 'final', 'warn',
                 'cleared', 'rule', {t0}, 1, {n});
             INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at,
                 rule_version, severity, facts_json)
             VALUES ({tenant}, {transition}, {alert}, 1, 'fired', {n}, {t0}, 1, 'warn', '{{}}');
             INSERT INTO deliveries (tenant_id, id, destination_id, destination_kind,
                 destination_generation, transition_id, alert_id, transition_n, seq, priority,
                 status, render_spec, created_at, next_attempt_at)
             VALUES ({tenant}, {row}, {destination}, 'webhook', 1, {transition}, {alert}, 1, {n},
                 1, '{status}', '{{}}', {t0}, {next});",
            tenant = key(a),
            alert = id(n),
            rule = id(90),
            transition = id(n + 20),
            row = id(n + 40),
            destination = id(200),
            next = if status == "pending" {
                t0.to_string()
            } else {
                "NULL".to_owned()
            },
        ));
    }
    sql.push_str(&digest_row(a, 50, 1, "sent", t0));
    exec(&store, sql).await.unwrap();
    assert_eq!(
        drain(&store, PruneTarget::Deliveries(b), day(30))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        drain(&store, PruneTarget::Deliveries(a), T0).await.unwrap(),
        0
    );
    assert_eq!(
        drain(&store, PruneTarget::Deliveries(a), day(30))
            .await
            .unwrap(),
        3
    );
    let left = format!(
        "SELECT count(*) FROM deliveries WHERE tenant_id = {}",
        key(a)
    );
    assert_eq!(
        count(&store, &left).await.unwrap(),
        2,
        "the pending row and the digest row"
    );
    let alerts = format!("SELECT count(*) FROM alerts WHERE tenant_id = {}", key(a));
    assert_eq!(
        count(&store, &alerts).await.unwrap(),
        4,
        "alerts outlive their delivery rows"
    );
}

#[tokio::test]
async fn a_tombstone_goes_once_nothing_names_its_destination() {
    let (_backend, store, a, b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    let sql = format!(
        "INSERT INTO deleted_destinations (tenant_id, destination_id, deleted_at)
         VALUES ({a}, {named}, {t0}), ({a}, {free}, {t0}), ({b}, {free}, {t0});
         INSERT INTO system_notices (tenant_id, event_id, destination_id, destination_kind, kind,
             due_at, error)
         VALUES ({a}, {notice}, {named}, 'webhook', 'destination_disabled', {t0}, 'gone');",
        a = key(a),
        b = key(b),
        named = id(1),
        free = id(2),
        notice = id(3),
    );
    exec(&store, sql).await.unwrap();
    assert_eq!(
        drain(&store, PruneTarget::DeletedDestinations(a), T0)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        drain(&store, PruneTarget::DeletedDestinations(a), day(1))
            .await
            .unwrap(),
        1
    );
    let named = format!(
        "SELECT count(*) FROM deleted_destinations WHERE tenant_id = {} AND destination_id = {}",
        key(a),
        id(1)
    );
    assert_eq!(
        count(&store, &named).await.unwrap(),
        1,
        "a notice still names it"
    );
    let theirs = format!(
        "SELECT count(*) FROM deleted_destinations WHERE tenant_id = {}",
        key(b)
    );
    assert_eq!(count(&store, &theirs).await.unwrap(), 1);
    let retire = format!("DELETE FROM system_notices WHERE event_id = {};", id(3));
    exec(&store, retire).await.unwrap();
    assert_eq!(
        drain(&store, PruneTarget::DeletedDestinations(a), day(1))
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn audit_entries_daily_rows_and_unreferenced_public_facts_go_after_their_periods() {
    let (_backend, store, a, b) = two_tenants().await.unwrap();
    let t0 = T0.as_millis();
    let today = t0.div_euclid(DAY);
    let sql = format!(
        "INSERT INTO audit_log (tenant_id, at, actor_kind, action)
         VALUES ({a}, {t0}, 'system', 'old'), ({a}, {young}, 'system', 'young'),
             ({b}, {t0}, 'system', 'theirs');
         INSERT INTO usage_daily (tenant_id, day, metric, value)
         VALUES ({a}, {today}, 'api_requests', 1), ({a}, {tomorrow}, 'api_requests', 1);
         INSERT INTO public_events (fact_key, revision, id, kind, occurred_at, observed_at,
             payload_json, content_hash)
         VALUES ('leg:1', 0, {orphan}, 'trade', {t0}, {t0}, '{{}}', zeroblob(32)),
             ('leg:2', 0, {kept}, 'trade', {t0}, {t0}, '{{}}', zeroblob(32));
         INSERT INTO alerts (tenant_id, id, rule_id, rule_version, fact_key, fact_revision,
             content_hash, finality, severity, state, origin, created_at, last_n, last_seq)
         VALUES ({a}, {alert}, {alert}, 1, 'leg:2', 0, zeroblob(32), 'final', 'warn', 'open',
             'rule', {t0}, 1, 1);
         INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at, rule_version,
             severity, facts_json, event_id)
         VALUES ({a}, {transition}, {alert}, 1, 'fired', 1, {t0}, 1, 'warn', '{{}}', {kept});",
        a = key(a),
        b = key(b),
        young = day(400).as_millis(),
        tomorrow = today + 1,
        orphan = id(1),
        kept = id(2),
        alert = id(3),
        transition = id(4),
    );
    exec(&store, sql).await.unwrap();
    assert_eq!(
        drain(&store, PruneTarget::AuditLog(a), day(365))
            .await
            .unwrap(),
        1
    );
    let audit = "SELECT count(*) FROM audit_log";
    assert_eq!(
        count(&store, audit).await.unwrap(),
        2,
        "the young entry and the other tenant's"
    );
    // A day's rows go once the whole day is older than the cut-off.
    assert_eq!(
        drain(
            &store,
            PruneTarget::Usage,
            UtcMillis::from_millis((today + 1) * DAY - 1)
        )
        .await
        .unwrap(),
        0
    );
    assert_eq!(
        drain(
            &store,
            PruneTarget::Usage,
            UtcMillis::from_millis((today + 1) * DAY)
        )
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        drain(&store, PruneTarget::PublicEvents, day(1))
            .await
            .unwrap(),
        1
    );
    let left = "SELECT count(*) FROM public_events WHERE fact_key = 'leg:2'";
    assert_eq!(
        count(&store, left).await.unwrap(),
        1,
        "an alert transition reflects it"
    );
}

#[tokio::test]
async fn every_batch_commits_on_its_own_so_other_jobs_run_between_them() {
    let (_backend, store, a, _b) = two_tenants().await.unwrap();
    let events: Vec<BatchItem> = (0..1_000)
        .map(|n| {
            let key = format!("bulk-{n}").parse().unwrap();
            BatchItem::Event(connector(
                a,
                polyzing_core::ids::SourceId::new(T0),
                key,
                "bulk",
                T0,
            ))
        })
        .collect();
    store
        .commit_batch(Batch {
            items: events,
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    let commits = store.writer().stats().commits;
    let mut from = PruneCursor::START;
    let mut batches = 0;
    loop {
        let batch = PruneBatch {
            target: PruneTarget::Events(a),
            before: day(30),
            from,
            limit: NonZeroU32::new(100).unwrap(),
        };
        let pruned = store.prune(batch).await.unwrap();
        assert!(pruned.removed <= 100);
        batches += 1;
        match pruned.next {
            Some(next) => from = next,
            None => break,
        }
    }
    assert_eq!(
        batches, 11,
        "ten full pages and the empty one that ends the pass"
    );
    assert_eq!(store.writer().stats().commits - commits, batches);
    let left = format!("SELECT count(*) FROM events WHERE tenant_id = {}", key(a));
    assert_eq!(count(&store, &left).await.unwrap(), 0);
}

#[tokio::test]
async fn a_pass_leaves_flood_assignments_and_young_rows_alone() {
    let (_backend, store, a, _b) = two_tenants().await.unwrap();
    let sql = format!(
        "INSERT INTO flood_assignments (delivery_id, tenant_id, destination_id, at)
         VALUES ({}, {}, {}, {});",
        id(1),
        key(a),
        id(2),
        T0.as_millis()
    );
    exec(&store, sql).await.unwrap();
    let event = connector(
        a,
        polyzing_core::ids::SourceId::new(T0),
        "young".parse().unwrap(),
        "app.deploy",
        day(500),
    );
    store
        .commit_batch(Batch {
            items: vec![BatchItem::Event(event)],
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    prune_pass(&store, &RetentionPeriods::default(), day(501), PRUNE_BATCH)
        .await
        .unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM flood_assignments")
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM events").await.unwrap(),
        1
    );
}
