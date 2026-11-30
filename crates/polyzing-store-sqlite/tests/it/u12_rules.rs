//! U12: the rules contract suite on SQLite, and what only SQLite shows: immutable version rows,
//! rule-state writes for rules that are gone, cascades and batched pruning.

use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::{Cap, LimitExceeded, LimitKind, Limits};
use polyzing_core::ids::{RuleId, StateGeneration, TenantId};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::rules::firing::{GroupState, StateKey, Suppression};
use polyzing_store::batch::{Batch, BatchItem, CommitError};
use polyzing_store::contract::SuiteReport;
use polyzing_store::contract::rules::run_rules_committing_with;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{
    NewSuppression, RuleCountersIncrement, RuleStateStore, RuleStateWrite, RuleStore, StateChange,
    StateEntry,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::batch::TxError;
use polyzing_store_sqlite::rules::{add_rule_counters, insert_suppression, write_rule_state};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use serde_json::{Value, json};

use crate::u06b_tenancy::SqliteBackend;

pub(crate) const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
pub(crate) const WALLET: &str = "0x1111111111111111111111111111111111111111";
pub(crate) const TOKEN: &str =
    "71321045679252212594626385532706912750332728571942532289631379312455583992563";

/// `NOW` plus `minutes`.
pub(crate) const fn at(minutes: i64) -> UtcMillis {
    UtcMillis::from_millis(NOW.as_millis() + minutes * 60_000)
}

/// Applies the rule items of `batch` in one writer job through the transaction functions
/// `commit_batch` calls; any other item fails the job. Stands in for `BatchCommitter` on
/// `SqliteStore`, which U08 adds.
async fn commit_rule_items(store: &SqliteStore, batch: Batch) -> Result<(), CommitError> {
    store
        .writer()
        .run(WriteLane::Facts, move |tx, _| {
            for (index, item) in batch.items.iter().enumerate() {
                let applied = match item {
                    BatchItem::RuleState(write) => write_rule_state(tx, write),
                    BatchItem::Suppression(suppression) => insert_suppression(tx, suppression),
                    BatchItem::RuleCounters(counters) => add_rule_counters(tx, counters),
                    _ => return Err(StoreError::Backend("not a rule item".into()).into()),
                };
                applied.map_err(|error| match error {
                    TxError::Conflict => CommitError::Conflict(index),
                    TxError::Sqlite(error) => StoreError::Backend(error.into()).into(),
                })?;
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn the_rules_suite_passes() {
    let report = run_rules_committing_with(
        &SqliteBackend::default(),
        async |store: &SqliteStore, batch: Batch| commit_rule_items(store, batch).await,
    )
    .await;
    let expected = SuiteReport {
        suite: "rules",
        cases: 19,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

// Helpers that unwrap are marked as test code, which clippy's allow-unwrap-in-tests covers; an
// integration test's free functions are not otherwise recognised as tests.

/// A fresh store with the default tenant, kept alive by the backend.
#[cfg(test)]
pub(crate) async fn open() -> (SqliteBackend, SqliteStore, TenantId) {
    let backend = SqliteBackend::default();
    let store = polyzing_store::contract::Backend::open(&backend)
        .await
        .unwrap();
    let tenant = store.ensure_default_tenant(NOW).await.unwrap();
    (backend, store, tenant)
}

/// A second tenant.
#[cfg(test)]
pub(crate) async fn other_tenant(store: &SqliteStore) -> TenantId {
    let slug = TenantSlug::new("other").unwrap();
    store.create_tenant(&slug, NOW).await.unwrap()
}

#[cfg(test)]
pub(crate) fn body(json: Value) -> RuleBody {
    serde_json::from_value(json).unwrap()
}

/// A rule following `WALLET`'s trades over $50,000, routed nowhere.
pub(crate) fn wallet_rule() -> RuleBody {
    body(json!({
        "schema": "polyzing.rule/v1", "name": "Whale",
        "trigger": {"kind": "trade", "wallets": {"ids": [WALLET]}},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "50000"},
        "routes": [],
    }))
}

/// Runs `sql` in a writer job and returns its first column as an integer.
#[cfg(test)]
pub(crate) async fn query_i64(store: &SqliteStore, sql: &'static str) -> i64 {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.query_row(sql, [], |row| row.get(0))
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap()
}

#[cfg(test)]
fn state(rule: RuleId, tenant: TenantId, group: &str, expires_at: Option<UtcMillis>) -> BatchItem {
    BatchItem::RuleState(RuleStateWrite {
        tenant,
        key: StateKey {
            rule,
            generation: StateGeneration::FIRST,
            group: Some(group.parse().unwrap()),
        },
        change: StateChange::Replace(StateEntry {
            state: GroupState {
                fires: 2,
                last_fired_at: NOW,
            },
            expires_at,
            holds_open_alert: false,
        }),
    })
}

#[cfg(test)]
async fn commit(store: &SqliteStore, items: Vec<BatchItem>) {
    let mut batch = Batch::default();
    batch.items.extend(items);
    commit_rule_items(store, batch).await.unwrap();
}

#[tokio::test]
async fn a_stored_version_cannot_be_rewritten_and_activates_once() {
    let (_backend, store, tenant) = open().await;
    let saved = store
        .create_rule(
            tenant,
            &wallet_rule(),
            RuleStatus::Active,
            &Limits::default(),
            NOW,
        )
        .await
        .unwrap();
    let rewrite = |sql: &'static str| {
        store.writer().run(WriteLane::Control, move |tx, _| {
            tx.execute(sql, [])
                .map_err(|error| StoreError::Backend(error.into()))
        })
    };
    for sql in [
        "UPDATE rule_versions SET body_json = '{}'",
        "UPDATE rule_versions SET state_generation = 2",
        "UPDATE rule_versions SET saved_at = 0",
    ] {
        let refused = rewrite(sql).await;
        assert!(
            matches!(&refused, Err(StoreError::Backend(error)) if error.to_string().contains("immutable")),
            "{sql}: {refused:?}"
        );
    }
    assert_eq!(
        rewrite("UPDATE rule_versions SET activated_at = 1")
            .await
            .unwrap(),
        1
    );
    assert!(
        rewrite("UPDATE rule_versions SET activated_at = 2")
            .await
            .is_err()
    );
    let version = store
        .rule_version(tenant, saved.rule, saved.version)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(version.body, wallet_rule());
    assert_eq!(version.activated_at, Some(UtcMillis::from_millis(1)));
}

#[tokio::test]
async fn writes_for_a_deleted_or_foreign_rule_change_nothing() {
    let (_backend, store, tenant) = open().await;
    let other = other_tenant(&store).await;
    let limits = Limits::default();
    let gone = store
        .create_rule(tenant, &wallet_rule(), RuleStatus::Active, &limits, NOW)
        .await
        .unwrap()
        .rule;
    let kept = store
        .create_rule(tenant, &wallet_rule(), RuleStatus::Active, &limits, NOW)
        .await
        .unwrap()
        .rule;
    commit(&store, vec![state(gone, tenant, "a", None)]).await;
    store.delete_rule(tenant, gone, NOW).await.unwrap();
    assert_eq!(
        query_i64(&store, "SELECT count(*) FROM rule_state").await,
        0
    );

    let suppression = |rule, tenant| {
        BatchItem::Suppression(NewSuppression {
            tenant,
            rule,
            version: polyzing_core::ids::RuleVersion::FIRST,
            fact: "evt:1".parse().unwrap(),
            reason: Suppression::MaxAge,
            at: NOW,
        })
    };
    let counters = |rule, tenant| {
        BatchItem::RuleCounters(RuleCountersIncrement {
            tenant,
            rule,
            at: NOW,
            matches: 1,
            fires: 1,
            suppressions: 0,
        })
    };
    commit(
        &store,
        vec![
            state(gone, tenant, "a", None),
            suppression(gone, tenant),
            counters(gone, tenant),
            state(kept, other, "a", None),
            suppression(kept, other),
            counters(kept, other),
        ],
    )
    .await;
    for table in [
        "SELECT count(*) FROM rule_state",
        "SELECT count(*) FROM suppressions",
        "SELECT count(*) FROM rule_counters",
    ] {
        assert_eq!(query_i64(&store, table).await, 0, "{table}");
    }
}

#[tokio::test]
async fn deleting_a_rule_keeps_its_versions_and_deletes_its_live_config() {
    use polyzing_core::rules::ast::{ListBody, ListKind};
    use polyzing_store::rules::{ListStore, RuleStatusChange};

    let (_backend, store, tenant) = open().await;
    let limits = Limits::default();
    let wallets = ListBody {
        name: "Whales".parse().unwrap(),
        kind: ListKind::Wallets,
    };
    let (list, _) = store.create_list(tenant, &wallets, NOW).await.unwrap();
    let listed = body(json!({"schema": "polyzing.rule/v1", "name": "listed",
        "trigger": {"kind": "trade", "wallets": {"list": list}}, "routes": []}));
    let v1 = store
        .create_rule(tenant, &listed, RuleStatus::Active, &limits, NOW)
        .await
        .unwrap();
    let rule = v1.rule;
    let v2 = store
        .save_rule(tenant, rule, &wallet_rule(), &limits, at(1))
        .await
        .unwrap();
    store
        .save_rule(tenant, rule, &listed, &limits, at(2))
        .await
        .unwrap();
    commit(
        &store,
        vec![
            state(rule, tenant, "a", None),
            BatchItem::RuleCounters(RuleCountersIncrement {
                tenant,
                rule,
                at: NOW,
                matches: 1,
                fires: 0,
                suppressions: 1,
            }),
            BatchItem::Suppression(NewSuppression {
                tenant,
                rule,
                version: v1.version,
                fact: "evt:1".parse().unwrap(),
                reason: Suppression::Cooldown,
                at: NOW,
            }),
        ],
    )
    .await;
    store.delete_rule(tenant, rule, at(3)).await.unwrap();

    assert_eq!(store.rule(tenant, rule).await.unwrap(), None);
    assert!(store.rules(tenant).await.unwrap().is_empty());
    assert!(store.snapshot(tenant).await.unwrap().rules.is_empty());
    let kept = store.rule_version(tenant, rule, v2.version).await.unwrap();
    assert_eq!(kept.map(|version| version.body), Some(wallet_rule()));
    assert_eq!(store.rule_versions(tenant, rule).await.unwrap().len(), 3);
    assert_eq!(
        query_i64(&store, "SELECT count(*) FROM rule_versions").await,
        3
    );
    for table in [
        "SELECT count(*) FROM rule_state",
        "SELECT count(*) FROM rule_counters",
        "SELECT count(*) FROM suppressions",
        "SELECT count(*) FROM rule_lists",
    ] {
        assert_eq!(query_i64(&store, table).await, 0, "{table}");
    }
    let not_found = |result: Result<_, StoreError>| matches!(result, Err(StoreError::NotFound));
    assert!(not_found(
        store.delete_rule(tenant, rule, at(4)).await.map(drop)
    ));
    assert!(not_found(
        store
            .save_rule(tenant, rule, &wallet_rule(), &limits, at(4))
            .await
            .map(drop)
    ));
    let pause = RuleStatusChange {
        status: RuleStatus::Paused,
        reason: None,
    };
    assert!(not_found(
        store
            .set_rule_status(tenant, rule, &pause, at(4))
            .await
            .map(drop)
    ));
    store.delete_list(tenant, list, at(5)).await.unwrap();
}

#[tokio::test]
async fn a_deleted_rule_no_longer_counts_against_the_rule_limits() {
    let (_backend, store, tenant) = open().await;
    let any = body(json!({"schema": "polyzing.rule/v1", "name": "any",
        "trigger": {"kind": "trade"},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "1000000"},
        "routes": []}));
    let one = Limits {
        rules: Cap::AtMost(1),
        any_rules: Cap::AtMost(1),
        ..Limits::default()
    };
    let first = store
        .create_rule(tenant, &any, RuleStatus::Active, &one, NOW)
        .await
        .unwrap();
    assert!(matches!(
        store
            .create_rule(tenant, &any, RuleStatus::Active, &one, NOW)
            .await,
        Err(StoreError::Limit(_))
    ));
    store.delete_rule(tenant, first.rule, at(1)).await.unwrap();
    store
        .create_rule(tenant, &any, RuleStatus::Active, &one, at(2))
        .await
        .unwrap();
}

#[tokio::test]
async fn pruning_many_groups_runs_in_batches_and_counts_them_all() {
    let (_backend, store, tenant) = open().await;
    let rule = store
        .create_rule(
            tenant,
            &wallet_rule(),
            RuleStatus::Active,
            &Limits::default(),
            NOW,
        )
        .await
        .unwrap()
        .rule;
    let items = (0..2_500)
        .map(|n| state(rule, tenant, &format!("g{n}"), Some(at(1))))
        .chain([state(rule, tenant, "later", Some(at(3)))])
        .collect();
    commit(&store, items).await;
    let commits = store.writer().stats().commits;
    assert_eq!(store.prune_rule_state(at(1)).await.unwrap(), 2_500);
    assert!(store.writer().stats().commits >= commits + 3);
    assert_eq!(store.prune_rule_state(at(2)).await.unwrap(), 0);
    let left = store
        .load_rule_state(tenant, &[(rule, StateGeneration::FIRST)])
        .await
        .unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(
        store.load_rule_state(tenant, &[]).await.unwrap(),
        Vec::new()
    );
}

#[tokio::test]
async fn counters_are_read_for_the_days_a_half_open_range_overlaps() {
    let (_backend, store, tenant) = open().await;
    let rule = store
        .create_rule(
            tenant,
            &wallet_rule(),
            RuleStatus::Active,
            &Limits::default(),
            NOW,
        )
        .await
        .unwrap()
        .rule;
    let day = 86_400_000;
    let midnight = UtcMillis::from_millis(NOW.as_millis() - NOW.as_millis() % day);
    let next = UtcMillis::from_millis(midnight.as_millis() + day);
    let increment = |at| {
        BatchItem::RuleCounters(RuleCountersIncrement {
            tenant,
            rule,
            at,
            matches: 1,
            fires: 0,
            suppressions: 0,
        })
    };
    commit(
        &store,
        vec![
            increment(midnight),
            increment(UtcMillis::from_millis(next.as_millis() - 1)),
            increment(next),
        ],
    )
    .await;
    let days = |from, to| store.rule_counters(tenant, rule, from, to);
    let read = days(midnight, next).await.unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!((read[0].day, read[0].matches), (midnight, 2));
    let read = days(
        UtcMillis::from_millis(next.as_millis() - 1),
        UtcMillis::from_millis(next.as_millis() + 1),
    )
    .await
    .unwrap();
    assert_eq!(
        read.iter().map(|c| c.day).collect::<Vec<_>>(),
        vec![midnight, next]
    );
    assert_eq!(days(next, midnight).await.unwrap(), Vec::new());
}

#[tokio::test]
async fn the_system_rule_skips_the_rule_limit_and_unknown_rules_and_tenants_are_not_found() {
    let (_backend, store, tenant) = open().await;
    let none = Limits {
        rules: Cap::AtMost(0),
        ..Limits::default()
    };
    let system = store.ensure_system_rule(tenant, NOW).await.unwrap();
    let stored = store.rule(tenant, system).await.unwrap().unwrap();
    assert!(stored.built_in);
    assert_eq!(stored.status, RuleStatus::Active);
    assert!(matches!(
        store
            .create_rule(tenant, &wallet_rule(), RuleStatus::Active, &none, NOW)
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::Rules,
            max: 0
        }))
    ));
    let unknown_rule = RuleId::new(NOW);
    assert!(matches!(
        store
            .save_rule(
                tenant,
                unknown_rule,
                &wallet_rule(),
                &Limits::default(),
                NOW
            )
            .await,
        Err(StoreError::NotFound)
    ));
    let unknown_tenant = TenantId::new(at(1));
    assert!(matches!(
        store
            .create_rule(
                unknown_tenant,
                &wallet_rule(),
                RuleStatus::Active,
                &Limits::default(),
                NOW
            )
            .await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.ensure_system_rule(unknown_tenant, NOW).await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.snapshot(unknown_tenant).await,
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn detector_limits_count_list_members_and_book_tokens() {
    use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember};
    use polyzing_store::rules::ListStore;

    let (_backend, store, tenant) = open().await;
    let tokens = ListBody {
        name: "Books".parse().unwrap(),
        kind: ListKind::Tokens,
    };
    let (list, _) = store.create_list(tenant, &tokens, NOW).await.unwrap();
    let member = ListMember {
        item: ListItem::Token(TOKEN.parse().unwrap()),
        label: None,
    };
    store
        .add_members(tenant, list, &[member], &Limits::default(), NOW)
        .await
        .unwrap();
    let detector = |tokens: Value, window: &str| {
        body(json!({"schema": "polyzing.rule/v1", "name": "move",
            "trigger": {"kind": "book.price_move", "tokens": tokens, "price": "best_ask",
                "direction": "up", "delta": "0.05", "window": window},
            "routes": []}))
    };
    let one = Limits {
        detectors_per_token: Cap::AtMost(1),
        book_tokens: Cap::AtMost(1),
        ..Limits::default()
    };
    store
        .create_rule(
            tenant,
            &detector(json!({"list": list}), "1m"),
            RuleStatus::Paused,
            &one,
            NOW,
        )
        .await
        .unwrap();
    let by_id = detector(json!({"ids": [TOKEN]}), "5m");
    assert!(matches!(
        store
            .create_rule(tenant, &by_id, RuleStatus::Active, &one, NOW)
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::DetectorsPerToken,
            max: 1
        }))
    ));
    let other_token = "1";
    let elsewhere = detector(json!({"ids": [other_token]}), "1m");
    assert!(matches!(
        store
            .create_rule(tenant, &elsewhere, RuleStatus::Active, &one, NOW)
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::BookTokens,
            max: 1
        }))
    ));
    let shared = detector(json!({"ids": [TOKEN]}), "1m");
    store
        .create_rule(tenant, &shared, RuleStatus::Active, &one, NOW)
        .await
        .unwrap();
}
