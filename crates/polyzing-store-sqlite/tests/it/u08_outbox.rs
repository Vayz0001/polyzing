//! U08: the outbox contract suite on SQLite, fake delivery actors against the real queue, and the
//! queue signal that wakes them.

use std::num::{NonZeroU64, NonZeroUsize};
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{AlertId, DeliveryId, DestinationId, RuleId, TenantId};
use polyzing_core::rules::policy::{DigestCause, DigestWindow, Notify, RouteDecision};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use polyzing_store::alerts::{AlertOrigin, AlertStore};
use polyzing_store::auth::AuditActor;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use polyzing_store::contract::alerts::{
    GENERATION, PUSH, T0, at, deliveries, digested, fact, new_alert, new_transition, nth,
    transition,
};
use polyzing_store::contract::{self, Backend, SuiteReport};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{EventOrigin, EventStore, NewEvent};
use polyzing_store::outbox::{
    AttemptCommit, ClaimToken, DeliveryError, DeliveryQueue, DeliveryStatus, DigestClose,
    DisableCause, EXPIRY_REPORT_GATHER, FailDisposition, LeaseOutcome, NoticeKind, SkipReason,
    SystemNotice,
};
use polyzing_store::rules::{DestinationPatch, DestinationStore, SealedConfig};
use polyzing_store::tenancy::TenantStore;
use polyzing_store::usage::UsageStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::prng::XorShift64;
use rusqlite::OptionalExtension;
use serde_json::json;

use crate::u06b_tenancy::SqliteBackend;

const LEASE: Duration = Duration::from_secs(60);

/// The `max_delivery_delay` rows expire under: a webhook's.
const DELAY: Duration = Duration::from_secs(24 * 3_600);

#[tokio::test]
async fn the_outbox_suite_passes() {
    let report = contract::run_outbox(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "outbox",
        cases: 37,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

/// Two fake delivery actors take turns every 10 s for 10 min against a receiver that answers the
/// first request with 429 and a `Retry-After` of 5 min, longer than the lease. Each actor does
/// what U15b's does: `mark_sent` before every request, sends only when it applied, and on 429
/// writes `retry_at`, releasing the lease instead of sleeping on it.
#[tokio::test]
async fn a_429_longer_than_the_lease_never_produces_a_second_send() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let destination = webhook_at(&store, tenant, GENERATION).await;
    let f = fact(T0);
    let fired = transition(
        tenant,
        RuleId::new(T0),
        &f,
        nth(1),
        TransitionKind::Fired,
        at(0),
        Severity::Info,
    );
    let rows = deliveries(&fired, &[(destination, PUSH)], at(0));
    let alert = fired.alert_id;
    store
        .commit_batch(Batch {
            items: vec![BatchItem::Alert(new_alert(
                tenant,
                &f,
                fired,
                AlertOrigin::Rule,
                rows,
            ))],
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();

    let retry_after = Duration::from_secs(300);
    let actors = [ClaimToken::new(at(0)), ClaimToken::new(at(0))];
    let mut sends: Vec<UtcMillis> = Vec::new();
    for tick in 0..=60 {
        let now = at(tick * 10);
        for token in &actors {
            for row in store
                .claim(tenant, destination, token, now, LEASE, nth(4))
                .await
                .unwrap()
            {
                if store.mark_sent(tenant, row.id, token, now).await.unwrap()
                    != LeaseOutcome::Applied
                {
                    continue;
                }
                sends.push(now);
                let outcome = if sends.len() == 1 {
                    store
                        .retry_at(
                            tenant,
                            row.id,
                            token,
                            now.saturating_add(retry_after),
                            &DeliveryError::Http(429),
                            now,
                        )
                        .await
                } else {
                    store.complete(tenant, row.id, token, None, now).await
                };
                assert_eq!(outcome.unwrap(), AttemptCommit::Applied);
            }
        }
    }
    assert_eq!(sends, vec![at(0), at(300)]);
    let detail = store.alert(tenant, alert).await.unwrap().unwrap();
    let row = &detail.deliveries[0];
    assert_eq!((row.status, row.attempts), (DeliveryStatus::Sent, 2));
}

/// An actor that overran its lease finds `mark_sent` refused once the lease has expired, whether
/// or not another actor has claimed the row yet, so it never sends beside the new holder.
#[tokio::test]
async fn a_holder_past_its_lease_never_sends_beside_the_next_one() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let destination = webhook_at(&store, tenant, GENERATION).await;
    let f = fact(T0);
    let fired = transition(
        tenant,
        RuleId::new(T0),
        &f,
        nth(1),
        TransitionKind::Fired,
        at(0),
        Severity::Info,
    );
    let rows = deliveries(&fired, &[(destination, PUSH)], at(0));
    let id = rows[0].id;
    store
        .commit_batch(Batch {
            items: vec![BatchItem::Alert(new_alert(
                tenant,
                &f,
                fired,
                AlertOrigin::Rule,
                rows,
            ))],
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    let (slow, next) = (ClaimToken::new(at(0)), ClaimToken::new(at(0)));
    assert_eq!(
        store
            .claim(tenant, destination, &slow, at(0), LEASE, nth(1))
            .await
            .unwrap()
            .len(),
        1
    );
    // Exactly at the end of the lease the holder may no longer start a request.
    assert_eq!(
        store.mark_sent(tenant, id, &slow, at(59)).await.unwrap(),
        LeaseOutcome::Applied
    );
    assert_eq!(
        store.mark_sent(tenant, id, &slow, at(60)).await.unwrap(),
        LeaseOutcome::Lost
    );
    assert_eq!(
        store
            .claim(tenant, destination, &next, at(60), LEASE, nth(1))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.mark_sent(tenant, id, &slow, at(61)).await.unwrap(),
        LeaseOutcome::Lost
    );
    assert_eq!(
        store.mark_sent(tenant, id, &next, at(61)).await.unwrap(),
        LeaseOutcome::Applied
    );
    assert_eq!(
        store
            .complete(tenant, id, &slow, None, at(62))
            .await
            .unwrap(),
        AttemptCommit::Lost
    );
    assert_eq!(
        store
            .complete(tenant, id, &next, None, at(62))
            .await
            .unwrap(),
        AttemptCommit::Applied
    );
}

/// `requeue_skipped`, `close_digest` and `release_all_leases` make rows due without committing a
/// new `seq`, so the high-water mark stays put; an idle actor waiting on the queue signal wakes
/// after each of them commits.
#[tokio::test]
async fn an_idle_waiter_wakes_when_rows_become_due_without_a_new_seq() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let destination = webhook_at(&store, tenant, GENERATION).await;
    let rule = RuleId::new(T0);
    let window = DigestWindow::closing(destination, at(100));
    let (pushed, digested_fact) = (fact(T0), fact(T0));
    let now = transition(
        tenant,
        rule,
        &pushed,
        nth(1),
        TransitionKind::Fired,
        at(0),
        Severity::Info,
    );
    let later = transition(
        tenant,
        rule,
        &digested_fact,
        nth(1),
        TransitionKind::Fired,
        at(0),
        Severity::Info,
    );
    let now_rows = deliveries(&now, &[(destination, PUSH)], at(0));
    let later_rows = deliveries(
        &later,
        &[(destination, digested(window, DigestCause::Route))],
        at(0),
    );
    let (pushed_row, member) = (now_rows[0].id, later_rows[0].id);
    store
        .commit_batch(Batch {
            items: vec![
                BatchItem::Alert(new_alert(tenant, &pushed, now, AlertOrigin::Rule, now_rows)),
                BatchItem::Alert(new_alert(
                    tenant,
                    &digested_fact,
                    later,
                    AlertOrigin::Rule,
                    later_rows,
                )),
            ],
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    let token = ClaimToken::new(at(0));
    store
        .claim(tenant, destination, &token, at(0), LEASE, nth(4))
        .await
        .unwrap();
    let skipped = SkipReason::DestinationChanged { current: 8 };
    store
        .skip(tenant, pushed_row, &token, &skipped, at(1))
        .await
        .unwrap();

    let high_water = store.writer().high_water();
    let mut idle = store.queue_changes().subscribe();
    let waiter = tokio::spawn(async move { idle.changed().await.is_ok() });
    let mut changes = store.queue_changes().subscribe();

    assert_eq!(
        store
            .requeue_skipped(tenant, destination, at(2))
            .await
            .unwrap(),
        1
    );
    assert!(
        changes.has_changed().unwrap(),
        "requeue_skipped published no change"
    );
    assert!(waiter.await.unwrap(), "the idle waiter did not wake");
    changes.mark_unchanged();

    let decision = DigestClose {
        members: vec![member],
        excluded: Vec::new(),
        next: DigestWindow::closing(destination, at(3_700)),
        destination_kind: DestinationKind::DiscordWebhook,
        destination_generation: GENERATION,
        render_spec: serde_json::json!({"class": "machine", "include_event": false}),
        notify: Notify::Push,
    };
    assert!(
        store
            .close_digest(tenant, window.id, &decision, at(100))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        changes.has_changed().unwrap(),
        "close_digest published no change"
    );
    changes.mark_unchanged();

    assert_eq!(
        store
            .claim(tenant, destination, &token, at(100), LEASE, nth(4))
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(store.release_all_leases(at(101)).await.unwrap(), 2);
    assert!(
        changes.has_changed().unwrap(),
        "release_all_leases published no change"
    );
    assert!(
        !high_water.has_changed().unwrap(),
        "no new seq was committed"
    );
}

/// The status of the tenant's delivery row `row` of `alert`.
#[cfg(test)]
async fn status_of(
    store: &SqliteStore,
    tenant: TenantId,
    alert: AlertId,
    row: DeliveryId,
) -> DeliveryStatus {
    let detail = store.alert(tenant, alert).await.unwrap().unwrap();
    detail
        .deliveries
        .iter()
        .find(|delivery| delivery.id == row)
        .map(|delivery| delivery.status)
        .unwrap()
}

/// Deleting a destination finalizes its unfinished rows (pending, leased, retrying) as
/// `skipped(destination_off)` in the same transaction and releases their leases, so no actor sends
/// to it again; its finished rows and another destination's rows stay as they were.
#[tokio::test]
async fn deleting_a_destination_skips_its_unfinished_rows() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let gone = webhook_at(&store, tenant, GENERATION).await;
    let kept = webhook_at(&store, tenant, GENERATION).await;
    let rule = RuleId::new(T0);
    // Four alerts with a row to `gone` each, the last one not due yet; the first also goes to
    // `kept`.
    let mut items = Vec::new();
    let mut rows = Vec::new();
    for n in 0..4 {
        let f = fact(at(n));
        let fired = transition(
            tenant,
            rule,
            &f,
            nth(1),
            TransitionKind::Fired,
            at(0),
            Severity::Info,
        );
        let due = if n == 3 { at(500) } else { at(0) };
        let to = if n == 0 {
            vec![(gone, PUSH), (kept, PUSH)]
        } else {
            vec![(gone, PUSH)]
        };
        let new_rows = deliveries(&fired, &to, due);
        rows.push((
            fired.alert_id,
            new_rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        ));
        items.push(BatchItem::Alert(new_alert(
            tenant,
            &f,
            fired,
            AlertOrigin::Rule,
            new_rows,
        )));
    }
    store
        .commit_batch(Batch {
            items,
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    let sent = (rows[0].0, rows[0].1[0]);
    let other = (rows[0].0, rows[0].1[1]);
    let leased = (rows[1].0, rows[1].1[0]);
    let retrying = (rows[2].0, rows[2].1[0]);
    let pending = (rows[3].0, rows[3].1[0]);
    let token = ClaimToken::new(at(0));
    let claimed: Vec<_> = store
        .claim(tenant, gone, &token, at(0), LEASE, nth(4))
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(claimed, vec![sent.1, leased.1, retrying.1]);
    for row in [sent.1, leased.1, retrying.1] {
        assert_eq!(
            store.mark_sent(tenant, row, &token, at(1)).await.unwrap(),
            LeaseOutcome::Applied
        );
    }
    assert_eq!(
        store
            .complete(tenant, sent.1, &token, None, at(2))
            .await
            .unwrap(),
        AttemptCommit::Applied
    );
    assert_eq!(
        store
            .retry_at(
                tenant,
                retrying.1,
                &token,
                at(100),
                &DeliveryError::Http(503),
                at(2)
            )
            .await
            .unwrap(),
        AttemptCommit::Applied
    );

    store
        .delete_destination(tenant, gone, AuditActor::System, at(3))
        .await
        .unwrap();

    let off = DeliveryStatus::Skipped(SkipReason::DestinationOff);
    for (what, (alert, row), expected) in [
        ("sent", sent, DeliveryStatus::Sent),
        ("leased", leased, off),
        ("retrying", retrying, off),
        ("pending", pending, off),
        ("another destination's", other, DeliveryStatus::Pending),
    ] {
        assert_eq!(
            status_of(&store, tenant, alert, row).await,
            expected,
            "{what} row"
        );
    }
    assert_eq!(
        store
            .complete(tenant, leased.1, &token, None, at(4))
            .await
            .unwrap(),
        AttemptCommit::Lost,
        "the holder of a row of the deleted destination is fenced"
    );
    assert_eq!(store.next_due(tenant, gone).await.unwrap(), None);
    assert_eq!(
        store
            .claim(
                tenant,
                gone,
                &ClaimToken::new(at(600)),
                at(600),
                LEASE,
                nth(4)
            )
            .await
            .unwrap()
            .len(),
        0
    );
    assert_eq!(store.next_due(tenant, kept).await.unwrap(), Some(at(0)));
    assert_eq!(
        store.requeue_skipped(tenant, gone, at(601)).await.unwrap(),
        0
    );
}

/// A webhook destination of the tenant, created at `T0` with config generation 1.
#[cfg(test)]
async fn webhook(store: &SqliteStore, tenant: TenantId) -> DestinationId {
    let config =
        crate::u12_destinations::destination(DestinationKind::Webhook, "https://hooks.test/a");
    let (id, _) = store
        .create_destination(tenant, &config, &Limits::default(), AuditActor::System, T0)
        .await
        .unwrap();
    id
}

/// A webhook destination of the tenant, pointed at a new URL until its config generation is
/// `generation`, so `mark_sent` authorizes requests for rows committed for that generation.
#[cfg(test)]
async fn webhook_at(store: &SqliteStore, tenant: TenantId, generation: u64) -> DestinationId {
    let hook = webhook(store, tenant).await;
    for n in 2..=generation {
        let edit = DestinationPatch {
            config: Some(SealedConfig {
                sealed: b"opaque ciphertext".to_vec(),
                target: format!("https://hooks.test/{n}"),
            }),
            ..DestinationPatch::default()
        };
        store
            .update_destination(tenant, hook, &edit, AuditActor::System, T0)
            .await
            .unwrap();
    }
    hook
}

/// Commits a fresh alert fired at `at` with one row to `to.0`, a destination of kind `to.1`,
/// committed for its generation `to.2` and decided `decision` (due at `at` when pending).
#[cfg(test)]
async fn commit_row(
    store: &SqliteStore,
    tenant: TenantId,
    to: (DestinationId, DestinationKind, u64),
    decision: RouteDecision,
    at: UtcMillis,
) -> (AlertId, DeliveryId) {
    let f = fact(at);
    let fired = transition(
        tenant,
        RuleId::new(T0),
        &f,
        nth(1),
        TransitionKind::Fired,
        at,
        Severity::Info,
    );
    let mut rows = deliveries(&fired, &[(to.0, decision)], at);
    for row in &mut rows {
        row.destination_kind = to.1;
        row.destination_generation = to.2;
    }
    let ids = (fired.alert_id, rows[0].id);
    store
        .commit_batch(Batch {
            items: vec![BatchItem::Alert(new_alert(
                tenant,
                &f,
                fired,
                AlertOrigin::Rule,
                rows,
            ))],
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    ids
}

/// Commits a fresh alert fired at `at` with one row to `to`, sent now, and returns the row.
#[cfg(test)]
async fn fire_to(
    store: &SqliteStore,
    tenant: TenantId,
    to: (DestinationId, DestinationKind, u64),
    at: UtcMillis,
) -> DeliveryId {
    commit_row(store, tenant, to, PUSH, at).await.1
}

/// Claims the destination's due rows at `now` under a fresh token: the token and the row ids.
#[cfg(test)]
async fn claim_rows(
    store: &SqliteStore,
    tenant: TenantId,
    destination: DestinationId,
    now: UtcMillis,
) -> (ClaimToken, Vec<DeliveryId>) {
    let token = ClaimToken::new(now);
    let claimed = store
        .claim(tenant, destination, &token, now, LEASE, nth(8))
        .await
        .unwrap();
    (token, claimed.into_iter().map(|row| row.id).collect())
}

/// Asserts that a fenced write applied.
#[cfg(test)]
fn applied(outcome: StoreResult<LeaseOutcome>) {
    assert_eq!(outcome.unwrap(), LeaseOutcome::Applied);
}

/// Asserts that a fenced write recorded an attempt's outcome and disabled nothing.
#[cfg(test)]
fn recorded(outcome: StoreResult<AttemptCommit>) {
    assert_eq!(outcome.unwrap(), AttemptCommit::Applied);
}

/// A row's final failure that only fails the row.
const FINAL: FailDisposition = FailDisposition::Final;

/// The stored streak of generation `generation` with `failures` failed attempts since `since`.
fn stored(generation: i64, failures: i64, since: UtcMillis) -> Option<(i64, i64, Option<i64>)> {
    Some((generation, failures, Some(since.as_millis())))
}

/// The stored streak of a destination whose last recorded outcome was a success.
const fn reset(generation: i64) -> Option<(i64, i64, Option<i64>)> {
    Some((generation, 0, None))
}

/// The stored streak row of the tenant's destination: generation, failures and start.
#[cfg(test)]
async fn stored_streak(
    store: &SqliteStore,
    tenant: TenantId,
    destination: DestinationId,
) -> Option<(i64, i64, Option<i64>)> {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.query_row(
                "SELECT generation, failures, since FROM delivery_failure_streaks
                 WHERE tenant_id = ?1 AND destination_id = ?2",
                (
                    tenant.as_uuid().as_bytes(),
                    destination.as_uuid().as_bytes(),
                ),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap()
}

/// A destination's failure streak changes only for a request sent under the claim being
/// finalized: a reclaimed row's outcome without a new `mark_sent`, an unsent failure or
/// completion and a render failure leave it as it was; a 429 after `mark_sent` adds one failure;
/// a sent success resets it; a Discord row carries none.
#[tokio::test]
async fn a_failure_streak_counts_only_requests_sent_under_the_finalized_claim() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let to = (hook, DestinationKind::Webhook, 1);

    let r1 = fire_to(&store, tenant, to, at(0)).await;
    let (token, seen) = claim_rows(&store, tenant, hook, at(0)).await;
    assert_eq!(seen, vec![r1]);
    assert_eq!(stored_streak(&store, tenant, hook).await, None);
    applied(store.mark_sent(tenant, r1, &token, at(1)).await);
    let busy = DeliveryError::Http(503);
    recorded(
        store
            .retry_at(tenant, r1, &token, at(10), &busy, at(2))
            .await,
    );
    let (token, seen) = claim_rows(&store, tenant, hook, at(10)).await;
    assert_eq!(seen, vec![r1]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(1, 1, at(1))
    );

    applied(store.mark_sent(tenant, r1, &token, at(11)).await);
    let limited = DeliveryError::Http(429);
    recorded(
        store
            .retry_at(tenant, r1, &token, at(20), &limited, at(12))
            .await,
    );
    let (token, seen) = claim_rows(&store, tenant, hook, at(20)).await;
    assert_eq!(seen, vec![r1]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(1, 2, at(1)),
        "a 429 after mark_sent adds one failure"
    );

    // Reclaimed and not sent again under this claim: neither outcome is an attempt.
    recorded(
        store
            .retry_at(tenant, r1, &token, at(30), &busy, at(20))
            .await,
    );
    let (token, seen) = claim_rows(&store, tenant, hook, at(30)).await;
    assert_eq!(seen, vec![r1]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(1, 2, at(1)),
        "an unsent retry after a reclaim"
    );
    let broken = DeliveryError::Http(500);
    recorded(store.fail(tenant, r1, &token, &broken, FINAL, at(31)).await);

    let r2 = fire_to(&store, tenant, to, at(40)).await;
    let (token, seen) = claim_rows(&store, tenant, hook, at(40)).await;
    assert_eq!(seen, vec![r2]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(1, 2, at(1)),
        "an unsent failure"
    );
    applied(store.mark_sent(tenant, r2, &token, at(41)).await);
    recorded(
        store
            .fail(tenant, r2, &token, &DeliveryError::Render, FINAL, at(42))
            .await,
    );

    let r3 = fire_to(&store, tenant, to, at(50)).await;
    let (token, seen) = claim_rows(&store, tenant, hook, at(50)).await;
    assert_eq!(seen, vec![r3]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(1, 2, at(1)),
        "a render failure"
    );
    applied(store.mark_sent(tenant, r3, &token, at(51)).await);
    recorded(store.fail(tenant, r3, &token, &broken, FINAL, at(52)).await);

    let after_fail = fire_to(&store, tenant, to, at(55)).await;
    let (token, seen) = claim_rows(&store, tenant, hook, at(55)).await;
    assert_eq!(seen, vec![after_fail]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(1, 3, at(1)),
        "a sent failure adds one and keeps the start"
    );
    recorded(
        store
            .complete(tenant, after_fail, &token, None, at(56))
            .await,
    );

    let r4 = fire_to(&store, tenant, to, at(60)).await;
    let (token, seen) = claim_rows(&store, tenant, hook, at(60)).await;
    assert_eq!(seen, vec![r4]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(1, 3, at(1)),
        "an unsent completion"
    );
    applied(store.mark_sent(tenant, r4, &token, at(61)).await);
    recorded(store.complete(tenant, r4, &token, None, at(62)).await);

    let r5 = fire_to(&store, tenant, to, at(70)).await;
    let (_, seen) = claim_rows(&store, tenant, hook, at(70)).await;
    assert_eq!(seen, vec![r5]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        reset(1),
        "a sent success resets the streak"
    );

    let config = crate::u12_destinations::destination(DestinationKind::DiscordWebhook, "discord/1");
    let (discord, _) = store
        .create_destination(tenant, &config, &Limits::default(), AuditActor::System, T0)
        .await
        .unwrap();
    let q = fire_to(
        &store,
        tenant,
        (discord, DestinationKind::DiscordWebhook, 1),
        at(80),
    )
    .await;
    let (token, _) = claim_rows(&store, tenant, discord, at(80)).await;
    applied(store.mark_sent(tenant, q, &token, at(81)).await);
    let lost = DeliveryError::Network;
    recorded(
        store
            .retry_at(tenant, q, &token, at(90), &lost, at(82))
            .await,
    );
    let (_, seen) = claim_rows(&store, tenant, discord, at(90)).await;
    assert_eq!(seen, vec![q]);
    assert_eq!(
        stored_streak(&store, tenant, discord).await,
        None,
        "a Discord row"
    );
}

/// The streak follows the destination's current `config_generation`: after an edit, a late outcome
/// of the old generation leaves the stored streak alone and a row of the old generation reads
/// none, and the new generation's first failure starts a streak of its own.
#[tokio::test]
async fn a_late_outcome_of_an_edited_destination_leaves_the_streak_alone() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let old = (hook, DestinationKind::Webhook, 1);
    let r1 = fire_to(&store, tenant, old, at(0)).await;
    let r2 = fire_to(&store, tenant, old, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, hook, at(0)).await;
    applied(store.mark_sent(tenant, r1, &token, at(1)).await);
    let busy = DeliveryError::Http(503);
    recorded(
        store
            .retry_at(tenant, r1, &token, at(100), &busy, at(2))
            .await,
    );
    applied(store.mark_sent(tenant, r2, &token, at(2)).await);
    let first = stored(1, 1, at(1));
    assert_eq!(stored_streak(&store, tenant, hook).await, first);

    let edit = DestinationPatch {
        config: Some(SealedConfig {
            sealed: b"opaque ciphertext".to_vec(),
            target: "https://hooks.test/b".to_owned(),
        }),
        ..DestinationPatch::default()
    };
    store
        .update_destination(tenant, hook, &edit, AuditActor::System, at(3))
        .await
        .unwrap();
    let current = store.destination(tenant, hook).await.unwrap().unwrap();
    assert_eq!(current.config_generation, 2);

    let broken = DeliveryError::Http(500);
    recorded(store.fail(tenant, r2, &token, &broken, FINAL, at(4)).await);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        first,
        "a late failure of generation 1"
    );
    let (token, seen) = claim_rows(&store, tenant, hook, at(100)).await;
    assert_eq!(seen, vec![r1]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        first,
        "a row of generation 1"
    );
    let changed = SkipReason::DestinationChanged { current: 2 };
    applied(store.skip(tenant, r1, &token, &changed, at(100)).await);

    let r3 = fire_to(&store, tenant, (hook, DestinationKind::Webhook, 2), at(110)).await;
    let (token, seen) = claim_rows(&store, tenant, hook, at(110)).await;
    assert_eq!(seen, vec![r3]);
    assert_eq!(stored_streak(&store, tenant, hook).await, first);
    applied(store.mark_sent(tenant, r3, &token, at(111)).await);
    let late = DeliveryError::Timeout;
    recorded(
        store
            .retry_at(tenant, r3, &token, at(120), &late, at(112))
            .await,
    );
    let (_, seen) = claim_rows(&store, tenant, hook, at(120)).await;
    assert_eq!(seen, vec![r3]);
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        stored(2, 1, at(111)),
        "generation 2"
    );

    store
        .delete_destination(tenant, hook, AuditActor::System, at(130))
        .await
        .unwrap();
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        None,
        "delete_destination removes the streak"
    );
}

/// The stored streak of the tenant's destination: failures and when its earliest and latest
/// failed attempts were sent.
#[cfg(test)]
async fn stored_span(
    store: &SqliteStore,
    tenant: TenantId,
    destination: DestinationId,
) -> Option<(i64, Option<i64>, Option<i64>)> {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.query_row(
                "SELECT failures, since, latest FROM delivery_failure_streaks
                 WHERE tenant_id = ?1 AND destination_id = ?2",
                (
                    tenant.as_uuid().as_bytes(),
                    destination.as_uuid().as_bytes(),
                ),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap()
}

/// The streak runs from its earliest failed send to its latest, whatever order their outcomes are
/// recorded in: a failure recorded after one sent later moves the start back and keeps the end,
/// and a success resets both.
#[tokio::test]
async fn a_streak_spans_its_failed_sends_in_any_recorded_order() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let to = (hook, DestinationKind::Webhook, 1);
    let early = fire_to(&store, tenant, to, at(0)).await;
    let late = fire_to(&store, tenant, to, at(0)).await;
    let accepted = fire_to(&store, tenant, to, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, hook, at(0)).await;
    applied(store.mark_sent(tenant, early, &token, at(1)).await);
    applied(store.mark_sent(tenant, late, &token, at(5)).await);
    applied(store.mark_sent(tenant, accepted, &token, at(6)).await);
    let busy = DeliveryError::Http(503);
    recorded(
        store
            .retry_at(tenant, late, &token, at(100), &busy, at(7))
            .await,
    );
    let ms = |seconds| Some(at(seconds).as_millis());
    assert_eq!(
        stored_span(&store, tenant, hook).await,
        Some((1, ms(5), ms(5)))
    );
    recorded(
        store
            .retry_at(tenant, early, &token, at(100), &busy, at(8))
            .await,
    );
    assert_eq!(
        stored_span(&store, tenant, hook).await,
        Some((2, ms(1), ms(5))),
        "the earlier send recorded second"
    );
    recorded(store.complete(tenant, accepted, &token, None, at(9)).await);
    assert_eq!(
        stored_span(&store, tenant, hook).await,
        Some((0, None, None))
    );
}

/// Runs `sql` in the writer, as a schema change outside the store would.
#[cfg(test)]
async fn raw(store: &SqliteStore, sql: &'static str) {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.execute_batch(sql)
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap();
}

/// The tenant's `deliveries_failed` on the first day.
#[cfg(test)]
async fn failed_deliveries(store: &SqliteStore, tenant: TenantId) -> u64 {
    let rows = store.usage(tenant, T0, at(86_400)).await.unwrap();
    rows.iter()
        .filter(|row| row.metric == UsageMetric::DeliveriesFailed)
        .map(|row| row.value)
        .sum()
}

/// The tenant's system notices due by `now`.
#[cfg(test)]
async fn notices(store: &SqliteStore, tenant: TenantId, now: UtcMillis) -> Vec<SystemNotice> {
    store
        .due_system_notices(tenant, now, nth(100))
        .await
        .unwrap()
}

/// Refuses every new system notice, as a full disk would refuse the write.
const REFUSE_NOTICES: &str = "CREATE TRIGGER refuse BEFORE INSERT ON system_notices
     BEGIN SELECT RAISE(ABORT, 'refused by the test'); END";

/// A disable's notice commits with the disable: when the notice cannot be written, the outcome,
/// the disable and the revision bump roll back with it, and the same write retried once nothing
/// refuses it lands all four, with one notice.
#[tokio::test]
async fn a_disable_notice_lands_with_its_disable_or_not_at_all() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let to = (hook, DestinationKind::Webhook, 1);
    let (alert, row) = commit_row(&store, tenant, to, PUSH, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, hook, at(0)).await;
    applied(store.mark_sent(tenant, row, &token, at(1)).await);
    let revision = store.config_revision(tenant).await.unwrap();
    let refused = DeliveryError::Http(403);
    let refusal = FailDisposition::Refused;

    raw(&store, REFUSE_NOTICES).await;
    let failed = store
        .fail(tenant, row, &token, &refused, refusal, at(2))
        .await;
    raw(&store, "DROP TRIGGER refuse").await;
    assert!(failed.is_err(), "{failed:?}");
    assert_eq!(
        status_of(&store, tenant, alert, row).await,
        DeliveryStatus::Leased
    );
    let current = store.destination(tenant, hook).await.unwrap().unwrap();
    assert_eq!(current.status, DestinationStatus::Active);
    assert_eq!(store.config_revision(tenant).await.unwrap(), revision);
    assert_eq!(notices(&store, tenant, at(1_000)).await, Vec::new());

    let disabled = store
        .fail(tenant, row, &token, &refused, refusal, at(2))
        .await
        .unwrap();
    let cause = DisableCause {
        error: refused,
        failures: None,
    };
    assert!(
        matches!(disabled, AttemptCommit::Disabled { cause: found, .. } if found == cause),
        "{disabled:?}"
    );
    let due = notices(&store, tenant, at(2)).await;
    assert_eq!(due.len(), 1, "{due:?}");
    assert_eq!(
        (due[0].destination, due[0].at, due[0].kind),
        (hook, at(2), NoticeKind::DestinationDisabled(cause))
    );
    assert_eq!(notices(&store, tenant, at(1)).await, Vec::new());
}

/// An expired row counts into its report in the transaction that expires it: when the report
/// cannot be written the row stays leased and uncounted, and the retried expire lands both.
#[tokio::test]
async fn an_expiry_counts_into_its_report_or_not_at_all() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let to = (hook, DestinationKind::Webhook, 1);
    let (alert, row) = commit_row(&store, tenant, to, PUSH, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, hook, at(0)).await;

    raw(&store, REFUSE_NOTICES).await;
    let expired = store.expire(tenant, row, &token, DELAY, at(5)).await;
    raw(&store, "DROP TRIGGER refuse").await;
    assert!(expired.is_err(), "{expired:?}");
    assert_eq!(
        status_of(&store, tenant, alert, row).await,
        DeliveryStatus::Leased
    );
    assert_eq!(failed_deliveries(&store, tenant).await, 0);
    assert_eq!(notices(&store, tenant, at(100_000)).await, Vec::new());

    applied(store.expire(tenant, row, &token, DELAY, at(5)).await);
    assert_eq!(
        status_of(&store, tenant, alert, row).await,
        DeliveryStatus::Expired
    );
    let due_at = at(5).saturating_add(EXPIRY_REPORT_GATHER);
    let due = notices(&store, tenant, due_at).await;
    assert_eq!(due.len(), 1, "{due:?}");
    assert_eq!(
        (due[0].destination, due[0].at, due[0].kind),
        (
            hook,
            due_at,
            NoticeKind::DeliveriesExpired {
                expired: NonZeroU64::MIN,
                max_delivery_delay: DELAY,
            }
        )
    );
}

/// The notice's event as the engine stores it.
#[cfg(test)]
fn notice_event(notice: &SystemNotice) -> NewEvent {
    let payload = json!({"kind": "system.deliveries_expired"});
    NewEvent {
        id: notice.event,
        origin: EventOrigin::System {
            tenant: notice.tenant,
            severity: Severity::Warn,
        },
        fact_key: FactKey::event(notice.event),
        revision: 0,
        kind: "system.deliveries_expired".to_owned(),
        occurred_at: notice.at,
        observed_at: notice.at,
        content_hash: ContentHash::of_json(&payload),
        payload,
    }
}

/// Storing a notice's event and retiring the notice are one write: when the retirement fails the
/// event is not stored either and the notice stays due, so no crash can leave the event stored
/// and the notice due to be raised again; once the batch commits, the notice is retired and a
/// repeat of its event is a conflict.
#[tokio::test]
async fn a_notice_retires_with_its_event_or_not_at_all() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let to = (hook, DestinationKind::Webhook, 1);
    let (_, row) = commit_row(&store, tenant, to, PUSH, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, hook, at(0)).await;
    applied(store.expire(tenant, row, &token, DELAY, at(5)).await);
    let due_at = at(5).saturating_add(EXPIRY_REPORT_GATHER);
    let due = notices(&store, tenant, due_at).await;
    let [notice] = due.as_slice() else {
        unreachable!("one notice: {due:?}");
    };
    let batch = || Batch {
        items: vec![BatchItem::Event(notice_event(notice))],
        lane: BatchLane::Facts,
    };

    raw(
        &store,
        "CREATE TRIGGER refuse BEFORE UPDATE ON system_notices
         BEGIN SELECT RAISE(ABORT, 'refused by the test'); END",
    )
    .await;
    let committed = store.commit_batch(batch()).await;
    raw(&store, "DROP TRIGGER refuse").await;
    assert!(committed.is_err(), "{committed:?}");
    assert_eq!(store.event(tenant, notice.event).await.unwrap(), None);
    assert_eq!(notices(&store, tenant, due_at).await, due);

    store.commit_batch(batch()).await.unwrap();
    assert!(store.event(tenant, notice.event).await.unwrap().is_some());
    assert_eq!(notices(&store, tenant, due_at).await, Vec::new());
    assert!(matches!(
        store.commit_batch(batch()).await,
        Err(CommitError::Conflict(0))
    ));
}

/// The tenant's `system_notices` rows about `destination`, raised or not.
#[cfg(test)]
async fn notice_rows(store: &SqliteStore, tenant: TenantId, destination: DestinationId) -> i64 {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.query_row(
                "SELECT count(*) FROM system_notices WHERE tenant_id = ?1 AND destination_id = ?2",
                (
                    tenant.as_uuid().as_bytes(),
                    destination.as_uuid().as_bytes(),
                ),
                |row| row.get(0),
            )
            .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap()
}

/// A raised notice leaves no row behind unless it times the next report: a disable's notice and
/// the reports of a deleted destination go once raised, and a live destination keeps only its
/// latest raised report.
#[tokio::test]
async fn raised_notices_leave_no_row_but_the_one_that_times_the_next_report() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let live = webhook(&store, tenant).await;
    let gone = webhook(&store, tenant).await;
    let (_, expiring) = commit_row(
        &store,
        tenant,
        (live, DestinationKind::Webhook, 1),
        PUSH,
        at(0),
    )
    .await;
    let (token, _) = claim_rows(&store, tenant, live, at(0)).await;
    applied(store.expire(tenant, expiring, &token, DELAY, at(5)).await);
    let to = (gone, DestinationKind::Webhook, 1);
    let (_, expiring) = commit_row(&store, tenant, to, PUSH, at(0)).await;
    let (_, refused) = commit_row(&store, tenant, to, PUSH, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, gone, at(0)).await;
    applied(store.expire(tenant, expiring, &token, DELAY, at(5)).await);
    applied(store.mark_sent(tenant, refused, &token, at(5)).await);
    let disabled = store
        .fail(
            tenant,
            refused,
            &token,
            &DeliveryError::Http(404),
            FailDisposition::Refused,
            at(5),
        )
        .await
        .unwrap();
    assert!(
        matches!(disabled, AttemptCommit::Disabled { .. }),
        "{disabled:?}"
    );
    store
        .delete_destination(tenant, gone, AuditActor::System, at(10))
        .await
        .unwrap();

    let due = notices(&store, tenant, at(65)).await;
    assert_eq!(due.len(), 3, "{due:?}");
    for notice in &due {
        let batch = Batch {
            items: vec![BatchItem::Event(notice_event(notice))],
            lane: BatchLane::Facts,
        };
        store.commit_batch(batch).await.unwrap();
    }
    assert_eq!(notices(&store, tenant, at(100_000)).await, Vec::new());
    assert_eq!(notice_rows(&store, tenant, gone).await, 0);
    assert_eq!(notice_rows(&store, tenant, live).await, 1);
}

/// A disable commits in the transaction that records the outcome which caused it, with the
/// tenant's revision bump: when any of the three writes fails (a trigger refuses the destination's
/// status change, then the revision bump), none lands, and the same write retried once nothing
/// refuses it lands all three.
#[tokio::test]
async fn a_disable_lands_with_its_outcome_and_revision_or_not_at_all() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let to = (hook, DestinationKind::Webhook, 1);
    let (alert, row) = commit_row(&store, tenant, to, PUSH, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, hook, at(0)).await;
    applied(store.mark_sent(tenant, row, &token, at(1)).await);
    let revision = store.config_revision(tenant).await.unwrap();
    let refused = DeliveryError::Http(404);
    let refusal = FailDisposition::Refused;
    for trigger in [
        "CREATE TRIGGER refuse BEFORE UPDATE OF status ON destinations
         BEGIN SELECT RAISE(ABORT, 'refused by the test'); END",
        "CREATE TRIGGER refuse BEFORE UPDATE OF config_revision ON tenants
         BEGIN SELECT RAISE(ABORT, 'refused by the test'); END",
    ] {
        raw(&store, trigger).await;
        let failed = store
            .fail(tenant, row, &token, &refused, refusal, at(2))
            .await;
        raw(&store, "DROP TRIGGER refuse").await;
        assert!(failed.is_err(), "{trigger}: {failed:?}");
        assert_eq!(
            status_of(&store, tenant, alert, row).await,
            DeliveryStatus::Leased,
            "{trigger}"
        );
        let current = store.destination(tenant, hook).await.unwrap().unwrap();
        assert_eq!(current.status, DestinationStatus::Active, "{trigger}");
        assert_eq!(current.status_reason, None, "{trigger}");
        assert_eq!(
            store.config_revision(tenant).await.unwrap(),
            revision,
            "{trigger}"
        );
        assert_eq!(stored_streak(&store, tenant, hook).await, None, "{trigger}");
        assert_eq!(failed_deliveries(&store, tenant).await, 0, "{trigger}");
    }

    let disabled = store
        .fail(tenant, row, &token, &refused, refusal, at(2))
        .await
        .unwrap();
    let saved = store.config_revision(tenant).await.unwrap();
    let cause = DisableCause {
        error: refused,
        failures: None,
    };
    assert_eq!(
        disabled,
        AttemptCommit::Disabled {
            revision: saved,
            cause
        }
    );
    assert!(saved > revision);
    assert_eq!(
        status_of(&store, tenant, alert, row).await,
        DeliveryStatus::Failed(refused)
    );
    let current = store.destination(tenant, hook).await.unwrap().unwrap();
    assert_eq!(current.status, DestinationStatus::Disabled);
    assert_eq!(
        current
            .status_reason
            .map(|reason| reason.as_str().to_owned()),
        Some("Disabled after HTTP 404".to_owned())
    );
    assert_eq!(
        stored_streak(&store, tenant, hook).await,
        Some((1, 1, Some(at(1).as_millis())))
    );
    assert_eq!(failed_deliveries(&store, tenant).await, 1);
}

/// A batch routed from a snapshot read before its destination was deleted commits its rows as
/// `skipped(destination_off)`: none is queued or digested and no window opens again, so the close
/// the closer read for before the deletion finds nothing; a replay requeues nothing either.
#[tokio::test]
async fn a_stale_batch_after_a_destination_deletion_queues_nothing() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let to = (hook, DestinationKind::Webhook, GENERATION);
    let window = DigestWindow::closing(hook, at(300));
    let digest = digested(window, DigestCause::Route);
    let early = commit_row(&store, tenant, to, digest, at(0)).await;
    let changed = commit_row(&store, tenant, to, PUSH, at(0)).await;
    let (token, _) = claim_rows(&store, tenant, hook, at(0)).await;
    let edited = SkipReason::DestinationChanged {
        current: GENERATION + 1,
    };
    applied(store.skip(tenant, changed.1, &token, &edited, at(1)).await);
    let read: Vec<_> = store
        .digest_members(tenant, window.id)
        .await
        .unwrap()
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    assert_eq!(read, vec![early.1]);

    store
        .delete_destination(tenant, hook, AuditActor::System, at(2))
        .await
        .unwrap();

    // The engine commits a batch it routed before it saw the deletion.
    let late_member = commit_row(&store, tenant, to, digest, at(3)).await;
    let late_push = commit_row(&store, tenant, to, PUSH, at(3)).await;
    let decision = DigestClose {
        members: read,
        excluded: Vec::new(),
        next: DigestWindow::closing(hook, at(1_000)),
        destination_kind: DestinationKind::Webhook,
        destination_generation: GENERATION,
        render_spec: serde_json::json!({"digest": true}),
        notify: Notify::Push,
    };
    let closed = store
        .close_digest(tenant, window.id, &decision, at(300))
        .await;
    assert!(matches!(closed, Err(StoreError::NotFound)), "{closed:?}");
    let far = UtcMillis::from_millis(i64::MAX);
    let due = store.due_digests(far).await.unwrap();
    assert!(due.iter().all(|due| due.destination != hook), "{due:?}");
    assert_eq!(store.next_due(tenant, hook).await.unwrap(), None);
    let off = DeliveryStatus::Skipped(SkipReason::DestinationOff);
    for (what, (alert, row)) in [
        ("the member read before", early),
        ("a late member", late_member),
        ("a late sendable row", late_push),
    ] {
        assert_eq!(status_of(&store, tenant, alert, row).await, off, "{what}");
    }
    assert_eq!(
        store.requeue_skipped(tenant, hook, at(301)).await.unwrap(),
        0
    );
    assert_eq!(
        status_of(&store, tenant, changed.0, changed.1).await,
        DeliveryStatus::Skipped(edited)
    );
}

/// A digest close that spans the deletion of its destination sends nothing: the deletion skipped
/// the open window's members and removed the window, so the close finds it gone. Closed windows
/// keep their members; a closed window's unsent digest row is skipped like any unfinished row.
#[tokio::test]
async fn a_digest_close_spanning_a_destination_deletion_sends_nothing() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook_at(&store, tenant, GENERATION).await;
    let to = (hook, DestinationKind::Webhook, GENERATION);
    let windows =
        [at(100), at(200), at(300)].map(|closes_at| DigestWindow::closing(hook, closes_at));
    let [sent_window, waiting_window, open_window] = windows;
    let mut members = Vec::new();
    for window in windows {
        let decision = digested(window, DigestCause::Route);
        members.push(commit_row(&store, tenant, to, decision, at(0)).await);
    }
    let [sent_member, waiting_member, open_member] = [members[0], members[1], members[2]];
    let close = |members: Vec<DeliveryId>| DigestClose {
        members,
        excluded: Vec::new(),
        next: DigestWindow::closing(hook, at(1_000)),
        destination_kind: DestinationKind::Webhook,
        destination_generation: GENERATION,
        render_spec: serde_json::json!({"digest": true}),
        notify: Notify::Push,
    };
    let sent_row = store
        .close_digest(tenant, sent_window.id, &close(vec![sent_member.1]), at(100))
        .await
        .unwrap()
        .unwrap();
    let (token, _) = claim_rows(&store, tenant, hook, at(100)).await;
    applied(store.mark_sent(tenant, sent_row, &token, at(101)).await);
    recorded(
        store
            .complete(tenant, sent_row, &token, None, at(102))
            .await,
    );
    let waiting_row = store
        .close_digest(
            tenant,
            waiting_window.id,
            &close(vec![waiting_member.1]),
            at(200),
        )
        .await
        .unwrap();
    assert!(waiting_row.is_some());
    let read: Vec<_> = store
        .digest_members(tenant, open_window.id)
        .await
        .unwrap()
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    assert_eq!(read, vec![open_member.1]);

    store
        .delete_destination(tenant, hook, AuditActor::System, at(301))
        .await
        .unwrap();

    let closed = store
        .close_digest(tenant, open_window.id, &close(read), at(302))
        .await;
    assert!(matches!(closed, Err(StoreError::NotFound)), "{closed:?}");
    assert_eq!(store.next_due(tenant, hook).await.unwrap(), None);
    let off = DeliveryStatus::Skipped(SkipReason::DestinationOff);
    assert_eq!(
        status_of(&store, tenant, open_member.0, open_member.1).await,
        off
    );
    let far = UtcMillis::from_millis(i64::MAX);
    let due = store.due_digests(far).await.unwrap();
    assert!(
        due.iter().all(|window| window.destination != hook),
        "{due:?}"
    );
    for (window, (alert, member)) in [(sent_window, sent_member), (waiting_window, waiting_member)]
    {
        let kept = DeliveryStatus::Digested {
            digest: window.id,
            cause: DigestCause::Route,
        };
        assert_eq!(status_of(&store, tenant, alert, member).await, kept);
        let frozen: Vec<_> = store
            .digest_members(tenant, window.id)
            .await
            .unwrap()
            .into_iter()
            .map(|member| member.delivery)
            .collect();
        assert_eq!(frozen, vec![member]);
    }
}

/// Deleting a destination finalizes only its own tenant's rows and windows: another tenant's rows
/// and open window for a destination of the same id stay as they were.
#[tokio::test]
async fn deleting_a_destination_leaves_another_tenants_rows_alone() {
    let (_backend, store, tenant) = crate::u12_rules::open().await;
    let hook = webhook(&store, tenant).await;
    let other = crate::u12_rules::other_tenant(&store).await;
    let to = (hook, DestinationKind::Webhook, 1);
    let theirs = fire_to(&store, other, to, at(0)).await;
    let window = DigestWindow::closing(hook, at(300));
    let member = commit_row(
        &store,
        other,
        to,
        digested(window, DigestCause::Route),
        at(0),
    )
    .await;

    store
        .delete_destination(tenant, hook, AuditActor::System, at(1))
        .await
        .unwrap();

    assert_eq!(store.next_due(other, hook).await.unwrap(), Some(at(0)));
    let (_, seen) = claim_rows(&store, other, hook, at(0)).await;
    assert_eq!(seen, vec![theirs]);
    let kept = DeliveryStatus::Digested {
        digest: window.id,
        cause: DigestCause::Route,
    };
    assert_eq!(status_of(&store, other, member.0, member.1).await, kept);
    let due = store.due_digests(at(300)).await.unwrap();
    assert!(
        due.iter()
            .any(|due| due.tenant == other && due.digest == window.id),
        "{due:?}"
    );
}

/// One simulated destination: alerts whose transitions are sent now or digested (route, flood,
/// quiet), a receiver that answers 503 now and then, and a closer that sometimes sees a
/// transition commit between its read and its close.
struct Simulation {
    store: SqliteStore,
    tenant: TenantId,
    destination: DestinationId,
    rule: RuleId,
    random: XorShift64,
    now: UtcMillis,
    /// Each alert's fact and its latest transition number.
    alerts: Vec<(FactKey, u32)>,
    token: ClaimToken,
    /// Digest rows the closer made, and every row the receiver accepted.
    digests: Vec<DeliveryId>,
    accepted: Vec<DeliveryId>,
}

type SimResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CADENCE: Duration = Duration::from_secs(600);

/// `n` as a bound; `n` is a non-zero constant in every caller.
const fn bound(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}

impl Simulation {
    fn chance(&mut self, percent: u64) -> bool {
        self.random.below(bound(100)) < percent
    }

    fn pick(&mut self, len: usize) -> usize {
        NonZeroUsize::new(len).map_or(0, |len| self.random.index_below(len))
    }

    fn later(&mut self, min_seconds: u64, spread: u64) -> UtcMillis {
        let seconds = min_seconds + self.random.below(bound(spread));
        self.now.saturating_add(Duration::from_secs(seconds))
    }

    /// Sent now, or digested into this destination's aligned window or a quiet window.
    fn decision(&mut self) -> RouteDecision {
        let aligned = DigestWindow::aligned(self.destination, CADENCE, self.now);
        match self.pick(4) {
            0 => PUSH,
            1 => digested(aligned, DigestCause::Route),
            2 => digested(aligned, DigestCause::Flood),
            _ => {
                let quiet = self.later(60, 1_800);
                digested(
                    DigestWindow::closing(self.destination, quiet),
                    DigestCause::Quiet,
                )
            }
        }
    }

    /// A new alert, or the next transition of one.
    async fn commit_transition(&mut self) -> SimResult {
        let decision = self.decision();
        let index = self.pick(self.alerts.len());
        let fresh = self.chance(30);
        let next = self.alerts.get(index).filter(|_| !fresh).cloned();
        let item = if let Some((fact, last)) = next {
            let n = nth(last + 1);
            if let Some(alert) = self.alerts.get_mut(index) {
                alert.1 = n.get();
            }
            let next = transition(
                self.tenant,
                self.rule,
                &fact,
                n,
                TransitionKind::Updated,
                self.now,
                Severity::Warn,
            );
            let rows = deliveries(&next, &[(self.destination, decision)], self.now);
            BatchItem::Transition(new_transition(self.tenant, next, rows))
        } else {
            let fact = fact(self.now);
            let fired = transition(
                self.tenant,
                self.rule,
                &fact,
                nth(1),
                TransitionKind::Fired,
                self.now,
                Severity::Warn,
            );
            let rows = deliveries(&fired, &[(self.destination, decision)], self.now);
            self.alerts.push((fact.clone(), 1));
            BatchItem::Alert(new_alert(
                self.tenant,
                &fact,
                fired,
                AlertOrigin::Rule,
                rows,
            ))
        };
        self.store
            .commit_batch(Batch {
                items: vec![item],
                lane: BatchLane::Facts,
            })
            .await?;
        Ok(())
    }

    /// The actor: whenever `next_due` says a row is due, a claim returns one; each claimed row is
    /// accepted or, unless `always_accept`, sometimes retried after a 503.
    async fn deliver(&mut self, always_accept: bool) -> SimResult {
        let Some(due) = self.store.next_due(self.tenant, self.destination).await? else {
            return Ok(());
        };
        if due > self.now {
            return Ok(());
        }
        let claimed = self
            .store
            .claim(
                self.tenant,
                self.destination,
                &self.token,
                self.now,
                LEASE,
                nth(8),
            )
            .await?;
        assert!(
            !claimed.is_empty(),
            "next_due said {} with nothing claimable at {}",
            due.as_millis(),
            self.now.as_millis()
        );
        for row in claimed {
            let sent = self
                .store
                .mark_sent(self.tenant, row.id, &self.token, self.now)
                .await?;
            assert_eq!(sent, LeaseOutcome::Applied);
            let outcome = if always_accept || self.chance(70) {
                self.accepted.push(row.id);
                self.store
                    .complete(self.tenant, row.id, &self.token, None, self.now)
                    .await?
            } else {
                let at = self.later(30, 400);
                let error = DeliveryError::Http(503);
                self.store
                    .retry_at(self.tenant, row.id, &self.token, at, &error, self.now)
                    .await?
            };
            assert_eq!(outcome, AttemptCommit::Applied);
        }
        Ok(())
    }

    /// The closer: every due window of the destination closes into the next aligned window,
    /// sometimes with a transition committed between its read and its close.
    async fn close_due(&mut self) -> SimResult {
        let due = self.store.due_digests(self.now).await?;
        let destination = self.destination;
        for window in due.into_iter().filter(|due| due.destination == destination) {
            let next = DigestWindow::aligned(self.destination, CADENCE, self.now);
            for attempt in 0..3 {
                let read: Vec<DeliveryId> = self
                    .store
                    .digest_members(self.tenant, window.digest)
                    .await?
                    .into_iter()
                    .map(|member| member.delivery)
                    .collect();
                if attempt == 0 && self.chance(30) {
                    self.commit_transition().await?;
                }
                let decision = DigestClose {
                    members: read,
                    excluded: Vec::new(),
                    next,
                    destination_kind: DestinationKind::DiscordWebhook,
                    destination_generation: GENERATION,
                    render_spec: serde_json::json!({"class": "human"}),
                    notify: Notify::Push,
                };
                match self
                    .store
                    .close_digest(self.tenant, window.digest, &decision, self.now)
                    .await
                {
                    Ok(row) => {
                        self.digests.extend(row);
                        break;
                    }
                    Err(StoreError::Conflict) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }
}

/// Random interleavings of sends, digests, 503s and closes never strand a row: whenever
/// `next_due` says a row is due, a claim returns one, and once commits stop and every window has
/// closed, the queue drains with every row finished and every digest sent.
#[tokio::test]
async fn claim_and_next_due_never_strand_a_row() {
    for seed in 0..24 {
        let backend = SqliteBackend::default();
        let store = backend.open().await.unwrap();
        let tenant = store.ensure_default_tenant(T0).await.unwrap();
        let destination = webhook_at(&store, tenant, GENERATION).await;
        let mut sim = Simulation {
            store,
            tenant,
            destination,
            rule: RuleId::new(T0),
            random: XorShift64::new(seed),
            now: T0,
            alerts: Vec::new(),
            token: ClaimToken::new(T0),
            digests: Vec::new(),
            accepted: Vec::new(),
        };
        for _ in 0..60 {
            match sim.pick(3) {
                0 => sim.commit_transition().await.unwrap(),
                1 => sim.deliver(false).await.unwrap(),
                _ => sim.close_due().await.unwrap(),
            }
            sim.now = sim
                .now
                .saturating_add(Duration::from_secs(10 + sim.random.below(bound(240))));
        }
        // No more commits: close every window and deliver everything.
        for _ in 0..200 {
            sim.close_due().await.unwrap();
            sim.deliver(true).await.unwrap();
            let open = sim
                .store
                .due_digests(UtcMillis::from_millis(i64::MAX))
                .await
                .unwrap();
            let due = sim.store.next_due(tenant, sim.destination).await.unwrap();
            match (due, open.first()) {
                (None, None) => break,
                (Some(due), _) if due > sim.now => sim.now = due,
                (None, Some(window)) if window.closes_at > sim.now => sim.now = window.closes_at,
                _ => sim.now = sim.now.saturating_add(Duration::from_secs(1)),
            }
        }
        assert_eq!(
            sim.store.next_due(tenant, sim.destination).await.unwrap(),
            None,
            "seed {seed}"
        );
        for (fact, _) in &sim.alerts {
            let id = polyzing_core::event::alert::alert_id(tenant, sim.rule, fact);
            let detail = sim.store.alert(tenant, id).await.unwrap().unwrap();
            let stuck: Vec<_> = detail
                .deliveries
                .iter()
                .filter(|row| row.status.is_unfinished())
                .collect();
            assert!(stuck.is_empty(), "seed {seed}: unfinished rows {stuck:?}");
        }
        for digest in &sim.digests {
            assert!(
                sim.accepted.contains(digest),
                "seed {seed}: digest {digest:?} never sent"
            );
        }
    }
}
