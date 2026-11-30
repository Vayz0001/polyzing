//! U08: the outbox contract suite on SQLite, fake delivery actors against the real queue, and the
//! queue signal that wakes them.

use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::ids::{DestinationId, RuleId};
use polyzing_core::rules::policy::{DigestCause, DigestWindow, Notify};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertOrigin, AlertStore};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::contract::alerts::{
    GENERATION, PUSH, T0, at, deliveries, digested, fact, new_alert, nth, transition,
};
use polyzing_store::contract::{self, Backend, SuiteReport};
use polyzing_store::outbox::{
    ClaimToken, DeliveryError, DeliveryQueue, DeliveryStatus, DigestClose, LeaseOutcome, SkipReason,
};
use polyzing_store::tenancy::TenantStore;

use crate::u06b_tenancy::SqliteBackend;

const LEASE: Duration = Duration::from_secs(60);

#[tokio::test]
async fn the_outbox_suite_passes() {
    let report = contract::run_outbox(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "outbox",
        cases: 20,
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
    let destination = DestinationId::new(T0);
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
                        )
                        .await
                } else {
                    store.complete(tenant, row.id, token, None, now).await
                };
                assert_eq!(outcome.unwrap(), LeaseOutcome::Applied);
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
    let destination = DestinationId::new(T0);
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
        LeaseOutcome::Lost
    );
    assert_eq!(
        store
            .complete(tenant, id, &next, None, at(62))
            .await
            .unwrap(),
        LeaseOutcome::Applied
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
    let destination = DestinationId::new(T0);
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
