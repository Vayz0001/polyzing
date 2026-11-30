//! U08: the outbox contract suite on SQLite, and fake delivery actors against the real queue.

use polyzing_store::contract::{self, SuiteReport};
use std::time::Duration;

use crate::u06b_tenancy::SqliteBackend;
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::ids::{DestinationId, RuleId};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertOrigin, AlertStore};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::contract::Backend;
use polyzing_store::contract::alerts::{
    PUSH, T0, at, deliveries, fact, new_alert, nth, transition,
};
use polyzing_store::outbox::{
    ClaimToken, DeliveryError, DeliveryQueue, DeliveryStatus, LeaseOutcome,
};
use polyzing_store::tenancy::TenantStore;

#[tokio::test]
async fn the_outbox_suite_passes() {
    let report = contract::run_outbox(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "outbox",
        cases: 13,
    };
    assert_eq!(report.map_err(|failure| failure.to_string()), Ok(expected));
}

const LEASE: Duration = Duration::from_secs(60);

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
