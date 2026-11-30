//! U08: the outbox contract suite on SQLite, fake delivery actors against the real queue, and the
//! queue signal that wakes them.

use std::num::{NonZeroU64, NonZeroUsize};
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{AlertId, DeliveryId, DestinationId, RuleId, TenantId};
use polyzing_core::rules::policy::{DigestCause, DigestWindow, Notify, RouteDecision};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertOrigin, AlertStore};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::contract::alerts::{
    GENERATION, PUSH, T0, at, deliveries, digested, fact, new_alert, new_transition, nth,
    transition,
};
use polyzing_store::contract::{self, Backend, SuiteReport};
use polyzing_store::error::StoreError;
use polyzing_store::outbox::{
    ClaimToken, DeliveryError, DeliveryQueue, DeliveryStatus, DigestClose, LeaseOutcome, SkipReason,
};
use polyzing_store::rules::DestinationStore;
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::prng::XorShift64;

use crate::u06b_tenancy::SqliteBackend;

const LEASE: Duration = Duration::from_secs(60);

#[tokio::test]
async fn the_outbox_suite_passes() {
    let report = contract::run_outbox(&SqliteBackend::default()).await;
    let expected = SuiteReport {
        suite: "outbox",
        cases: 24,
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
    let config =
        crate::u12_destinations::destination(DestinationKind::Webhook, "https://hooks.test/a");
    let (gone, _) = store
        .create_destination(tenant, &config, &Limits::default(), T0)
        .await
        .unwrap();
    let (kept, _) = store
        .create_destination(tenant, &config, &Limits::default(), T0)
        .await
        .unwrap();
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
        LeaseOutcome::Applied
    );
    assert_eq!(
        store
            .retry_at(
                tenant,
                retrying.1,
                &token,
                at(100),
                &DeliveryError::Http(503)
            )
            .await
            .unwrap(),
        LeaseOutcome::Applied
    );

    store.delete_destination(tenant, gone, at(3)).await.unwrap();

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
        LeaseOutcome::Lost,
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
                    .retry_at(self.tenant, row.id, &self.token, at, &error)
                    .await?
            };
            assert_eq!(outcome, LeaseOutcome::Applied);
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
        let mut sim = Simulation {
            store,
            tenant,
            destination: DestinationId::new(T0),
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
