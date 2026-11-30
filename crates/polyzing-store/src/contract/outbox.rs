//! The outbox contract suite: the delivery queue and digest windows (U08).

use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::{AlertTransition, TransitionKind};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{DeliveryId, DestinationId, MuteId, RuleId, TenantId};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use serde_json::json;

use crate::alerts::{AlertOrigin, AlertStore};
use crate::batch::{BatchCommitter, BatchItem};
use crate::contract::alerts::{
    GENERATION, PUSH, T0, at, commit, deliveries, digested, fact, new_alert, new_transition, nth,
    stopped, tenant, transition,
};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::{StoreError, StoreResult};
use crate::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue, DeliveryStatus,
    DigestClose, LeaseOutcome, SkipReason,
};
use crate::tenancy::TenantStore;
use crate::usage::UsageStore;

/// The lease every claim takes.
const LEASE: Duration = Duration::from_secs(60);

/// The ids of claimed rows.
fn ids(claimed: &[ClaimedDelivery]) -> Vec<DeliveryId> {
    claimed.iter().map(|row| row.id).collect()
}

/// One alert on a fresh fact, fired with one delivery row.
struct Fired {
    fact: FactKey,
    transition: AlertTransition,
    delivery: DeliveryId,
}

/// Where fixture alerts go: a tenant's rule routing to one destination.
#[derive(Clone, Copy)]
struct Target {
    tenant: TenantId,
    rule: RuleId,
    destination: DestinationId,
}

async fn fire<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    target: &Target,
    decision: RouteDecision,
    fired_at: UtcMillis,
    due: UtcMillis,
) -> Result<Fired, ContractFailure> {
    let Target {
        tenant,
        rule,
        destination,
    } = *target;
    let fact = fact(fired_at);
    let fired = transition(
        tenant,
        rule,
        &fact,
        nth(1),
        TransitionKind::Fired,
        fired_at,
        Severity::Warn,
    );
    let rows = deliveries(&fired, &[(destination, decision)], due);
    let delivery = rows
        .first()
        .map(|row| row.id)
        .ok_or_else(|| suite.failure("a row", "none"))?;
    commit(
        suite,
        store,
        vec![BatchItem::Alert(new_alert(
            tenant,
            &fact,
            fired.clone(),
            AlertOrigin::Rule,
            rows,
        ))],
    )
    .await?;
    Ok(Fired {
        fact,
        transition: fired,
        delivery,
    })
}

/// The status of the tenant's delivery row `delivery` of alert `fired`, with its attempts.
async fn status<S: AlertStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    fired: &Fired,
    delivery: DeliveryId,
) -> Result<Option<(DeliveryStatus, u32)>, ContractFailure> {
    let detail = suite.ok(
        "alert",
        store.alert(tenant, fired.transition.alert_id).await,
    )?;
    Ok(detail.and_then(|detail| {
        detail
            .deliveries
            .into_iter()
            .find(|row| row.id == delivery)
            .map(|row| (row.status, row.attempts))
    }))
}

async fn usage_of<S: UsageStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    metric: UsageMetric,
) -> Result<u64, ContractFailure> {
    let rows = suite.ok("usage", store.usage(tenant, T0, at(86_400)).await)?;
    Ok(rows
        .iter()
        .filter(|row| row.metric == metric)
        .map(|row| row.value)
        .sum())
}

fn close(members: Vec<DeliveryId>, excluded: Vec<(DeliveryId, RouteOutcome)>) -> DigestClose {
    DigestClose {
        members,
        excluded,
        destination_kind: DestinationKind::DiscordWebhook,
        destination_generation: GENERATION,
        render_spec: json!({"digest": true}),
        notify: Notify::Silent,
    }
}

fn lease_outcome(
    suite: &Suite,
    what: &str,
    expected: LeaseOutcome,
    found: StoreResult<LeaseOutcome>,
) -> Result<(), ContractFailure> {
    let found = suite.ok(what, found)?;
    suite.eq(what, &expected, &found)
}

/// Runs the outbox suite against `backend`: claims take due rows and expired leases only; a stale
/// holder's writes are `Lost` and change nothing; a correction is not claimable while its firing is
/// unfinished; `attempts` counts only `mark_sent`; `release_all_leases` makes leased rows due now;
/// a digest closes once and an empty window yields no row; skipped rows re-queue; two-tenant
/// isolation of every read.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_outbox<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: AlertStore + BatchCommitter + DeliveryQueue + TenantStore + UsageStore,
{
    let mut suite = Suite::new("outbox");
    let store = suite.ok("open", backend.open().await)?;
    let a = tenant(&suite, &store, "alpha").await?;
    let b = tenant(&suite, &store, "beta").await?;
    let rule = RuleId::new(T0);
    let d = DestinationId::new(T0);
    let max = nth(10);
    let ta = Target {
        tenant: a,
        rule,
        destination: d,
    };
    let tb = Target {
        tenant: b,
        rule,
        destination: d,
    };

    suite.case("claims take due rows only");
    let x1 = fire(&suite, &store, &ta, PUSH, at(0), at(10)).await?;
    let token = ClaimToken::new(at(0));
    let claimed = suite.ok("claim", store.claim(a, d, &token, at(9), LEASE, max).await)?;
    suite.eq("rows claimed before they are due", &0, &claimed.len())?;
    let due = suite.ok("next_due", store.next_due(a, d).await)?;
    suite.eq("next due", &Some(at(10)), &due)?;
    let claimed = suite.ok("claim", store.claim(a, d, &token, at(10), LEASE, max).await)?;
    let [row] = claimed.as_slice() else {
        return Err(suite.failure("one claimed row", format_args!("{claimed:?}")));
    };
    suite.eq("id", &x1.delivery, &row.id)?;
    suite.eq("generation", &Some(GENERATION), &row.destination_generation)?;
    suite.eq(
        "render spec",
        &json!({"style": "compact", "n": 1}),
        &row.render_spec,
    )?;
    suite.eq("notify", &Notify::Push, &row.notify)?;
    suite.eq("attempts", &0, &row.attempts)?;
    suite.eq("lease", &at(70), &row.lease_until)?;
    suite.eq(
        "content",
        &DeliveryContent::Transition(x1.transition.clone()),
        &row.content,
    )?;
    let due = suite.ok("next_due", store.next_due(a, d).await)?;
    suite.eq("next due while leased", &Some(at(70)), &due)?;

    suite.case("attempts count only mark_sent");
    lease_outcome(
        &suite,
        "renew",
        LeaseOutcome::Applied,
        store.renew(a, x1.delivery, &token, at(100)).await,
    )?;
    suite.eq(
        "after renew",
        &Some((DeliveryStatus::Leased, 0)),
        &status(&suite, &store, a, &x1, x1.delivery).await?,
    )?;
    lease_outcome(
        &suite,
        "mark_sent",
        LeaseOutcome::Applied,
        store.mark_sent(a, x1.delivery, &token, at(11)).await,
    )?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store.complete(a, x1.delivery, &token, None, at(12)).await,
    )?;
    suite.eq(
        "after complete",
        &Some((DeliveryStatus::Sent, 1)),
        &status(&suite, &store, a, &x1, x1.delivery).await?,
    )?;
    lease_outcome(
        &suite,
        "complete again",
        LeaseOutcome::Lost,
        store.complete(a, x1.delivery, &token, None, at(12)).await,
    )?;
    suite.eq(
        "deliveries ok",
        &1,
        &usage_of(&suite, &store, a, UsageMetric::DeliveriesOk).await?,
    )?;
    suite.eq(
        "webhook attempts",
        &1,
        &usage_of(&suite, &store, a, UsageMetric::WebhookAttempts).await?,
    )?;
    let due = suite.ok("next_due", store.next_due(a, d).await)?;
    suite.eq("next due with nothing queued", &None, &due)?;

    suite.case("a correction waits for its unfinished firing");
    let x2 = fire(&suite, &store, &ta, PUSH, at(20), at(20)).await?;
    let fix = transition(
        a,
        rule,
        &x2.fact,
        nth(2),
        TransitionKind::Retracted,
        at(21),
        Severity::Warn,
    );
    let fix_rows = deliveries(&fix, &[(d, PUSH)], at(21));
    let fix_id = fix_rows
        .first()
        .map(|row| row.id)
        .ok_or_else(|| suite.failure("a row", "none"))?;
    commit(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(
            a,
            fix.clone(),
            fix_rows,
        ))],
    )
    .await?;
    let token = ClaimToken::new(at(30));
    let claimed = suite.ok("claim", store.claim(a, d, &token, at(30), LEASE, max).await)?;
    suite.eq("only the firing", &vec![x2.delivery], &ids(&claimed))?;
    lease_outcome(
        &suite,
        "retry_at",
        LeaseOutcome::Applied,
        store
            .retry_at(a, x2.delivery, &token, at(300), &DeliveryError::Http(503))
            .await,
    )?;
    let claimed = suite.ok("claim", store.claim(a, d, &token, at(60), LEASE, max).await)?;
    suite.eq("nothing while the firing retries", &0, &claimed.len())?;
    let due = suite.ok("next_due", store.next_due(a, d).await)?;
    suite.eq("next due is the firing's retry", &Some(at(300)), &due)?;
    suite.eq(
        "the firing's status",
        &Some((DeliveryStatus::Retrying(Some(DeliveryError::Http(503))), 0)),
        &status(&suite, &store, a, &x2, x2.delivery).await?,
    )?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(300), LEASE, max).await,
    )?;
    suite.eq("the firing again", &vec![x2.delivery], &ids(&claimed))?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store.complete(a, x2.delivery, &token, None, at(301)).await,
    )?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(301), LEASE, max).await,
    )?;
    suite.eq("then the correction", &vec![fix_id], &ids(&claimed))?;
    let content = claimed.first().map(|row| row.content.clone());
    suite.eq(
        "the correction's content",
        &Some(DeliveryContent::Transition(fix)),
        &content,
    )?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store.complete(a, fix_id, &token, None, at(302)).await,
    )?;

    suite.case("an expired lease is reclaimed and the stale holder is fenced");
    let x3 = fire(&suite, &store, &ta, PUSH, at(400), at(400)).await?;
    let stale = ClaimToken::new(at(400));
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &stale, at(400), LEASE, max).await,
    )?;
    suite.eq("first holder", &vec![x3.delivery], &ids(&claimed))?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, d, &ClaimToken::new(at(459)), at(459), LEASE, max)
            .await,
    )?;
    suite.eq("a live lease is not reclaimed", &0, &claimed.len())?;
    lease_outcome(
        &suite,
        "mark_sent past the lease",
        LeaseOutcome::Lost,
        store.mark_sent(a, x3.delivery, &stale, at(460)).await,
    )?;
    let fresh = ClaimToken::new(at(460));
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &fresh, at(460), LEASE, max).await,
    )?;
    suite.eq("second holder", &vec![x3.delivery], &ids(&claimed))?;
    let error = DeliveryError::Timeout;
    lease_outcome(
        &suite,
        "stale mark_sent",
        LeaseOutcome::Lost,
        store.mark_sent(a, x3.delivery, &stale, at(461)).await,
    )?;
    lease_outcome(
        &suite,
        "stale complete",
        LeaseOutcome::Lost,
        store.complete(a, x3.delivery, &stale, None, at(461)).await,
    )?;
    lease_outcome(
        &suite,
        "stale retry_at",
        LeaseOutcome::Lost,
        store
            .retry_at(a, x3.delivery, &stale, at(461), &error)
            .await,
    )?;
    lease_outcome(
        &suite,
        "stale fail",
        LeaseOutcome::Lost,
        store.fail(a, x3.delivery, &stale, &error, at(461)).await,
    )?;
    lease_outcome(
        &suite,
        "stale expire",
        LeaseOutcome::Lost,
        store.expire(a, x3.delivery, &stale, at(461)).await,
    )?;
    lease_outcome(
        &suite,
        "stale skip",
        LeaseOutcome::Lost,
        store
            .skip(a, x3.delivery, &stale, &SkipReason::DestinationOff, at(461))
            .await,
    )?;
    lease_outcome(
        &suite,
        "stale renew",
        LeaseOutcome::Lost,
        store.renew(a, x3.delivery, &stale, at(900)).await,
    )?;
    suite.eq(
        "untouched by the stale holder",
        &Some((DeliveryStatus::Leased, 0)),
        &status(&suite, &store, a, &x3, x3.delivery).await?,
    )?;
    lease_outcome(
        &suite,
        "mark_sent",
        LeaseOutcome::Applied,
        store.mark_sent(a, x3.delivery, &fresh, at(462)).await,
    )?;
    let external = "msg-1"
        .parse()
        .map_err(|error| suite.failure("an external id", error))?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store
            .complete(a, x3.delivery, &fresh, Some(&external), at(463))
            .await,
    )?;
    let detail = suite.ok("alert", store.alert(a, x3.transition.alert_id).await)?;
    let external_id = detail.and_then(|detail| {
        detail
            .deliveries
            .first()
            .and_then(|row| row.external_id.clone())
    });
    suite.eq("external id", &Some(external), &external_id)?;

    suite.case("release_all_leases makes leased rows due now");
    let x4 = fire(&suite, &store, &ta, PUSH, at(500), at(500)).await?;
    let x5 = fire(&suite, &store, &tb, PUSH, at(500), at(500)).await?;
    let token = ClaimToken::new(at(500));
    suite.ok(
        "claim",
        store.claim(a, d, &token, at(500), LEASE, max).await,
    )?;
    suite.ok(
        "claim",
        store.claim(b, d, &token, at(500), LEASE, max).await,
    )?;
    let released = suite.ok(
        "release_all_leases",
        store.release_all_leases(at(501)).await,
    )?;
    suite.eq("released", &2, &released)?;
    suite.eq(
        "after release",
        &Some((DeliveryStatus::Retrying(None), 0)),
        &status(&suite, &store, a, &x4, x4.delivery).await?,
    )?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, d, &ClaimToken::new(at(501)), at(501), LEASE, max)
            .await,
    )?;
    suite.eq("due at once", &vec![x4.delivery], &ids(&claimed))?;
    lease_outcome(
        &suite,
        "old token",
        LeaseOutcome::Lost,
        store.complete(a, x4.delivery, &token, None, at(502)).await,
    )?;
    let released = suite.ok(
        "release_all_leases",
        store.release_all_leases(at(502)).await,
    )?;
    suite.eq("released again", &1, &released)?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(502), LEASE, max).await,
    )?;
    suite.eq("a's row again", &vec![x4.delivery], &ids(&claimed))?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store.complete(a, x4.delivery, &token, None, at(503)).await,
    )?;
    let claimed = suite.ok(
        "claim",
        store.claim(b, d, &token, at(502), LEASE, max).await,
    )?;
    suite.eq("b's row", &vec![x5.delivery], &ids(&claimed))?;

    suite.case("fail and expire are final and counted");
    let token = ClaimToken::new(at(600));
    let failing = fire(&suite, &store, &tb, PUSH, at(600), at(600)).await?;
    let claimed = suite.ok(
        "claim",
        store.claim(b, d, &token, at(600), LEASE, max).await,
    )?;
    suite.eq("rows", &vec![x5.delivery, failing.delivery], &ids(&claimed))?;
    lease_outcome(
        &suite,
        "fail",
        LeaseOutcome::Applied,
        store
            .fail(
                b,
                failing.delivery,
                &token,
                &DeliveryError::Http(404),
                at(601),
            )
            .await,
    )?;
    lease_outcome(
        &suite,
        "expire",
        LeaseOutcome::Applied,
        store.expire(b, x5.delivery, &token, at(601)).await,
    )?;
    suite.eq(
        "failed",
        &Some((DeliveryStatus::Failed(DeliveryError::Http(404)), 0)),
        &status(&suite, &store, b, &failing, failing.delivery).await?,
    )?;
    suite.eq(
        "expired",
        &Some((DeliveryStatus::Expired, 0)),
        &status(&suite, &store, b, &x5, x5.delivery).await?,
    )?;
    let claimed = suite.ok(
        "claim",
        store.claim(b, d, &token, at(10_000), LEASE, max).await,
    )?;
    suite.eq("nothing left", &0, &claimed.len())?;
    suite.eq(
        "deliveries failed",
        &2,
        &usage_of(&suite, &store, b, UsageMetric::DeliveriesFailed).await?,
    )?;

    suite.case("a skipped row re-queues for the destination as it is now");
    let token = ClaimToken::new(at(700));
    let x6 = fire(&suite, &store, &ta, PUSH, at(700), at(700)).await?;
    suite.ok(
        "claim",
        store.claim(a, d, &token, at(700), LEASE, max).await,
    )?;
    lease_outcome(
        &suite,
        "skip",
        LeaseOutcome::Applied,
        store
            .skip(
                a,
                x6.delivery,
                &token,
                &SkipReason::DestinationChanged,
                at(701),
            )
            .await,
    )?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(b, d, at(702)).await,
    )?;
    suite.eq("another tenant's rows", &0, &requeued)?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, d, at(702)).await,
    )?;
    suite.eq("requeued", &1, &requeued)?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(702), LEASE, max).await,
    )?;
    let generation = claimed.first().map(|row| row.destination_generation);
    suite.eq("generation after a replay", &Some(None), &generation)?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store.complete(a, x6.delivery, &token, None, at(703)).await,
    )?;

    suite.case("rows stopped at commit are never claimed");
    let mute = MuteId::new(T0);
    let muted = fire(
        &suite,
        &store,
        &ta,
        stopped(RouteOutcome::Muted(mute)),
        at(800),
        at(800),
    )
    .await?;
    let skipped = fire(
        &suite,
        &store,
        &ta,
        stopped(RouteOutcome::Skipped),
        at(800),
        at(800),
    )
    .await?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(10_000), LEASE, max).await,
    )?;
    suite.eq("claimed", &0, &claimed.len())?;
    suite.eq(
        "muted",
        &Some((DeliveryStatus::Muted(mute), 0)),
        &status(&suite, &store, a, &muted, muted.delivery).await?,
    )?;
    suite.eq(
        "skipped",
        &Some((DeliveryStatus::Skipped(SkipReason::DestinationOff), 0)),
        &status(&suite, &store, a, &skipped, skipped.delivery).await?,
    )?;

    suite.case("a digest closes once and sends its members");
    let window = DigestWindow::aligned(d, Duration::from_secs(3_600), at(1_000));
    let m1 = fire(
        &suite,
        &store,
        &ta,
        digested(window, DigestCause::Route),
        at(1_000),
        at(1_000),
    )
    .await?;
    let m2 = fire(
        &suite,
        &store,
        &ta,
        digested(window, DigestCause::Route),
        at(1_001),
        at(1_001),
    )
    .await?;
    let early = UtcMillis::from_millis(window.closes_at.as_millis() - 1);
    let due = suite.ok("due_digests", store.due_digests(early).await)?;
    suite.eq("due before the close", &0, &due.len())?;
    let due = suite.ok("due_digests", store.due_digests(window.closes_at).await)?;
    let found: Vec<_> = due
        .iter()
        .map(|due| (due.tenant, due.destination, due.digest, due.closes_at))
        .collect();
    suite.eq(
        "due at the close",
        &vec![(a, d, window.id, window.closes_at)],
        &found,
    )?;
    let members = suite.ok("digest_members", store.digest_members(a, window.id).await)?;
    let read: Vec<_> = members.iter().map(|member| member.delivery).collect();
    suite.eq("members", &vec![m1.delivery, m2.delivery], &read)?;
    let decision = close(read.clone(), Vec::new());
    let sent = suite.ok(
        "close_digest",
        store
            .close_digest(a, window.id, &decision, window.closes_at)
            .await,
    )?;
    let Some(digest_row) = sent else {
        return Err(suite.failure("a digest delivery row", "None"));
    };
    let again = suite.ok(
        "close_digest",
        store
            .close_digest(a, window.id, &decision, window.closes_at)
            .await,
    )?;
    suite.eq("closing again", &None, &again)?;
    let due = suite.ok("due_digests", store.due_digests(window.closes_at).await)?;
    suite.eq("due after the close", &0, &due.len())?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, d, &token, window.closes_at, LEASE, max)
            .await,
    )?;
    let [row] = claimed.as_slice() else {
        return Err(suite.failure("the digest row", format_args!("{claimed:?}")));
    };
    suite.eq("digest row id", &digest_row, &row.id)?;
    suite.eq("digest notify", &Notify::Silent, &row.notify)?;
    let DeliveryContent::Digest { digest, members } = &row.content else {
        return Err(suite.failure("a digest", format_args!("{:?}", row.content)));
    };
    suite.eq("digest", &window.id, digest)?;
    let sent: Vec<_> = members
        .iter()
        .map(|member| member.transition.clone())
        .collect();
    suite.eq(
        "digest members",
        &vec![m1.transition.clone(), m2.transition.clone()],
        &sent,
    )?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store
            .complete(a, row.id, &token, None, window.closes_at)
            .await,
    )?;

    suite.case("a window whose members were all excluded sends nothing");
    let quiet = DigestWindow::closing(d, at(5_000));
    let lone = fire(
        &suite,
        &store,
        &ta,
        digested(quiet, DigestCause::Quiet),
        at(2_000),
        at(2_000),
    )
    .await?;
    let decision = close(
        vec![lone.delivery],
        vec![(lone.delivery, RouteOutcome::Muted(mute))],
    );
    let sent = suite.ok(
        "close_digest",
        store.close_digest(a, quiet.id, &decision, at(5_000)).await,
    )?;
    suite.eq("digest row", &None, &sent)?;
    suite.eq(
        "the member",
        &Some((DeliveryStatus::Muted(mute), 0)),
        &status(&suite, &store, a, &lone, lone.delivery).await?,
    )?;
    let pending = close(
        Vec::new(),
        vec![(lone.delivery, RouteOutcome::Pending(Notify::Push))],
    );
    let window2 = DigestWindow::closing(d, at(5_001));
    fire(
        &suite,
        &store,
        &ta,
        digested(window2, DigestCause::Route),
        at(2_001),
        at(2_001),
    )
    .await?;
    match store.close_digest(a, window2.id, &pending, at(5_001)).await {
        Err(StoreError::Backend(_)) => {}
        other => {
            return Err(suite.failure(
                "an excluded member needs a final outcome",
                format_args!("{other:?}"),
            ));
        }
    }

    suite.case("members joining after the read carry over to the next window");
    let window = DigestWindow::closing(d, at(6_000));
    let early = fire(
        &suite,
        &store,
        &ta,
        digested(window, DigestCause::Route),
        at(3_000),
        at(3_000),
    )
    .await?;
    let read = suite.ok("digest_members", store.digest_members(a, window.id).await)?;
    let late = fire(
        &suite,
        &store,
        &ta,
        digested(window, DigestCause::Route),
        at(3_001),
        at(3_001),
    )
    .await?;
    let read: Vec<_> = read.iter().map(|member| member.delivery).collect();
    let sent = suite.ok(
        "close_digest",
        store
            .close_digest(a, window.id, &close(read, Vec::new()), at(6_000))
            .await,
    )?;
    suite.eq("a digest row", &true, &sent.is_some())?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(6_000), LEASE, max).await,
    )?;
    for row in &claimed {
        lease_outcome(
            &suite,
            "complete",
            LeaseOutcome::Applied,
            store.complete(a, row.id, &token, None, at(6_000)).await,
        )?;
    }
    let frozen: Vec<_> = claimed
        .into_iter()
        .flat_map(|row| match row.content {
            DeliveryContent::Digest { members, .. } => {
                members.into_iter().map(|member| member.delivery).collect()
            }
            DeliveryContent::Transition(_) => Vec::new(),
        })
        .collect();
    suite.eq("frozen members", &vec![early.delivery], &frozen)?;
    let due = suite.ok("due_digests", store.due_digests(at(6_000)).await)?;
    let next = due
        .iter()
        .find(|due| due.digest != window2.id)
        .map(|due| due.digest);
    let Some(next) = next else {
        return Err(suite.failure("the next window due", format_args!("{due:?}")));
    };
    let carried: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, next).await)?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    suite.eq("carried over", &vec![late.delivery], &carried)?;
    let late_joiner = fire(
        &suite,
        &store,
        &ta,
        digested(window, DigestCause::Route),
        at(3_002),
        at(3_002),
    )
    .await?;
    let carried: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, next).await)?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    suite.eq(
        "a row for a closed window joins the next",
        &vec![late.delivery, late_joiner.delivery],
        &carried,
    )?;

    suite.case("a correction joins its firing's open window even past its close time");
    let firing_window = DigestWindow::closing(d, at(7_000));
    let firing = fire(
        &suite,
        &store,
        &ta,
        digested(firing_window, DigestCause::Route),
        at(4_000),
        at(4_000),
    )
    .await?;
    let later_window = DigestWindow::closing(d, at(8_000));
    let fix = transition(
        a,
        rule,
        &firing.fact,
        nth(2),
        TransitionKind::Retracted,
        at(7_100),
        Severity::Warn,
    );
    let rows = deliveries(
        &fix,
        &[(d, digested(later_window, DigestCause::Correction))],
        at(7_100),
    );
    let fix_id = rows
        .first()
        .map(|row| row.id)
        .ok_or_else(|| suite.failure("a row", "none"))?;
    commit(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(a, fix, rows))],
    )
    .await?;
    let members: Vec<_> = suite
        .ok(
            "digest_members",
            store.digest_members(a, firing_window.id).await,
        )?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    suite.eq(
        "the firing's window",
        &vec![firing.delivery, fix_id],
        &members,
    )?;
    let members = suite.ok(
        "digest_members",
        store.digest_members(a, later_window.id).await,
    )?;
    suite.eq("the later window", &0, &members.len())?;

    suite.case("each tenant reads and fences only its own rows");
    let token = ClaimToken::new(at(9_000));
    let x7 = fire(&suite, &store, &ta, PUSH, at(9_000), at(9_000)).await?;
    let claimed = suite.ok(
        "claim",
        store.claim(b, d, &token, at(9_000), LEASE, max).await,
    )?;
    suite.eq("b claims none of a's rows", &0, &claimed.len())?;
    let due = suite.ok("next_due", store.next_due(b, d).await)?;
    suite.eq("b's next due", &None, &due)?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(9_000), LEASE, max).await,
    )?;
    suite.eq("a's row", &vec![x7.delivery], &ids(&claimed))?;
    lease_outcome(
        &suite,
        "b's mark_sent",
        LeaseOutcome::Lost,
        store.mark_sent(b, x7.delivery, &token, at(9_001)).await,
    )?;
    lease_outcome(
        &suite,
        "b's complete",
        LeaseOutcome::Lost,
        store
            .complete(b, x7.delivery, &token, None, at(9_001))
            .await,
    )?;
    let members = suite.ok(
        "digest_members",
        store.digest_members(b, firing_window.id).await,
    )?;
    suite.eq("b's view of a's window", &0, &members.len())?;
    match store
        .close_digest(
            b,
            firing_window.id,
            &close(Vec::new(), Vec::new()),
            at(9_001),
        )
        .await
    {
        Err(StoreError::NotFound) => {}
        other => return Err(suite.failure("StoreError::NotFound", format_args!("{other:?}"))),
    }

    Ok(suite.passed())
}
