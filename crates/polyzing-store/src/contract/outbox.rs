//! The outbox contract suite: the delivery queue and digest windows (U08).

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::{AlertTransition, TransitionKind};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::{alert_v1, canonical};
use polyzing_core::ids::{DeliveryId, DestinationId, EventId, MuteId, RuleId, TenantId};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use serde_json::json;

use crate::alerts::{AlertOrigin, AlertStore};
use crate::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use crate::contract::alerts::{
    GENERATION, PUSH, T0, at, commit, deliveries, digested, fact, new_alert, new_transition, nth,
    stopped, tenant, transition,
};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::{StoreError, StoreResult};
use crate::events::{EventOrigin, NewEvent};
use crate::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue, DeliveryStatus,
    DigestClose, FailureStreak, LeaseOutcome, SkipReason,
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
    fire_with(suite, store, target, (decision, GENERATION), fired_at, due).await
}

/// [`fire`] with the row committed for destination generation `decision.1`.
async fn fire_with<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    target: &Target,
    decision: (RouteDecision, u64),
    fired_at: UtcMillis,
    due: UtcMillis,
) -> Result<Fired, ContractFailure> {
    let (decision, generation) = decision;
    let row = (decision, generation, DestinationKind::Webhook);
    fire_row(suite, store, target, row, fired_at, due).await
}

/// [`fire`] with the row committed for destination generation `row.1` of a destination of kind
/// `row.2`.
async fn fire_row<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    target: &Target,
    row: (RouteDecision, u64, DestinationKind),
    fired_at: UtcMillis,
    due: UtcMillis,
) -> Result<Fired, ContractFailure> {
    let (decision, generation, kind) = row;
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
    let mut rows = deliveries(&fired, &[(destination, decision)], due);
    for row in &mut rows {
        row.destination_generation = generation;
        row.destination_kind = kind;
    }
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

/// The window of `destination` an hour after `window`, as a closer's policy would name it.
fn successor(destination: DestinationId, window: DigestWindow) -> DigestWindow {
    DigestWindow::closing(
        destination,
        window.closes_at.saturating_add(Duration::from_secs(3_600)),
    )
}

fn close(
    next: DigestWindow,
    members: Vec<DeliveryId>,
    excluded: Vec<(DeliveryId, RouteOutcome)>,
) -> DigestClose {
    DigestClose {
        members,
        excluded,
        next,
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

/// The ids of the rows a claim at `now` leases.
async fn claim_ids<S: DeliveryQueue>(
    suite: &Suite,
    store: &S,
    target: &Target,
    token: &ClaimToken,
    now: UtcMillis,
) -> Result<Vec<DeliveryId>, ContractFailure> {
    let claimed = suite.ok(
        "claim",
        store
            .claim(
                target.tenant,
                target.destination,
                token,
                now,
                LEASE,
                nth(10),
            )
            .await,
    )?;
    Ok(ids(&claimed))
}

/// Completes every row in `rows` under `token`.
async fn complete_all<S: DeliveryQueue>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    rows: &[DeliveryId],
    token: &ClaimToken,
    now: UtcMillis,
) -> Result<(), ContractFailure> {
    for row in rows {
        lease_outcome(
            suite,
            "complete",
            LeaseOutcome::Applied,
            store.complete(tenant, *row, token, None, now).await,
        )?;
    }
    Ok(())
}

/// Commits transition `kind.0` of `fired`'s alert, of kind `kind.1` at severity `kind.2`, with
/// one row decided `decision`, and returns the row.
async fn correct<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    target: &Target,
    fired: &Fired,
    kind: (NonZeroU32, TransitionKind, Severity),
    decision: RouteDecision,
    at: UtcMillis,
) -> Result<DeliveryId, ContractFailure> {
    let fix = transition(
        target.tenant,
        target.rule,
        &fired.fact,
        kind.0,
        kind.1,
        at,
        kind.2,
    );
    let rows = deliveries(&fix, &[(target.destination, decision)], at);
    let row = rows
        .first()
        .map(|row| row.id)
        .ok_or_else(|| suite.failure("a row", "none"))?;
    commit(
        suite,
        store,
        vec![BatchItem::Transition(new_transition(
            target.tenant,
            fix,
            rows,
        ))],
    )
    .await?;
    Ok(row)
}

/// Drives an actor whose receiver accepts everything until the destination has nothing queued:
/// whenever `next_due` names a time, a claim then returns at least one row. Returns the rows
/// sent, in order.
async fn drain<S: DeliveryQueue>(
    suite: &Suite,
    store: &S,
    target: &Target,
    token: &ClaimToken,
    from: UtcMillis,
) -> Result<Vec<DeliveryId>, ContractFailure> {
    let mut now = from;
    let mut sent = Vec::new();
    for _ in 0..32 {
        let due = suite.ok(
            "next_due",
            store.next_due(target.tenant, target.destination).await,
        )?;
        let Some(due) = due else {
            return Ok(sent);
        };
        now = now.max(due);
        let claimed = claim_ids(suite, store, target, token, now).await?;
        if claimed.is_empty() {
            return Err(suite.failure(
                format_args!("a row claimable at next_due {}", due.as_millis()),
                "none",
            ));
        }
        for row in claimed {
            lease_outcome(
                suite,
                "mark_sent",
                LeaseOutcome::Applied,
                store.mark_sent(target.tenant, row, token, now).await,
            )?;
            complete_all(suite, store, target.tenant, &[row], token, now).await?;
            sent.push(row);
        }
    }
    Err(suite.failure("the queue to drain", "rows still due after 32 claims"))
}

/// Commits `items` and expects the store to refuse them as invalid, writing nothing.
async fn refused<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    items: Vec<BatchItem>,
) -> Result<(), ContractFailure> {
    let batch = Batch {
        items,
        lane: BatchLane::Facts,
    };
    match store.commit_batch(batch).await {
        Err(CommitError::Store(_)) => Ok(()),
        other => Err(suite.failure("CommitError::Store", format_args!("{other:?}"))),
    }
}

/// A public fact's event at `revision`, as the engine records it for an alert.
fn public_event(fact: &FactKey, revision: u16, at: UtcMillis) -> NewEvent {
    let payload = json!({
        "schema": "polyzing.event/v1",
        "fact_key": fact.as_str(),
        "revision": revision,
        "type": "trade_leg",
        "payload": {"notional": format!("{revision}0.000000")},
    });
    NewEvent {
        id: EventId::new(at),
        origin: EventOrigin::Public,
        fact_key: fact.clone(),
        revision,
        kind: "trade_leg".to_owned(),
        occurred_at: at,
        observed_at: at,
        content_hash: ContentHash::of_json(&payload),
        payload,
    }
}

/// The `include_event` webhook body of a claimed transition row: `alert_v1` with the committed
/// event, as canonical bytes.
fn body(suite: &Suite, row: &ClaimedDelivery) -> Result<Vec<u8>, ContractFailure> {
    let DeliveryContent::Transition(transition) = &row.content else {
        return Err(suite.failure("a transition row", format_args!("{:?}", row.content)));
    };
    let mut payload = alert_v1(transition, None)
        .map_err(|error| suite.failure("an alert payload", format_args!("{error:?}")))?;
    let event = row
        .event
        .clone()
        .ok_or_else(|| suite.failure("the committed event", "None"))?;
    if let Some(fields) = payload.as_object_mut() {
        fields.insert("event".to_owned(), event);
    }
    Ok(canonical(&payload))
}

/// Runs the outbox suite against `backend`: claims take due rows and expired leases only; a stale
/// holder's writes are `Lost` and change nothing; a correction is not claimable while its firing is
/// unfinished; `attempts` counts only `mark_sent`; `release_all_leases` makes leased rows due now;
/// a digest closes once and an empty window yields no row; skipped rows re-queue, and
/// `max_delivery_delay` counts from the replay; a webhook failure streak counts failed attempts per
/// destination generation; two-tenant isolation of every read.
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
    suite.eq("generation", &GENERATION, &row.destination_generation)?;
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

    suite.case("a replay pins the newest destination generation, so a later edit skips again");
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
                &SkipReason::DestinationChanged { current: 8 },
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
    suite.eq("generation after a replay", &Some(8), &generation)?;
    lease_outcome(
        &suite,
        "skip after another edit",
        LeaseOutcome::Applied,
        store
            .skip(
                a,
                x6.delivery,
                &token,
                &SkipReason::DestinationChanged { current: 9 },
                at(703),
            )
            .await,
    )?;
    suite.eq(
        "skipped",
        &Some((
            DeliveryStatus::Skipped(SkipReason::DestinationChanged { current: 9 }),
            0,
        )),
        &status(&suite, &store, a, &x6, x6.delivery).await?,
    )?;
    suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, d, at(704)).await,
    )?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, d, &token, at(704), LEASE, max).await,
    )?;
    let generation = claimed.first().map(|row| row.destination_generation);
    suite.eq("generation after the second replay", &Some(9), &generation)?;
    lease_outcome(
        &suite,
        "complete",
        LeaseOutcome::Applied,
        store.complete(a, x6.delivery, &token, None, at(705)).await,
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
    let decision = close(successor(d, window), read.clone(), Vec::new());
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
        successor(d, quiet),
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
    let window2 = DigestWindow::closing(d, at(5_001));
    let pending = close(
        successor(d, window2),
        Vec::new(),
        vec![(lone.delivery, RouteOutcome::Pending(Notify::Push))],
    );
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
    let next = successor(d, window);
    let sent = suite.ok(
        "close_digest",
        store
            .close_digest(a, window.id, &close(next, read, Vec::new()), at(6_000))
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
    let early_ids: Vec<_> = due.iter().map(|due| due.digest).collect();
    suite.eq(
        "windows due at the old close",
        &vec![window2.id],
        &early_ids,
    )?;
    let due = suite.ok("due_digests", store.due_digests(next.closes_at).await)?;
    let due_next: Vec<_> = due
        .iter()
        .filter(|due| due.digest == next.id)
        .map(|due| due.closes_at)
        .collect();
    suite.eq(
        "the next window, at its own close",
        &vec![next.closes_at],
        &due_next,
    )?;
    let carried: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, next.id).await)?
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
        .ok("digest_members", store.digest_members(a, next.id).await)?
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

    suite.case("a digest waits for an earlier digest of its alert, even at a higher priority");
    let t1 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let token = ClaimToken::new(at(20_000));
    let w1 = DigestWindow::closing(t1.destination, at(20_000));
    let w2 = successor(t1.destination, w1);
    let firing = fire(
        &suite,
        &store,
        &t1,
        digested(w1, DigestCause::Route),
        at(19_000),
        at(19_000),
    )
    .await?;
    let first = suite.ok(
        "close_digest",
        store
            .close_digest(
                a,
                w1.id,
                &close(w2, vec![firing.delivery], Vec::new()),
                w1.closes_at,
            )
            .await,
    )?;
    let Some(first) = first else {
        return Err(suite.failure("the first digest row", "None"));
    };
    suite.eq(
        "first digest",
        &vec![first],
        &claim_ids(&suite, &store, &t1, &token, w1.closes_at).await?,
    )?;
    lease_outcome(
        &suite,
        "retry_at",
        LeaseOutcome::Applied,
        store
            .retry_at(a, first, &token, at(40_000), &DeliveryError::Http(503))
            .await,
    )?;
    let fix = correct(
        &suite,
        &store,
        &t1,
        &firing,
        (nth(2), TransitionKind::Retracted, Severity::Critical),
        digested(w2, DigestCause::Correction),
        at(21_000),
    )
    .await?;
    let second = suite.ok(
        "close_digest",
        store
            .close_digest(
                a,
                w2.id,
                &close(successor(t1.destination, w2), vec![fix], Vec::new()),
                w2.closes_at,
            )
            .await,
    )?;
    let Some(second) = second else {
        return Err(suite.failure("the second digest row", "None"));
    };
    suite.eq(
        "nothing while the first digest retries",
        &Vec::<DeliveryId>::new(),
        &claim_ids(&suite, &store, &t1, &token, w2.closes_at).await?,
    )?;
    let due = suite.ok("next_due", store.next_due(a, t1.destination).await)?;
    suite.eq(
        "next due is the first digest's retry",
        &Some(at(40_000)),
        &due,
    )?;
    suite.eq(
        "only the first digest when both are due",
        &vec![first],
        &claim_ids(&suite, &store, &t1, &token, at(40_000)).await?,
    )?;
    complete_all(&suite, &store, a, &[first], &token, at(40_001)).await?;
    suite.eq(
        "then the second",
        &vec![second],
        &claim_ids(&suite, &store, &t1, &token, at(40_001)).await?,
    )?;
    complete_all(&suite, &store, a, &[second], &token, at(40_002)).await?;

    suite.case("a digest waits for an immediate earlier transition of its alert");
    let t2 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let firing = fire(&suite, &store, &t2, PUSH, at(41_000), at(41_000)).await?;
    suite.eq(
        "the firing",
        &vec![firing.delivery],
        &claim_ids(&suite, &store, &t2, &token, at(41_000)).await?,
    )?;
    lease_outcome(
        &suite,
        "retry_at",
        LeaseOutcome::Applied,
        store
            .retry_at(
                a,
                firing.delivery,
                &token,
                at(50_000),
                &DeliveryError::Http(503),
            )
            .await,
    )?;
    let flood = DigestWindow::closing(t2.destination, at(42_000));
    let fix = correct(
        &suite,
        &store,
        &t2,
        &firing,
        (nth(2), TransitionKind::Updated, Severity::Critical),
        digested(flood, DigestCause::Flood),
        at(41_500),
    )
    .await?;
    let digest_row = suite.ok(
        "close_digest",
        store
            .close_digest(
                a,
                flood.id,
                &close(successor(t2.destination, flood), vec![fix], Vec::new()),
                at(42_000),
            )
            .await,
    )?;
    let Some(digest_row) = digest_row else {
        return Err(suite.failure("a digest row", "None"));
    };
    suite.eq(
        "nothing while the firing retries",
        &Vec::<DeliveryId>::new(),
        &claim_ids(&suite, &store, &t2, &token, at(42_000)).await?,
    )?;
    let due = suite.ok("next_due", store.next_due(a, t2.destination).await)?;
    suite.eq("next due is the firing's retry", &Some(at(50_000)), &due)?;
    suite.eq(
        "only the firing when both are due",
        &vec![firing.delivery],
        &claim_ids(&suite, &store, &t2, &token, at(50_000)).await?,
    )?;
    complete_all(&suite, &store, a, &[firing.delivery], &token, at(50_001)).await?;
    suite.eq(
        "then the digest",
        &vec![digest_row],
        &claim_ids(&suite, &store, &t2, &token, at(50_001)).await?,
    )?;
    complete_all(&suite, &store, a, &[digest_row], &token, at(50_002)).await?;

    suite.case("an immediate correction waits for its firing's digest");
    let t3 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let window = DigestWindow::closing(t3.destination, at(60_000));
    let firing = fire(
        &suite,
        &store,
        &t3,
        digested(window, DigestCause::Route),
        at(59_000),
        at(59_000),
    )
    .await?;
    let digest_row = suite.ok(
        "close_digest",
        store
            .close_digest(
                a,
                window.id,
                &close(
                    successor(t3.destination, window),
                    vec![firing.delivery],
                    Vec::new(),
                ),
                at(60_000),
            )
            .await,
    )?;
    let Some(digest_row) = digest_row else {
        return Err(suite.failure("a digest row", "None"));
    };
    suite.eq(
        "the digest",
        &vec![digest_row],
        &claim_ids(&suite, &store, &t3, &token, at(60_000)).await?,
    )?;
    lease_outcome(
        &suite,
        "retry_at",
        LeaseOutcome::Applied,
        store
            .retry_at(a, digest_row, &token, at(70_000), &DeliveryError::Http(503))
            .await,
    )?;
    let critical = RouteDecision {
        outcome: RouteOutcome::Pending(Notify::Push),
        digest: None,
    };
    let fix = correct(
        &suite,
        &store,
        &t3,
        &firing,
        (nth(2), TransitionKind::Retracted, Severity::Critical),
        critical,
        at(61_000),
    )
    .await?;
    suite.eq(
        "nothing while the digest retries",
        &Vec::<DeliveryId>::new(),
        &claim_ids(&suite, &store, &t3, &token, at(61_000)).await?,
    )?;
    let due = suite.ok("next_due", store.next_due(a, t3.destination).await)?;
    suite.eq("next due is the digest's retry", &Some(at(70_000)), &due)?;
    suite.eq(
        "only the digest when both are due",
        &vec![digest_row],
        &claim_ids(&suite, &store, &t3, &token, at(70_000)).await?,
    )?;
    complete_all(&suite, &store, a, &[digest_row], &token, at(70_001)).await?;
    suite.eq(
        "then the correction",
        &vec![fix],
        &claim_ids(&suite, &store, &t3, &token, at(70_001)).await?,
    )?;
    complete_all(&suite, &store, a, &[fix], &token, at(70_002)).await?;

    suite.case("a close whose read member was superseded is refused, unrelated ones carry on");
    let t4 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let window = DigestWindow::closing(t4.destination, at(80_000));
    let next = successor(t4.destination, window);
    let firing = fire(
        &suite,
        &store,
        &t4,
        digested(window, DigestCause::Route),
        at(79_000),
        at(79_000),
    )
    .await?;
    let stale: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, window.id).await)?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    // Quiet hours sent this correction to a later window; it still joins the firing's open one.
    let later = DigestWindow::closing(t4.destination, at(90_000));
    let fix = correct(
        &suite,
        &store,
        &t4,
        &firing,
        (nth(2), TransitionKind::Updated, Severity::Warn),
        digested(later, DigestCause::Quiet),
        at(79_500),
    )
    .await?;
    let members: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, window.id).await)?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    suite.eq(
        "the correction joined the open window",
        &vec![firing.delivery, fix],
        &members,
    )?;
    match store
        .close_digest(a, window.id, &close(next, stale, Vec::new()), at(80_000))
        .await
    {
        Err(StoreError::Conflict) => {}
        other => return Err(suite.failure("StoreError::Conflict", format_args!("{other:?}"))),
    }
    let due: Vec<_> = suite
        .ok("due_digests", store.due_digests(at(80_000)).await)?
        .into_iter()
        .map(|due| due.digest)
        .collect();
    suite.eq(
        "still open after the refusal",
        &true,
        &due.contains(&window.id),
    )?;
    let unrelated = fire(
        &suite,
        &store,
        &t4,
        digested(window, DigestCause::Route),
        at(79_600),
        at(79_600),
    )
    .await?;
    let sent = suite.ok(
        "close_digest",
        store
            .close_digest(a, window.id, &close(next, members, Vec::new()), at(80_000))
            .await,
    )?;
    let Some(sent) = sent else {
        return Err(suite.failure("a digest row", "None"));
    };
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t4.destination, &token, at(80_000), LEASE, max)
            .await,
    )?;
    let frozen: Vec<_> = claimed
        .iter()
        .flat_map(|row| match &row.content {
            DeliveryContent::Digest { members, .. } => {
                members.iter().map(|member| member.delivery).collect()
            }
            DeliveryContent::Transition(_) => Vec::new(),
        })
        .collect();
    suite.eq(
        "the latest state of the alert",
        &vec![firing.delivery, fix],
        &frozen,
    )?;
    complete_all(&suite, &store, a, &[sent], &token, at(80_001)).await?;
    let carried: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, next.id).await)?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    suite.eq(
        "the unrelated arrival carried on",
        &vec![unrelated.delivery],
        &carried,
    )?;

    suite.case("a member committed for an older destination generation is skipped at close");
    let t5 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let window = DigestWindow::closing(t5.destination, at(100_000));
    let old = fire_with(
        &suite,
        &store,
        &t5,
        (digested(window, DigestCause::Route), 7),
        at(99_000),
        at(99_000),
    )
    .await?;
    let new = fire_with(
        &suite,
        &store,
        &t5,
        (digested(window, DigestCause::Route), 8),
        at(99_001),
        at(99_001),
    )
    .await?;
    let mut decision = close(
        successor(t5.destination, window),
        vec![old.delivery, new.delivery],
        Vec::new(),
    );
    decision.destination_generation = 8;
    let sent = suite.ok(
        "close_digest",
        store
            .close_digest(a, window.id, &decision, at(100_000))
            .await,
    )?;
    let Some(sent) = sent else {
        return Err(suite.failure("a digest row", "None"));
    };
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t5.destination, &token, at(100_000), LEASE, max)
            .await,
    )?;
    let frozen: Vec<_> = claimed
        .iter()
        .flat_map(|row| match &row.content {
            DeliveryContent::Digest { members, .. } => {
                members.iter().map(|member| member.delivery).collect()
            }
            DeliveryContent::Transition(_) => Vec::new(),
        })
        .collect();
    suite.eq(
        "only the current generation's member",
        &vec![new.delivery],
        &frozen,
    )?;
    complete_all(&suite, &store, a, &[sent], &token, at(100_001)).await?;
    suite.eq(
        "the older member",
        &Some((
            DeliveryStatus::Skipped(SkipReason::DestinationChanged { current: 8 }),
            0,
        )),
        &status(&suite, &store, a, &old, old.delivery).await?,
    )?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, t5.destination, at(100_002)).await,
    )?;
    suite.eq("requeued", &1, &requeued)?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t5.destination, &token, at(100_002), LEASE, max)
            .await,
    )?;
    let replayed: Vec<_> = claimed
        .iter()
        .map(|row| (row.id, row.destination_generation))
        .collect();
    suite.eq(
        "replayed at the current generation",
        &vec![(old.delivery, 8)],
        &replayed,
    )?;
    complete_all(&suite, &store, a, &[old.delivery], &token, at(100_003)).await?;

    suite.case("a sendable later transition joins the open window holding an earlier one");
    let t8 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let token = ClaimToken::new(at(130_000));
    let x1 = fire(&suite, &store, &t8, PUSH, at(130_000), at(130_000)).await?;
    let sent = claim_ids(&suite, &store, &t8, &token, at(130_000)).await?;
    complete_all(&suite, &store, a, &sent, &token, at(130_000)).await?;
    let w = DigestWindow::closing(t8.destination, at(130_600));
    correct(
        &suite,
        &store,
        &t8,
        &x1,
        (nth(2), TransitionKind::Updated, Severity::Warn),
        digested(w, DigestCause::Flood),
        at(130_100),
    )
    .await?;
    // Sendable at once, but its alert's transition 2 waits in the open window W.
    let x3 = correct(
        &suite,
        &store,
        &t8,
        &x1,
        (nth(3), TransitionKind::Updated, Severity::Warn),
        PUSH,
        at(130_200),
    )
    .await?;
    suite.eq(
        "transition 3",
        &Some((
            DeliveryStatus::Digested {
                digest: w.id,
                cause: DigestCause::Correction,
            },
            0,
        )),
        &status(&suite, &store, a, &x1, x3).await?,
    )?;
    // A receiver answering 503: whatever is claimable now is retried in 5 minutes.
    for row in claim_ids(&suite, &store, &t8, &token, at(130_200)).await? {
        lease_outcome(
            &suite,
            "mark_sent",
            LeaseOutcome::Applied,
            store.mark_sent(a, row, &token, at(130_200)).await,
        )?;
        lease_outcome(
            &suite,
            "retry_at",
            LeaseOutcome::Applied,
            store
                .retry_at(a, row, &token, at(130_500), &DeliveryError::Http(503))
                .await,
        )?;
    }
    let later = DigestWindow::closing(t8.destination, at(131_200));
    correct(
        &suite,
        &store,
        &t8,
        &x1,
        (nth(4), TransitionKind::Updated, Severity::Warn),
        digested(later, DigestCause::Flood),
        at(130_300),
    )
    .await?;
    let read: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, w.id).await)?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    let digest_row = suite.ok(
        "close_digest",
        store
            .close_digest(
                a,
                w.id,
                &close(successor(t8.destination, w), read, Vec::new()),
                w.closes_at,
            )
            .await,
    )?;
    let Some(digest_row) = digest_row else {
        return Err(suite.failure("a digest row", "None"));
    };
    let sent = drain(&suite, &store, &t8, &token, w.closes_at).await?;
    suite.eq("sent after the close", &vec![digest_row], &sent)?;
    let detail = suite.ok("alert", store.alert(a, x1.transition.alert_id).await)?;
    let unfinished: Vec<_> = detail
        .map(|detail| detail.deliveries)
        .unwrap_or_default()
        .into_iter()
        .filter(|row| row.status.is_unfinished())
        .map(|row| row.id)
        .collect();
    suite.eq(
        "rows left unfinished",
        &Vec::<DeliveryId>::new(),
        &unfinished,
    )?;

    suite.case("a close naming another destination's window, or one not after it, is refused");
    let t9 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let w = DigestWindow::closing(t9.destination, at(140_000));
    let member = fire(
        &suite,
        &store,
        &t9,
        digested(w, DigestCause::Route),
        at(139_000),
        at(139_000),
    )
    .await?;
    let read = vec![member.delivery];
    let wrong = [
        successor(DestinationId::new(T0), w),
        w,
        DigestWindow::closing(t9.destination, at(139_500)),
    ];
    for next in wrong {
        match store
            .close_digest(a, w.id, &close(next, read.clone(), Vec::new()), w.closes_at)
            .await
        {
            Err(StoreError::Backend(_)) => {}
            other => {
                return Err(suite.failure(
                    "a refused close",
                    format_args!("{other:?} for next {next:?}"),
                ));
            }
        }
    }
    let due: Vec<_> = suite
        .ok("due_digests", store.due_digests(w.closes_at).await)?
        .into_iter()
        .map(|due| due.digest)
        .collect();
    suite.eq("still open", &true, &due.contains(&w.id))?;
    let members: Vec<_> = suite
        .ok("digest_members", store.digest_members(a, w.id).await)?
        .into_iter()
        .map(|member| member.delivery)
        .collect();
    suite.eq("members untouched", &read, &members)?;
    suite.eq(
        "no digest row",
        &Vec::<DeliveryId>::new(),
        &claim_ids(&suite, &store, &t9, &token, w.closes_at).await?,
    )?;
    let sent = suite.ok(
        "close_digest",
        store
            .close_digest(
                a,
                w.id,
                &close(successor(t9.destination, w), read, Vec::new()),
                w.closes_at,
            )
            .await,
    )?;
    suite.eq("a valid next window closes it", &true, &sent.is_some())?;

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
            &close(successor(d, firing_window), Vec::new(), Vec::new()),
            at(9_001),
        )
        .await
    {
        Err(StoreError::NotFound) => {}
        other => return Err(suite.failure("StoreError::NotFound", format_args!("{other:?}"))),
    }

    suite.case("deliveries and events bind to their own transition and tenant");
    let t7 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let mine = fire(&suite, &store, &t7, PUSH, at(110_000), at(110_000)).await?;
    let theirs_fact = fact(at(110_000));
    let theirs = transition(
        b,
        rule,
        &theirs_fact,
        nth(1),
        TransitionKind::Fired,
        at(110_000),
        Severity::Info,
    );
    // A destination a's transition has no row for, so only the binding check can refuse it.
    let elsewhere = DestinationId::new(T0);
    let stolen = deliveries(&mine.transition, &[(elsewhere, PUSH)], at(110_000));
    refused(
        &suite,
        &store,
        vec![BatchItem::Alert(new_alert(
            b,
            &theirs_fact,
            theirs.clone(),
            AlertOrigin::Rule,
            stolen,
        ))],
    )
    .await?;
    let mut renamed = deliveries(&theirs, &[(t7.destination, PUSH)], at(110_000));
    for row in &mut renamed {
        row.id = mine.delivery;
    }
    refused(
        &suite,
        &store,
        vec![BatchItem::Alert(new_alert(
            b,
            &theirs_fact,
            theirs.clone(),
            AlertOrigin::Rule,
            renamed,
        ))],
    )
    .await?;
    let fix = transition(
        a,
        rule,
        &mine.fact,
        nth(2),
        TransitionKind::Updated,
        at(110_001),
        Severity::Info,
    );
    let foreign_rows = deliveries(&theirs, &[(t7.destination, PUSH)], at(110_001));
    refused(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(a, fix, foreign_rows))],
    )
    .await?;
    let their_event = crate::contract::events::connector(
        b,
        polyzing_core::ids::SourceId::new(T0),
        polyzing_core::event::connector::DedupKey::assigned(EventId::new(T0)),
        "deploy.finished",
        at(110_000),
    );
    let mut borrowed = new_alert(
        a,
        &fact(at(110_002)),
        transition(
            a,
            rule,
            &fact(at(110_002)),
            nth(1),
            TransitionKind::Fired,
            at(110_002),
            Severity::Info,
        ),
        AlertOrigin::Rule,
        Vec::new(),
    );
    borrowed.fired = transition(
        a,
        rule,
        &borrowed.fact_key,
        nth(1),
        TransitionKind::Fired,
        at(110_002),
        Severity::Info,
    );
    borrowed.event = Some(their_event.id);
    refused(
        &suite,
        &store,
        vec![
            BatchItem::Event(their_event),
            BatchItem::Alert(borrowed.clone()),
        ],
    )
    .await?;
    borrowed.event = Some(EventId::new(T0));
    refused(&suite, &store, vec![BatchItem::Alert(borrowed)]).await?;
    let detail = suite.ok("alert", store.alert(b, theirs.alert_id).await)?;
    suite.eq(
        "nothing of b's alert",
        &None,
        &detail.map(|detail| detail.summary.id),
    )?;
    let detail = suite.ok("alert", store.alert(a, mine.transition.alert_id).await)?;
    let counts = detail.map(|detail| (detail.transitions.len(), detail.deliveries.len()));
    suite.eq("a's alert unchanged", &Some((1, 1)), &counts)?;
    let token = ClaimToken::new(at(110_000));
    complete_all(
        &suite,
        &store,
        a,
        &claim_ids(&suite, &store, &t7, &token, at(110_000)).await?,
        &token,
        at(110_000),
    )
    .await?;

    suite.case(
        "include_event sends the committed event revision, also after a later one and a reopen",
    );
    let t6 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let leg = fact(at(120_000));
    let first_seen = public_event(&leg, 0, at(120_000));
    let fired = transition(
        a,
        rule,
        &leg,
        nth(1),
        TransitionKind::Fired,
        at(120_000),
        Severity::Info,
    );
    let mut rows = deliveries(&fired, &[(t6.destination, PUSH)], at(120_000));
    for row in &mut rows {
        row.render_spec = json!({"class": "machine", "include_event": true});
    }
    let mut alert = new_alert(a, &leg, fired, AlertOrigin::Rule, rows);
    alert.event = Some(first_seen.id);
    commit(
        &suite,
        &store,
        vec![
            BatchItem::Event(first_seen.clone()),
            BatchItem::Alert(alert),
        ],
    )
    .await?;
    let token = ClaimToken::new(at(120_000));
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t6.destination, &token, at(120_000), LEASE, max)
            .await,
    )?;
    let [row] = claimed.as_slice() else {
        return Err(suite.failure("one row", format_args!("{claimed:?}")));
    };
    suite.eq(
        "the committed event",
        &Some(first_seen.payload.clone()),
        &row.event,
    )?;
    let before = body(&suite, row)?;
    let id = row.id;
    lease_outcome(
        &suite,
        "retry_at",
        LeaseOutcome::Applied,
        store
            .retry_at(a, id, &token, at(120_010), &DeliveryError::Timeout)
            .await,
    )?;
    commit(
        &suite,
        &store,
        vec![BatchItem::Event(public_event(&leg, 1, at(120_005)))],
    )
    .await?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t6.destination, &token, at(120_010), LEASE, max)
            .await,
    )?;
    let [row] = claimed.as_slice() else {
        return Err(suite.failure("one row", format_args!("{claimed:?}")));
    };
    suite.eq("the same bytes", &before, &body(&suite, row)?)?;

    suite.case("a replay counts max_delivery_delay from the replay");
    let t8 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let committed_at = at(130_000);
    let token = ClaimToken::new(committed_at);
    let old = fire(&suite, &store, &t8, PUSH, committed_at, committed_at).await?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t8.destination, &token, committed_at, LEASE, max)
            .await,
    )?;
    let queued: Vec<_> = claimed
        .iter()
        .map(|row| (row.id, row.created_at, row.queued_at))
        .collect();
    suite.eq(
        "a committed row is queued at its commit",
        &vec![(old.delivery, committed_at, committed_at)],
        &queued,
    )?;
    lease_outcome(
        &suite,
        "skip",
        LeaseOutcome::Applied,
        store
            .skip(
                a,
                old.delivery,
                &token,
                &SkipReason::DestinationChanged {
                    current: GENERATION + 1,
                },
                at(130_001),
            )
            .await,
    )?;
    let replayed_at = at(130_000 + 2 * 86_400);
    suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, t8.destination, replayed_at).await,
    )?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t8.destination, &token, replayed_at, LEASE, max)
            .await,
    )?;
    let queued: Vec<_> = claimed
        .iter()
        .map(|row| (row.id, row.created_at, row.queued_at))
        .collect();
    suite.eq(
        "a replayed row is queued at its replay",
        &vec![(old.delivery, committed_at, replayed_at)],
        &queued,
    )?;
    complete_all(&suite, &store, a, &[old.delivery], &token, replayed_at).await?;

    suite.case("a webhook failure streak counts failed attempts per generation");
    let t9 = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let s0 = at(140_000);
    let later = |seconds| s0.saturating_add(Duration::from_secs(seconds));
    let token = ClaimToken::new(s0);
    let streaks = |claimed: &[ClaimedDelivery]| -> Vec<_> {
        claimed
            .iter()
            .map(|row| (row.id, row.failure_streak))
            .collect()
    };
    let r1 = fire(&suite, &store, &t9, PUSH, s0, s0).await?;
    let r2 = fire(&suite, &store, &t9, PUSH, s0, s0).await?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, t9.destination, &token, s0, LEASE, max).await,
    )?;
    suite.eq(
        "streaks before any outcome",
        &vec![(r1.delivery, None), (r2.delivery, None)],
        &streaks(&claimed),
    )?;
    for (row, sent) in [(r1.delivery, later(1)), (r2.delivery, later(2))] {
        lease_outcome(
            &suite,
            "mark_sent",
            LeaseOutcome::Applied,
            store.mark_sent(a, row, &token, sent).await,
        )?;
    }
    lease_outcome(
        &suite,
        "retry_at",
        LeaseOutcome::Applied,
        store
            .retry_at(a, r1.delivery, &token, later(10), &DeliveryError::Http(503))
            .await,
    )?;
    lease_outcome(
        &suite,
        "fail",
        LeaseOutcome::Applied,
        store
            .fail(a, r2.delivery, &token, &DeliveryError::Http(500), later(3))
            .await,
    )?;
    let two = Some(FailureStreak {
        since: later(1),
        failures: nth(2),
    });
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t9.destination, &token, later(10), LEASE, max)
            .await,
    )?;
    suite.eq(
        "the streak after two failed attempts",
        &vec![(r1.delivery, two)],
        &streaks(&claimed),
    )?;
    let t9b = Target { tenant: b, ..t9 };
    let theirs = fire(&suite, &store, &t9b, PUSH, later(10), later(10)).await?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(b, t9.destination, &token, later(10), LEASE, max)
            .await,
    )?;
    suite.eq(
        "another tenant's streak",
        &vec![(theirs.delivery, None)],
        &streaks(&claimed),
    )?;
    lease_outcome(
        &suite,
        "mark_sent",
        LeaseOutcome::Applied,
        store.mark_sent(a, r1.delivery, &token, later(11)).await,
    )?;
    lease_outcome(
        &suite,
        "fail",
        LeaseOutcome::Applied,
        store
            .fail(a, r1.delivery, &token, &DeliveryError::Render, later(12))
            .await,
    )?;
    let r3 = fire(&suite, &store, &t9, PUSH, later(20), later(20)).await?;
    let r4 = fire_with(
        &suite,
        &store,
        &t9,
        (PUSH, GENERATION + 1),
        later(20),
        later(20),
    )
    .await?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t9.destination, &token, later(20), LEASE, max)
            .await,
    )?;
    suite.eq(
        "a render failure is not the receiver's; a newer generation has no streak yet",
        &vec![(r3.delivery, two), (r4.delivery, None)],
        &streaks(&claimed),
    )?;
    for (row, sent) in [(r4.delivery, later(21)), (r3.delivery, later(22))] {
        lease_outcome(
            &suite,
            "mark_sent",
            LeaseOutcome::Applied,
            store.mark_sent(a, row, &token, sent).await,
        )?;
        lease_outcome(
            &suite,
            "retry_at",
            LeaseOutcome::Applied,
            store
                .retry_at(a, row, &token, later(30), &DeliveryError::Timeout)
                .await,
        )?;
    }
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t9.destination, &token, later(30), LEASE, max)
            .await,
    )?;
    let one = Some(FailureStreak {
        since: later(21),
        failures: nth(1),
    });
    suite.eq(
        "a newer generation starts over and an older one's outcome changes nothing",
        &vec![(r3.delivery, None), (r4.delivery, one)],
        &streaks(&claimed),
    )?;
    lease_outcome(
        &suite,
        "mark_sent",
        LeaseOutcome::Applied,
        store.mark_sent(a, r4.delivery, &token, later(31)).await,
    )?;
    complete_all(
        &suite,
        &store,
        a,
        &[r4.delivery, r3.delivery],
        &token,
        later(32),
    )
    .await?;
    let r5 = fire_with(
        &suite,
        &store,
        &t9,
        (PUSH, GENERATION + 1),
        later(40),
        later(40),
    )
    .await?;
    let discord = Target {
        destination: DestinationId::new(T0),
        ..ta
    };
    let r6 = fire_row(
        &suite,
        &store,
        &discord,
        (PUSH, GENERATION, DestinationKind::DiscordWebhook),
        later(40),
        later(40),
    )
    .await?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, t9.destination, &token, later(40), LEASE, max)
            .await,
    )?;
    suite.eq(
        "the streak after a success",
        &vec![(r5.delivery, None)],
        &streaks(&claimed),
    )?;
    complete_all(&suite, &store, a, &[r5.delivery], &token, later(40)).await?;
    claim_ids(&suite, &store, &discord, &token, later(40)).await?;
    lease_outcome(
        &suite,
        "mark_sent",
        LeaseOutcome::Applied,
        store.mark_sent(a, r6.delivery, &token, later(41)).await,
    )?;
    lease_outcome(
        &suite,
        "retry_at",
        LeaseOutcome::Applied,
        store
            .retry_at(a, r6.delivery, &token, later(50), &DeliveryError::Network)
            .await,
    )?;
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, discord.destination, &token, later(50), LEASE, max)
            .await,
    )?;
    suite.eq(
        "a Discord row has no webhook streak",
        &vec![(r6.delivery, None)],
        &streaks(&claimed),
    )?;

    Ok(suite.passed())
}
