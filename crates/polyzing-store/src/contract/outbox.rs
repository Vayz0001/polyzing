//! The outbox contract suite: the delivery queue, digest windows (U08), the send fence and the
//! store-decided disable (U08c). Fixture rows go to real destinations of their tenant, at the
//! generation they are committed for, so `mark_sent` authorizes their requests.

use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::entitlements::Limits;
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
use crate::auth::AuditActor;
use crate::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use crate::contract::alerts::{
    GENERATION, PUSH, T0, at, commit, conflict, deliveries, digested, fact, new_alert,
    new_transition, nth, stopped, tenant, transition,
};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::{StoreError, StoreResult};
use crate::events::{EventOrigin, NewEvent};
use crate::outbox::{
    AttemptCommit, ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue,
    DeliveryStatus, DigestClose, DisableCause, FailDisposition, LeaseOutcome, NoticeKind,
    SkipReason, SystemNotice,
};
use crate::rules::{
    AllowedMentions, DestinationPatch, DestinationStatusChange, DestinationStore, NewDestination,
    SealedConfig,
};
use crate::tenancy::TenantStore;
use crate::usage::UsageStore;

/// The lease every claim takes.
const LEASE: Duration = Duration::from_secs(60);

/// The `max_delivery_delay` fixture rows expire under: a webhook's.
const DELAY: Duration = Duration::from_secs(24 * 3_600);

/// The ids of claimed rows.
fn ids(claimed: &[ClaimedDelivery]) -> Vec<DeliveryId> {
    claimed.iter().map(|row| row.id).collect()
}

/// A webhook destination of `tenant`, pointed at a new URL until its `config_generation` is
/// [`GENERATION`], the one fixture rows are committed with, so `mark_sent` authorizes their
/// requests.
async fn destination<S: DestinationStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
) -> Result<DestinationId, ContractFailure> {
    let config = |n: u64| SealedConfig {
        sealed: format!("sealed:{n}").into_bytes(),
        target: format!("https://hooks.test/{n}"),
    };
    let new = NewDestination {
        id: DestinationId::new(T0),
        kind: DestinationKind::Webhook,
        class: DestinationKind::Webhook.default_class(),
        name: "Hook"
            .parse()
            .map_err(|error| suite.failure("a destination name", error))?,
        auto_route: false,
        config: config(1),
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    };
    let (id, _) = suite.ok(
        "create_destination",
        store
            .create_destination(tenant, &new, &Limits::default(), AuditActor::System, T0)
            .await,
    )?;
    for n in 2..=GENERATION {
        let patch = DestinationPatch {
            config: Some(config(n)),
            ..DestinationPatch::default()
        };
        suite.ok(
            "update_destination",
            store
                .update_destination(tenant, id, &patch, AuditActor::System, T0)
                .await,
        )?;
    }
    Ok(id)
}

/// Points the target's destination at new URL number `n`, which bumps its `config_generation`.
async fn move_target<S: DestinationStore>(
    suite: &Suite,
    store: &S,
    target: &Target,
    n: u64,
    now: UtcMillis,
) -> Result<(), ContractFailure> {
    let patch = DestinationPatch {
        config: Some(SealedConfig {
            sealed: format!("sealed:moved-{n}").into_bytes(),
            target: format!("https://hooks.test/moved-{n}"),
        }),
        ..DestinationPatch::default()
    };
    suite.ok(
        "update_destination",
        store
            .update_destination(
                target.tenant,
                target.destination,
                &patch,
                AuditActor::System,
                now,
            )
            .await,
    )?;
    Ok(())
}

/// Sets the status of the target's destination: off, or back on.
async fn set_status<S: DestinationStore>(
    suite: &Suite,
    store: &S,
    target: &Target,
    status: DestinationStatus,
    now: UtcMillis,
) -> Result<(), ContractFailure> {
    let change = DestinationStatusChange {
        status,
        reason: None,
    };
    suite.ok(
        "set_destination_status",
        store
            .set_destination_status(
                target.tenant,
                target.destination,
                &change,
                AuditActor::System,
                now,
            )
            .await,
    )?;
    Ok(())
}

/// The tenant's destination as it stands: status and `config_generation`.
async fn standing<S: DestinationStore>(
    suite: &Suite,
    store: &S,
    target: &Target,
) -> Result<Option<(DestinationStatus, u64)>, ContractFailure> {
    let found = suite.ok(
        "destination",
        store.destination(target.tenant, target.destination).await,
    )?;
    Ok(found.map(|found| (found.status, found.config_generation)))
}

/// A fresh webhook destination of the target's tenant, as a target.
async fn new_target<S: DestinationStore>(
    suite: &Suite,
    store: &S,
    target: &Target,
) -> Result<Target, ContractFailure> {
    Ok(Target {
        destination: destination(suite, store, target.tenant).await?,
        ..*target
    })
}

/// Claims the target's due rows at `sent` and has each request authorized then: the token.
async fn send_all<S: DeliveryQueue>(
    suite: &Suite,
    store: &S,
    target: &Target,
    rows: &[DeliveryId],
    sent: UtcMillis,
) -> Result<ClaimToken, ContractFailure> {
    let token = ClaimToken::new(sent);
    let mut claimed = claim_ids(suite, store, target, &token, sent).await?;
    claimed.sort_unstable_by_key(|row| row.as_uuid());
    let mut expected = rows.to_vec();
    expected.sort_unstable_by_key(|row| row.as_uuid());
    suite.eq("the rows to send", &expected, &claimed)?;
    for row in rows {
        lease_outcome(
            suite,
            "mark_sent",
            LeaseOutcome::Applied,
            store.mark_sent(target.tenant, *row, &token, sent).await,
        )?;
    }
    Ok(token)
}

/// Commits one row to `target` and has its request fail `count` times, sent a second apart from
/// `from`: retried after each failure but the last, which fails it for good.
async fn fail_repeatedly<S: BatchCommitter + DeliveryQueue>(
    suite: &Suite,
    store: &S,
    target: &Target,
    count: u32,
    from: UtcMillis,
) -> Result<(), ContractFailure> {
    let row = fire(suite, store, target, PUSH, from, from).await?.delivery;
    let busy = DeliveryError::Http(503);
    for n in 1..=count {
        let sent = from.saturating_add(Duration::from_secs(u64::from(n - 1)));
        let token = send_all(suite, store, target, &[row], sent).await?;
        let recorded = if n == count {
            store
                .fail(
                    target.tenant,
                    row,
                    &token,
                    &busy,
                    FailDisposition::Final,
                    sent,
                )
                .await
        } else {
            store
                .retry_at(target.tenant, row, &token, sent, &busy, sent)
                .await
        };
        lease_outcome(suite, "a counted failure", AttemptCommit::Applied, recorded)?;
    }
    Ok(())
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
    usage_from(suite, store, tenant, metric, T0).await
}

/// The tenant's usage of `metric` over the day from `from`.
async fn usage_from<S: UsageStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    metric: UsageMetric,
    from: UtcMillis,
) -> Result<u64, ContractFailure> {
    let to = from.saturating_add(Duration::from_secs(86_400));
    let rows = suite.ok("usage", store.usage(tenant, from, to).await)?;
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

/// Checks what a fenced write answered: a [`LeaseOutcome`], or an [`AttemptCommit`] for an
/// attempt's outcome.
fn lease_outcome<T: std::fmt::Debug + PartialEq>(
    suite: &Suite,
    what: &str,
    expected: T,
    found: StoreResult<T>,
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
            AttemptCommit::Applied,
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
/// `max_delivery_delay` counts from the replay; two-tenant isolation of every read. `mark_sent`
/// authorizes no request to a destination edited or off since the commit; a refusal disables the
/// destination once, with its outcome and a new revision; a webhook is disabled at 20 failures
/// sent 24 h apart, by send time and in the order outcomes are recorded; outcomes of requests
/// authorized before a re-enable leave the new streak alone; and a replay pins the destination's
/// current generation, and requeues only while it is on. Expiries count into hourly reports and a
/// disable enqueues its notice, which storing its event retires in that transaction (the cases of
/// `system_notices`).
///
/// # Errors
///
/// The first case that failed.
pub async fn run_outbox<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store:
        AlertStore + BatchCommitter + DeliveryQueue + DestinationStore + TenantStore + UsageStore,
{
    let mut suite = Suite::new("outbox");
    let store = suite.ok("open", backend.open().await)?;
    let a = tenant(&suite, &store, "alpha").await?;
    let b = tenant(&suite, &store, "beta").await?;
    let rule = RuleId::new(T0);
    let d = destination(&suite, &store, a).await?;
    let db = destination(&suite, &store, b).await?;
    let max = nth(10);
    let ta = Target {
        tenant: a,
        rule,
        destination: d,
    };
    let tb = Target {
        tenant: b,
        rule,
        destination: db,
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
        AttemptCommit::Applied,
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
        AttemptCommit::Lost,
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
        AttemptCommit::Applied,
        store
            .retry_at(
                a,
                x2.delivery,
                &token,
                at(300),
                &DeliveryError::Http(503),
                at(30),
            )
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
        AttemptCommit::Applied,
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
        AttemptCommit::Applied,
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
        AttemptCommit::Lost,
        store.complete(a, x3.delivery, &stale, None, at(461)).await,
    )?;
    lease_outcome(
        &suite,
        "stale retry_at",
        AttemptCommit::Lost,
        store
            .retry_at(a, x3.delivery, &stale, at(461), &error, at(461))
            .await,
    )?;
    lease_outcome(
        &suite,
        "stale fail",
        AttemptCommit::Lost,
        store
            .fail(
                a,
                x3.delivery,
                &stale,
                &error,
                FailDisposition::Final,
                at(461),
            )
            .await,
    )?;
    lease_outcome(
        &suite,
        "stale expire",
        LeaseOutcome::Lost,
        store.expire(a, x3.delivery, &stale, DELAY, at(461)).await,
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
        AttemptCommit::Applied,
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
        store.claim(b, db, &token, at(500), LEASE, max).await,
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
        AttemptCommit::Lost,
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
        AttemptCommit::Applied,
        store.complete(a, x4.delivery, &token, None, at(503)).await,
    )?;
    let claimed = suite.ok(
        "claim",
        store.claim(b, db, &token, at(502), LEASE, max).await,
    )?;
    suite.eq("b's row", &vec![x5.delivery], &ids(&claimed))?;

    suite.case("fail and expire are final and counted");
    let token = ClaimToken::new(at(600));
    let failing = fire(&suite, &store, &tb, PUSH, at(600), at(600)).await?;
    let claimed = suite.ok(
        "claim",
        store.claim(b, db, &token, at(600), LEASE, max).await,
    )?;
    suite.eq("rows", &vec![x5.delivery, failing.delivery], &ids(&claimed))?;
    lease_outcome(
        &suite,
        "fail",
        AttemptCommit::Applied,
        store
            .fail(
                b,
                failing.delivery,
                &token,
                &DeliveryError::Http(404),
                FailDisposition::Final,
                at(601),
            )
            .await,
    )?;
    lease_outcome(
        &suite,
        "expire",
        LeaseOutcome::Applied,
        store.expire(b, x5.delivery, &token, DELAY, at(601)).await,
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
        store.claim(b, db, &token, at(10_000), LEASE, max).await,
    )?;
    suite.eq("nothing left", &0, &claimed.len())?;
    suite.eq(
        "deliveries failed",
        &2,
        &usage_of(&suite, &store, b, UsageMetric::DeliveriesFailed).await?,
    )?;

    suite.case("a replay pins the destination's generation, so a later edit skips again");
    let tp = new_target(&suite, &store, &ta).await?;
    let dp = tp.destination;
    let token = ClaimToken::new(at(700));
    let x6 = fire(&suite, &store, &tp, PUSH, at(700), at(700)).await?;
    suite.ok(
        "claim",
        store.claim(a, dp, &token, at(700), LEASE, max).await,
    )?;
    move_target(&suite, &store, &tp, 8, at(701)).await?;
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
        store.requeue_skipped(b, dp, at(702)).await,
    )?;
    suite.eq("another tenant's rows", &0, &requeued)?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, dp, at(702)).await,
    )?;
    suite.eq("requeued", &1, &requeued)?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, dp, &token, at(702), LEASE, max).await,
    )?;
    let generation = claimed.first().map(|row| row.destination_generation);
    suite.eq("generation after a replay", &Some(8), &generation)?;
    move_target(&suite, &store, &tp, 9, at(703)).await?;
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
        store.requeue_skipped(a, dp, at(704)).await,
    )?;
    let claimed = suite.ok(
        "claim",
        store.claim(a, dp, &token, at(704), LEASE, max).await,
    )?;
    let generation = claimed.first().map(|row| row.destination_generation);
    suite.eq("generation after the second replay", &Some(9), &generation)?;
    lease_outcome(
        &suite,
        "complete",
        AttemptCommit::Applied,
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
        AttemptCommit::Applied,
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
            AttemptCommit::Applied,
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
    let t1 = new_target(&suite, &store, &ta).await?;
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
        AttemptCommit::Applied,
        store
            .retry_at(
                a,
                first,
                &token,
                at(40_000),
                &DeliveryError::Http(503),
                w1.closes_at,
            )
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
    let t2 = new_target(&suite, &store, &ta).await?;
    let firing = fire(&suite, &store, &t2, PUSH, at(41_000), at(41_000)).await?;
    suite.eq(
        "the firing",
        &vec![firing.delivery],
        &claim_ids(&suite, &store, &t2, &token, at(41_000)).await?,
    )?;
    lease_outcome(
        &suite,
        "retry_at",
        AttemptCommit::Applied,
        store
            .retry_at(
                a,
                firing.delivery,
                &token,
                at(50_000),
                &DeliveryError::Http(503),
                at(41_000),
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
    let t3 = new_target(&suite, &store, &ta).await?;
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
        AttemptCommit::Applied,
        store
            .retry_at(
                a,
                digest_row,
                &token,
                at(70_000),
                &DeliveryError::Http(503),
                at(60_000),
            )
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
    let t4 = new_target(&suite, &store, &ta).await?;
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
    let t5 = new_target(&suite, &store, &ta).await?;
    move_target(&suite, &store, &t5, 8, at(99_000)).await?;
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
    let t8 = new_target(&suite, &store, &ta).await?;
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
            AttemptCommit::Applied,
            store
                .retry_at(
                    a,
                    row,
                    &token,
                    at(130_500),
                    &DeliveryError::Http(503),
                    at(130_200),
                )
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
    let t9 = new_target(&suite, &store, &ta).await?;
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
        AttemptCommit::Lost,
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
    let t7 = new_target(&suite, &store, &ta).await?;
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
    let t6 = new_target(&suite, &store, &ta).await?;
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
        AttemptCommit::Applied,
        store
            .retry_at(
                a,
                id,
                &token,
                at(120_010),
                &DeliveryError::Timeout,
                at(120_000),
            )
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
    let t8 = new_target(&suite, &store, &ta).await?;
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

    suite.case("mark_sent authorizes no request to a destination edited or off since the commit");
    let te = new_target(&suite, &store, &ta).await?;
    let start = at(150_000);
    let edited = fire(&suite, &store, &te, PUSH, start, start).await?;
    let webhook_attempts = UsageMetric::WebhookAttempts;
    let attempts_before = usage_from(&suite, &store, a, webhook_attempts, start).await?;
    let token = ClaimToken::new(start);
    suite.eq(
        "the row",
        &vec![edited.delivery],
        &claim_ids(&suite, &store, &te, &token, start).await?,
    )?;
    let moved = DestinationPatch {
        config: Some(SealedConfig {
            sealed: b"sealed:moved".to_vec(),
            target: "https://hooks.test/moved".to_owned(),
        }),
        ..DestinationPatch::default()
    };
    suite.ok(
        "update_destination",
        store
            .update_destination(a, te.destination, &moved, AuditActor::System, start)
            .await,
    )?;
    lease_outcome(
        &suite,
        "mark_sent after an edit",
        LeaseOutcome::Lost,
        store.mark_sent(a, edited.delivery, &token, start).await,
    )?;
    let changed = SkipReason::DestinationChanged {
        current: GENERATION + 1,
    };
    suite.eq(
        "the edited row",
        &Some((DeliveryStatus::Skipped(changed), 0)),
        &status(&suite, &store, a, &edited, edited.delivery).await?,
    )?;
    lease_outcome(
        &suite,
        "complete of an unauthorized request",
        AttemptCommit::Lost,
        store
            .complete(a, edited.delivery, &token, None, start)
            .await,
    )?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, te.destination, start).await,
    )?;
    suite.eq("requeued", &1, &requeued)?;
    send_all(&suite, &store, &te, &[edited.delivery], start).await?;
    let off = fire(&suite, &store, &te, PUSH, start, start).await?;
    let token = ClaimToken::new(start);
    suite.eq(
        "the next row, after the replayed one",
        &vec![off.delivery],
        &claim_ids(&suite, &store, &te, &token, start).await?,
    )?;
    set_status(&suite, &store, &te, DestinationStatus::Disabled, start).await?;
    lease_outcome(
        &suite,
        "mark_sent after a disable",
        LeaseOutcome::Lost,
        store.mark_sent(a, off.delivery, &token, start).await,
    )?;
    suite.eq(
        "the row of the disabled destination",
        &Some((DeliveryStatus::Skipped(SkipReason::DestinationOff), 0)),
        &status(&suite, &store, a, &off, off.delivery).await?,
    )?;
    suite.eq(
        "webhook attempts: only the replayed row's",
        &(attempts_before + 1),
        &usage_from(&suite, &store, a, webhook_attempts, start).await?,
    )?;

    suite.case("a refusal disables the destination with its outcome and a new revision, once");
    let tr = new_target(&suite, &store, &ta).await?;
    let start = at(160_000);
    let first = fire(&suite, &store, &tr, PUSH, start, start).await?;
    let second = fire(&suite, &store, &tr, PUSH, start, start).await?;
    let token = send_all(
        &suite,
        &store,
        &tr,
        &[first.delivery, second.delivery],
        start,
    )
    .await?;
    let before = suite.ok("config_revision", store.config_revision(a).await)?;
    let not_found = DeliveryError::Http(404);
    let refused = suite.ok(
        "fail",
        store
            .fail(
                a,
                first.delivery,
                &token,
                &not_found,
                FailDisposition::Refused,
                start,
            )
            .await,
    )?;
    let after = suite.ok("config_revision", store.config_revision(a).await)?;
    suite.eq(
        "the commit",
        &AttemptCommit::Disabled {
            revision: after,
            cause: DisableCause {
                error: not_found,
                failures: None,
            },
        },
        &refused,
    )?;
    suite.eq("a newer revision", &true, &(after > before))?;
    suite.eq(
        "the refused row",
        &Some((DeliveryStatus::Failed(not_found), 1)),
        &status(&suite, &store, a, &first, first.delivery).await?,
    )?;
    suite.eq(
        "the destination",
        &Some((DestinationStatus::Disabled, GENERATION)),
        &standing(&suite, &store, &tr).await?,
    )?;
    let reason = suite
        .ok("destination", store.destination(a, tr.destination).await)?
        .and_then(|found| found.status_reason)
        .map(|reason| reason.as_str().to_owned());
    suite.eq(
        "the reason",
        &Some("Disabled after HTTP 404".to_owned()),
        &reason,
    )?;
    lease_outcome(
        &suite,
        "a second refusal",
        AttemptCommit::Applied,
        store
            .fail(
                a,
                second.delivery,
                &token,
                &not_found,
                FailDisposition::Refused,
                start,
            )
            .await,
    )?;
    suite.eq(
        "no further revision",
        &after,
        &suite.ok("config_revision", store.config_revision(a).await)?,
    )?;

    suite.case("a failing webhook is disabled at 20 failures sent 24 h apart, by send time");
    let day = Duration::from_secs(24 * 3_600);
    let busy = DeliveryError::Http(503);
    let start = at(200_000);
    let tf = new_target(&suite, &store, &ta).await?;
    fail_repeatedly(&suite, &store, &tf, 19, start).await?;
    let twentieth = fire(&suite, &store, &tf, PUSH, start, start).await?;
    let just_short = start
        .saturating_add(day)
        .saturating_sub(Duration::from_millis(1));
    let token = send_all(&suite, &store, &tf, &[twentieth.delivery], just_short).await?;
    // Recorded long after the day was up, but sent just before it.
    let late = start
        .saturating_add(day)
        .saturating_add(Duration::from_secs(600));
    lease_outcome(
        &suite,
        "the twentieth failure, sent a millisecond short of a day",
        AttemptCommit::Applied,
        store
            .fail(
                a,
                twentieth.delivery,
                &token,
                &busy,
                FailDisposition::Final,
                late,
            )
            .await,
    )?;
    let a_day = start.saturating_add(day);
    let twenty_first = fire(&suite, &store, &tf, PUSH, start, start).await?;
    let token = send_all(&suite, &store, &tf, &[twenty_first.delivery], a_day).await?;
    let disabled = suite.ok(
        "retry_at",
        store
            .retry_at(a, twenty_first.delivery, &token, late, &busy, a_day)
            .await,
    )?;
    let revision = suite.ok("config_revision", store.config_revision(a).await)?;
    suite.eq(
        "the twenty-first failure, sent a day after the first",
        &AttemptCommit::Disabled {
            revision,
            cause: DisableCause {
                error: busy,
                failures: NonZeroU32::new(21),
            },
        },
        &disabled,
    )?;
    let tn = new_target(&suite, &store, &ta).await?;
    fail_repeatedly(&suite, &store, &tn, 18, start).await?;
    let nineteenth = fire(&suite, &store, &tn, PUSH, start, start).await?;
    let past = start
        .saturating_add(day)
        .saturating_add(Duration::from_secs(3_600));
    let token = send_all(&suite, &store, &tn, &[nineteenth.delivery], past).await?;
    lease_outcome(
        &suite,
        "the nineteenth failure, a day after the first",
        AttemptCommit::Applied,
        store
            .retry_at(a, nineteenth.delivery, &token, past, &busy, past)
            .await,
    )?;
    let token = send_all(&suite, &store, &tn, &[nineteenth.delivery], past).await?;
    let disabled = suite.ok(
        "retry_at",
        store
            .retry_at(a, nineteenth.delivery, &token, past, &busy, past)
            .await,
    )?;
    suite.eq(
        "the twentieth failure, a day after the first",
        &true,
        &matches!(disabled, AttemptCommit::Disabled { cause, .. } if cause.failures == NonZeroU32::new(20)),
    )?;

    suite.case("outcomes count in the order recorded, over the span of their send times");
    let to = new_target(&suite, &store, &ta).await?;
    fail_repeatedly(&suite, &store, &to, 18, start).await?;
    let (before_day, after_day) = (
        start
            .saturating_add(day)
            .saturating_sub(Duration::from_secs(10)),
        start
            .saturating_add(day)
            .saturating_add(Duration::from_secs(10)),
    );
    let sent_early = fire(&suite, &store, &to, PUSH, start, start).await?;
    let early_token = send_all(&suite, &store, &to, &[sent_early.delivery], before_day).await?;
    // Still out when the next one is sent: its lease outlasts the 20 s in between.
    let sent_late = fire(&suite, &store, &to, PUSH, start, start).await?;
    let late_token = send_all(&suite, &store, &to, &[sent_late.delivery], after_day).await?;
    lease_outcome(
        &suite,
        "the later-sent failure, recorded first",
        AttemptCommit::Applied,
        store
            .retry_at(
                a,
                sent_late.delivery,
                &late_token,
                after_day,
                &busy,
                after_day,
            )
            .await,
    )?;
    let disabled = suite.ok(
        "retry_at",
        store
            .retry_at(
                a,
                sent_early.delivery,
                &early_token,
                after_day,
                &busy,
                after_day,
            )
            .await,
    )?;
    suite.eq(
        "the earlier-sent failure, recorded second, ends a day of failures",
        &true,
        &matches!(disabled, AttemptCommit::Disabled { cause, .. } if cause.failures == NonZeroU32::new(20)),
    )?;
    for (name, success_first) in [
        ("a success recorded first", true),
        ("a failure recorded first", false),
    ] {
        let ts = new_target(&suite, &store, &ta).await?;
        fail_repeatedly(&suite, &store, &ts, 19, start).await?;
        let accepted = fire(&suite, &store, &ts, PUSH, start, start).await?;
        let failed = fire(&suite, &store, &ts, PUSH, start, start).await?;
        let later = start
            .saturating_add(day)
            .saturating_add(Duration::from_secs(1));
        let token = send_all(
            &suite,
            &store,
            &ts,
            &[accepted.delivery, failed.delivery],
            later,
        )
        .await?;
        let success = || store.complete(a, accepted.delivery, &token, None, later);
        let failure = || store.retry_at(a, failed.delivery, &token, later, &busy, later);
        let (on_success, on_failure) = if success_first {
            (success().await, failure().await)
        } else {
            let on_failure = failure().await;
            (success().await, on_failure)
        };
        let on_success = suite.ok("complete", on_success)?;
        let on_failure = suite.ok("retry_at", on_failure)?;
        suite.eq(name, &AttemptCommit::Applied, &on_success)?;
        suite.eq(
            name,
            &!success_first,
            &matches!(on_failure, AttemptCommit::Disabled { .. }),
        )?;
        let expected = if success_first {
            DestinationStatus::Active
        } else {
            DestinationStatus::Disabled
        };
        suite.eq(
            name,
            &Some((expected, GENERATION)),
            &standing(&suite, &store, &ts).await?,
        )?;
    }

    suite.case("outcomes of requests authorized before a re-enable leave the new streak alone");
    let tv = new_target(&suite, &store, &ta).await?;
    fail_repeatedly(&suite, &store, &tv, 19, start).await?;
    let failed_before = fire(&suite, &store, &tv, PUSH, start, start).await?;
    let refused_before = fire(&suite, &store, &tv, PUSH, start, start).await?;
    let later = start
        .saturating_add(day)
        .saturating_add(Duration::from_secs(1));
    let token = send_all(
        &suite,
        &store,
        &tv,
        &[failed_before.delivery, refused_before.delivery],
        later,
    )
    .await?;
    set_status(&suite, &store, &tv, DestinationStatus::Disabled, later).await?;
    set_status(&suite, &store, &tv, DestinationStatus::Active, later).await?;
    let revision = suite.ok("config_revision", store.config_revision(a).await)?;
    lease_outcome(
        &suite,
        "a failure authorized before the re-enable",
        AttemptCommit::Applied,
        store
            .retry_at(a, failed_before.delivery, &token, later, &busy, later)
            .await,
    )?;
    lease_outcome(
        &suite,
        "a refusal authorized before the re-enable",
        AttemptCommit::Applied,
        store
            .fail(
                a,
                refused_before.delivery,
                &token,
                &DeliveryError::Http(403),
                FailDisposition::Refused,
                later,
            )
            .await,
    )?;
    suite.eq(
        "still on",
        &Some((DestinationStatus::Active, GENERATION)),
        &standing(&suite, &store, &tv).await?,
    )?;
    suite.eq(
        "no new revision",
        &revision,
        &suite.ok("config_revision", store.config_revision(a).await)?,
    )?;
    let token = send_all(&suite, &store, &tv, &[failed_before.delivery], later).await?;
    lease_outcome(
        &suite,
        "a failure authorized after the re-enable",
        AttemptCommit::Applied,
        store
            .fail(
                a,
                failed_before.delivery,
                &token,
                &busy,
                FailDisposition::Final,
                later,
            )
            .await,
    )?;
    // The streak is observed through the disable rule: it holds exactly one failure now, so 18
    // more leave the destination on and the 20th disables it a day after the streak began.
    let after = later.saturating_add(day);
    fail_repeatedly(&suite, &store, &tv, 18, after).await?;
    suite.eq(
        "still on at the 19th failure of the new streak",
        &Some((DestinationStatus::Active, GENERATION)),
        &standing(&suite, &store, &tv).await?,
    )?;
    let last = after.saturating_add(Duration::from_secs(60));
    let twentieth = fire(&suite, &store, &tv, PUSH, last, last).await?.delivery;
    let token = send_all(&suite, &store, &tv, &[twentieth], last).await?;
    let disabled = suite.ok(
        "fail",
        store
            .fail(a, twentieth, &token, &busy, FailDisposition::Final, last)
            .await,
    )?;
    suite.eq(
        "the twentieth failure of the new streak disables",
        &true,
        &matches!(disabled, AttemptCommit::Disabled { cause, .. } if cause.failures == NonZeroU32::new(20)),
    )?;

    suite.case("a replay pins the destination's current generation, and only while it is on");
    let tq = new_target(&suite, &store, &ta).await?;
    let start = at(300_000);
    let moved_twice = fire(&suite, &store, &tq, PUSH, start, start).await?;
    let token = ClaimToken::new(start);
    suite.eq(
        "the row",
        &vec![moved_twice.delivery],
        &claim_ids(&suite, &store, &tq, &token, start).await?,
    )?;
    move_target(&suite, &store, &tq, 1, start).await?;
    lease_outcome(
        &suite,
        "mark_sent after an edit",
        LeaseOutcome::Lost,
        store
            .mark_sent(a, moved_twice.delivery, &token, start)
            .await,
    )?;
    move_target(&suite, &store, &tq, 2, start).await?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, tq.destination, start).await,
    )?;
    suite.eq("requeued after a second edit", &1, &requeued)?;
    let token = ClaimToken::new(start);
    let claimed = suite.ok(
        "claim",
        store
            .claim(a, tq.destination, &token, start, LEASE, max)
            .await,
    )?;
    let pinned: Vec<_> = claimed
        .iter()
        .map(|row| (row.id, row.destination_generation))
        .collect();
    suite.eq(
        "pinned to the current generation",
        &vec![(moved_twice.delivery, GENERATION + 2)],
        &pinned,
    )?;
    lease_outcome(
        &suite,
        "mark_sent of the replayed row",
        LeaseOutcome::Applied,
        store
            .mark_sent(a, moved_twice.delivery, &token, start)
            .await,
    )?;
    complete_all(&suite, &store, a, &[moved_twice.delivery], &token, start).await?;
    let held = fire(&suite, &store, &tq, PUSH, start, start).await?;
    let token = ClaimToken::new(start);
    suite.eq(
        "the next row",
        &vec![held.delivery],
        &claim_ids(&suite, &store, &tq, &token, start).await?,
    )?;
    move_target(&suite, &store, &tq, 3, start).await?;
    lease_outcome(
        &suite,
        "mark_sent after a third edit",
        LeaseOutcome::Lost,
        store.mark_sent(a, held.delivery, &token, start).await,
    )?;
    set_status(&suite, &store, &tq, DestinationStatus::Disabled, start).await?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, tq.destination, start).await,
    )?;
    suite.eq("requeued while off", &0, &requeued)?;
    let still = SkipReason::DestinationChanged {
        current: GENERATION + 3,
    };
    suite.eq(
        "the row stays skipped",
        &Some((DeliveryStatus::Skipped(still), 0)),
        &status(&suite, &store, a, &held, held.delivery).await?,
    )?;
    set_status(&suite, &store, &tq, DestinationStatus::Active, start).await?;
    let requeued = suite.ok(
        "requeue_skipped",
        store.requeue_skipped(a, tq.destination, start).await,
    )?;
    suite.eq("requeued once back on", &1, &requeued)?;

    system_notices(&mut suite, backend, store, &ta, &tb).await?;
    Ok(suite.passed())
}

/// What a notice says, without the event id the store minted for it.
fn said(notices: &[SystemNotice]) -> Vec<(TenantId, DestinationKind, UtcMillis, NoticeKind)> {
    notices
        .iter()
        .map(|notice| {
            (
                notice.tenant,
                notice.destination_kind,
                notice.at,
                notice.kind,
            )
        })
        .collect()
}

/// An expiry report of a webhook destination of `tenant` due at `at`, counting `expired` rows.
fn report(
    tenant: TenantId,
    at: UtcMillis,
    expired: u64,
) -> (TenantId, DestinationKind, UtcMillis, NoticeKind) {
    let expired = NonZeroU64::new(expired).unwrap_or(NonZeroU64::MIN);
    (
        tenant,
        DestinationKind::Webhook,
        at,
        NoticeKind::DeliveriesExpired {
            expired,
            max_delivery_delay: DELAY,
        },
    )
}

/// The target's notices due by `now`.
async fn notices_of<S: DeliveryQueue>(
    suite: &Suite,
    store: &S,
    target: &Target,
    now: UtcMillis,
) -> Result<Vec<SystemNotice>, ContractFailure> {
    let due = suite.ok(
        "due_system_notices",
        store
            .due_system_notices(target.tenant, now, nth(1_000))
            .await,
    )?;
    Ok(due
        .into_iter()
        .filter(|notice| notice.destination == target.destination)
        .collect())
}

/// Commits a row to `target` due at `now`, claims it then and expires it.
async fn expire_one<S: BatchCommitter + DeliveryQueue>(
    suite: &Suite,
    store: &S,
    target: &Target,
    now: UtcMillis,
) -> Result<(), ContractFailure> {
    let row = fire(suite, store, target, PUSH, now, now).await?.delivery;
    let token = ClaimToken::new(now);
    suite.eq(
        "the row to expire",
        &vec![row],
        &claim_ids(suite, store, target, &token, now).await?,
    )?;
    lease_outcome(
        suite,
        "expire",
        LeaseOutcome::Applied,
        store.expire(target.tenant, row, &token, DELAY, now).await,
    )
}

/// The event of `notice` as the engine stores it: the tenant's system event under the notice's
/// id.
fn notice_event(notice: &SystemNotice) -> NewEvent {
    let kind = match notice.kind {
        NoticeKind::DeliveriesExpired { .. } => "system.deliveries_expired",
        NoticeKind::DestinationDisabled(_) => "system.destination_disabled",
    };
    let payload = json!({"kind": kind, "destination_id": notice.destination.to_string()});
    NewEvent {
        id: notice.event,
        origin: EventOrigin::System {
            tenant: notice.tenant,
            severity: Severity::Warn,
        },
        fact_key: FactKey::event(notice.event),
        revision: 0,
        kind: kind.to_owned(),
        occurred_at: notice.at,
        observed_at: notice.at,
        content_hash: ContentHash::of_json(&payload),
        payload,
    }
}

/// The system notices delivery commits for the engine (U08d): expiries count into a report due a
/// minute after the first and then at most hourly, until it is read, and a report once read
/// counts no later expiry; a disable enqueues one notice in its transaction; storing a notice's
/// event retires it in that transaction and a rolled-back batch leaves it due; a deleted
/// destination's notices still report, its report to come at once; each tenant reads only its
/// own, oldest first, up to the limit; and notices keep their event ids across a reopen.
async fn system_notices<B>(
    suite: &mut Suite,
    backend: &B,
    store: B::Store,
    ta: &Target,
    tb: &Target,
) -> Result<(), ContractFailure>
where
    B: Backend,
    B::Store:
        AlertStore + BatchCommitter + DeliveryQueue + DestinationStore + TenantStore + UsageStore,
{
    let a = ta.tenant;
    let start = at(400_000);
    let after = |seconds: u64| start.saturating_add(Duration::from_secs(seconds));

    suite.case("expiries count into a report due a minute after the first, until it is read");
    let te = new_target(suite, &store, ta).await?;
    expire_one(suite, &store, &te, start).await?;
    suite.eq(
        "reports due before the minute is up",
        &0,
        &notices_of(suite, &store, &te, after(59)).await?.len(),
    )?;
    expire_one(suite, &store, &te, after(49)).await?;
    let stale = fire(suite, &store, &te, PUSH, after(49), after(49)).await?;
    let token = ClaimToken::new(after(49));
    suite.eq(
        "the row",
        &vec![stale.delivery],
        &claim_ids(suite, &store, &te, &token, after(49)).await?,
    )?;
    lease_outcome(
        suite,
        "an expire without the lease",
        LeaseOutcome::Lost,
        store
            .expire(
                a,
                stale.delivery,
                &ClaimToken::new(after(49)),
                DELAY,
                after(49),
            )
            .await,
    )?;
    complete_all(suite, &store, a, &[stale.delivery], &token, after(49)).await?;
    expire_one(suite, &store, &te, after(59)).await?;
    let first = notices_of(suite, &store, &te, after(60)).await?;
    suite.eq(
        "the first report",
        &vec![report(a, after(60), 3)],
        &said(&first),
    )?;
    suite.eq(
        "the same report, under the same event id, on every read",
        &first,
        &notices_of(suite, &store, &te, after(3_659)).await?,
    )?;

    suite.case("a report once read counts no later expiry, whatever the expiring clock says");
    // Read before it was due by the expiring clock: an expire whose write lands after the read
    // opens the next report, so the report read keeps its count.
    expire_one(suite, &store, &te, after(30)).await?;
    suite.eq(
        "the report read, unchanged",
        &first,
        &notices_of(suite, &store, &te, after(3_659)).await?,
    )?;

    suite.case("storing a notice's event retires it in that transaction, and only then");
    let [raised] = first.as_slice() else {
        return Err(suite.failure("one report", format_args!("{first:?}")));
    };
    let unrelated = SystemNotice {
        event: EventId::new(after(60)),
        ..raised.clone()
    };
    commit(
        suite,
        &store,
        vec![BatchItem::Event(notice_event(&unrelated))],
    )
    .await?;
    conflict(
        suite,
        &store,
        vec![
            BatchItem::Event(notice_event(raised)),
            BatchItem::Event(notice_event(&unrelated)),
        ],
        1,
    )
    .await?;
    suite.eq(
        "still due after the batch rolled back",
        &first,
        &notices_of(suite, &store, &te, after(60)).await?,
    )?;
    commit(suite, &store, vec![BatchItem::Event(notice_event(raised))]).await?;
    suite.eq(
        "nothing due once it is retired",
        &0,
        &notices_of(suite, &store, &te, after(3_659)).await?.len(),
    )?;
    conflict(
        suite,
        &store,
        vec![BatchItem::Event(notice_event(raised))],
        0,
    )
    .await?;

    suite.case(
        "the report after a read one is due an hour after it, or a minute after a later expiry",
    );
    expire_one(suite, &store, &te, after(600)).await?;
    let second = notices_of(suite, &store, &te, after(3_660)).await?;
    suite.eq(
        "the next report counts the expiry after the read and a later one",
        &vec![report(a, after(3_660), 2)],
        &said(&second),
    )?;
    let raised = second
        .first()
        .ok_or_else(|| suite.failure("a report", "none"))?;
    commit(suite, &store, vec![BatchItem::Event(notice_event(raised))]).await?;
    expire_one(suite, &store, &te, after(20_000)).await?;
    suite.eq(
        "a quiet hour later, the report comes a minute after the expiry",
        &vec![report(a, after(20_060), 1)],
        &said(&notices_of(suite, &store, &te, after(20_060)).await?),
    )?;

    suite.case("a disable enqueues one notice in its transaction");
    let tr = new_target(suite, &store, ta).await?;
    let disabled_at = at(500_000);
    let one = fire(suite, &store, &tr, PUSH, disabled_at, disabled_at).await?;
    let two = fire(suite, &store, &tr, PUSH, disabled_at, disabled_at).await?;
    let token = send_all(
        suite,
        &store,
        &tr,
        &[one.delivery, two.delivery],
        disabled_at,
    )
    .await?;
    let not_found = DeliveryError::Http(404);
    for row in [one.delivery, two.delivery] {
        suite.ok(
            "fail",
            store
                .fail(
                    a,
                    row,
                    &token,
                    &not_found,
                    FailDisposition::Refused,
                    disabled_at,
                )
                .await,
        )?;
    }
    let refused = NoticeKind::DestinationDisabled(DisableCause {
        error: not_found,
        failures: None,
    });
    suite.eq(
        "one notice for the disable",
        &vec![(a, DestinationKind::Webhook, disabled_at, refused)],
        &said(&notices_of(suite, &store, &tr, disabled_at).await?),
    )?;
    let tw = new_target(suite, &store, ta).await?;
    let day = Duration::from_secs(24 * 3_600);
    fail_repeatedly(suite, &store, &tw, 19, disabled_at).await?;
    let twentieth = fire(suite, &store, &tw, PUSH, disabled_at, disabled_at).await?;
    let a_day = disabled_at.saturating_add(day);
    let token = send_all(suite, &store, &tw, &[twentieth.delivery], a_day).await?;
    let busy = DeliveryError::Http(503);
    suite.ok(
        "retry_at",
        store
            .retry_at(a, twentieth.delivery, &token, a_day, &busy, a_day)
            .await,
    )?;
    let failing = NoticeKind::DestinationDisabled(DisableCause {
        error: busy,
        failures: NonZeroU32::new(20),
    });
    suite.eq(
        "the notice of a disable after 20 failures",
        &vec![(a, DestinationKind::Webhook, a_day, failing)],
        &said(&notices_of(suite, &store, &tw, a_day).await?),
    )?;

    suite.case("a deleted destination's notices still report, its report to come at once");
    suite.ok(
        "delete_destination",
        store
            .delete_destination(a, tr.destination, AuditActor::System, a_day)
            .await,
    )?;
    suite.eq(
        "the disable notice",
        &vec![(a, DestinationKind::Webhook, disabled_at, refused)],
        &said(&notices_of(suite, &store, &tr, a_day).await?),
    )?;
    let tx = new_target(suite, &store, ta).await?;
    let expired_at = at(600_000);
    expire_one(suite, &store, &tx, expired_at).await?;
    let deleted_at = expired_at.saturating_add(Duration::from_secs(10));
    suite.ok(
        "delete_destination",
        store
            .delete_destination(a, tx.destination, AuditActor::System, deleted_at)
            .await,
    )?;
    suite.eq(
        "the report due at the deletion",
        &vec![report(a, deleted_at, 1)],
        &said(&notices_of(suite, &store, &tx, deleted_at).await?),
    )?;

    suite.case("each tenant reads only its own notices, oldest first, up to the limit");
    let tb2 = new_target(suite, &store, tb).await?;
    expire_one(suite, &store, &tb2, start).await?;
    let far = at(1_000_000);
    let all = nth(1_000);
    let of_a = suite.ok(
        "due_system_notices",
        store.due_system_notices(a, far, all).await,
    )?;
    let of_b = suite.ok(
        "due_system_notices",
        store.due_system_notices(tb.tenant, far, all).await,
    )?;
    suite.eq(
        "a's notices are a's own",
        &true,
        &of_a.iter().all(|notice| notice.tenant == a),
    )?;
    suite.eq(
        "b's notices are b's own",
        &true,
        &of_b.iter().all(|notice| notice.tenant == tb.tenant),
    )?;
    suite.eq(
        "b's expiry report",
        &vec![report(tb.tenant, after(60), 1)],
        &said(&notices_of(suite, &store, &tb2, far).await?),
    )?;
    let mut ordered = of_a.clone();
    ordered.sort_by_key(|notice| (notice.at, notice.event));
    suite.eq("oldest first", &ordered, &of_a)?;
    suite.eq(
        "a's earliest only, at a limit of one",
        &of_a.first().cloned().into_iter().collect::<Vec<_>>(),
        &suite.ok(
            "due_system_notices",
            store.due_system_notices(a, far, nth(1)).await,
        )?,
    )?;

    suite.case("notices keep their event ids across a reopen");
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    suite.eq(
        "the same notices",
        &of_a,
        &suite.ok(
            "due_system_notices",
            store.due_system_notices(a, far, all).await,
        )?,
    )?;
    Ok(())
}
