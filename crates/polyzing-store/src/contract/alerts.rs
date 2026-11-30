//! The alerts contract suite: alerts and transitions, written through `commit_batch` (U08).
//!
//! Its fixtures build alerts, transitions and delivery rows for the outbox suite and for backend
//! tests that go beyond the suites.

use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{DestinationId, EventId, RuleId, RuleVersion, Seq, TenantId};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use serde_json::{Map, Value, json};

use crate::alerts::{
    AlertFilter, AlertFinalityChange, AlertOrigin, AlertState, AlertStore, FiringDelivery,
    FloodTrip, NewAlert, NewTransition,
};
use crate::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError, Committed};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::StoreError;
use crate::outbox::{DeliveryStatus, NewDelivery};
use crate::tenancy::{TenantSlug, TenantStore};
use crate::usage::{UsageIncrement, UsageStore};

/// When the suites' tenants are created and their first rows committed; stores never read a
/// clock.
pub const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// `T0` plus `seconds`.
pub const fn at(seconds: i64) -> UtcMillis {
    UtcMillis::from_millis(T0.as_millis() + seconds * 1_000)
}

/// `n` as a transition number; `n` is a non-zero constant in every caller.
pub const fn nth(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    }
}

/// `n` as a `seq`; `n` is a non-negative constant in every caller.
pub const fn seq(n: i64) -> Seq {
    match Seq::new(n) {
        Some(seq) => seq,
        None => Seq::ZERO,
    }
}

/// A new tenant with slug `slug`.
pub async fn tenant<S: TenantStore>(
    suite: &Suite,
    store: &S,
    slug: &str,
) -> Result<TenantId, ContractFailure> {
    let slug = TenantSlug::new(slug).map_err(|error| suite.failure("a valid slug", error))?;
    suite.ok("create_tenant", store.create_tenant(&slug, T0).await)
}

/// Commits `items` on the facts lane.
pub async fn commit<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    items: Vec<BatchItem>,
) -> Result<Committed, ContractFailure> {
    let batch = Batch {
        items,
        lane: BatchLane::Facts,
    };
    store
        .commit_batch(batch)
        .await
        .map_err(|error| suite.failure("the batch to commit", format_args!("{error:?}")))
}

/// Commits `items` and expects `CommitError::Conflict(index)`.
pub async fn conflict<S: BatchCommitter>(
    suite: &Suite,
    store: &S,
    items: Vec<BatchItem>,
    index: usize,
) -> Result<(), ContractFailure> {
    let batch = Batch {
        items,
        lane: BatchLane::Control,
    };
    match store.commit_batch(batch).await {
        Err(CommitError::Conflict(found)) if found == index => Ok(()),
        other => Err(suite.failure(
            format_args!("CommitError::Conflict({index})"),
            format_args!("{other:?}"),
        )),
    }
}

/// A connector fact key of a fresh event.
pub fn fact(at: UtcMillis) -> FactKey {
    FactKey::event(EventId::new(at))
}

/// The facts a fixture transition carries.
fn facts(n: NonZeroU32, severity: Severity) -> Map<String, Value> {
    let mut facts = Map::new();
    facts.insert("n".to_owned(), n.get().into());
    facts.insert("severity".to_owned(), severity.as_str().into());
    facts.insert("amount".to_owned(), "12.500000".into());
    facts
}

/// Transition `n` of the tenant's alert of `rule` on `fact`.
pub fn transition(
    tenant: TenantId,
    rule: RuleId,
    fact: &FactKey,
    n: NonZeroU32,
    kind: TransitionKind,
    at: UtcMillis,
    severity: Severity,
) -> AlertTransition {
    let alert = alert_id(tenant, rule, fact);
    AlertTransition {
        alert_id: alert,
        id: transition_id(alert, n),
        n,
        kind,
        at,
        rule_id: rule,
        rule_version: RuleVersion::FIRST,
        severity,
        facts: facts(n, severity),
        corrects: None,
    }
}

/// Sent now, with a push notification.
pub const PUSH: RouteDecision = RouteDecision {
    outcome: RouteOutcome::Pending(Notify::Push),
    digest: None,
};

/// A decision that stops the row at commit.
pub const fn stopped(outcome: RouteOutcome) -> RouteDecision {
    RouteDecision {
        outcome,
        digest: None,
    }
}

/// Digested into `window` because of `cause`.
pub const fn digested(window: DigestWindow, cause: DigestCause) -> RouteDecision {
    RouteDecision {
        outcome: RouteOutcome::Digested {
            digest: window.id,
            cause,
        },
        digest: Some(window),
    }
}

/// The destination generation every fixture row is committed with.
pub const GENERATION: u64 = 7;

/// The delivery rows of `transition`, due at `due`.
pub fn deliveries(
    transition: &AlertTransition,
    to: &[(DestinationId, RouteDecision)],
    due: UtcMillis,
) -> Vec<NewDelivery> {
    to.iter()
        .map(|(destination, decision)| NewDelivery {
            id: delivery_id(transition.id, *destination),
            transition: transition.id,
            destination: *destination,
            destination_kind: DestinationKind::Webhook,
            destination_generation: GENERATION,
            decision: *decision,
            render_spec: json!({"style": "compact", "n": transition.n.get()}),
            due_at: due,
        })
        .collect()
}

/// A new alert fired by `fired` on `fact`.
pub fn new_alert(
    tenant: TenantId,
    fact: &FactKey,
    fired: AlertTransition,
    origin: AlertOrigin,
    deliveries: Vec<NewDelivery>,
) -> NewAlert {
    NewAlert {
        tenant,
        fact_key: fact.clone(),
        fact_revision: 0,
        content_hash: ContentHash::of_json(&json!({"fact": fact.as_str(), "revision": 0})),
        finality: Finality::NotApplicable,
        origin,
        fired,
        event: None,
        deliveries,
    }
}

/// A later transition at fact revision `n - 1`.
pub fn new_transition(
    tenant: TenantId,
    transition: AlertTransition,
    deliveries: Vec<NewDelivery>,
) -> NewTransition {
    let revision = u16::try_from(transition.n.get() - 1).unwrap_or(u16::MAX);
    NewTransition {
        tenant,
        fact_revision: revision,
        content_hash: ContentHash::of_json(&json!({"n": transition.n.get()})),
        finality: Finality::NotApplicable,
        transition,
        event: None,
        deliveries,
    }
}

fn usage_item(suite: &Suite, tenant: TenantId) -> Result<BatchItem, ContractFailure> {
    UsageIncrement::new(tenant, UsageMetric::AlertsCreated, T0, 1)
        .map(BatchItem::Usage)
        .map_err(|error| suite.failure("a flow metric", error))
}

/// The tenant's `alerts_created` count on `T0`'s day.
async fn alerts_created<S: UsageStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
) -> Result<u64, ContractFailure> {
    let rows = suite.ok("usage", store.usage(tenant, T0, at(1)).await)?;
    Ok(rows
        .iter()
        .filter(|row| row.metric == UsageMetric::AlertsCreated)
        .map(|row| row.value)
        .sum())
}

/// Runs the alerts suite against `backend`: alerts are found by every fact key in one lookup;
/// transitions read back in `seq` order with their `facts_json`; a finality change writes no
/// transition; duplicates within a batch, across batches and after a reopen leave alerts,
/// deliveries and usage unchanged; acknowledging is idempotent; alert lookups carry their latest
/// transition's facts; two-tenant isolation of every read.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_alerts<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: AlertStore + BatchCommitter + TenantStore + UsageStore,
{
    let mut suite = Suite::new("alerts");
    let store = suite.ok("open", backend.open().await)?;
    let a = tenant(&suite, &store, "alpha").await?;
    let b = tenant(&suite, &store, "beta").await?;
    let (r1, r2) = (RuleId::new(T0), RuleId::new(T0));
    let mut destinations = [DestinationId::new(T0), DestinationId::new(T0)];
    destinations.sort_unstable();
    let [d1, d2] = destinations;
    let f1 = fact(T0);
    let f2 = fact(T0);

    suite.case("an alert commits with its firing and delivery rows");
    let fired = transition(
        a,
        r1,
        &f1,
        nth(1),
        TransitionKind::Fired,
        at(1),
        Severity::Warn,
    );
    let rows = deliveries(
        &fired,
        &[(d2, stopped(RouteOutcome::Filtered)), (d1, PUSH)],
        at(1),
    );
    let first = new_alert(a, &f1, fired.clone(), AlertOrigin::Rule, rows);
    let committed = commit(
        &suite,
        &store,
        vec![BatchItem::Alert(first.clone()), usage_item(&suite, a)?],
    )
    .await?;
    suite.eq("last seq", &Some(seq(1)), &committed.last_seq)?;
    let found = suite.ok(
        "alerts_for_facts",
        store.alerts_for_facts(std::slice::from_ref(&f1)).await,
    )?;
    let [found] = found.as_slice() else {
        return Err(suite.failure("one alert", format_args!("{found:?}")));
    };
    suite.eq("tenant", &a, &found.tenant)?;
    suite.eq("id", &fired.alert_id, &found.id)?;
    suite.eq("rule", &r1, &found.rule)?;
    suite.eq("content hash", &first.content_hash, &found.content_hash)?;
    suite.eq("state", &AlertState::Open, &found.state)?;
    suite.eq("last n", &nth(1), &found.last_n)?;
    suite.eq("firing severity", &Severity::Warn, &found.firing.severity)?;
    let expected = vec![
        FiringDelivery {
            destination: d1,
            status: DeliveryStatus::Pending,
            digest: None,
        },
        FiringDelivery {
            destination: d2,
            status: DeliveryStatus::Filtered,
            digest: None,
        },
    ];
    suite.eq("firing deliveries", &expected, &found.firing.deliveries)?;

    suite.case("alerts are found by every fact key in one lookup");
    let other_rule = transition(
        a,
        r2,
        &f1,
        nth(1),
        TransitionKind::Fired,
        at(2),
        Severity::Info,
    );
    let other_tenant = transition(
        b,
        r1,
        &f2,
        nth(1),
        TransitionKind::Fired,
        at(2),
        Severity::Info,
    );
    commit(
        &suite,
        &store,
        vec![
            BatchItem::Alert(new_alert(
                a,
                &f1,
                other_rule.clone(),
                AlertOrigin::Rule,
                Vec::new(),
            )),
            BatchItem::Alert(new_alert(
                b,
                &f2,
                other_tenant.clone(),
                AlertOrigin::Test,
                Vec::new(),
            )),
        ],
    )
    .await?;
    let keys = [f1.clone(), f2.clone(), fact(T0), f1.clone()];
    let mut ids: Vec<_> = suite
        .ok("alerts_for_facts", store.alerts_for_facts(&keys).await)?
        .into_iter()
        .map(|found| (found.tenant, found.id))
        .collect();
    ids.sort_unstable();
    let mut expected = vec![
        (a, fired.alert_id),
        (a, other_rule.alert_id),
        (b, other_tenant.alert_id),
    ];
    expected.sort_unstable();
    suite.eq("alerts found", &expected, &ids)?;

    suite.case("transitions read back in seq order with their facts");
    let updated = transition(
        a,
        r1,
        &f1,
        nth(2),
        TransitionKind::Updated,
        at(3),
        Severity::Error,
    );
    let rows = deliveries(&updated, &[(d1, PUSH)], at(3));
    commit(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(
            a,
            updated.clone(),
            rows,
        ))],
    )
    .await?;
    let read = suite.ok(
        "transitions_after",
        store
            .transitions_after(a, Seq::ZERO, &AlertFilter::default(), nth(10))
            .await,
    )?;
    let order: Vec<_> = read
        .iter()
        .map(|row| (row.seq, row.transition.id))
        .collect();
    let expected = vec![
        (seq(1), fired.id),
        (seq(2), other_rule.id),
        (seq(4), updated.id),
    ];
    suite.eq("transitions in seq order", &expected, &order)?;
    let last = read.last().map(|row| row.transition.clone());
    suite.eq("the update as committed", &Some(updated.clone()), &last)?;
    let after = suite.ok(
        "transitions_after",
        store
            .transitions_after(a, seq(2), &AlertFilter::default(), nth(10))
            .await,
    )?;
    suite.eq("rows after seq 2", &1, &after.len())?;
    let errors = AlertFilter {
        min_severity: Some(Severity::Error),
        ..AlertFilter::default()
    };
    let read = suite.ok(
        "transitions_after",
        store
            .transitions_after(a, Seq::ZERO, &errors, nth(10))
            .await,
    )?;
    suite.eq("error transitions", &1, &read.len())?;
    let found = suite.ok(
        "alerts_for_facts",
        store.alerts_for_facts(std::slice::from_ref(&f1)).await,
    )?;
    let mine = found.iter().find(|found| found.id == fired.alert_id);
    suite.eq(
        "severity after the update",
        &Some(Severity::Error),
        &mine.map(|m| m.severity),
    )?;
    suite.eq(
        "last n after the update",
        &Some(nth(2)),
        &mine.map(|m| m.last_n),
    )?;
    suite.eq(
        "firing severity after the update",
        &Some(Severity::Warn),
        &mine.map(|m| m.firing.severity),
    )?;

    suite.case("a finality change writes no transition");
    let change = AlertFinalityChange {
        tenant: a,
        alert: fired.alert_id,
        finality: Finality::Final,
    };
    let committed = commit(
        &suite,
        &store,
        vec![BatchItem::AlertFinality(change.clone())],
    )
    .await?;
    suite.eq("last seq", &None, &committed.last_seq)?;
    let found = suite.ok(
        "alerts_for_facts",
        store.alerts_for_facts(std::slice::from_ref(&f1)).await,
    )?;
    let finality = found
        .iter()
        .find(|found| found.id == fired.alert_id)
        .map(|found| found.finality);
    suite.eq("finality", &Some(Finality::Final), &finality)?;
    let read = suite.ok(
        "transitions_after",
        store
            .transitions_after(a, Seq::ZERO, &AlertFilter::default(), nth(10))
            .await,
    )?;
    suite.eq("transition count", &3, &read.len())?;
    let elsewhere = AlertFinalityChange {
        tenant: b,
        ..change
    };
    conflict(&suite, &store, vec![BatchItem::AlertFinality(elsewhere)], 0).await?;

    suite.case("duplicates within a batch, across batches and after a reopen change nothing");
    let f3 = fact(T0);
    let dup = transition(
        a,
        r1,
        &f3,
        nth(1),
        TransitionKind::Fired,
        at(4),
        Severity::Info,
    );
    let dup_alert = new_alert(
        a,
        &f3,
        dup.clone(),
        AlertOrigin::Rule,
        deliveries(&dup, &[(d1, PUSH)], at(4)),
    );
    conflict(
        &suite,
        &store,
        vec![
            BatchItem::Alert(dup_alert.clone()),
            usage_item(&suite, a)?,
            BatchItem::Alert(dup_alert.clone()),
        ],
        2,
    )
    .await?;
    let found = suite.ok(
        "alerts_for_facts",
        store.alerts_for_facts(std::slice::from_ref(&f3)).await,
    )?;
    suite.eq("alerts after a rolled-back batch", &0, &found.len())?;
    conflict(
        &suite,
        &store,
        vec![usage_item(&suite, a)?, BatchItem::Alert(first.clone())],
        1,
    )
    .await?;
    let same_n = new_transition(a, updated.clone(), Vec::new());
    conflict(&suite, &store, vec![BatchItem::Transition(same_n)], 0).await?;
    let skipped = transition(
        a,
        r1,
        &f1,
        nth(4),
        TransitionKind::Updated,
        at(5),
        Severity::Info,
    );
    conflict(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(
            a,
            skipped,
            Vec::new(),
        ))],
        0,
    )
    .await?;
    let foreign = transition(
        a,
        r1,
        &f1,
        nth(3),
        TransitionKind::Cleared,
        at(5),
        Severity::Info,
    );
    conflict(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(
            b,
            foreign,
            Vec::new(),
        ))],
        0,
    )
    .await?;
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    conflict(&suite, &store, vec![BatchItem::Alert(first.clone())], 0).await?;
    suite.eq(
        "alerts created",
        &1,
        &alerts_created(&suite, &store, a).await?,
    )?;
    let detail = suite.ok("alert", store.alert(a, fired.alert_id).await)?;
    let counts = detail
        .as_ref()
        .map(|detail| (detail.transitions.len(), detail.deliveries.len()));
    suite.eq("transitions and deliveries", &Some((2, 3)), &counts)?;
    let next = transition(
        a,
        r1,
        &f1,
        nth(3),
        TransitionKind::Retracted,
        at(6),
        Severity::Info,
    );
    let committed = commit(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(
            a,
            next.clone(),
            Vec::new(),
        ))],
    )
    .await?;
    suite.eq("seq after a reopen", &Some(seq(5)), &committed.last_seq)?;
    let found = suite.ok(
        "alerts_for_facts",
        store.alerts_for_facts(std::slice::from_ref(&f1)).await,
    )?;
    let state = found
        .iter()
        .find(|found| found.id == fired.alert_id)
        .map(|found| found.state);
    suite.eq(
        "state after a retraction",
        &Some(AlertState::Retracted),
        &state,
    )?;

    suite.case("acknowledging keeps the first time");
    suite.ok(
        "acknowledge",
        store.acknowledge(a, fired.alert_id, at(10)).await,
    )?;
    suite.ok(
        "acknowledge",
        store.acknowledge(a, fired.alert_id, at(20)).await,
    )?;
    let detail = suite.ok("alert", store.alert(a, fired.alert_id).await)?;
    let acknowledged = detail.and_then(|detail| detail.summary.acknowledged_at);
    suite.eq("acknowledged at", &Some(at(10)), &acknowledged)?;
    match store.acknowledge(b, fired.alert_id, at(10)).await {
        Err(StoreError::NotFound) => {}
        other => return Err(suite.failure("StoreError::NotFound", format_args!("{other:?}"))),
    }

    suite.case("flood trips read back from their alerts");
    let flood_fact = fact(T0);
    let trip = transition(
        a,
        r2,
        &flood_fact,
        nth(1),
        TransitionKind::Fired,
        at(30),
        Severity::Warn,
    );
    let origin = AlertOrigin::FloodTrip {
        destination: d1,
        until_acknowledged: true,
    };
    commit(
        &suite,
        &store,
        vec![BatchItem::Alert(new_alert(
            a,
            &flood_fact,
            trip.clone(),
            origin,
            Vec::new(),
        ))],
    )
    .await?;
    let mut expected = FloodTrip {
        tenant: a,
        destination: d1,
        alert: trip.alert_id,
        at: at(30),
        until_acknowledged: true,
        acknowledged_at: None,
    };
    let trips = suite.ok("flood_trips_since", store.flood_trips_since(at(30)).await)?;
    suite.eq("trips", &vec![expected.clone()], &trips)?;
    let trips = suite.ok("flood_trips_since", store.flood_trips_since(at(31)).await)?;
    suite.eq("trips after it", &0, &trips.len())?;
    suite.ok(
        "acknowledge",
        store.acknowledge(a, trip.alert_id, at(40)).await,
    )?;
    expected.acknowledged_at = Some(at(40));
    let trips = suite.ok(
        "flood_trips_since",
        store.flood_trips_since(UtcMillis::UNIX_EPOCH).await,
    )?;
    suite.eq("acknowledged trips", &vec![expected], &trips)?;

    suite.case("open signal alerts leave cleared ones out");
    let signal = |text: &str| {
        text.parse::<FactKey>()
            .map_err(|error| suite.failure("a signal fact key", error))
    };
    let (s1, s2) = (signal("sig:open:1")?, signal("sig:cleared:2")?);
    let open = transition(
        a,
        r1,
        &s1,
        nth(1),
        TransitionKind::Fired,
        at(50),
        Severity::Info,
    );
    let gone = transition(
        b,
        r1,
        &s2,
        nth(1),
        TransitionKind::Fired,
        at(50),
        Severity::Info,
    );
    let cleared = transition(
        b,
        r1,
        &s2,
        nth(2),
        TransitionKind::Cleared,
        at(51),
        Severity::Info,
    );
    commit(
        &suite,
        &store,
        vec![
            BatchItem::Alert(new_alert(
                a,
                &s1,
                open.clone(),
                AlertOrigin::Rule,
                Vec::new(),
            )),
            BatchItem::Alert(new_alert(b, &s2, gone, AlertOrigin::Rule, Vec::new())),
            BatchItem::Transition(new_transition(b, cleared, Vec::new())),
        ],
    )
    .await?;
    let ids: Vec<_> = suite
        .ok("open_signal_alerts", store.open_signal_alerts().await)?
        .into_iter()
        .map(|found| found.id)
        .collect();
    suite.eq("open signal alerts", &vec![open.alert_id], &ids)?;

    suite.case("the inbox lists newest first and pages by seq");
    let inbox = suite.ok(
        "recent_alerts",
        store
            .recent_alerts(a, None, &AlertFilter::default(), nth(10))
            .await,
    )?;
    let order: Vec<_> = inbox.iter().map(|alert| alert.id).collect();
    let expected = vec![
        open.alert_id,
        trip.alert_id,
        fired.alert_id,
        other_rule.alert_id,
    ];
    suite.eq("newest first", &expected, &order)?;
    let before = inbox.get(1).map(|alert| alert.last_seq);
    let page = suite.ok(
        "recent_alerts",
        store
            .recent_alerts(a, before, &AlertFilter::default(), nth(1))
            .await,
    )?;
    let ids: Vec<_> = page.iter().map(|alert| alert.id).collect();
    suite.eq("the next page", &vec![fired.alert_id], &ids)?;
    let latest = page
        .first()
        .map(|alert| (alert.last_kind, alert.last_n, alert.state));
    suite.eq(
        "latest transition",
        &Some((TransitionKind::Retracted, nth(3), AlertState::Retracted)),
        &latest,
    )?;
    let filter = AlertFilter {
        acknowledged: Some(false),
        min_severity: Some(Severity::Info),
        rules: vec![r1],
        test: Some(false),
    };
    let ids: Vec<_> = suite
        .ok(
            "recent_alerts",
            store.recent_alerts(a, None, &filter, nth(10)).await,
        )?
        .into_iter()
        .map(|alert| alert.id)
        .collect();
    suite.eq("unacknowledged alerts of r1", &vec![open.alert_id], &ids)?;
    let tests = AlertFilter {
        test: Some(true),
        ..AlertFilter::default()
    };
    let ids: Vec<_> = suite
        .ok(
            "recent_alerts",
            store.recent_alerts(b, None, &tests, nth(10)).await,
        )?
        .into_iter()
        .map(|alert| alert.id)
        .collect();
    suite.eq("test alerts", &vec![other_tenant.alert_id], &ids)?;

    suite.case("each tenant reads only its own alerts");
    let none = suite.ok("alert", store.alert(b, fired.alert_id).await)?;
    suite.eq(
        "another tenant's alert",
        &None,
        &none.map(|detail| detail.summary.id),
    )?;
    let none = suite.ok("alert_for_fact", store.alert_for_fact(b, r1, &f1).await)?;
    suite.eq(
        "another tenant's fact",
        &None,
        &none.map(|detail| detail.summary.id),
    )?;
    let mine = suite.ok("alert_for_fact", store.alert_for_fact(a, r1, &f1).await)?;
    suite.eq(
        "own fact",
        &Some(fired.alert_id),
        &mine.map(|detail| detail.summary.id),
    )?;
    let theirs: Vec<_> = suite
        .ok(
            "transitions_after",
            store
                .transitions_after(b, Seq::ZERO, &AlertFilter::default(), nth(10))
                .await,
        )?
        .into_iter()
        .map(|row| row.tenant)
        .collect();
    suite.eq("tenant of every transition", &vec![b, b, b], &theirs)?;
    let theirs: Vec<_> = suite
        .ok(
            "recent_alerts",
            store
                .recent_alerts(b, None, &AlertFilter::default(), nth(10))
                .await,
        )?
        .into_iter()
        .map(|alert| alert.tenant)
        .collect();
    suite.eq("tenant of every alert", &vec![b, b], &theirs)?;

    suite.case("alert lookups carry the facts of the latest transition");
    let found = suite.ok(
        "alerts_for_facts",
        store.alerts_for_facts(std::slice::from_ref(&f1)).await,
    )?;
    let facts_of = |id| {
        found
            .iter()
            .find(|found| found.id == id)
            .map(|found| found.latest_facts.clone())
    };
    suite.eq(
        "facts after the retraction",
        &Some(next.facts.clone()),
        &facts_of(fired.alert_id),
    )?;
    suite.eq(
        "facts of an alert that only fired",
        &Some(other_rule.facts.clone()),
        &facts_of(other_rule.alert_id),
    )?;
    let updated_signal = transition(
        a,
        r1,
        &s1,
        nth(2),
        TransitionKind::Updated,
        at(60),
        Severity::Critical,
    );
    commit(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(
            a,
            updated_signal.clone(),
            Vec::new(),
        ))],
    )
    .await?;
    let latest = suite
        .ok("open_signal_alerts", store.open_signal_alerts().await)?
        .into_iter()
        .find(|found| found.id == open.alert_id)
        .map(|found| found.latest_facts);
    suite.eq(
        "open signal facts after an update",
        &Some(updated_signal.facts),
        &latest,
    )?;

    Ok(suite.passed())
}
