//! The retention contract suite (U24): the pruner's batches and marks, what they keep, and the
//! daily gauge samples (A §10.4).

use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{AlertId, DestinationId, EventId, RuleId, Seq, SourceId, TenantId};
use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember, RuleBody, RuleStatus};
use polyzing_core::rules::firing::Suppression;
use polyzing_core::rules::policy::{DigestCause, DigestWindow, RouteDecision, RouteOutcome};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use serde_json::{Value, json};

use crate::alerts::{AlertFilter, AlertOrigin, AlertStore};
use crate::batch::{BatchCommitter, BatchItem};
use crate::contract::alerts::{
    PUSH, T0, commit, deliveries, digested, fact, new_alert, new_transition, nth, stopped, tenant,
    transition,
};
use crate::contract::events::{connector, key};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::events::{EventFilter, EventOrigin, EventStore, NewEvent, StreamTopic};
use crate::retention::{
    PRUNE_BATCH, PruneBatch, PruneCursor, PruneTarget, Pruned, RetentionPeriods, RetentionStore,
    prune_pass, sample_all_gauges,
};
use crate::rules::{ListStore, NewSuppression, RuleStateStore, RuleStore};
use crate::seen::{SeenChange, SeenFactWrite, SeenState};
use crate::tenancy::TenantStore;
use crate::usage::UsageStore;

const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;
const WALLET_A: &str = "0x1111111111111111111111111111111111111111";
const WALLET_B: &str = "0x2222222222222222222222222222222222222222";
const TOKEN: &str = "71321045679252212594626385532706912750332728571942532289631379312455583992563";

/// A row the route stopped at commit: finished from the start.
const FILTERED: RouteDecision = stopped(RouteOutcome::Filtered);

/// `T0` plus `millis`.
const fn after(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(T0.as_millis() + millis)
}

/// What a store under this suite implements.
pub trait RetentionSubject:
    RetentionStore
    + TenantStore
    + BatchCommitter
    + EventStore
    + AlertStore
    + RuleStore
    + RuleStateStore
    + ListStore
    + UsageStore
{
}

impl<S> RetentionSubject for S where
    S: RetentionStore
        + TenantStore
        + BatchCommitter
        + EventStore
        + AlertStore
        + RuleStore
        + RuleStateStore
        + ListStore
        + UsageStore
{
}

/// One batch of `target` before `before`, from `from`, of at most `limit` rows.
async fn batch<S: RetentionStore>(
    suite: &Suite,
    store: &S,
    target: PruneTarget,
    before: UtcMillis,
    from: PruneCursor,
    limit: u32,
) -> Result<Pruned, ContractFailure> {
    let limit =
        std::num::NonZeroU32::new(limit).ok_or_else(|| suite.failure("a non-zero limit", limit))?;
    let batch = PruneBatch {
        target,
        before,
        from,
        limit,
    };
    suite.ok("prune", store.prune(batch).await)
}

/// Every batch of `target` before `before`; the rows removed.
async fn drain<S: RetentionStore>(
    suite: &Suite,
    store: &S,
    target: PruneTarget,
    before: UtcMillis,
) -> Result<u32, ContractFailure> {
    let mut from = PruneCursor::START;
    let mut removed = 0_u32;
    loop {
        let pruned = batch(suite, store, target, before, from, PRUNE_BATCH.get()).await?;
        removed = removed.saturating_add(pruned.removed);
        match pruned.next {
            Some(next) => from = next,
            None => return Ok(removed),
        }
    }
}

async fn event_ids<S: EventStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
) -> Result<Vec<EventId>, ContractFailure> {
    let filter = EventFilter::default();
    let events = store.events_after(tenant, Seq::ZERO, &filter, PRUNE_BATCH);
    Ok(suite
        .ok("events_after", events.await)?
        .into_iter()
        .map(|event| event.id)
        .collect())
}

async fn alert_ids<S: AlertStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
) -> Result<Vec<AlertId>, ContractFailure> {
    let filter = AlertFilter::default();
    let rows = store.transitions_after(tenant, Seq::ZERO, &filter, PRUNE_BATCH);
    let mut ids: Vec<AlertId> = suite
        .ok("transitions_after", rows.await)?
        .into_iter()
        .map(|row| row.transition.alert_id)
        .collect();
    ids.dedup();
    Ok(ids)
}

async fn mark<S: EventStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    topic: StreamTopic,
) -> Result<Option<Seq>, ContractFailure> {
    suite.ok("pruned_through", store.pruned_through(tenant, topic).await)
}

/// An old connector event of `tenant` observed at `at`.
fn event(
    suite: &Suite,
    tenant: TenantId,
    name: &str,
    at: UtcMillis,
) -> Result<NewEvent, ContractFailure> {
    Ok(connector(
        tenant,
        SourceId::new(T0),
        key(suite, name)?,
        "app.deploy",
        at,
    ))
}

/// A `system.rule_route_dropped` warning about `rule`'s `version`, as the engine stores it.
fn route_dropped(tenant: TenantId, rule: RuleId, version: u32, at: UtcMillis) -> NewEvent {
    let id = EventId::new(at);
    let payload = json!({
        "schema": "polyzing.event/v1",
        "type": "system",
        "payload": {
            "kind": "system.rule_route_dropped",
            "severity": "warn",
            "details": {"rule_id": rule.to_string(), "rule_version": version},
        },
    });
    NewEvent {
        id,
        origin: EventOrigin::System {
            tenant,
            severity: Severity::Warn,
        },
        fact_key: FactKey::event(id),
        revision: 0,
        kind: "system.rule_route_dropped".to_owned(),
        occurred_at: at,
        observed_at: at,
        content_hash: ContentHash::of_json(&payload),
        payload,
    }
}

/// A trade rule body following `WALLET_A`, routed nowhere.
fn rule_body(suite: &Suite) -> Result<RuleBody, ContractFailure> {
    let body: Value = json!({
        "schema": "polyzing.rule/v1", "name": "Whale trades",
        "trigger": {"kind": "trade", "wallets": {"ids": [WALLET_A]}},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "1000"},
        "routes": [],
    });
    serde_json::from_value(body).map_err(|error| suite.failure("a rule body", error))
}

/// A bid-wall detector on `TOKEN`: it watches one book token.
fn detector_body(suite: &Suite) -> Result<RuleBody, ContractFailure> {
    let body: Value = json!({"schema": "polyzing.rule/v1", "name": "wall",
        "trigger": {"kind": "book.depth_change", "tokens": {"ids": [TOKEN]}, "side": "bid",
            "band": {"from": "best", "width": "0.02"}, "direction": "grow",
            "delta_usd": "5000", "window": "10s"},
        "routes": []});
    serde_json::from_value(body).map_err(|error| suite.failure("a rule body", error))
}

async fn rule<S: RuleStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    status: RuleStatus,
) -> Result<RuleId, ContractFailure> {
    create(suite, store, tenant, &rule_body(suite)?, status).await
}

async fn create<S: RuleStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    body: &RuleBody,
    status: RuleStatus,
) -> Result<RuleId, ContractFailure> {
    let limits = Limits::default();
    let saved = store.create_rule(tenant, body, status, &limits, T0);
    Ok(suite.ok("create_rule", saved.await)?.rule)
}

/// An alert of `rule` on `fact_key` fired at `at`, with one firing row as `to` says.
fn alert_item(
    tenant: TenantId,
    rule: RuleId,
    fact_key: &FactKey,
    origin: AlertOrigin,
    at: UtcMillis,
    to: (DestinationId, RouteDecision),
) -> (AlertId, BatchItem) {
    let fired = transition(
        tenant,
        rule,
        fact_key,
        nth(1),
        TransitionKind::Fired,
        at,
        Severity::Warn,
    );
    let rows = deliveries(&fired, &[to], at);
    let id = fired.alert_id;
    (
        id,
        BatchItem::Alert(new_alert(tenant, fact_key, fired, origin, rows)),
    )
}

fn seen(suite: &Suite, name: &str, at: UtcMillis) -> Result<BatchItem, ContractFailure> {
    let fact_key: FactKey = format!("evt:{name}")
        .parse()
        .map_err(|error| suite.failure("a fact key", error))?;
    Ok(BatchItem::SeenFact(SeenFactWrite {
        fact_key,
        at,
        change: SeenChange::First(SeenState {
            revision: 0,
            content_hash: ContentHash::of_json(&json!({"name": name})),
            block: None,
        }),
    }))
}

fn wallet(suite: &Suite, text: &str) -> Result<ListMember, ContractFailure> {
    Ok(ListMember {
        item: ListItem::Wallet(
            text.parse()
                .map_err(|error| suite.failure("a wallet", format_args!("{error:?}")))?,
        ),
        label: None,
    })
}

async fn gauge<S: UsageStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    metric: UsageMetric,
) -> Result<Option<u64>, ContractFailure> {
    let rows = suite.ok("usage", store.usage(tenant, T0, after(DAY)).await)?;
    Ok(rows
        .into_iter()
        .find(|row| row.metric == metric)
        .map(|row| row.value))
}

/// Runs the retention suite against `backend`: old events and alerts go in batches of at most
/// their limit and move their stream's mark, which survives a reopen; rows an alert or a pending
/// delivery references, open signals, latched unacknowledged flood trips and system alerts, and a
/// route-dropped warning whose rule version is current all stay; deleted rules go once no alert
/// references them; the firing rows of an alert that can still be corrected stay; seen facts go
/// after 2 h and suppressions after 7 days; gauges keep the day's largest sample; two-tenant
/// isolation of every target and mark.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_retention<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: RetentionSubject,
{
    let mut suite = Suite::new("retention");
    let store = suite.ok("open", backend.open().await)?;
    let a = tenant(&suite, &store, "alpha").await?;
    let b = tenant(&suite, &store, "beta").await?;

    suite.case("old events go and the events mark moves, but not past other tenants");
    let old = event(&suite, a, "old-1", T0)?;
    let reflected = event(&suite, a, "reflected", T0)?;
    let last_old = event(&suite, a, "old-2", after(1))?;
    let young = event(&suite, a, "young", after(40 * DAY))?;
    let theirs = event(&suite, b, "theirs", T0)?;
    let items =
        [&old, &reflected, &last_old, &young, &theirs].map(|event| BatchItem::Event(event.clone()));
    commit(&suite, &store, items.to_vec()).await?;
    let reflecting = fact(T0);
    let (_, mut alert) = alert_item(
        a,
        RuleId::new(T0),
        &reflecting,
        AlertOrigin::Rule,
        after(40 * DAY),
        (DestinationId::new(T0), FILTERED),
    );
    if let BatchItem::Alert(new) = &mut alert {
        new.event = Some(reflected.id);
    }
    commit(&suite, &store, vec![alert]).await?;
    let removed = drain(&suite, &store, PruneTarget::Events(a), after(30 * DAY)).await?;
    suite.eq("events removed", &2, &removed)?;
    suite.eq(
        "events left",
        &vec![reflected.id, young.id],
        &event_ids(&suite, &store, a).await?,
    )?;
    suite.eq(
        "mark",
        &seq(3),
        &mark(&suite, &store, a, StreamTopic::Events).await?,
    )?;
    suite.eq(
        "alerts mark",
        &None,
        &mark(&suite, &store, a, StreamTopic::Alerts).await?,
    )?;
    suite.eq(
        "their events",
        &vec![theirs.id],
        &event_ids(&suite, &store, b).await?,
    )?;
    suite.eq(
        "their mark",
        &None,
        &mark(&suite, &store, b, StreamTopic::Events).await?,
    )?;
    let again = drain(&suite, &store, PruneTarget::Events(a), after(30 * DAY)).await?;
    suite.eq("a second prune", &0, &again)?;

    suite.case("a batch removes at most its limit and the cursor goes on from it");
    let c = tenant(&suite, &store, "gamma").await?;
    let mut five = Vec::new();
    for n in 0..5 {
        five.push(BatchItem::Event(event(
            &suite,
            c,
            &format!("bulk-{n}"),
            T0,
        )?));
    }
    commit(&suite, &store, five).await?;
    let mut from = PruneCursor::START;
    let mut sizes = Vec::new();
    loop {
        let pruned = batch(&suite, &store, PruneTarget::Events(c), after(DAY), from, 2).await?;
        sizes.push(pruned.removed);
        match pruned.next {
            Some(next) => from = next,
            None => break,
        }
    }
    suite.eq("batch sizes", &vec![2, 2, 1], &sizes)?;
    suite.eq(
        "events left",
        &Vec::<EventId>::new(),
        &event_ids(&suite, &store, c).await?,
    )?;
    // Committed after a younger one, as after a clock step back: it waits for a later pass.
    let younger = event(&suite, c, "younger", after(2 * DAY))?;
    let stepped_back = event(&suite, c, "stepped-back", T0)?;
    commit(
        &suite,
        &store,
        vec![
            BatchItem::Event(younger.clone()),
            BatchItem::Event(stepped_back.clone()),
        ],
    )
    .await?;
    let removed = drain(&suite, &store, PruneTarget::Events(c), after(DAY)).await?;
    suite.eq("removed past a young row", &0, &removed)?;
    suite.eq(
        "events left",
        &vec![younger.id, stepped_back.id],
        &event_ids(&suite, &store, c).await?,
    )?;

    suite.case("old alerts go unless open, pending, sticky or updated since");
    let system = suite.ok("ensure_system_rule", store.ensure_system_rule(a, T0).await)?;
    let r = RuleId::new(T0);
    let flood = |until_acknowledged| AlertOrigin::FloodTrip {
        destination: DestinationId::new(T0),
        until_acknowledged,
    };
    let unsent = DestinationId::new(T0);
    let window = DigestWindow::closing(unsent, after(100 * DAY));
    let signal: FactKey = format!("sig:{r}:wall:{}", T0.as_millis())
        .parse()
        .map_err(|error| suite.failure("a signal fact key", error))?;
    let (gone, gone_item) = alert_item(
        a,
        r,
        &fact(T0),
        AlertOrigin::Rule,
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    let (pending, pending_item) = alert_item(
        a,
        r,
        &fact(T0),
        AlertOrigin::Rule,
        T0,
        (DestinationId::new(T0), PUSH),
    );
    let (open, open_item) = alert_item(
        a,
        r,
        &signal,
        AlertOrigin::Rule,
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    let (trip, trip_item) = alert_item(
        a,
        system,
        &fact(T0),
        flood(false),
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    let (latched, latched_item) = alert_item(
        a,
        system,
        &fact(T0),
        flood(true),
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    let (waiting, waiting_item) = alert_item(
        a,
        r,
        &fact(T0),
        AlertOrigin::Rule,
        T0,
        (unsent, digested(window, DigestCause::Route)),
    );
    let (sticky, sticky_item) = alert_item(
        a,
        system,
        &fact(T0),
        AlertOrigin::Rule,
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    let updated_fact = fact(T0);
    let (updated, updated_item) = alert_item(
        a,
        r,
        &updated_fact,
        AlertOrigin::Rule,
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    let (other, other_item) = alert_item(
        b,
        r,
        &fact(T0),
        AlertOrigin::Rule,
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    commit(
        &suite,
        &store,
        vec![
            gone_item,
            pending_item,
            open_item,
            trip_item,
            latched_item,
            waiting_item,
            sticky_item,
            updated_item,
            other_item,
        ],
    )
    .await?;
    let update = transition(
        a,
        r,
        &updated_fact,
        nth(2),
        TransitionKind::Updated,
        after(100 * DAY),
        Severity::Warn,
    );
    commit(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(a, update, Vec::new()))],
    )
    .await?;
    let before = mark(&suite, &store, a, StreamTopic::Events).await?;
    let removed = drain(&suite, &store, PruneTarget::Alerts(a), after(90 * DAY)).await?;
    let left = alert_ids(&suite, &store, a).await?;
    suite.eq("the old alert is gone", &false, &left.contains(&gone))?;
    suite.eq(
        "a trip that needs no acknowledgement is gone",
        &false,
        &left.contains(&trip),
    )?;
    for (what, kept) in [
        ("pending", pending),
        ("open signal", open),
        ("latched flood trip", latched),
        ("digested into an unsent window", waiting),
        ("system", sticky),
        ("updated", updated),
    ] {
        suite.eq(what, &true, &left.contains(&kept))?;
    }
    // The old one, the unlatched trip and the alert of the first case, reflecting an event, each
    // with its transition and its row.
    suite.eq("rows removed", &9, &removed)?;
    suite.eq(
        "mark",
        &seq(17),
        &mark(&suite, &store, a, StreamTopic::Alerts).await?,
    )?;
    suite.eq(
        "events mark",
        &before,
        &mark(&suite, &store, a, StreamTopic::Events).await?,
    )?;
    suite.eq(
        "their alerts",
        &vec![other],
        &alert_ids(&suite, &store, b).await?,
    )?;
    suite.eq(
        "their mark",
        &None,
        &mark(&suite, &store, b, StreamTopic::Alerts).await?,
    )?;
    suite.ok(
        "acknowledge",
        store.acknowledge(a, latched, after(101 * DAY)).await,
    )?;
    let removed = drain(&suite, &store, PruneTarget::Alerts(a), after(90 * DAY)).await?;
    suite.eq(
        "an acknowledged latched trip goes, with its two rows",
        &3,
        &removed,
    )?;
    suite.eq(
        "mark",
        &seq(18),
        &mark(&suite, &store, a, StreamTopic::Alerts).await?,
    )?;
    // The event the first case's alert reflected is free now; it sits below the mark.
    let removed = drain(&suite, &store, PruneTarget::Events(a), after(30 * DAY)).await?;
    suite.eq("the reflected event goes", &1, &removed)?;
    suite.eq(
        "the mark never moves down",
        &seq(3),
        &mark(&suite, &store, a, StreamTopic::Events).await?,
    )?;

    suite.case("a deleted rule goes once no alert references it");
    let d = tenant(&suite, &store, "delta").await?;
    let deleted = rule(&suite, &store, d, RuleStatus::Active).await?;
    suite.ok("delete_rule", store.delete_rule(d, deleted, T0).await)?;
    let (_, referencing) = alert_item(
        d,
        deleted,
        &fact(T0),
        AlertOrigin::Rule,
        T0,
        (DestinationId::new(T0), FILTERED),
    );
    commit(&suite, &store, vec![referencing]).await?;
    let removed = drain(&suite, &store, PruneTarget::DeletedRules(d), T0).await?;
    suite.eq("deleted at the cut-off", &0, &removed)?;
    let removed = drain(&suite, &store, PruneTarget::DeletedRules(d), after(DAY)).await?;
    suite.eq("referenced by an alert", &0, &removed)?;
    drain(&suite, &store, PruneTarget::Alerts(d), after(90 * DAY)).await?;
    let removed = drain(&suite, &store, PruneTarget::DeletedRules(d), T0).await?;
    suite.eq("unreferenced, deleted at the cut-off", &0, &removed)?;
    let removed = drain(&suite, &store, PruneTarget::DeletedRules(d), after(1)).await?;
    suite.eq(
        "unreferenced, deleted before the cut-off, with its version",
        &2,
        &removed,
    )?;

    suite.case("a route-dropped warning stays while its rule version is current");
    let current = rule(&suite, &store, d, RuleStatus::Active).await?;
    let warning = route_dropped(d, current, 1, T0);
    let other_version = route_dropped(d, current, 2, T0);
    let plain = event(&suite, d, "plain", T0)?;
    commit(
        &suite,
        &store,
        vec![
            BatchItem::Event(warning.clone()),
            BatchItem::Event(other_version),
            BatchItem::Event(plain),
        ],
    )
    .await?;
    let removed = drain(&suite, &store, PruneTarget::Events(d), after(30 * DAY)).await?;
    suite.eq(
        "removed beside the warning, another version's too",
        &2,
        &removed,
    )?;
    suite.eq(
        "warning kept",
        &vec![warning.id],
        &event_ids(&suite, &store, d).await?,
    )?;
    let other_tenant = route_dropped(b, current, 1, T0);
    commit(&suite, &store, vec![BatchItem::Event(other_tenant)]).await?;
    let removed = drain(&suite, &store, PruneTarget::Events(b), after(30 * DAY)).await?;
    suite.eq("another tenant's rule keeps nothing", &2, &removed)?;
    suite.ok("delete_rule", store.delete_rule(d, current, T0).await)?;
    let removed = drain(&suite, &store, PruneTarget::Events(d), after(30 * DAY)).await?;
    suite.eq("removed once the rule is deleted", &1, &removed)?;

    suite.case("the firing rows of an alert that can still be corrected outlive their period");
    let z = tenant(&suite, &store, "zeta").await?;
    let detector = RuleId::new(T0);
    let receiver = DestinationId::new(T0);
    let live: FactKey = format!("sig:{detector}:wall:{}", T0.as_millis())
        .parse()
        .map_err(|error| suite.failure("a signal fact key", error))?;
    let (_, live_item) = alert_item(
        z,
        detector,
        &live,
        AlertOrigin::Rule,
        T0,
        (receiver, FILTERED),
    );
    let (_, done_item) = alert_item(
        z,
        detector,
        &fact(T0),
        AlertOrigin::Rule,
        T0,
        (receiver, FILTERED),
    );
    commit(&suite, &store, vec![live_item, done_item]).await?;
    let removed = drain(&suite, &store, PruneTarget::Deliveries(z), after(30 * DAY)).await?;
    suite.eq("only the uncorrectable alert's row goes", &1, &removed)?;
    let firing = |found: Vec<crate::alerts::AlertMatch>| -> Vec<DestinationId> {
        found
            .iter()
            .flat_map(|alert| alert.firing.deliveries.iter().map(|row| row.destination))
            .collect()
    };
    let found = suite.ok(
        "alerts_for_facts",
        store.alerts_for_facts(std::slice::from_ref(&live)).await,
    )?;
    suite.eq(
        "a clear still finds the firing's destination",
        &vec![receiver],
        &firing(found),
    )?;
    let clear = transition(
        z,
        detector,
        &live,
        nth(2),
        TransitionKind::Cleared,
        after(1),
        Severity::Warn,
    );
    let rows = deliveries(&clear, &[(receiver, FILTERED)], after(1));
    commit(
        &suite,
        &store,
        vec![BatchItem::Transition(new_transition(z, clear, rows))],
    )
    .await?;
    let removed = drain(&suite, &store, PruneTarget::Deliveries(z), after(30 * DAY)).await?;
    suite.eq(
        "once cleared, the firing row and the clear's go",
        &2,
        &removed,
    )?;

    suite.case("seen facts go 2 h after they were last written");
    commit(
        &suite,
        &store,
        vec![seen(&suite, "s1", T0)?, seen(&suite, "s2", after(HOUR))?],
    )
    .await?;
    let removed = drain(&suite, &store, PruneTarget::SeenFacts, T0).await?;
    suite.eq("none before the cut-off", &0, &removed)?;
    let removed = drain(&suite, &store, PruneTarget::SeenFacts, after(1)).await?;
    suite.eq("the older one", &1, &removed)?;
    let removed = drain(&suite, &store, PruneTarget::SeenFacts, after(HOUR + 1)).await?;
    suite.eq("the younger one", &1, &removed)?;

    suite.case("suppressions are kept 7 days");
    let quiet = rule(&suite, &store, d, RuleStatus::Active).await?;
    let suppression = |at: UtcMillis, n: u32| -> Result<BatchItem, ContractFailure> {
        Ok(BatchItem::Suppression(NewSuppression {
            tenant: d,
            rule: quiet,
            version: polyzing_core::ids::RuleVersion::FIRST,
            fact: format!("evt:quiet-{n}")
                .parse()
                .map_err(|error| suite.failure("a fact key", error))?,
            reason: Suppression::Cooldown,
            at,
        }))
    };
    commit(
        &suite,
        &store,
        vec![suppression(T0, 1)?, suppression(after(6 * DAY), 2)?],
    )
    .await?;
    let periods = RetentionPeriods::default();
    let cut = after(8 * DAY).saturating_sub(periods.instance.suppressions);
    let removed = drain(&suite, &store, PruneTarget::Suppressions, cut).await?;
    suite.eq("suppressions removed", &1, &removed)?;
    let left = suite.ok(
        "suppressions",
        store.suppressions(d, quiet, PRUNE_BATCH).await,
    )?;
    let times: Vec<UtcMillis> = left.iter().map(|row| row.at).collect();
    suite.eq("suppressions left", &vec![after(6 * DAY)], &times)?;

    suite.case("gauges keep the day's largest sample, per tenant");
    let e = tenant(&suite, &store, "epsilon").await?;
    let list = ListBody {
        name: "Whales"
            .parse()
            .map_err(|error| suite.failure("a list name", format_args!("{error:?}")))?,
        kind: ListKind::Wallets,
    };
    let (whales, _) = suite.ok("create_list", store.create_list(e, &list, T0).await)?;
    let (more, _) = suite.ok("create_list", store.create_list(e, &list, T0).await)?;
    let members = [wallet(&suite, WALLET_A)?, wallet(&suite, WALLET_B)?];
    suite.ok(
        "add_members",
        store
            .add_members(e, whales, &members, &Limits::default(), T0)
            .await,
    )?;
    suite.ok(
        "add_members",
        store
            .add_members(e, more, &members[..1], &Limits::default(), T0)
            .await,
    )?;
    let active = rule(&suite, &store, e, RuleStatus::Active).await?;
    rule(&suite, &store, e, RuleStatus::Paused).await?;
    create(
        &suite,
        &store,
        e,
        &detector_body(&suite)?,
        RuleStatus::Active,
    )
    .await?;
    suite.ok("ensure_system_rule", store.ensure_system_rule(e, T0).await)?;
    suite.ok("sample_gauges", store.sample_gauges(e, after(HOUR)).await)?;
    suite.ok("delete_rule", store.delete_rule(e, active, T0).await)?;
    suite.ok(
        "sample_gauges",
        store.sample_gauges(e, after(2 * HOUR)).await,
    )?;
    let wallets = gauge(&suite, &store, e, UsageMetric::WalletsFollowedMax).await?;
    suite.eq("wallets followed", &Some(2), &wallets)?;
    let rules = gauge(&suite, &store, e, UsageMetric::ActiveRulesMax).await?;
    suite.eq("active rules, the day's largest", &Some(2), &rules)?;
    let tokens = gauge(&suite, &store, e, UsageMetric::BookTokensMax).await?;
    suite.eq("book tokens watched", &Some(1), &tokens)?;
    let theirs = gauge(&suite, &store, b, UsageMetric::WalletsFollowedMax).await?;
    suite.eq("not sampled for another tenant", &None, &theirs)?;
    suite.ok(
        "sample_all_gauges",
        sample_all_gauges(&store, after(3 * HOUR)).await,
    )?;
    let theirs = gauge(&suite, &store, b, UsageMetric::ActiveRulesMax).await?;
    suite.eq("another tenant's own count", &Some(0), &theirs)?;
    let theirs = gauge(&suite, &store, b, UsageMetric::BookTokensMax).await?;
    suite.eq("another tenant's own book tokens", &Some(0), &theirs)?;

    suite.case("a pass prunes every tenant, batch after batch, and the marks survive a reopen");
    let late = event(&suite, b, "late", after(DAY))?;
    let h = tenant(&suite, &store, "eta").await?;
    let mut three = vec![BatchItem::Event(late)];
    for n in 0..3 {
        three.push(BatchItem::Event(event(&suite, h, &format!("eta-{n}"), T0)?));
    }
    commit(&suite, &store, three).await?;
    let now = after(400 * DAY);
    let one = std::num::NonZeroU32::MIN;
    let removed = suite.ok("prune_pass", prune_pass(&store, &periods, now, one).await)?;
    if removed == 0 {
        return Err(suite.failure("rows removed", removed));
    }
    suite.eq(
        "their events",
        &Vec::<EventId>::new(),
        &event_ids(&suite, &store, b).await?,
    )?;
    suite.eq(
        "every event of a tenant with more rows than one batch",
        &Vec::<EventId>::new(),
        &event_ids(&suite, &store, h).await?,
    )?;
    let marks = (
        mark(&suite, &store, a, StreamTopic::Events).await?,
        mark(&suite, &store, b, StreamTopic::Events).await?,
        mark(&suite, &store, b, StreamTopic::Alerts).await?,
    );
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let reopened = (
        mark(&suite, &store, a, StreamTopic::Events).await?,
        mark(&suite, &store, b, StreamTopic::Events).await?,
        mark(&suite, &store, b, StreamTopic::Alerts).await?,
    );
    suite.eq("marks after a reopen", &marks, &reopened)?;
    let next = event(&suite, b, "next", now)?;
    let committed = commit(&suite, &store, vec![BatchItem::Event(next)]).await?;
    let highest = [marks.0, marks.1, marks.2].into_iter().flatten().max();
    if committed.last_seq <= highest {
        return Err(suite.failure(
            format_args!("a seq above every mark {highest:?}"),
            format_args!("{:?}", committed.last_seq),
        ));
    }

    Ok(suite.passed())
}

fn seq(n: i64) -> Option<Seq> {
    Seq::new(n)
}
