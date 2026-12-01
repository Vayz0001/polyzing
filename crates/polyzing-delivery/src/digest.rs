//! The digest closer: clock-aligned windows closed in one writer job after re-checking mutes and
//! quiet hours, and corrections to digested firings (A §7.7).
//!
//! [`run_closer`] watches every open window. When one is due it reads the members as they
//! stand (`DeliveryQueue::digest_members`), re-checks each against the tenant's mutes and the
//! destination's quiet hours now ([`recheck`]), and closes the window in one writer transaction
//! (`DeliveryQueue::close_digest`) that freezes exactly the members it read and inserts the
//! window's one digest delivery row, whose id is stable, so a crash after the close sends that
//! row once on the next start and a second close inserts nothing. The ordinary delivery actor
//! sends it; an empty window sends nothing.
//!
//! **Re-check, per alert.** A window may hold several transitions of one alert: its latest is
//! the alert's state, which replaces the earlier ones, so the digest carries only the latest and
//! the earlier ones are excluded as `Filtered` (the store has no outcome of their own for them).
//! The latest is then re-checked: a mute now covering it excludes it as `Muted`, quiet hours with
//! behaviour `skip` as `QuietSkipped`. Quiet hours with behaviour `digest` hold the alert: its
//! members are left out of the close, which carries them to the next window, so the rest of the
//! window goes out on time; an alert at or above the schedule's `bypass_at`, or on a route with
//! `quiet: ignore`, is never held. When every alert left is held, the window is not closed but
//! decided again on every wake until quiet hours end, so a schedule shortened or removed while it
//! waits releases it at once. Quiet `silent` makes the digest silent when it covers every alert
//! sent. A member's route is the one its rule version routes it by to this destination
//! (the first whose `min_severity` it meets, else the first), with the class default when the
//! version or route is gone. Mutes match the subjects the member's facts carry; a fact key from
//! a trade or position counts as a chain source.
//!
//! **Corrections and membership.** A correction of a digested firing joins the firing's window
//! while it is open, replacing that member (see above), and
//! joins the next window once it has closed, so it never overtakes the digest (the store's
//! `insert_deliveries`). A later transition of the same alert can join between the read and the
//! close: the close is then refused with `Conflict` and the closer reads again, so no member is
//! sent without its newest state being re-checked. Members that join a window after the read
//! without touching a read alert carry over to the next window. A pending transition of an alert
//! whose earlier transition is in an open window is held in that window, whatever its severity,
//! until the window closes.
//!
//! **Destinations.** A deleted destination's open windows are gone (its deletion skipped their
//! members as `destination_off`), so a close finds `NotFound` and moves on. A Machine destination
//! cannot render a digest: a window left open when a destination became Machine closes with
//! every member excluded as `Skipped`, so nothing it absorbed is sent late or fails to render.
//! Members committed for an older destination generation are skipped as
//! `destination_changed` by the close, and a replay can send them later, possibly after a newer
//! transition of their alert.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::try_join_all;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::DestinationClass;
use polyzing_core::event::envelope::SourceKind;
use polyzing_core::ids::{
    AlertId, DeliveryId, DestinationId, DigestId, RuleId, RuleVersion, ScheduleId, TenantId,
};
use polyzing_core::money::parse_strict;
use polyzing_core::render::format::{HumanFormat, RenderSpec};
use polyzing_core::rules::ast::{FormatStyle, Label, RouteQuiet};
use polyzing_core::rules::mute::{AlertSubjects, MuteSet};
use polyzing_core::rules::policy::{DEFAULT_DIGEST_EVERY, DigestWindow, Notify, RouteOutcome};
use polyzing_core::schedule::{QuietBehaviour, QuietWindow, quiet_window};
use polyzing_core::seams::StopSignal;
use polyzing_core::severity::Severity;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{DeliveryQueue, DigestClose, DigestMember, DueDigest};
use polyzing_store::rules::{
    DestinationStore, MuteStore, RuleStore, ScheduleStore, StoredDestination, StoredMute,
    StoredRuleVersion, StoredSchedule, TenantSettings, TenantSettingsStore,
};
use serde_json::{Map, Value};

use crate::actor::{DeliveryFatal, Wakes};

/// How often the closer looks again without a wake: a backstop for changes that wake nothing,
/// such as a schedule edited while a window waits for quiet hours to end.
const RECHECK: Duration = Duration::from_secs(60);

/// How long the closer waits before trying a window again after a store failure.
const RETRY: Duration = Duration::from_secs(5);

/// How many times one close reads the members again after a member joined for a read alert.
const READS: usize = 3;

/// What the closer works with.
pub struct CloserDeps<S> {
    /// The delivery queue, destinations, mutes, schedules, tenant settings and rule versions.
    pub store: S,
    /// The clock windows close by.
    pub clock: Arc<dyn Clock>,
    /// Commits (which open windows) and queue changes wake it.
    pub wakes: Wakes,
}

/// What the closer reads and writes: the delivery queue's digest windows, and the destination,
/// mutes, schedules, tenant settings and rule versions its re-check reads. Every store with those
/// traits is one.
pub trait DigestStore: Send + Sync {
    /// `DeliveryQueue::due_digests`.
    fn due_digests(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<DueDigest>>> + Send;
    /// `DeliveryQueue::digest_members`.
    fn digest_members(
        &self,
        tenant: TenantId,
        digest: DigestId,
    ) -> impl Future<Output = StoreResult<Vec<DigestMember>>> + Send;
    /// `DeliveryQueue::close_digest`.
    fn close_digest(
        &self,
        tenant: TenantId,
        digest: DigestId,
        decision: &DigestClose,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Option<DeliveryId>>> + Send;
    /// `DestinationStore::destination`.
    fn destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
    ) -> impl Future<Output = StoreResult<Option<StoredDestination>>> + Send;
    /// `MuteStore::mutes`.
    fn mutes(
        &self,
        tenant: TenantId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<StoredMute>>> + Send;
    /// `TenantSettingsStore::tenant_settings`.
    fn tenant_settings(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<TenantSettings>> + Send;
    /// `ScheduleStore::schedule`.
    fn schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
    ) -> impl Future<Output = StoreResult<Option<StoredSchedule>>> + Send;
    /// `RuleStore::rule_version`.
    fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> impl Future<Output = StoreResult<Option<StoredRuleVersion>>> + Send;
}

impl<S> DigestStore for S
where
    S: DeliveryQueue
        + DestinationStore
        + MuteStore
        + ScheduleStore
        + TenantSettingsStore
        + RuleStore,
{
    fn due_digests(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<DueDigest>>> + Send {
        DeliveryQueue::due_digests(self, now)
    }

    fn digest_members(
        &self,
        tenant: TenantId,
        digest: DigestId,
    ) -> impl Future<Output = StoreResult<Vec<DigestMember>>> + Send {
        DeliveryQueue::digest_members(self, tenant, digest)
    }

    fn close_digest(
        &self,
        tenant: TenantId,
        digest: DigestId,
        decision: &DigestClose,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Option<DeliveryId>>> + Send {
        DeliveryQueue::close_digest(self, tenant, digest, decision, now)
    }

    fn destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
    ) -> impl Future<Output = StoreResult<Option<StoredDestination>>> + Send {
        DestinationStore::destination(self, tenant, id)
    }

    fn mutes(
        &self,
        tenant: TenantId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<StoredMute>>> + Send {
        MuteStore::mutes(self, tenant, now)
    }

    fn tenant_settings(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<TenantSettings>> + Send {
        TenantSettingsStore::tenant_settings(self, tenant)
    }

    fn schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
    ) -> impl Future<Output = StoreResult<Option<StoredSchedule>>> + Send {
        ScheduleStore::schedule(self, tenant, id)
    }

    fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> impl Future<Output = StoreResult<Option<StoredRuleVersion>>> + Send {
        RuleStore::rule_version(self, tenant, rule, version)
    }
}

/// What closing one due window did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closing {
    /// The window closed into this digest delivery row.
    Sent(DeliveryId),
    /// The window closed with nothing to send: no member, or the re-check excluded them all.
    Empty,
    /// Quiet hours with behaviour `digest` hold every alert left in it: it stays open, and is
    /// decided again on every wake until then.
    Deferred(UtcMillis),
    /// The window is gone, as when its destination was deleted, or was closed already.
    Gone,
}

/// What the re-check reads about a destination at flush time.
#[derive(Clone, Copy, Debug)]
pub struct FlushCtx<'a> {
    /// The destination.
    pub destination: DestinationId,
    /// Its class now.
    pub class: DestinationClass,
    /// Its quiet hours now (`Outside` without a schedule).
    pub quiet: QuietWindow,
    /// The tenant's mutes.
    pub mutes: &'a MuteSet,
    /// The flush time.
    pub now: UtcMillis,
}

/// What the re-check reads about one member besides its transition: the `quiet` setting of the
/// route it went by and its rule's labels.
#[derive(Clone, Copy, Debug)]
pub struct MemberRoute<'a> {
    /// The route's `quiet` setting, the class default when it sets none.
    pub quiet: RouteQuiet,
    /// The rule's labels, which mutes may select.
    pub labels: &'a [Label],
}

/// The re-check of the members read from a due window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recheck {
    /// The members the close reads, in read order: the ones sent and the excluded ones. A
    /// member of an alert quiet hours hold is not among them, so the close carries it on.
    pub read: Vec<DeliveryId>,
    /// The read members left out, each with its final outcome.
    pub excluded: Vec<(DeliveryId, RouteOutcome)>,
    /// How many alerts the digest sends.
    pub sent: usize,
    /// When the quiet hours holding some alert end, if any does.
    pub held_until: Option<UtcMillis>,
    /// Whether the digest raises a push notification.
    pub notify: Notify,
}

/// What the re-check decided for one alert's latest member.
enum AlertFate {
    Excluded(RouteOutcome),
    Held(UtcMillis),
    Sent { silent: bool },
}

/// Re-checks the members read from a due window, alert by alert, against mutes and quiet hours
/// now (A §7.1, §7.7; see the module docs). \`members\` are in commit order.
#[must_use]
pub fn recheck(ctx: &FlushCtx<'_>, members: &[(&DigestMember, MemberRoute<'_>)]) -> Recheck {
    let mut latest: HashMap<AlertId, usize> = HashMap::new();
    for (at, (member, _)) in members.iter().enumerate() {
        latest.insert(member.transition.alert_id, at);
    }
    let fates: HashMap<AlertId, AlertFate> = latest
        .iter()
        .filter_map(|(alert, at)| {
            let (member, route) = members.get(*at)?;
            Some((*alert, fate(ctx, member, route)))
        })
        .collect();
    let mut recheck = Recheck {
        read: Vec::with_capacity(members.len()),
        excluded: Vec::new(),
        sent: 0,
        held_until: None,
        notify: Notify::Push,
    };
    let mut silent = 0_usize;
    for (at, (member, _)) in members.iter().enumerate() {
        let alert = member.transition.alert_id;
        let superseded = latest.get(&alert) != Some(&at);
        match fates.get(&alert) {
            Some(AlertFate::Held(until)) => {
                if !superseded {
                    let until = recheck.held_until.map_or(*until, |held| held.max(*until));
                    recheck.held_until = Some(until);
                }
                continue;
            }
            _ if superseded => recheck
                .excluded
                .push((member.delivery, RouteOutcome::Filtered)),
            Some(AlertFate::Excluded(outcome)) => {
                recheck.excluded.push((member.delivery, *outcome));
            }
            Some(AlertFate::Sent { silent: hushed }) => {
                recheck.sent += 1;
                silent += usize::from(*hushed);
            }
            None => {}
        }
        recheck.read.push(member.delivery);
    }
    if recheck.sent > 0 && silent == recheck.sent {
        recheck.notify = Notify::Silent;
    }
    recheck
}

/// What happens to an alert whose latest member in the window is \`member\`.
fn fate(ctx: &FlushCtx<'_>, member: &DigestMember, route: &MemberRoute<'_>) -> AlertFate {
    if ctx.class == DestinationClass::Machine {
        return AlertFate::Excluded(RouteOutcome::Skipped);
    }
    let transition = &member.transition;
    let subjects = FactSubjects::of(&transition.facts);
    let subjects = subjects.of_member(member, route.labels);
    if let Some(mute) = ctx.mutes.covering(
        &subjects,
        ctx.destination,
        ctx.class,
        transition.severity,
        ctx.now,
    ) {
        return AlertFate::Excluded(RouteOutcome::Muted(mute));
    }
    match quiet_behaviour(ctx.quiet, route.quiet, transition.severity) {
        Some((QuietBehaviour::Skip, _)) => AlertFate::Excluded(RouteOutcome::QuietSkipped),
        Some((QuietBehaviour::Digest, ends_at)) => AlertFate::Held(ends_at),
        Some((QuietBehaviour::Silent, _)) => AlertFate::Sent { silent: true },
        None => AlertFate::Sent { silent: false },
    }
}

/// The quiet behaviour that applies to a member of `severity` on a route set to `setting`,
/// and when quiet hours end; `None` outside them, at or above `bypass_at`, or with `ignore`.
fn quiet_behaviour(
    window: QuietWindow,
    setting: RouteQuiet,
    severity: Severity,
) -> Option<(QuietBehaviour, UtcMillis)> {
    let QuietWindow::Inside {
        ends_at,
        behaviour,
        bypass_at,
    } = window
    else {
        return None;
    };
    if severity >= bypass_at {
        return None;
    }
    let behaviour = match setting {
        RouteQuiet::Ignore => return None,
        RouteQuiet::Inherit => behaviour,
        RouteQuiet::Skip => QuietBehaviour::Skip,
        RouteQuiet::Digest => QuietBehaviour::Digest,
        RouteQuiet::Silent => QuietBehaviour::Silent,
    };
    Some((behaviour, ends_at))
}

/// What mutes can select in a member, read from its facts: the wallet, market, market tags,
/// connector source and trade notional it carries. A fact that is absent, null or does not parse
/// selects nothing.
struct FactSubjects {
    wallet: Option<polyzing_core::ids::Wallet>,
    market: Option<polyzing_core::ids::ConditionId>,
    tags: Vec<polyzing_core::event::kinds::Tag>,
    source: Option<polyzing_core::ids::SourceId>,
    notional: Option<polyzing_core::money::Usdc>,
}

impl FactSubjects {
    fn of(facts: &Map<String, Value>) -> Self {
        let text = |key: &str| facts.get(key).and_then(Value::as_str);
        Self {
            wallet: text("wallet").and_then(|wallet| wallet.parse().ok()),
            market: text("market").and_then(|market| market.parse().ok()),
            tags: facts
                .get("market_tags")
                .and_then(Value::as_array)
                .map(|tags| {
                    tags.iter()
                        .filter_map(|tag| tag.as_str()?.parse().ok())
                        .collect()
                })
                .unwrap_or_default(),
            source: text("source").and_then(|source| source.parse().ok()),
            notional: text("notional_usd").and_then(|notional| parse_strict(notional).ok()),
        }
    }

    fn of_member<'a>(&'a self, member: &DigestMember, labels: &'a [Label]) -> AlertSubjects<'a> {
        let key = member.fact_key.as_str();
        let source_kind = if key.starts_with("leg:") || key.starts_with("pos:") {
            SourceKind::Chain
        } else if key.starts_with("sig:") {
            SourceKind::Clob
        } else if key.starts_with("mkt:") {
            SourceKind::Gamma
        } else if self.source.is_some() {
            SourceKind::Connector
        } else {
            SourceKind::System
        };
        AlertSubjects {
            rule: member.transition.rule_id,
            labels,
            wallet: self.wallet,
            market: self.market,
            tags: &self.tags,
            source: self.source,
            source_kind,
            notional: self.notional,
        }
    }
}

/// The `quiet` setting of the route `version` sends an alert of `severity` to `destination` by:
/// the first route to it whose `min_severity` the alert meets, else the first route to it, as
/// route policy picks it; the class default without one.
fn route_quiet(
    version: Option<&StoredRuleVersion>,
    destination: &StoredDestination,
    severity: Severity,
) -> RouteQuiet {
    let default = match destination.class {
        DestinationClass::Human => RouteQuiet::Inherit,
        DestinationClass::Machine => RouteQuiet::Ignore,
    };
    let routes = version.and_then(|version| version.body.routes.as_deref());
    let mut to = routes
        .unwrap_or_default()
        .iter()
        .filter(|route| route.destination == destination.id);
    let first = to.clone().next();
    to.find(|route| severity >= route.min_severity.unwrap_or(Severity::Info))
        .or(first)
        .and_then(|route| route.quiet)
        .unwrap_or(default)
}

/// What the closer decided for a due window from the members it read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Close it as decided.
    Close(DigestClose),
    /// Quiet hours with behaviour `digest` hold every alert left in it: decide again by then.
    Defer(UtcMillis),
    /// Its destination is gone, and with it the window.
    Gone,
}

/// Reads the due window `due`'s members and destination as they stand and re-checks them at
/// `now` (see the module docs). The decision names the members read, so a member joining
/// after this read for a read alert makes the close a `Conflict`.
///
/// # Errors
///
/// The store's error.
pub async fn decide<S>(store: &S, due: &DueDigest, now: UtcMillis) -> StoreResult<Decision>
where
    S: DigestStore,
{
    let tenant = due.tenant;
    let Some(destination) = store.destination(tenant, due.destination).await? else {
        return Ok(Decision::Gone);
    };
    let members = store.digest_members(tenant, due.digest).await?;
    let (quiet, mutes, versions) = tokio::try_join!(
        quiet_now(store, tenant, &destination, now),
        store.mutes(tenant, now),
        rule_versions(store, tenant, &members),
    )?;
    let mutes = MuteSet::new(mutes.into_iter().map(|mute| (mute.id, mute.body)).collect());
    let routed: Vec<(&DigestMember, MemberRoute<'_>)> = members
        .iter()
        .map(|member| {
            let key = (member.transition.rule_id, member.transition.rule_version);
            let version = versions.get(&key).and_then(Option::as_ref);
            let route = MemberRoute {
                quiet: route_quiet(version, &destination, member.transition.severity),
                labels: version.map_or(&[], |version| version.body.labels.as_slice()),
            };
            (member, route)
        })
        .collect();
    let ctx = FlushCtx {
        destination: destination.id,
        class: destination.class,
        quiet,
        mutes: &mutes,
        now,
    };
    let recheck = recheck(&ctx, &routed);
    if let (0, Some(until)) = (recheck.sent, recheck.held_until) {
        return Ok(Decision::Defer(until));
    }
    let every = destination.digest_every.unwrap_or(DEFAULT_DIGEST_EVERY);
    Ok(Decision::Close(DigestClose {
        members: recheck.read,
        next: DigestWindow::aligned(destination.id, every, now.max(due.closes_at)),
        excluded: recheck.excluded,
        destination_kind: destination.kind,
        destination_generation: destination.config_generation,
        render_spec: digest_spec(&destination)?,
        notify: recheck.notify,
    }))
}

/// Closes the due window `due` at `now`, or defers it while quiet hours with behaviour
/// `digest` still cover it: [`decide`], then `DeliveryQueue::close_digest`, reading again when a
/// later transition of a read alert joined in between.
///
/// # Errors
///
/// The store's error; `StoreError::Conflict` when members kept joining for read alerts
/// through every re-read.
pub async fn close_window<S>(store: &S, due: &DueDigest, now: UtcMillis) -> StoreResult<Closing>
where
    S: DigestStore,
{
    for _ in 0..READS {
        let decision = match decide(store, due, now).await? {
            Decision::Close(decision) => decision,
            Decision::Defer(until) => return Ok(Closing::Deferred(until)),
            Decision::Gone => return Ok(Closing::Gone),
        };
        match store
            .close_digest(due.tenant, due.digest, &decision, now)
            .await
        {
            Ok(Some(row)) => return Ok(Closing::Sent(row)),
            Ok(None) => return Ok(Closing::Empty),
            Err(StoreError::NotFound) => return Ok(Closing::Gone),
            // A later transition of a read alert joined: read its newest state and decide again.
            Err(StoreError::Conflict) => {}
            Err(error) => return Err(error),
        }
    }
    Err(StoreError::Conflict)
}

/// The destination's quiet hours at `now`: its schedule, else the tenant's default.
async fn quiet_now<S: DigestStore>(
    store: &S,
    tenant: TenantId,
    destination: &StoredDestination,
    now: UtcMillis,
) -> StoreResult<QuietWindow> {
    let id = match destination.quiet_schedule {
        Some(id) => Some(id),
        None => store.tenant_settings(tenant).await?.default_quiet_schedule,
    };
    let Some(id) = id else {
        return Ok(QuietWindow::Outside);
    };
    Ok(store
        .schedule(tenant, id)
        .await?
        .map_or(QuietWindow::Outside, |stored| {
            quiet_window(&stored.schedule, now)
        }))
}

/// The rule version of each member, read once per version; `None` for a version that is gone.
async fn rule_versions<S: DigestStore>(
    store: &S,
    tenant: TenantId,
    members: &[DigestMember],
) -> StoreResult<HashMap<(RuleId, RuleVersion), Option<StoredRuleVersion>>> {
    let mut keys: Vec<(RuleId, RuleVersion)> = members
        .iter()
        .map(|member| (member.transition.rule_id, member.transition.rule_version))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    let versions = try_join_all(
        keys.iter()
            .map(|(rule, version)| store.rule_version(tenant, *rule, *version)),
    )
    .await?;
    Ok(keys.into_iter().zip(versions).collect())
}

/// The digest row's format: a Human message in the destination's default style. A digest lists
/// headlines, so it shows no fields.
fn digest_spec(destination: &StoredDestination) -> StoreResult<Value> {
    let style = destination
        .default_format
        .as_ref()
        .and_then(|format| format.style)
        .unwrap_or(FormatStyle::Compact);
    let spec = RenderSpec::Human(HumanFormat {
        style,
        fields: Vec::new(),
    });
    serde_json::to_value(spec).map_err(|error| StoreError::Backend(error.into()))
}

/// Runs the digest closer until `stop`: closes each open window once its close time has passed
/// and quiet hours no longer hold it, waking on commits, queue changes, the next close time and
/// a periodic look.
///
/// # Errors
///
/// [`DeliveryFatal`] after a fatal storage failure; other failures are logged and retried.
pub async fn run_closer<S>(deps: CloserDeps<S>, stop: StopSignal) -> Result<(), DeliveryFatal>
where
    S: DigestStore,
{
    let CloserDeps {
        store,
        clock,
        mut wakes,
    } = deps;
    let (mut commits_open, mut queue_open) = (true, true);
    let stopped = stop.stopped();
    tokio::pin!(stopped);
    loop {
        if stop.is_stopped() {
            return Ok(());
        }
        let now = clock.now();
        let next = match close_due(&store, now).await {
            Ok(next) => next,
            Err(StoreError::Fatal(error)) => return Err(DeliveryFatal(StoreError::Fatal(error))),
            Err(error) => {
                tracing::warn!(%error, "digest closer: open windows could not be read");
                Some(now.saturating_add(RETRY))
            }
        };
        let wake = next.map_or(RECHECK, |at| at.saturating_duration_since(now).min(RECHECK));
        let sleep = clock.sleep_until(now.saturating_add(wake));
        tokio::select! {
            () = &mut stopped => return Ok(()),
            () = sleep => {}
            changed = wakes.commits.changed(), if commits_open => commits_open = changed.is_ok(),
            changed = wakes.queue.changed(), if queue_open => queue_open = changed.is_ok(),
        }
    }
}

/// Decides every open window whose close time has passed at `now`, closing it or leaving it
/// open while quiet hours hold it, and returns when the closer should look next: the earliest
/// future close time or end of quiet hours, or a retry after a failure. A held window is decided
/// again on every call, so a change to its schedule, mutes or members applies at once.
async fn close_due<S: DigestStore>(store: &S, now: UtcMillis) -> StoreResult<Option<UtcMillis>> {
    let open = store.due_digests(UtcMillis::from_millis(i64::MAX)).await?;
    let mut next: Option<UtcMillis> = None;
    let mut later = |at: UtcMillis| next = Some(next.map_or(at, |next: UtcMillis| next.min(at)));
    for due in &open {
        if due.closes_at > now {
            later(due.closes_at);
            continue;
        }
        match close_window(store, due, now).await {
            Ok(Closing::Deferred(until)) => later(until),
            Ok(Closing::Sent(row)) => {
                tracing::debug!(digest = %due.digest, delivery = %row, "digest closed");
            }
            Ok(Closing::Empty | Closing::Gone) => {}
            Err(StoreError::Fatal(error)) => return Err(StoreError::Fatal(error)),
            Err(error) => {
                tracing::warn!(%error, digest = %due.digest, "digest closer: a window did not close; retrying");
                later(now.saturating_add(RETRY));
            }
        }
    }
    Ok(next)
}
