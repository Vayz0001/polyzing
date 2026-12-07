//! Activation: compile a tenant's rule set in `spawn_blocking`, install it between batches only if
//! its revision is newer, load rule state of each version's `state_generation` only, and record
//! first activation times (A §6.3 step 3).
//!
//! One compile runs per tenant at a time; an activation asked for while one runs starts another
//! once it is installed, so a save that committed after the running compile read its snapshot
//! still activates. A save waits for its revision at most [`ACTIVATION_WAIT`] on the engine's
//! clock, then gets `Activation::Pending` and activates later.
//!
//! First activation times are stored before anything live changes: a set whose times could not
//! be stored is not installed, the previous one keeps running, and the compile is tried again
//! after [`ACTIVATION_RETRY`], doubling up to [`ACTIVATION_RETRY_MAX`]. Installing a set retires
//! the open detector incidents of rule versions it no longer runs.
//!
//! Each compile also describes the newest [`RECENT_VERSIONS`] stored versions of every rule of the
//! tenant whose current version is not described yet (trigger kind, labels, routes), read off the
//! batch path, so a correction routes by the version that fired its alert even after the rule was
//! edited, paused or deleted. The descriptions are bounded: at most [`MAX_DESCRIBED_VERSIONS`],
//! dropping the longest-held first but never an installed version. Corrections reach alerts that
//! fired recently (revisions within the seen horizon, retractions within finality, clears of open
//! incidents), whose versions are among the newest; an alert of an older or dropped version is
//! corrected with route defaults: `notify_clear` on, the trigger kind read from its fact, and the
//! labels of the rule's installed version.
//!
//! A tenant whose activation fails [`MAX_ACTIVATION_FAILURES`] times in a row (about ten minutes
//! of backing off) is not tried again until the next request, and a tenant that no longer exists
//! is dropped without retrying.
//!
//! A stored rule that no longer compiles only because of some of its routes (U12 does not re-check
//! rules when a destination is deleted or changes class) is installed without those routes; one
//! that fails anywhere else is left out. Both are logged as warnings, and one bad rule never
//! stops the others. Installing a set also raises one `system.rule_route_dropped` per installed
//! rule version and destination it left a route out for, unless one is stored already; a
//! described older version never raises one.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::entitlements::{Cap, Limits};
use polyzing_core::ids::{
    ConfigRevision, DestinationId, EventId, ListId, RuleId, RuleVersion, ScheduleId, SourceId,
    StateGeneration, TenantId,
};
use polyzing_core::rules::ast::{
    DeliveryMode, Label, ListKind, RouteFormat, RouteQuiet, RuleBody, RuleStatus,
};
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_core::rules::compile::{
    AnyRules, CompiledRoute, CompiledRule, DestinationRef, RefResolver, compile,
};
use polyzing_core::rules::index::{CompiledSet, ListMembers, RuleMode, SetRule};
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::rules::mute::MuteSet;
use polyzing_core::rules::policy::{DestinationPolicy, PolicySnapshot};
use polyzing_core::seams::Activation;
use polyzing_core::severity::Severity;
use polyzing_store::error::StoreError;
use polyzing_store::events::EventStore;
use polyzing_store::rules::{
    ConfigSnapshot, RuleStateRow, StoredDestination, StoredList, StoredRule,
};
use tokio::task::{Id, JoinSet};
use tracing::{error, warn};

use crate::batch::{Core, Item};
use crate::dedup::SignalKey;
use crate::engine::{EngineError, EngineStore, Reply};
use crate::system::{DropReason, DroppedRoute};

/// How long an activation request waits for its revision (A §6.3).
pub(crate) const ACTIVATION_WAIT: Duration = Duration::from_secs(2);
/// The first wait before a failed activation is tried again.
const ACTIVATION_RETRY: Duration = Duration::from_secs(1);
/// The longest wait between tries of a failed activation.
const ACTIVATION_RETRY_MAX: Duration = Duration::from_secs(30);
/// Failed activations of a tenant in a row after which it is not tried again until asked.
const MAX_ACTIVATION_FAILURES: u32 = 24;
/// How many of a rule's newest versions a compile describes.
const RECENT_VERSIONS: u32 = 8;
/// The most rule versions described at once.
const MAX_DESCRIBED_VERSIONS: usize = 10_000;

/// What corrections read of one rule version: the trigger kind its alerts render as, its labels
/// for mutes, and its routes, whose `notify_clear` a `cleared` transition follows (A §7.1).
/// Routes that no longer compile, such as those to deleted destinations, are left out.
#[derive(Clone, Debug)]
pub(crate) struct VersionInfo {
    pub(crate) kind: TriggerKind,
    pub(crate) labels: Vec<Label>,
    pub(crate) routes: Vec<CompiledRoute>,
}

/// The described rule versions, oldest description first.
#[derive(Debug, Default)]
pub(crate) struct VersionCache {
    entries: HashMap<(RuleId, RuleVersion), VersionInfo>,
    order: VecDeque<(RuleId, RuleVersion)>,
}

impl VersionCache {
    /// The description of one version.
    pub(crate) fn get(&self, key: &(RuleId, RuleVersion)) -> Option<&VersionInfo> {
        self.entries.get(key)
    }

    /// The versions described.
    fn keys(&self) -> HashSet<(RuleId, RuleVersion)> {
        self.entries.keys().copied().collect()
    }

    /// Adds a description; one already held keeps its place.
    fn insert(&mut self, key: (RuleId, RuleVersion), info: VersionInfo) {
        if self.entries.insert(key, info).is_none() {
            self.order.push_back(key);
        }
    }

    /// Drops the longest-held descriptions until at most `cap` are left, except those `keep`
    /// accepts, which stay even past the cap.
    fn evict(&mut self, cap: usize, keep: impl Fn(&(RuleId, RuleVersion)) -> bool) {
        let mut kept = Vec::new();
        while self.entries.len() > cap {
            let Some(key) = self.order.pop_front() else {
                break;
            };
            if keep(&key) {
                kept.push(key);
            } else {
                self.entries.remove(&key);
            }
        }
        for key in kept.into_iter().rev() {
            self.order.push_front(key);
        }
    }
}

/// What deliveries need of a destination besides route policy: its kind, class,
/// `config_generation` and default format (A §7.2, §7.9).
#[derive(Clone, Debug)]
pub(crate) struct DestinationInfo {
    pub(crate) kind: DestinationKind,
    pub(crate) class: DestinationClass,
    pub(crate) generation: u64,
    pub(crate) default_format: Option<RouteFormat>,
}

/// A tenant's installed rule set and what batches read beside it.
#[derive(Debug)]
pub(crate) struct Installed {
    pub(crate) set: CompiledSet,
    /// Each rule's slot in `set`.
    slots: HashMap<RuleId, usize>,
    pub(crate) destinations: HashMap<DestinationId, DestinationInfo>,
    /// When each rule's installed version was first activated: chain facts older than it are
    /// recorded, not delivered (A §3.3).
    pub(crate) activated: HashMap<RuleId, UtcMillis>,
    /// The built-in system rule, when it is active (A §7.3).
    pub(crate) system_rule: Option<RuleId>,
    pub(crate) limits: Limits,
}

impl Installed {
    /// The installed rule `id` and its slot.
    pub(crate) fn rule(&self, id: RuleId) -> Option<(usize, &SetRule)> {
        let slot = *self.slots.get(&id)?;
        self.set.rules().get(slot).map(|rule| (slot, rule))
    }
}

/// A compiled set on its way to being installed, with the stored state of its generations.
#[derive(Debug)]
pub(crate) struct Compiled {
    tenant: TenantId,
    set: CompiledSet,
    destinations: HashMap<DestinationId, DestinationInfo>,
    system_rule: Option<RuleId>,
    /// Each rule's installed version and its first activation, if it had one.
    versions: Vec<(RuleId, RuleVersion, Option<UtcMillis>)>,
    state: Vec<RuleStateRow>,
    limits: Limits,
    /// Stored versions of the tenant's rules not described before, of any status.
    described: Vec<((RuleId, RuleVersion), VersionInfo)>,
    /// The routes the set's rule versions lost, without those already raised.
    dropped: Vec<DroppedRoute>,
}

/// A finished compile: the tenant and its set, or why there is none.
pub(crate) type CompileDone = (TenantId, Result<Box<Compiled>, StoreError>);

/// Reads the tenant's config, compiles it off the async threads and loads the rule state of its
/// generations. Creates the built-in system rule first when it is missing. Versions in `known`
/// were described by an earlier compile.
pub(crate) async fn prepare<S: EngineStore>(
    store: Arc<S>,
    tenant: TenantId,
    limits: Limits,
    known: HashSet<(RuleId, RuleVersion)>,
    now: UtcMillis,
) -> CompileDone {
    (
        tenant,
        prepare_tenant(&*store, tenant, limits, &known, now).await,
    )
}

async fn prepare_tenant<S: EngineStore>(
    store: &S,
    tenant: TenantId,
    limits: Limits,
    known: &HashSet<(RuleId, RuleVersion)>,
    now: UtcMillis,
) -> Result<Box<Compiled>, StoreError> {
    let mut snapshot = store.snapshot(tenant).await?;
    if !snapshot.rules.iter().any(|rule| rule.built_in) {
        // Missing for a tenant created before it, or paused: ensuring it again is a no-op then.
        store.ensure_system_rule(tenant, now).await?;
        snapshot = store.snapshot(tenant).await?;
    }
    let undescribed = undescribed_versions(store, tenant, known).await?;
    let mut compiled =
        tokio::task::spawn_blocking(move || build(tenant, &snapshot, limits, &undescribed))
            .await
            .map_err(|error| StoreError::Backend(error.into()))??;
    let generations: Vec<(RuleId, StateGeneration)> = compiled
        .set
        .rules()
        .iter()
        .map(|rule| (rule.id, rule.generation))
        .collect();
    compiled.state = store.load_rule_state(tenant, &generations).await?;
    compiled.dropped = unraised(store, tenant, std::mem::take(&mut compiled.dropped)).await?;
    Ok(compiled)
}

/// The routes of `dropped` whose `system.rule_route_dropped` is not stored yet.
async fn unraised<S: EventStore>(
    store: &S,
    tenant: TenantId,
    dropped: Vec<DroppedRoute>,
) -> Result<Vec<DroppedRoute>, StoreError> {
    let ids: Vec<EventId> = dropped.iter().map(DroppedRoute::event_id).collect();
    let stored: HashSet<EventId> = store
        .events_present(tenant, &ids)
        .await?
        .into_iter()
        .collect();
    Ok(dropped
        .into_iter()
        .filter(|route| !stored.contains(&route.event_id()))
        .collect())
}

/// The newest [`RECENT_VERSIONS`] stored versions, not in `known`, of each of the tenant's rules
/// (of any status) whose current version is not in `known`: one read for the rules, and one
/// more per such rule past its first version.
async fn undescribed_versions<S: EngineStore>(
    store: &S,
    tenant: TenantId,
    known: &HashSet<(RuleId, RuleVersion)>,
) -> Result<Vec<(RuleId, RuleVersion, RuleBody)>, StoreError> {
    let mut undescribed = Vec::new();
    for rule in store.rules(tenant).await? {
        let current = &rule.current;
        if known.contains(&(rule.id, current.version)) {
            continue;
        }
        if current.version.get() == 1 {
            undescribed.push((rule.id, current.version, current.body.clone()));
            continue;
        }
        let oldest = current
            .version
            .get()
            .saturating_sub(RECENT_VERSIONS.saturating_sub(1));
        for stored in store.rule_versions(tenant, rule.id).await? {
            if stored.version.get() >= oldest && !known.contains(&(rule.id, stored.version)) {
                undescribed.push((rule.id, stored.version, stored.body));
            }
        }
    }
    Ok(undescribed)
}

/// Compiles every active and shadow rule of `snapshot` into the tenant's set, and describes
/// `undescribed`.
fn build(
    tenant: TenantId,
    snapshot: &ConfigSnapshot,
    limits: Limits,
    undescribed: &[(RuleId, RuleVersion, RuleBody)],
) -> Result<Box<Compiled>, StoreError> {
    let refs = SnapshotRefs::new(snapshot);
    // Plan limits were checked when each rule was saved; activation does not count them again.
    let compile_limits = Limits {
        any_rules: Cap::Unlimited,
        ..limits.clone()
    };
    let ops = snapshot.settings.ops_destination.and_then(|id| {
        snapshot
            .destinations
            .iter()
            .find(|destination| destination.id == id)
    });
    let mut rules = Vec::with_capacity(snapshot.rules.len());
    let mut versions = Vec::with_capacity(snapshot.rules.len());
    let mut system_rule = None;
    let mut dropped = Vec::new();
    for stored in &snapshot.rules {
        let mode = match stored.status {
            RuleStatus::Active => RuleMode::Active,
            RuleStatus::Shadow => RuleMode::Shadow,
            RuleStatus::Paused | RuleStatus::Suspended => continue,
        };
        let Some((mut rule, failed)) =
            compile_stored(stored.id, &stored.current.body, &refs, &compile_limits)
        else {
            continue;
        };
        dropped.extend(dropped_routes(stored, &failed, &snapshot.destinations));
        if stored.built_in {
            system_rule = Some(stored.id);
            // The built-in rule routes nowhere itself: system alerts go to the ops destination
            // as it is when they fire (A §7.3).
            rule.routes.extend(ops.map(ops_route));
        }
        versions.push((
            stored.id,
            stored.current.version,
            stored.current.activated_at,
        ));
        rules.push(SetRule {
            id: stored.id,
            version: stored.current.version,
            generation: stored.current.generation,
            mode,
            rule,
        });
    }
    let lists = snapshot
        .lists
        .iter()
        .map(|list| ListMembers {
            id: list.id,
            items: list
                .members
                .iter()
                .map(|member| member.item.clone())
                .collect(),
        })
        .collect();
    let described = undescribed
        .iter()
        .map(|(rule, version, body)| {
            let compiled =
                compile_stored(*rule, body, &refs, &compile_limits).map(|(rule, _)| rule);
            let info = VersionInfo {
                kind: body.trigger.kind,
                labels: compiled
                    .as_ref()
                    .map_or_else(|| body.labels.clone(), |rule| rule.labels.clone()),
                routes: compiled.map(|rule| rule.routes).unwrap_or_default(),
            };
            ((*rule, *version), info)
        })
        .collect();
    let set = CompiledSet::build(snapshot.revision, rules, lists, policy(snapshot))
        .map_err(|error| StoreError::Backend(error.into()))?;
    let destinations = snapshot
        .destinations
        .iter()
        .map(|destination| {
            let info = DestinationInfo {
                kind: destination.kind,
                class: destination.class,
                generation: destination.config_generation,
                default_format: destination.default_format.clone(),
            };
            (destination.id, info)
        })
        .collect();
    Ok(Box::new(Compiled {
        tenant,
        set,
        destinations,
        system_rule,
        versions,
        state: Vec::new(),
        limits,
        described,
        dropped,
    }))
}

/// The routes at `failed` of a stored rule's current version, one per destination, with why each
/// was left out.
fn dropped_routes(
    stored: &StoredRule,
    failed: &HashSet<usize>,
    destinations: &[StoredDestination],
) -> Vec<DroppedRoute> {
    let routes = stored.current.body.routes.as_deref().unwrap_or_default();
    let lost: BTreeMap<DestinationId, DropReason> = failed
        .iter()
        .filter_map(|index| routes.get(*index))
        .map(|route| {
            let exists = destinations
                .iter()
                .any(|destination| destination.id == route.destination);
            let reason = if exists {
                DropReason::DestinationUnusable
            } else {
                DropReason::DestinationDeleted
            };
            (route.destination, reason)
        })
        .collect();
    lost.into_iter()
        .map(|(destination, reason)| DroppedRoute {
            rule: stored.id,
            version: stored.current.version,
            destination,
            reason,
        })
        .collect()
}

/// Compiles one stored rule body, with the indices of the routes it left out. A body that no
/// longer compiles only because of some of its routes (a destination deleted, or switched to a
/// class those routes do not suit) is compiled without them; one that fails anywhere else is
/// left out.
fn compile_stored(
    id: RuleId,
    body: &RuleBody,
    refs: &SnapshotRefs<'_>,
    limits: &Limits,
) -> Option<(CompiledRule, HashSet<usize>)> {
    let errors = match compile(body, refs, limits) {
        Ok(rule) => return Some((rule, HashSet::new())),
        Err(errors) => errors,
    };
    let failed: Option<HashSet<usize>> = errors
        .iter()
        .map(|error| route_index(&error.pointer))
        .collect();
    let routes = body.routes.as_deref().unwrap_or_default();
    let Some(failed) = failed.filter(|failed| !failed.is_empty()) else {
        warn!(rule = %id, ?errors, "a stored rule no longer compiles; it is left out");
        return None;
    };
    warn!(
        rule = %id,
        ?errors,
        "routes of a stored rule no longer compile; they are left out"
    );
    let kept = routes
        .iter()
        .enumerate()
        .filter(|(index, _)| !failed.contains(index))
        .map(|(_, route)| route.clone())
        .collect();
    let body = RuleBody {
        routes: Some(kept),
        ..body.clone()
    };
    compile(&body, refs, limits)
        .map_err(|errors| {
            warn!(rule = %id, ?errors, "a stored rule no longer compiles; it is left out");
        })
        .ok()
        .map(|rule| (rule, failed))
}

/// The index of the route a compile error's JSON pointer is inside, as in `/routes/2/delivery`.
fn route_index(pointer: &str) -> Option<usize> {
    pointer
        .strip_prefix("/routes/")?
        .split('/')
        .next()?
        .parse()
        .ok()
}

/// The route of the built-in system rule to the tenant's ops destination: every setting at its
/// default.
fn ops_route(destination: &StoredDestination) -> CompiledRoute {
    CompiledRoute {
        destination: destination.id,
        class: destination.class,
        min_severity: Severity::Info,
        delivery: DeliveryMode::Immediate,
        quiet: match destination.class {
            DestinationClass::Human => RouteQuiet::Inherit,
            DestinationClass::Machine => RouteQuiet::Ignore,
        },
        silent_below: None,
        notify_clear: true,
        mention: None,
        format: None,
    }
}

/// The route-policy snapshot of `snapshot`: every destination with the quiet schedule its
/// `inherit` routes follow, and every mute.
pub fn policy(snapshot: &ConfigSnapshot) -> PolicySnapshot {
    let schedule = |id: Option<ScheduleId>| {
        id.and_then(|id| snapshot.schedules.iter().find(|stored| stored.id == id))
            .map(|stored| stored.schedule.clone())
    };
    let destinations = snapshot
        .destinations
        .iter()
        .map(|destination| {
            let policy = DestinationPolicy {
                class: destination.class,
                status: destination.status,
                digest_every: destination.digest_every,
                quiet: schedule(
                    destination
                        .quiet_schedule
                        .or(snapshot.settings.default_quiet_schedule),
                ),
            };
            (destination.id, policy)
        })
        .collect();
    let mutes = snapshot
        .mutes
        .iter()
        .map(|mute| (mute.id, mute.body.clone()))
        .collect();
    PolicySnapshot::new(destinations, MuteSet::new(mutes))
}

/// What compile reads of the tenant's config, from the snapshot.
pub struct SnapshotRefs<'a> {
    destinations: &'a [StoredDestination],
    lists: &'a [StoredList],
    auto_route: Vec<DestinationId>,
}

impl<'a> SnapshotRefs<'a> {
    /// What compile reads of `snapshot`.
    pub fn new(snapshot: &'a ConfigSnapshot) -> Self {
        Self {
            destinations: &snapshot.destinations,
            lists: &snapshot.lists,
            auto_route: snapshot
                .destinations
                .iter()
                .filter(|destination| destination.auto_route)
                .map(|destination| destination.id)
                .collect(),
        }
    }
}

impl RefResolver for SnapshotRefs<'_> {
    fn destination(&self, id: DestinationId) -> Option<DestinationRef<'_>> {
        self.destinations
            .iter()
            .find(|destination| destination.id == id)
            .map(|destination| DestinationRef {
                class: destination.class,
                mention_roles: destination.mentions.roles(),
                mention_users: destination.mentions.users(),
                // Saves refuse a Machine route that inherits a digest schedule. A schedule or
                // destination changed after the save is not a reason to drop the route here:
                // route policy sends such a delivery now instead (rules::policy), so the
                // installed set never re-checks inherited quiet behaviour.
                inherited_quiet: None,
            })
    }

    fn list(&self, id: ListId) -> Option<ListKind> {
        self.lists
            .iter()
            .find(|list| list.id == id)
            .map(|list| list.body.kind)
    }

    fn has_source(&self, _id: SourceId) -> bool {
        // Sources were checked when the rule was saved, and a deleted source only means its
        // rule never matches again.
        true
    }

    fn auto_route(&self) -> &[DestinationId] {
        &self.auto_route
    }

    fn any_rules(&self) -> AnyRules {
        AnyRules {
            tenant: 0,
            instance: 0,
            instance_cap: Cap::Unlimited,
        }
    }
}

/// Activation requests waiting for their revision, and the compiles running for them.
#[derive(Debug, Default)]
pub(crate) struct Activations {
    waiters: Vec<Waiter>,
    tasks: JoinSet<CompileDone>,
    /// The tenant each running compile is for, so a compile that panicked still frees it.
    running: HashMap<Id, TenantId>,
    /// Tenants asked for again while their compile ran.
    again: HashSet<TenantId>,
    /// Tenants whose last activation failed.
    retries: HashMap<TenantId, Retry>,
}

/// A failed activation to try again.
#[derive(Debug)]
struct Retry {
    /// When; `None` while the retry's compile runs.
    at: Option<UtcMillis>,
    /// How many tries failed in a row.
    failures: u32,
}

#[derive(Debug)]
struct Waiter {
    tenant: TenantId,
    saved: ConfigRevision,
    deadline: UtcMillis,
    reply: Reply<Activation>,
}

impl<S: EngineStore> Core<S> {
    /// The revision of the tenant's installed set.
    pub(crate) fn active_revision(&self, tenant: TenantId) -> Option<ConfigRevision> {
        self.tenants
            .get(&tenant)
            .map(|installed| installed.set.revision())
    }

    /// Answers at once when `saved` or a newer revision is installed; otherwise waits for it
    /// for at most [`ACTIVATION_WAIT`] and starts a compile.
    pub(crate) fn activate(
        &mut self,
        tenant: TenantId,
        saved: ConfigRevision,
        reply: Reply<Activation>,
    ) {
        if let Some(active) = self
            .active_revision(tenant)
            .filter(|active| *active >= saved)
        {
            // The caller may have gone: nothing to answer then.
            let _ = reply.send(Ok(Activation::Active(active)));
            return;
        }
        let deadline = self.clock.now().saturating_add(ACTIVATION_WAIT);
        self.activations.waiters.push(Waiter {
            tenant,
            saved,
            deadline,
            reply,
        });
        self.compile(tenant);
    }

    /// Starts a compile of the tenant's rules unless one runs; then it runs again after it.
    fn compile(&mut self, tenant: TenantId) {
        if self
            .activations
            .running
            .values()
            .any(|running| *running == tenant)
        {
            self.activations.again.insert(tenant);
            return;
        }
        let limits = self.entitlements.limits(tenant);
        let known = self.known_versions();
        let task = prepare(
            Arc::clone(&self.store),
            tenant,
            limits,
            known,
            self.clock.now(),
        );
        let handle = self.activations.tasks.spawn(task);
        self.activations.running.insert(handle.id(), tenant);
    }

    /// The next finished compile; `None` at once while none runs.
    pub(crate) async fn next_compiled(&mut self) -> Option<CompileDone> {
        let joined = self.activations.tasks.join_next_with_id().await?;
        let (id, done) = match joined {
            Ok((id, done)) => (id, Some(done)),
            Err(error) => (error.id(), None),
        };
        let tenant = self.activations.running.remove(&id)?;
        Some(done.unwrap_or_else(|| {
            (
                tenant,
                Err(StoreError::Backend("the compile task stopped".into())),
            )
        }))
    }

    /// The rule versions described so far.
    pub(crate) fn known_versions(&self) -> HashSet<(RuleId, RuleVersion)> {
        self.versions.keys()
    }

    /// Installs a finished compile, retires the open incidents it supersedes, answers the
    /// activations it satisfies and starts the compile asked for meanwhile. A compile or an
    /// install that failed leaves the installed set running and is tried again later.
    ///
    /// # Errors
    ///
    /// [`EngineError`] when the batch retiring superseded incidents meets a fatal commit error.
    pub(crate) async fn install(
        &mut self,
        (tenant, compiled): CompileDone,
    ) -> Result<(), EngineError> {
        let installed = match compiled {
            Ok(compiled) => self.install_compiled(*compiled).await,
            Err(error) => Err(error),
        };
        match installed {
            Ok(dropped) => {
                self.activations.retries.remove(&tenant);
                self.retire_superseded(tenant).await?;
                self.raise_dropped_routes(tenant, &dropped).await?;
            }
            Err(StoreError::NotFound) => {
                // The tenant is gone: nothing of it runs any more, and nothing is tried again.
                self.activations.retries.remove(&tenant);
                if self.tenants.remove(&tenant).is_some() {
                    self.publish_interest();
                }
                warn!(%tenant, "activation of a tenant that no longer exists; dropped");
            }
            Err(error) => {
                let failures = self
                    .activations
                    .retries
                    .get(&tenant)
                    .map_or(1, |retry| retry.failures.saturating_add(1));
                if failures >= MAX_ACTIVATION_FAILURES {
                    self.activations.retries.remove(&tenant);
                    error!(%tenant, %error, failures, "activation keeps failing; not tried again until the next request");
                } else {
                    let wait = ACTIVATION_RETRY
                        .saturating_mul(2_u32.saturating_pow(failures.saturating_sub(1)))
                        .min(ACTIVATION_RETRY_MAX);
                    let at = Some(self.clock.now().saturating_add(wait));
                    self.activations
                        .retries
                        .insert(tenant, Retry { at, failures });
                    warn!(%tenant, %error, failures, "activation failed; the installed rules keep running");
                }
            }
        }
        let active = self.active_revision(tenant);
        let (done, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.activations.waiters)
            .into_iter()
            .partition(|waiter| {
                waiter.tenant == tenant && active.is_some_and(|active| active >= waiter.saved)
            });
        self.activations.waiters = waiting;
        for waiter in done {
            if let Some(active) = active {
                let _ = waiter.reply.send(Ok(Activation::Active(active)));
            }
        }
        if self.activations.again.remove(&tenant) {
            self.compile(tenant);
        }
        Ok(())
    }

    /// Clears, as `superseded`, every open detector incident of the tenant whose rule version is
    /// no longer installed, or whose group, a token, the installed version no longer selects: its
    /// detector state went with that version or that token, so no clear can come (A §6.4).
    async fn retire_superseded(&mut self, tenant: TenantId) -> Result<(), EngineError> {
        let installed = self.tenants.get(&tenant);
        let mut selected: HashMap<RuleId, HashSet<String>> = HashMap::new();
        if let Some(installed) = installed {
            for registration in installed.set.detector_registrations(tenant) {
                selected
                    .entry(registration.rule_id)
                    .or_default()
                    .insert(registration.token.to_string());
            }
        }
        let superseded: Vec<SignalKey> = self
            .signals
            .iter()
            .filter(|(_, open)| open.tenant == tenant)
            .filter(|((rule, group), open)| {
                let version_gone = installed
                    .and_then(|installed| installed.rule(*rule))
                    .is_none_or(|(_, rule)| rule.version != open.rule_version);
                let group_gone = selected
                    .get(rule)
                    .is_none_or(|groups| !groups.contains(group.as_str()));
                version_gone || group_gone
            })
            .map(|(key, _)| key.clone())
            .collect();
        if superseded.is_empty() {
            return Ok(());
        }
        self.run_batch(superseded.into_iter().map(Item::Retire).collect())
            .await
    }

    /// Installs `compiled` if its revision is newer than the installed one: records first
    /// activation times, then keeps the rule state of generations that stay, restores the stored
    /// state of generations new to the tenant and drops the rest. Returns the routes the installed
    /// set lost that are still to raise; none when it was not installed.
    ///
    /// # Errors
    ///
    /// The store's error when first activation times could not be recorded; nothing changed.
    pub(crate) async fn install_compiled(
        &mut self,
        compiled: Compiled,
    ) -> Result<Vec<DroppedRoute>, StoreError> {
        let Compiled {
            tenant,
            set,
            destinations,
            system_rule,
            versions,
            state,
            limits,
            described,
            dropped,
        } = compiled;
        // Installed versions, the old and the new set's, are never dropped from the descriptions.
        let installed: HashSet<(RuleId, RuleVersion)> = self
            .tenants
            .values()
            .map(|installed| &installed.set)
            .chain(std::iter::once(&set))
            .flat_map(|set| set.rules().iter().map(|rule| (rule.id, rule.version)))
            .collect();
        for (key, info) in described {
            self.versions.insert(key, info);
        }
        self.versions
            .evict(MAX_DESCRIBED_VERSIONS, |key| installed.contains(key));
        if self
            .active_revision(tenant)
            .is_some_and(|active| active >= set.revision())
        {
            return Ok(Vec::new());
        }
        // First activation times are stored before anything runs on them (A §3.3).
        let now = self.clock.now();
        let first: Vec<(RuleId, RuleVersion)> = versions
            .iter()
            .filter(|(_, _, activated)| activated.is_none())
            .map(|(rule, version, _)| (*rule, *version))
            .collect();
        if !first.is_empty() {
            self.store.record_activation(tenant, &first, now).await?;
        }
        let generations = |set: &CompiledSet| -> HashSet<(RuleId, StateGeneration)> {
            set.rules()
                .iter()
                .map(|rule| (rule.id, rule.generation))
                .collect()
        };
        let old = self
            .tenants
            .get(&tenant)
            .map(|installed| generations(&installed.set))
            .unwrap_or_default();
        let old_rules: HashSet<RuleId> = old.iter().map(|(rule, _)| *rule).collect();
        let new = generations(&set);
        // Only the engine writes rule state, and only for installed generations: the in-memory
        // state of a generation that stays is newer than any row read by the compile.
        let keep = |rule: RuleId, generation: StateGeneration| {
            !old_rules.contains(&rule) || new.contains(&(rule, generation))
        };
        self.firing
            .retain_state(|key| keep(key.rule, key.generation));
        self.groups
            .retain(|(rule, generation)| keep(*rule, *generation));
        for row in state {
            if !old.contains(&(row.key.rule, row.key.generation)) {
                self.groups.restore(&row.key, row.entry.state.last_fired_at);
                self.firing.restore(row.key, row.entry.state);
            }
        }
        let activated = versions
            .iter()
            .map(|(rule, _, activated)| (*rule, activated.unwrap_or(now)))
            .collect();
        let slots = set
            .rules()
            .iter()
            .enumerate()
            .map(|(slot, rule)| (rule.id, slot))
            .collect();
        self.tenants.insert(
            tenant,
            Installed {
                set,
                slots,
                destinations,
                activated,
                system_rule,
                limits,
            },
        );
        self.publish_interest();
        Ok(dropped)
    }

    /// The earliest time an activation stops waiting or a failed one is tried again.
    pub(crate) fn next_deadline(&self) -> Option<UtcMillis> {
        let waiting = self
            .activations
            .waiters
            .iter()
            .map(|waiter| waiter.deadline);
        let retries = self
            .activations
            .retries
            .values()
            .filter_map(|retry| retry.at);
        waiting.chain(retries).min()
    }

    /// Answers `Pending` to the activations that waited [`ACTIVATION_WAIT`], and tries the failed
    /// activations that are due again.
    pub(crate) fn wake_activations(&mut self) {
        let now = self.clock.now();
        let mut due = Vec::new();
        for (tenant, retry) in &mut self.activations.retries {
            if retry.at.is_some_and(|at| at <= now) {
                retry.at = None;
                due.push(*tenant);
            }
        }
        for tenant in due {
            self.compile(tenant);
        }
        self.expire_activations();
    }

    /// Answers `Pending` to the activations that waited [`ACTIVATION_WAIT`].
    fn expire_activations(&mut self) {
        let now = self.clock.now();
        let (expired, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.activations.waiters)
            .into_iter()
            .partition(|waiter| waiter.deadline <= now);
        self.activations.waiters = waiting;
        for waiter in expired {
            let active = self.active_revision(waiter.tenant);
            let _ = waiter.reply.send(Ok(Activation::Pending { active }));
        }
    }

    /// Answers `Pending` to every waiting activation and stops the running compiles.
    pub(crate) fn stop_activations(&mut self) {
        self.activations.tasks.abort_all();
        self.activations.retries.clear();
        for waiter in std::mem::take(&mut self.activations.waiters) {
            let active = self.active_revision(waiter.tenant);
            let _ = waiter.reply.send(Ok(Activation::Pending { active }));
        }
    }

    /// Publishes the union of every installed set's source interest (A §3.12).
    fn publish_interest(&self) {
        let mut total = SourceInterest::default();
        for (tenant, installed) in &self.tenants {
            let interest = installed.set.interest();
            total.parts.extend(interest.parts);
            add_counts(&mut total.wallets, interest.wallets);
            add_counts(&mut total.tokens, interest.tokens);
            add_counts(&mut total.markets, interest.markets);
            total
                .detectors
                .extend(installed.set.detector_registrations(*tenant));
        }
        // Each set's registrations are sorted; the tenants come in no order.
        total
            .detectors
            .sort_unstable_by_key(|one| (one.tenant, one.rule_id, one.rule_version, one.token));
        self.interest.send_replace(Arc::new(total));
    }
}

fn add_counts<K: Ord>(total: &mut BTreeMap<K, u32>, counts: BTreeMap<K, u32>) {
    for (key, count) in counts {
        let entry = total.entry(key).or_default();
        *entry = entry.saturating_add(count);
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use polyzing_core::entitlements::ConfigEntitlements;
    use polyzing_core::event::fact::FactKey;
    use polyzing_core::ids::{Seq, SourceId};
    use polyzing_store::events::{
        DedupHit, DedupLookup, EventFilter, StoredEvent, StoredPublicEvent, StreamTopic,
    };
    use polyzing_store::rules::RuleStore;
    use polyzing_store::tenancy::TenantStore;
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;
    use serde_json::json;
    use tokio::sync::watch;

    use super::*;

    const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);

    fn rule(name: &str) -> RuleBody {
        serde_json::from_value(json!({
            "schema": "polyzing.rule/v1", "name": name,
            "trigger": {"kind": "connector", "sources": {"ids": [SourceId::new(START).to_string()]}},
            "routes": [],
        }))
        .unwrap()
    }

    #[test]
    fn the_version_cache_keeps_its_cap_and_never_drops_an_installed_version() {
        let rule = RuleId::new(START);
        let key = |version| (rule, RuleVersion::new(version).unwrap());
        let info = || VersionInfo {
            kind: TriggerKind::Connector,
            labels: Vec::new(),
            routes: Vec::new(),
        };
        let mut cache = VersionCache::default();
        for version in 1..=4 {
            cache.insert(key(version), info());
        }
        // Described again, version 2 keeps its place.
        cache.insert(key(2), info());
        // Version 1 is installed; 2 and 3 are the longest held of the others.
        cache.evict(2, |held| *held == key(1));
        let held = |version| cache.get(&key(version)).is_some();
        assert_eq!(
            [held(1), held(2), held(3), held(4)],
            [true, false, false, true]
        );
        // At the cap nothing goes; with every entry installed the cap gives way.
        cache.evict(2, |_| false);
        assert_eq!(cache.keys().len(), 2);
        cache.evict(0, |_| true);
        assert_eq!(cache.keys().len(), 2);
        cache.insert(key(5), info());
        cache.evict(0, |held| *held == key(5));
        assert_eq!(cache.keys(), HashSet::from([key(5)]));
    }

    /// An event store that counts the reads of stored events and forwards them.
    struct CountingEvents {
        inner: SqliteStore,
        reads: AtomicUsize,
    }

    impl EventStore for CountingEvents {
        async fn lookup_dedup(&self, keys: &[DedupLookup]) -> Result<Vec<DedupHit>, StoreError> {
            self.inner.lookup_dedup(keys).await
        }

        async fn public_events_for_facts(
            &self,
            keys: &[FactKey],
        ) -> Result<Vec<StoredPublicEvent>, StoreError> {
            self.inner.public_events_for_facts(keys).await
        }

        async fn events_after(
            &self,
            tenant: TenantId,
            after: Seq,
            filter: &EventFilter,
            limit: NonZeroU32,
        ) -> Result<Vec<StoredEvent>, StoreError> {
            self.inner.events_after(tenant, after, filter, limit).await
        }

        async fn events_between(
            &self,
            tenant: TenantId,
            from: UtcMillis,
            to: UtcMillis,
            limit: NonZeroU32,
        ) -> Result<Vec<StoredEvent>, StoreError> {
            self.inner.events_between(tenant, from, to, limit).await
        }

        async fn event(
            &self,
            tenant: TenantId,
            id: EventId,
        ) -> Result<Option<StoredEvent>, StoreError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.event(tenant, id).await
        }

        async fn events_present(
            &self,
            tenant: TenantId,
            ids: &[EventId],
        ) -> Result<Vec<EventId>, StoreError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.events_present(tenant, ids).await
        }

        async fn pruned_through(
            &self,
            tenant: TenantId,
            topic: StreamTopic,
        ) -> Result<Option<Seq>, StoreError> {
            self.inner.pruned_through(tenant, topic).await
        }
    }

    #[tokio::test]
    async fn many_dropped_routes_cost_one_read_of_stored_events() {
        let dir = TempDir::new().unwrap();
        let clock = ManualClock::new(START);
        let inner = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock))
            .await
            .unwrap();
        let tenant = inner.ensure_default_tenant(START).await.unwrap();
        let store = CountingEvents {
            inner,
            reads: AtomicUsize::new(0),
        };
        let rule = RuleId::new(START);
        let dropped: Vec<DroppedRoute> = (1..=50)
            .map(|version| DroppedRoute {
                rule,
                version: RuleVersion::new(version).unwrap(),
                destination: DestinationId::new(START),
                reason: DropReason::DestinationDeleted,
            })
            .collect();

        let left = unraised(&store, tenant, dropped.clone()).await.unwrap();

        assert_eq!(left.len(), dropped.len());
        assert_eq!(store.reads.load(Ordering::SeqCst), 1);
        assert!(
            unraised(&store, tenant, Vec::new())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn route_errors_are_told_from_the_rest_of_the_rule() {
        assert_eq!(route_index("/routes/2/delivery/mode"), Some(2));
        assert_eq!(route_index("/routes/0"), Some(0));
        assert_eq!(route_index("/routes/10/destination"), Some(10));
        for elsewhere in [
            "",
            "/routes",
            "/routes/",
            "/routes/x",
            "/where/field",
            "/trigger",
        ] {
            assert_eq!(route_index(elsewhere), None, "{elsewhere:?}");
        }
    }

    #[tokio::test]
    async fn two_compiles_finishing_in_reverse_order_leave_the_newer_revision_active() {
        let dir = TempDir::new().unwrap();
        let clock = ManualClock::new(START);
        let path = dir.path().join("polyzing.db");
        let store = SqliteStore::open(&path, Arc::new(clock.clone()))
            .await
            .unwrap();
        let tenant = store.ensure_default_tenant(START).await.unwrap();
        let (interest, _) = watch::channel(Arc::new(SourceInterest::default()));
        let entitlements = Arc::new(ConfigEntitlements::default());
        let mut core = Core::start(store.clone(), Arc::new(clock), entitlements, interest)
            .await
            .unwrap();
        let limits = Limits::default();

        store
            .create_rule(tenant, &rule("Older"), RuleStatus::Active, &limits, START)
            .await
            .unwrap();
        let older = prepare(
            Arc::clone(&core.store),
            tenant,
            limits.clone(),
            HashSet::new(),
            START,
        )
        .await;
        let newer_saved = store
            .create_rule(tenant, &rule("Newer"), RuleStatus::Active, &limits, START)
            .await
            .unwrap();
        let newer = prepare(
            Arc::clone(&core.store),
            tenant,
            limits,
            HashSet::new(),
            START,
        )
        .await;

        core.install(newer).await.unwrap();
        assert_eq!(core.active_revision(tenant), Some(newer_saved.revision));
        core.install(older).await.unwrap();
        assert_eq!(core.active_revision(tenant), Some(newer_saved.revision));
        let installed = core.tenants.get(&tenant).unwrap();
        // The built-in system rule and both saved rules.
        assert_eq!(installed.set.rules().len(), 3);
        assert!(installed.system_rule.is_some());
    }
}
