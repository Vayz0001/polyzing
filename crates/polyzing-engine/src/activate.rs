//! Activation: compile a tenant's rule set in `spawn_blocking`, install it between batches only if
//! its revision is newer, load rule state of each version's `state_generation` only, and record
//! first activation times (A §6.3 step 3).
//!
//! One compile runs per tenant at a time; an activation asked for while one runs starts another
//! once it is installed, so a save that committed after the running compile read its snapshot
//! still activates. A save waits for its revision at most [`ACTIVATION_WAIT`] on the engine's
//! clock, then gets `Activation::Pending` and activates later.
//!
//! A stored rule that no longer compiles only because of some of its routes (U12 does not re-check
//! rules when a destination is deleted or changes class) is installed without those routes; one
//! that fails anywhere else is left out. Both are logged as warnings, and one bad rule never
//! stops the others.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::entitlements::{Cap, Limits};
use polyzing_core::ids::{
    ConfigRevision, DestinationId, ListId, RuleId, RuleVersion, ScheduleId, SourceId,
    StateGeneration, TenantId,
};
use polyzing_core::rules::ast::{
    DeliveryMode, ListKind, RouteFormat, RouteQuiet, RuleBody, RuleStatus,
};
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
use polyzing_store::rules::{ConfigSnapshot, RuleStateRow, StoredDestination, StoredList};
use tokio::task::{Id, JoinSet};
use tracing::warn;

use crate::batch::Core;
use crate::engine::{EngineStore, Reply};

/// How long an activation request waits for its revision (A §6.3).
pub(crate) const ACTIVATION_WAIT: Duration = Duration::from_secs(2);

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

    /// Whether `id` is installed.
    pub(crate) fn has_rule(&self, id: RuleId) -> bool {
        self.slots.contains_key(&id)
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
}

/// A finished compile: the tenant and its set, or why there is none.
pub(crate) type CompileDone = (TenantId, Result<Box<Compiled>, StoreError>);

/// Reads the tenant's config, compiles it off the async threads and loads the rule state of its
/// generations. Creates the built-in system rule first when it is missing.
pub(crate) async fn prepare<S: EngineStore>(
    store: Arc<S>,
    tenant: TenantId,
    limits: Limits,
    now: UtcMillis,
) -> CompileDone {
    (tenant, prepare_tenant(&*store, tenant, limits, now).await)
}

async fn prepare_tenant<S: EngineStore>(
    store: &S,
    tenant: TenantId,
    limits: Limits,
    now: UtcMillis,
) -> Result<Box<Compiled>, StoreError> {
    let mut snapshot = store.snapshot(tenant).await?;
    if !snapshot.rules.iter().any(|rule| rule.built_in) {
        // Missing for a tenant created before it, or paused: ensuring it again is a no-op then.
        store.ensure_system_rule(tenant, now).await?;
        snapshot = store.snapshot(tenant).await?;
    }
    let mut compiled = tokio::task::spawn_blocking(move || build(tenant, &snapshot, limits))
        .await
        .map_err(|error| StoreError::Backend(error.into()))??;
    let generations: Vec<(RuleId, StateGeneration)> = compiled
        .set
        .rules()
        .iter()
        .map(|rule| (rule.id, rule.generation))
        .collect();
    compiled.state = store.load_rule_state(tenant, &generations).await?;
    Ok(compiled)
}

/// Compiles every active and shadow rule of `snapshot` into the tenant's set.
fn build(
    tenant: TenantId,
    snapshot: &ConfigSnapshot,
    limits: Limits,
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
    for stored in &snapshot.rules {
        let mode = match stored.status {
            RuleStatus::Active => RuleMode::Active,
            RuleStatus::Shadow => RuleMode::Shadow,
            RuleStatus::Paused | RuleStatus::Suspended => continue,
        };
        let Some(mut rule) =
            compile_stored(stored.id, &stored.current.body, &refs, &compile_limits)
        else {
            continue;
        };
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
    }))
}

/// Compiles one stored rule body. A body that no longer compiles only because of some of its
/// routes (a destination deleted, or switched to a class those routes do not suit) is installed
/// without them; one that fails anywhere else is left out.
fn compile_stored(
    id: RuleId,
    body: &RuleBody,
    refs: &SnapshotRefs<'_>,
    limits: &Limits,
) -> Option<CompiledRule> {
    let errors = match compile(body, refs, limits) {
        Ok(rule) => return Some(rule),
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
fn policy(snapshot: &ConfigSnapshot) -> PolicySnapshot {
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
struct SnapshotRefs<'a> {
    destinations: &'a [StoredDestination],
    lists: &'a [StoredList],
    auto_route: Vec<DestinationId>,
}

impl<'a> SnapshotRefs<'a> {
    fn new(snapshot: &'a ConfigSnapshot) -> Self {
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
        let task = prepare(Arc::clone(&self.store), tenant, limits, self.clock.now());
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

    /// Installs a finished compile, answers the activations it satisfies and starts the compile
    /// asked for meanwhile.
    pub(crate) async fn install(&mut self, (tenant, compiled): CompileDone) {
        match compiled {
            Ok(compiled) => self.install_compiled(*compiled).await,
            Err(error) => {
                warn!(%tenant, %error, "activation failed; the tenant keeps its installed rules");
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
    }

    /// Installs `compiled` if its revision is newer than the installed one: keeps the rule state
    /// of generations that stay, restores the stored state of generations new to the tenant,
    /// drops the rest, and records first activation times.
    pub(crate) async fn install_compiled(&mut self, compiled: Compiled) {
        let Compiled {
            tenant,
            set,
            destinations,
            system_rule,
            versions,
            state,
            limits,
        } = compiled;
        if self
            .active_revision(tenant)
            .is_some_and(|active| active >= set.revision())
        {
            return;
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
        let now = self.clock.now();
        let first: Vec<(RuleId, RuleVersion)> = versions
            .iter()
            .filter(|(_, _, activated)| activated.is_none())
            .map(|(rule, version, _)| (*rule, *version))
            .collect();
        if !first.is_empty()
            && let Err(error) = self.store.record_activation(tenant, &first, now).await
        {
            warn!(%tenant, %error, "first activation times were not recorded; the next activation retries");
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
    }

    /// The earliest time an activation stops waiting.
    pub(crate) fn next_deadline(&self) -> Option<UtcMillis> {
        self.activations
            .waiters
            .iter()
            .map(|waiter| waiter.deadline)
            .min()
    }

    /// Answers `Pending` to the activations that waited [`ACTIVATION_WAIT`].
    pub(crate) fn expire_activations(&mut self) {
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
        for waiter in std::mem::take(&mut self.activations.waiters) {
            let active = self.active_revision(waiter.tenant);
            let _ = waiter.reply.send(Ok(Activation::Pending { active }));
        }
    }

    /// Publishes the union of every installed set's source interest (A §3.12).
    fn publish_interest(&self) {
        let mut total = SourceInterest::default();
        for installed in self.tenants.values() {
            let interest = installed.set.interest();
            total.parts.extend(interest.parts);
            add_counts(&mut total.wallets, interest.wallets);
            add_counts(&mut total.tokens, interest.tokens);
            add_counts(&mut total.markets, interest.markets);
        }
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
    use polyzing_core::entitlements::ConfigEntitlements;
    use polyzing_core::ids::SourceId;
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
        let older = prepare(Arc::clone(&core.store), tenant, limits.clone(), START).await;
        let newer_saved = store
            .create_rule(tenant, &rule("Newer"), RuleStatus::Active, &limits, START)
            .await
            .unwrap();
        let newer = prepare(Arc::clone(&core.store), tenant, limits, START).await;

        core.install(newer).await;
        assert_eq!(core.active_revision(tenant), Some(newer_saved.revision));
        core.install(older).await;
        assert_eq!(core.active_revision(tenant), Some(newer_saved.revision));
        let installed = core.tenants.get(&tenant).unwrap();
        // The built-in system rule and both saved rules.
        assert_eq!(installed.set.rules().len(), 3);
        assert!(installed.system_rule.is_some());
    }
}
