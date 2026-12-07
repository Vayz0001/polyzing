//! The rules contract suite (U12): rules and their versions, rule state, counters and
//! suppressions, lists, destinations, mutes, schedules and tenant settings.

use std::fmt;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::entitlements::{Cap, LimitExceeded, LimitKind, Limits};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    ConfigRevision, DestinationId, RuleId, RuleVersion, StateGeneration, TenantId,
};
use polyzing_core::rules::ast::{
    ListBody, ListItem, ListKind, ListMember, MuteBody, MuteSubject, MuteTarget, Route, RuleBody,
    RuleStatus,
};
use polyzing_core::rules::firing::{GroupState, StateKey, Suppression};
use polyzing_core::schedule::{QuietBehaviour, QuietSchedule};
use polyzing_core::severity::Severity;
use serde_json::{Value, json};

use crate::auth::AuditActor;
use crate::batch::{Batch, BatchCommitter, BatchItem, CommitError};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::error::{StoreError, StoreResult};
use crate::rules::{
    AllowedMentions, DestinationPatch, DestinationStatusChange, DestinationStore, ExpectedRule,
    GuardedStatus, ListStore, MuteStore, NewDestination, NewSchedule, NewSuppression, RuleCounters,
    RuleCountersIncrement, RuleStateRow, RuleStateStore, RuleStateWrite, RuleStatusChange,
    RuleStore, SUPPRESSIONS_PER_RULE, ScheduleStore, SealedConfig, StateChange, StateEntry,
    TenantSettings, TenantSettingsPatch, TenantSettingsStore,
};
use crate::tenancy::{TenantSlug, TenantStore};

const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const MINUTE: i64 = 60_000;
const DAY: i64 = 86_400_000;
const WALLET_A: &str = "0x1111111111111111111111111111111111111111";
const WALLET_B: &str = "0x2222222222222222222222222222222222222222";
const TOKEN: &str = "71321045679252212594626385532706912750332728571942532289631379312455583992563";

/// `T0` plus `minutes`.
const fn at(minutes: i64) -> UtcMillis {
    UtcMillis::from_millis(T0.as_millis() + minutes * MINUTE)
}

/// Runs the rules suite against `backend`: versions are immutable; the revision strictly increases
/// across concurrent saves; a routes-only save keeps the state generation and a `where` save
/// changes it; state of an older generation is never loaded; state survives a reopen; pruning
/// removes only expired groups without an open alert; suppressions stay capped at 1,000 per rule;
/// `config_generation` changes on a target edit and not on a rename or secret rotation; the system
/// rule cannot be deleted; settings refuse another tenant's destination; two-tenant isolation of
/// every read.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_rules<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter
        + DestinationStore
        + ListStore
        + MuteStore
        + RuleStateStore
        + RuleStore
        + ScheduleStore
        + TenantSettingsStore
        + TenantStore,
{
    run_rules_committing_with(backend, async |store: &B::Store, batch: Batch| {
        store.commit_batch(batch).await.map(drop)
    })
    .await
}

/// The rules suite with its rule state, suppressions and counters committed by `commit`:
/// [`run_rules`] passes `BatchCommitter::commit_batch`, and a backend whose batch path is still
/// being built passes a writer of these three items.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_rules_committing_with<B, C>(
    backend: &B,
    commit: C,
) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: DestinationStore
        + ListStore
        + MuteStore
        + RuleStateStore
        + RuleStore
        + ScheduleStore
        + TenantSettingsStore
        + TenantStore,
    C: AsyncFn(&B::Store, Batch) -> Result<(), CommitError>,
{
    let mut suite = Suite::new("rules");
    let limits = Limits::default();
    let store = suite.ok("open", backend.open().await)?;
    let a = suite.ok(
        "ensure_default_tenant",
        store.ensure_default_tenant(T0).await,
    )?;
    let other = TenantSlug::new("other").map_err(|error| suite.failure("a slug", error))?;
    let b = suite.ok("create_tenant", store.create_tenant(&other, T0).await)?;

    suite.case("a destination starts at config generation 1 under the id its creator supplied");
    let discord = new_destination(&suite, DestinationKind::DiscordWebhook, true, "discord/1")?;
    let (discord_id, revision) = suite.ok(
        "create_destination",
        store
            .create_destination(a, &discord, &limits, AuditActor::System, at(1))
            .await,
    )?;
    suite.eq("revision", &ConfigRevision::new(1), &revision)?;
    let hook = new_destination(
        &suite,
        DestinationKind::Webhook,
        false,
        "https://hook.test/a",
    )?;
    let (hook_id, _) = suite.ok(
        "create_destination",
        store
            .create_destination(a, &hook, &limits, AuditActor::System, at(1))
            .await,
    )?;
    let stored = suite.ok("destination", store.destination(a, discord_id).await)?;
    let stored = stored.ok_or_else(|| suite.failure("the destination", "None"))?;
    suite.eq("kind", &discord.kind, &stored.kind)?;
    suite.eq("class", &discord.class, &stored.class)?;
    suite.eq("name", &discord.name, &stored.name)?;
    suite.eq("sealed config", &discord.config.sealed, &stored.config_enc)?;
    suite.eq("config generation", &1, &stored.config_generation)?;
    suite.eq("status", &DestinationStatus::Active, &stored.status)?;
    suite.eq("mentions", &discord.mentions, &stored.mentions)?;

    // The id is the creator's, and a second destination of any tenant cannot take it.
    suite.eq("the supplied id", &discord.id, &discord_id)?;
    suite.eq("the supplied id", &hook.id, &hook_id)?;
    let reused = NewDestination {
        id: discord_id,
        ..new_destination(
            &suite,
            DestinationKind::Webhook,
            false,
            "https://hook.test/b",
        )?
    };
    refused(
        &suite,
        store
            .create_destination(a, &reused, &limits, AuditActor::System, at(1))
            .await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    refused(
        &suite,
        store
            .create_destination(b, &reused, &limits, AuditActor::System, at(1))
            .await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    let kept = suite.ok("destination", store.destination(a, discord_id).await)?;
    suite.eq(
        "the first destination's sealed config",
        &Some(&discord.config.sealed),
        &kept.as_ref().map(|kept| &kept.config_enc),
    )?;
    let theirs = suite.ok("destinations", store.destinations(b).await)?;
    suite.eq("the other tenant's destinations", &0, &theirs.len())?;

    suite.case("a rule without routes gets the auto_route destinations");
    let first = rule_body(&suite, trade_rule(WALLET_A, "50000", None))?;
    let saved = suite.ok(
        "create_rule",
        store
            .create_rule(a, &first, RuleStatus::Active, &limits, at(2))
            .await,
    )?;
    let rule = saved.rule;
    suite.eq("version", &RuleVersion::FIRST, &saved.version)?;
    suite.eq("generation", &StateGeneration::FIRST, &saved.generation)?;
    suite.eq("revision", &ConfigRevision::new(3), &saved.revision)?;
    let stored = suite.ok("rule", store.rule(a, rule).await)?;
    let stored = stored.ok_or_else(|| suite.failure("the rule", "None"))?;
    let mut filled = first.clone();
    filled.routes = Some(vec![Route::to(discord_id)]);
    suite.eq("stored body", &filled, &stored.current.body)?;
    suite.eq("status", &RuleStatus::Active, &stored.status)?;
    suite.eq("built in", &false, &stored.built_in)?;

    suite.case(
        "versions are immutable; a routes-only save keeps the generation, a where save does not",
    );
    let routes_only = rule_body(
        &suite,
        trade_rule(WALLET_A, "50000", Some(json!([{"destination": hook_id}]))),
    )?;
    let v2 = suite.ok(
        "save_rule",
        store.save_rule(a, rule, &routes_only, &limits, at(3)).await,
    )?;
    suite.eq(
        "version 2's generation",
        &StateGeneration::FIRST,
        &v2.generation,
    )?;
    let new_where = rule_body(&suite, trade_rule(WALLET_A, "60000", Some(json!([]))))?;
    let v3 = suite.ok(
        "save_rule",
        store.save_rule(a, rule, &new_where, &limits, at(4)).await,
    )?;
    let generation_2 = StateGeneration::FIRST
        .checked_next()
        .ok_or_else(|| suite.failure("generation 2", "None"))?;
    suite.eq("version 3's generation", &generation_2, &v3.generation)?;
    let versions = suite.ok("rule_versions", store.rule_versions(a, rule).await)?;
    let found: Vec<(u32, u32, &RuleBody)> = versions
        .iter()
        .map(|v| (v.version.get(), v.generation.get(), &v.body))
        .collect();
    suite.eq(
        "versions, generations and bodies",
        &vec![(1, 1, &filled), (2, 1, &routes_only), (3, 2, &new_where)],
        &found,
    )?;
    let one = suite.ok(
        "rule_version",
        store.rule_version(a, rule, RuleVersion::FIRST).await,
    )?;
    suite.eq(
        "version 1's body",
        &Some(&filled),
        &one.as_ref().map(|v| &v.body),
    )?;
    let current = suite.ok("rule", store.rule(a, rule).await)?;
    suite.eq(
        "current version",
        &Some(v3.version),
        &current.map(|r| r.current.version),
    )?;

    suite.case("an activation is recorded once per version");
    let first_run = [(rule, v3.version)];
    suite.ok(
        "record_activation",
        store.record_activation(a, &first_run, at(5)).await,
    )?;
    suite.ok(
        "record_activation",
        store.record_activation(a, &first_run, at(6)).await,
    )?;
    let activated = suite.ok(
        "rule_version",
        store.rule_version(a, rule, v3.version).await,
    )?;
    suite.eq(
        "activated at",
        &Some(Some(at(5))),
        &activated.map(|v| v.activated_at),
    )?;

    suite.case("the revision strictly increases across concurrent saves");
    let before = suite.ok("config_revision", store.config_revision(a).await)?;
    let body = rule_body(&suite, trade_rule(WALLET_B, "1000", Some(json!([]))))?;
    let create = || store.create_rule(a, &body, RuleStatus::Paused, &limits, at(7));
    let saves = tokio::join!(create(), create(), create(), create(), create(), create());
    let mut revisions = Vec::new();
    for saved in [saves.0, saves.1, saves.2, saves.3, saves.4, saves.5] {
        revisions.push(suite.ok("create_rule", saved)?.revision.get());
    }
    revisions.sort_unstable();
    let expected: Vec<u64> = (1..=6).map(|n| before.get() + n).collect();
    suite.eq("revisions", &expected, &revisions)?;
    let after = suite.ok("config_revision", store.config_revision(a).await)?;
    suite.eq(
        "revision after",
        &ConfigRevision::new(before.get() + 6),
        &after,
    )?;

    suite.case("state of an older generation is never loaded");
    let old = state_row(rule, StateGeneration::FIRST, Some("g"), None, false);
    let rule_entry = state_row(rule, generation_2, None, None, false);
    let group = state_row(rule, generation_2, Some("g"), Some(at(60)), false);
    commit_items(
        &suite,
        &commit,
        &store,
        vec![
            replace(a, &old),
            replace(a, &rule_entry),
            replace(a, &group),
        ],
    )
    .await?;
    let loaded = suite.ok(
        "load_rule_state",
        store.load_rule_state(a, &[(rule, generation_2)]).await,
    )?;
    let expected = vec![rule_entry.clone(), group.clone()];
    suite.eq("generation 2's state", &expected, &loaded)?;

    suite.case("state survives a reopen");
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let reloaded = suite.ok(
        "load_rule_state",
        store.load_rule_state(a, &[(rule, generation_2)]).await,
    )?;
    suite.eq("state after reopen", &expected, &reloaded)?;

    suite.case("pruning removes only expired groups without an open alert");
    let expired = state_row(rule, generation_2, Some("expired"), Some(at(9)), false);
    let open = state_row(rule, generation_2, Some("open"), Some(at(9)), true);
    let evicted = state_row(rule, generation_2, Some("evicted"), None, false);
    commit_items(
        &suite,
        &commit,
        &store,
        vec![
            replace(a, &expired),
            replace(a, &open),
            replace(a, &evicted),
            BatchItem::RuleState(RuleStateWrite {
                tenant: a,
                key: evicted.key,
                change: StateChange::Remove,
            }),
        ],
    )
    .await?;
    // The expired group and generation 1's group, which version 3 superseded.
    let pruned = suite.ok("prune_rule_state", store.prune_rule_state(at(10)).await)?;
    suite.eq("groups pruned", &2, &pruned)?;
    let left = suite.ok(
        "load_rule_state",
        store
            .load_rule_state(a, &[(rule, generation_2), (rule, StateGeneration::FIRST)])
            .await,
    )?;
    suite.eq("groups left", &vec![rule_entry, group, open], &left)?;

    suite.case("suppressions stay capped at 1,000 per rule");
    let others = suite.ok(
        "create_rule",
        store
            .create_rule(a, &body, RuleStatus::Shadow, &limits, at(11))
            .await,
    )?;
    let total = SUPPRESSIONS_PER_RULE + 5;
    let mut items = Vec::with_capacity(total + 1);
    for n in 1..=total {
        items.push(BatchItem::Suppression(suppression(
            &suite,
            a,
            rule,
            n,
            Suppression::Cooldown,
        )?));
    }
    items.push(BatchItem::Suppression(suppression(
        &suite,
        a,
        others.rule,
        1,
        Suppression::Shadow,
    )?));
    commit_items(&suite, &commit, &store, items).await?;
    let limit = NonZeroU32::new(5_000).ok_or_else(|| suite.failure("a limit", 0))?;
    let kept = suite.ok("suppressions", store.suppressions(a, rule, limit).await)?;
    suite.eq("suppressions kept", &SUPPRESSIONS_PER_RULE, &kept.len())?;
    let newest_first: Vec<&str> = [kept.first(), kept.last()]
        .iter()
        .flatten()
        .map(|row| row.fact.as_str())
        .collect();
    let newest = format!("evt:{total}");
    suite.eq(
        "newest and oldest kept",
        &vec![newest.as_str(), "evt:6"],
        &newest_first,
    )?;
    let dropped = suite.ok(
        "suppressions_for_fact",
        store
            .suppressions_for_fact(a, rule, &fact(&suite, 5)?)
            .await,
    )?;
    suite.eq("a dropped suppression", &0, &dropped.len())?;
    let latest = suite.ok(
        "suppressions_for_fact",
        store
            .suppressions_for_fact(a, rule, &fact(&suite, total)?)
            .await,
    )?;
    let reasons: Vec<(Suppression, RuleVersion)> =
        latest.iter().map(|row| (row.reason, row.version)).collect();
    suite.eq(
        "the latest suppression",
        &vec![(Suppression::Cooldown, RuleVersion::FIRST)],
        &reasons,
    )?;
    let theirs = suite.ok(
        "suppressions",
        store.suppressions(a, others.rule, limit).await,
    )?;
    suite.eq("the other rule's suppressions", &1, &theirs.len())?;

    suite.case("counters add up per UTC day");
    let day = UtcMillis::from_millis(T0.as_millis() - T0.as_millis().rem_euclid(DAY));
    let next_day = UtcMillis::from_millis(day.as_millis() + DAY);
    commit_items(
        &suite,
        &commit,
        &store,
        vec![
            counters(a, rule, at(1), (3, 1, 2)),
            counters(a, rule, at(2), (2, 1, 0)),
            counters(a, rule, next_day, (1, 0, 1)),
        ],
    )
    .await?;
    let read = suite.ok(
        "rule_counters",
        store
            .rule_counters(
                a,
                rule,
                T0,
                UtcMillis::from_millis(next_day.as_millis() + 1),
            )
            .await,
    )?;
    suite.eq(
        "counters",
        &vec![
            day_counters(day, (5, 2, 2)),
            day_counters(next_day, (1, 0, 1)),
        ],
        &read,
    )?;
    let none = suite.ok(
        "rule_counters",
        store.rule_counters(a, rule, next_day, next_day).await,
    )?;
    suite.eq("counters of an empty range", &0, &none.len())?;

    suite.case("config_generation changes on a target edit and not on a rename or secret rotation");
    let rename = DestinationPatch {
        name: Some(text(&suite, "Renamed")?),
        ..DestinationPatch::default()
    };
    suite.ok(
        "update_destination",
        store
            .update_destination(a, discord_id, &rename, AuditActor::System, at(12))
            .await,
    )?;
    let rotated = SealedConfig {
        sealed: b"sealed:rotated".to_vec(),
        target: discord.config.target.clone(),
    };
    let rotate = DestinationPatch {
        config: Some(rotated.clone()),
        ..DestinationPatch::default()
    };
    suite.ok(
        "update_destination",
        store
            .update_destination(a, discord_id, &rotate, AuditActor::System, at(13))
            .await,
    )?;
    let kept = suite.ok("destination", store.destination(a, discord_id).await)?;
    suite.eq(
        "generation and sealed config after rename and rotation",
        &Some((1, rotated.sealed.clone())),
        &kept.map(|d| (d.config_generation, d.config_enc)),
    )?;
    let moved = SealedConfig {
        sealed: b"sealed:moved".to_vec(),
        target: "discord/2".to_owned(),
    };
    let retarget = DestinationPatch {
        config: Some(moved),
        ..DestinationPatch::default()
    };
    let (_, written) = suite.ok(
        "update_destination",
        store
            .update_destination(a, discord_id, &retarget, AuditActor::System, at(14))
            .await,
    )?;
    let moved = suite.ok("destination", store.destination(a, discord_id).await)?;
    suite.eq(
        "update_destination returns the destination as written",
        &moved,
        &Some(written),
    )?;
    suite.eq(
        "generation after a new target",
        &Some(2),
        &moved.map(|d| d.config_generation),
    )?;
    let pause = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: None,
    };
    suite.ok(
        "set_destination_status",
        store
            .set_destination_status(a, hook_id, &pause, AuditActor::System, at(15))
            .await,
    )?;
    let active = suite.ok("active_destinations", store.active_destinations().await)?;
    let ids: Vec<_> = active.iter().map(|d| (d.tenant, d.id)).collect();
    suite.eq("active destinations", &vec![(a, discord_id)], &ids)?;

    suite.case("lists keep their members in order and refuse a kind change or a delete in use");
    let wallets = ListBody {
        name: text(&suite, "Whales")?,
        kind: ListKind::Wallets,
    };
    let (list, _) = suite.ok("create_list", store.create_list(a, &wallets, at(16)).await)?;
    let w1 = member(&suite, WALLET_A, None)?;
    let w2 = member(&suite, WALLET_B, Some("B"))?;
    let w1_labelled = member(&suite, WALLET_A, Some("A"))?;
    suite.ok(
        "add_members",
        store
            .add_members(a, list, &[w1, w2.clone()], &limits, at(17))
            .await,
    )?;
    suite.ok(
        "add_members",
        store
            .add_members(a, list, std::slice::from_ref(&w1_labelled), &limits, at(18))
            .await,
    )?;
    let read = suite.ok("list", store.list(a, list).await)?;
    suite.eq(
        "members",
        &Some(vec![w1_labelled.clone(), w2.clone()]),
        &read.map(|l| l.members),
    )?;
    suite.ok(
        "remove_members",
        store.remove_members(a, list, &[w2], at(19)).await,
    )?;
    let markets = ListBody {
        name: text(&suite, "Whales")?,
        kind: ListKind::Markets,
    };
    refused(
        &suite,
        store.update_list(a, list, &markets, at(20)).await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    let listed = rule_body(
        &suite,
        json!({"schema": "polyzing.rule/v1", "name": "listed",
        "trigger": {"kind": "trade", "wallets": {"list": list}}, "routes": []}),
    )?;
    suite.ok(
        "create_rule",
        store
            .create_rule(a, &listed, RuleStatus::Active, &limits, at(21))
            .await,
    )?;
    refused(
        &suite,
        store.delete_list(a, list, at(22)).await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    let read = suite.ok("list", store.list(a, list).await)?;
    suite.eq(
        "members after a refused delete",
        &Some(vec![w1_labelled]),
        &read.map(|l| l.members),
    )?;

    suite.case("mutes are listed until they expire");
    let snooze = MuteBody {
        subject: MuteSubject::Rule(rule),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: Some(at(60)),
    };
    let (snooze_id, _) = suite.ok("create_mute", store.create_mute(a, &snooze, at(23)).await)?;
    let quiet = MuteBody {
        subject: MuteSubject::Rule(rule),
        target: MuteTarget::Destination(discord_id),
        spare_at: Severity::Error,
        expires_at: None,
    };
    suite.ok("create_mute", store.create_mute(a, &quiet, at(24)).await)?;
    let now = suite.ok("mutes", store.mutes(a, at(59)).await)?;
    suite.eq(
        "mutes before the expiry",
        &vec![&snooze, &quiet],
        &now.iter().map(|m| &m.body).collect::<Vec<_>>(),
    )?;
    let later = suite.ok("mutes", store.mutes(a, at(60)).await)?;
    suite.eq(
        "mutes at the expiry",
        &vec![&quiet],
        &later.iter().map(|m| &m.body).collect::<Vec<_>>(),
    )?;
    suite.ok("delete_mute", store.delete_mute(a, snooze_id, at(24)).await)?;
    refused(
        &suite,
        store.delete_mute(a, snooze_id, at(24)).await,
        "NotFound",
        |e| matches!(e, StoreError::NotFound),
    )?;

    suite.case("a schedule in use cannot be deleted; settings name only the tenant's own rows");
    let night = NewSchedule {
        name: text(&suite, "Night")?,
        schedule: quiet_schedule(&suite)?,
    };
    let (night_id, _) = suite.ok(
        "create_schedule",
        store.create_schedule(a, &night, at(25)).await,
    )?;
    let follow = DestinationPatch {
        quiet_schedule: Some(Some(night_id)),
        ..DestinationPatch::default()
    };
    suite.ok(
        "update_destination",
        store
            .update_destination(a, discord_id, &follow, AuditActor::System, at(26))
            .await,
    )?;
    refused(
        &suite,
        store.delete_schedule(a, night_id, at(27)).await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    let settings = TenantSettingsPatch {
        ops_destination: Some(Some(discord_id)),
        default_quiet_schedule: Some(Some(night_id)),
    };
    suite.ok(
        "update_tenant_settings",
        store.update_tenant_settings(a, &settings, at(28)).await,
    )?;
    let read = suite.ok("tenant_settings", store.tenant_settings(a).await)?;
    suite.eq(
        "settings",
        &TenantSettings {
            ops_destination: Some(discord_id),
            default_quiet_schedule: Some(night_id),
        },
        &read,
    )?;
    refused(
        &suite,
        store.update_tenant_settings(b, &settings, at(28)).await,
        "NotFound",
        |e| matches!(e, StoreError::NotFound),
    )?;
    let theirs = suite.ok("tenant_settings", store.tenant_settings(b).await)?;
    suite.eq(
        "the other tenant's settings",
        &TenantSettings::default(),
        &theirs,
    )?;

    suite.case("the system rule is created once and cannot be deleted");
    let system = suite.ok(
        "ensure_system_rule",
        store.ensure_system_rule(a, at(29)).await,
    )?;
    let again = suite.ok(
        "ensure_system_rule",
        store.ensure_system_rule(a, at(30)).await,
    )?;
    suite.eq("system rule", &system, &again)?;
    refused(
        &suite,
        store.delete_rule(a, system, at(31)).await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    let stored = suite.ok("rule", store.rule(a, system).await)?;
    suite.eq("built in", &Some(true), &stored.map(|r| r.built_in))?;
    let theirs = suite.ok(
        "ensure_system_rule",
        store.ensure_system_rule(b, at(29)).await,
    )?;
    if theirs == system {
        return Err(suite.failure("a system rule per tenant", theirs));
    }

    suite.case("a snapshot holds the active and shadow rules at one revision");
    let pause = RuleStatusChange {
        status: RuleStatus::Paused,
        reason: None,
    };
    suite.ok(
        "set_rule_status",
        store.set_rule_status(a, rule, &pause, at(32)).await,
    )?;
    let snapshot = suite.ok("snapshot", store.snapshot(a).await)?;
    let revision = suite.ok("config_revision", store.config_revision(a).await)?;
    suite.eq("snapshot revision", &revision, &snapshot.revision)?;
    let running = snapshot
        .rules
        .iter()
        .all(|r| matches!(r.status, RuleStatus::Active | RuleStatus::Shadow));
    let rules: Vec<RuleId> = snapshot.rules.iter().map(|r| r.id).collect();
    suite.eq("only running rules", &true, &running)?;
    suite.eq("the paused rule left out", &false, &rules.contains(&rule))?;
    suite.eq(
        "the shadow and system rules in",
        &(true, true),
        &(rules.contains(&others.rule), rules.contains(&system)),
    )?;
    suite.eq(
        "lists, destinations, mutes, schedules",
        &(1, 2, 1, 1),
        &(
            snapshot.lists.len(),
            snapshot.destinations.len(),
            snapshot.mutes.len(),
            snapshot.schedules.len(),
        ),
    )?;
    suite.eq("settings", &read, &snapshot.settings)?;

    suite.case("plan limits refuse rules past them");
    let existing = suite.ok("rules", store.rules(a).await)?;
    let user_rules =
        u32::try_from(existing.iter().filter(|r| !r.built_in).count()).unwrap_or(u32::MAX);
    let capped = Limits {
        rules: Cap::AtMost(user_rules),
        ..Limits::default()
    };
    let refused_rule = store
        .create_rule(a, &body, RuleStatus::Active, &capped, at(33))
        .await;
    refused(&suite, refused_rule, "Limit(Rules)", |e| {
        matches!(
            e,
            StoreError::Limit(LimitExceeded {
                kind: LimitKind::Rules,
                ..
            })
        )
    })?;
    let any_rule = rule_body(
        &suite,
        json!({"schema": "polyzing.rule/v1", "name": "any",
        "trigger": {"kind": "trade"}, "where": {"field": "trade.notional_usd", "op": "gt", "value": "1000000"}, "routes": []}),
    )?;
    let no_any = Limits {
        any_rules: Cap::AtMost(0),
        ..Limits::default()
    };
    refused(
        &suite,
        store
            .create_rule(a, &any_rule, RuleStatus::Active, &no_any, at(34))
            .await,
        "Limit(AnyRules)",
        |e| {
            matches!(
                e,
                StoreError::Limit(LimitExceeded {
                    kind: LimitKind::AnyRules,
                    ..
                })
            )
        },
    )?;
    let one_detector = Limits {
        detectors_per_token: Cap::AtMost(1),
        ..Limits::default()
    };
    let wall = rule_body(&suite, depth_rule("20000"))?;
    let saved_wall = suite.ok(
        "create_rule",
        store
            .create_rule(a, &wall, RuleStatus::Active, &one_detector, at(35))
            .await,
    )?;
    let same_key = rule_body(&suite, depth_rule("30000"))?;
    suite.ok(
        "create_rule on a shared detector key",
        store
            .create_rule(a, &same_key, RuleStatus::Active, &one_detector, at(36))
            .await,
    )?;
    suite.ok(
        "save_rule with a new threshold",
        store
            .save_rule(a, saved_wall.rule, &same_key, &one_detector, at(37))
            .await,
    )?;
    let price = rule_body(
        &suite,
        json!({"schema": "polyzing.rule/v1", "name": "move",
        "trigger": {"kind": "book.price_move", "tokens": {"ids": [TOKEN]}, "price": "best_bid", "direction": "down", "delta": "0.05", "window": "1m"}, "routes": []}),
    )?;
    refused(
        &suite,
        store
            .create_rule(a, &price, RuleStatus::Active, &one_detector, at(38))
            .await,
        "Limit(DetectorsPerToken)",
        |e| {
            matches!(
                e,
                StoreError::Limit(LimitExceeded {
                    kind: LimitKind::DetectorsPerToken,
                    ..
                })
            )
        },
    )?;

    suite.case("a deleted rule is gone from reads but keeps its immutable versions");
    let doomed = suite.ok(
        "create_rule",
        store
            .create_rule(a, &first, RuleStatus::Active, &limits, at(39))
            .await,
    )?;
    suite.ok(
        "delete_rule",
        store.delete_rule(a, doomed.rule, at(39)).await,
    )?;
    suite.eq(
        "the deleted rule",
        &None,
        &suite
            .ok("rule", store.rule(a, doomed.rule).await)?
            .map(|r| r.id),
    )?;
    let listed: Vec<RuleId> = suite
        .ok("rules", store.rules(a).await)?
        .iter()
        .map(|r| r.id)
        .collect();
    suite.eq(
        "the deleted rule listed",
        &false,
        &listed.contains(&doomed.rule),
    )?;
    let version = suite.ok(
        "rule_version",
        store.rule_version(a, doomed.rule, doomed.version).await,
    )?;
    suite.eq(
        "the deleted rule's version",
        &Some(&filled),
        &version.as_ref().map(|v| &v.body),
    )?;
    refused(
        &suite,
        store.delete_rule(a, doomed.rule, at(39)).await,
        "NotFound",
        |e| matches!(e, StoreError::NotFound),
    )?;

    suite.case("another tenant reads none of it and cannot change it");
    suite.eq(
        "their rules",
        &vec![theirs],
        &suite
            .ok("rules", store.rules(b).await)?
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
    )?;
    suite.eq(
        "our rule",
        &None,
        &suite.ok("rule", store.rule(b, rule).await)?.map(|r| r.id),
    )?;
    suite.eq(
        "our versions",
        &0,
        &suite
            .ok("rule_versions", store.rule_versions(b, rule).await)?
            .len(),
    )?;
    suite.eq(
        "our version",
        &None,
        &suite
            .ok(
                "rule_version",
                store.rule_version(b, rule, RuleVersion::FIRST).await,
            )?
            .map(|v| v.version),
    )?;
    suite.eq(
        "our state",
        &0,
        &suite
            .ok(
                "load_rule_state",
                store.load_rule_state(b, &[(rule, generation_2)]).await,
            )?
            .len(),
    )?;
    suite.eq(
        "our suppressions",
        &0,
        &suite
            .ok("suppressions", store.suppressions(b, rule, limit).await)?
            .len(),
    )?;
    suite.eq(
        "our fact's suppressions",
        &0,
        &suite
            .ok(
                "suppressions_for_fact",
                store
                    .suppressions_for_fact(b, rule, &fact(&suite, total)?)
                    .await,
            )?
            .len(),
    )?;
    suite.eq(
        "our counters",
        &0,
        &suite
            .ok(
                "rule_counters",
                store.rule_counters(b, rule, T0, next_day).await,
            )?
            .len(),
    )?;
    suite.eq(
        "our lists",
        &(0, None),
        &(
            suite.ok("lists", store.lists(b).await)?.len(),
            suite.ok("list", store.list(b, list).await)?.map(|l| l.id),
        ),
    )?;
    suite.eq(
        "our destinations",
        &(0, None),
        &(
            suite.ok("destinations", store.destinations(b).await)?.len(),
            suite
                .ok("destination", store.destination(b, discord_id).await)?
                .map(|d| d.id),
        ),
    )?;
    suite.eq(
        "our mutes",
        &0,
        &suite.ok("mutes", store.mutes(b, T0).await)?.len(),
    )?;
    suite.eq(
        "our schedules",
        &(0, None),
        &(
            suite.ok("schedules", store.schedules(b).await)?.len(),
            suite
                .ok("schedule", store.schedule(b, night_id).await)?
                .map(|s| s.id),
        ),
    )?;
    let snapshot = suite.ok("snapshot", store.snapshot(b).await)?;
    suite.eq(
        "their snapshot",
        &(1, 0, 0),
        &(
            snapshot.rules.len(),
            snapshot.lists.len(),
            snapshot.destinations.len(),
        ),
    )?;
    let not_found = |e: &StoreError| matches!(e, StoreError::NotFound);
    refused(
        &suite,
        store.save_rule(b, rule, &body, &limits, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.set_rule_status(b, rule, &pause, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.delete_rule(b, rule, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.update_list(b, list, &wallets, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.add_members(b, list, &[], &limits, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.delete_list(b, list, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store
            .update_destination(b, discord_id, &rename, AuditActor::System, at(40))
            .await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store
            .delete_destination(b, discord_id, AuditActor::System, at(40))
            .await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.update_schedule(b, night_id, &night, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.delete_schedule(b, night_id, at(40)).await,
        "NotFound",
        not_found,
    )?;
    refused(
        &suite,
        store.create_mute(b, &quiet, at(40)).await,
        "NotFound",
        not_found,
    )?;
    let routed = rule_body(
        &suite,
        trade_rule(
            WALLET_A,
            "50000",
            Some(json!([{"destination": discord_id}])),
        ),
    )?;
    refused(
        &suite,
        store
            .create_rule(b, &routed, RuleStatus::Active, &limits, at(40))
            .await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    let theirs_revision = suite.ok("config_revision", store.config_revision(b).await)?;
    suite.eq(
        "their revision, after their system rule only",
        &ConfigRevision::new(1),
        &theirs_revision,
    )?;

    Ok(suite.passed())
}

/// Runs the save-as suite against `backend`: [`RuleStore::save_rule_as`] saves the body and sets
/// the status together while the rule is as the caller read it; a Promote or a save since, the
/// built-in system rule, a suspended rule, an unknown rule, another tenant's rule or a refused
/// body applies nothing.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_rule_save_as<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: RuleStore + TenantStore,
{
    let mut suite = Suite::new("rule_save_as");
    let limits = Limits::default();
    let store = suite.ok("open", backend.open().await)?;
    let a = suite.ok(
        "ensure_default_tenant",
        store.ensure_default_tenant(T0).await,
    )?;
    let other = TenantSlug::new("other").map_err(|error| suite.failure("a slug", error))?;
    let b = suite.ok("create_tenant", store.create_tenant(&other, T0).await)?;
    let first = rule_body(&suite, trade_rule(WALLET_A, "1000", Some(json!([]))))?;
    let second = rule_body(&suite, trade_rule(WALLET_B, "2000", Some(json!([]))))?;
    let to_shadow = |expected| GuardedStatus {
        expected,
        change: RuleStatusChange {
            status: RuleStatus::Shadow,
            reason: None,
        },
    };

    suite.case("a save expecting the rule as it is saves the body and sets the status together");
    let created = suite.ok(
        "create_rule",
        store
            .create_rule(a, &first, RuleStatus::Active, &limits, at(1))
            .await,
    )?;
    let as_read = ExpectedRule {
        version: created.version,
        status: RuleStatus::Active,
    };
    let saved = suite.ok(
        "save_rule_as",
        store
            .save_rule_as(
                a,
                created.rule,
                &second,
                &to_shadow(as_read),
                &limits,
                at(2),
            )
            .await,
    )?;
    let revision = suite.ok("config_revision", store.config_revision(a).await)?;
    suite.eq("the revision the save returned", &revision, &saved.revision)?;
    if saved.revision <= created.revision {
        return Err(suite.failure("a later revision", format_args!("{:?}", saved.revision)));
    }
    let stored = suite.ok("rule", store.rule(a, created.rule).await)?;
    suite.eq(
        "version, status and body",
        &Some((saved.version, RuleStatus::Shadow, second.clone())),
        &stored.map(|r| (r.current.version, r.status, r.current.body)),
    )?;
    if saved.version.get() != created.version.get().saturating_add(1) {
        return Err(suite.failure("the next version", saved.version.get()));
    }

    suite.case("a Promote or a save since the read refuses the save and applies nothing");
    let promote = RuleStatusChange {
        status: RuleStatus::Active,
        reason: None,
    };
    let promoted = suite.ok(
        "set_rule_status",
        store
            .set_rule_status(a, created.rule, &promote, at(3))
            .await,
    )?;
    let before_promote = ExpectedRule {
        version: saved.version,
        status: RuleStatus::Shadow,
    };
    refused(
        &suite,
        store
            .save_rule_as(
                a,
                created.rule,
                &first,
                &to_shadow(before_promote),
                &limits,
                at(4),
            )
            .await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    let before_save = ExpectedRule {
        version: created.version,
        status: RuleStatus::Active,
    };
    refused(
        &suite,
        store
            .save_rule_as(
                a,
                created.rule,
                &first,
                &to_shadow(before_save),
                &limits,
                at(5),
            )
            .await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    unchanged(
        &suite,
        &store,
        a,
        created.rule,
        promoted,
        (saved.version, RuleStatus::Active),
    )
    .await?;

    suite.case("a body refused in the save applies no status");
    let any_rule = rule_body(
        &suite,
        json!({"schema": "polyzing.rule/v1", "name": "any",
        "trigger": {"kind": "trade"}, "where": {"field": "trade.notional_usd", "op": "gt", "value": "1000000"}, "routes": []}),
    )?;
    let no_any = Limits {
        any_rules: Cap::AtMost(0),
        ..Limits::default()
    };
    let as_promoted = ExpectedRule {
        version: saved.version,
        status: RuleStatus::Active,
    };
    refused(
        &suite,
        store
            .save_rule_as(
                a,
                created.rule,
                &any_rule,
                &to_shadow(as_promoted),
                &no_any,
                at(6),
            )
            .await,
        "Limit(AnyRules)",
        |e| {
            matches!(
                e,
                StoreError::Limit(LimitExceeded {
                    kind: LimitKind::AnyRules,
                    ..
                })
            )
        },
    )?;
    unchanged(
        &suite,
        &store,
        a,
        created.rule,
        promoted,
        (saved.version, RuleStatus::Active),
    )
    .await?;

    suite.case("the system rule, an unknown rule and another tenant's rule are refused");
    let system = suite.ok(
        "ensure_system_rule",
        store.ensure_system_rule(a, at(7)).await,
    )?;
    let system_rule = suite.ok("rule", store.rule(a, system).await)?;
    let Some(system_rule) = system_rule else {
        return Err(suite.failure("the system rule", "none"));
    };
    let revision = suite.ok("config_revision", store.config_revision(a).await)?;
    let as_it_is = ExpectedRule {
        version: system_rule.current.version,
        status: system_rule.status,
    };
    refused(
        &suite,
        store
            .save_rule_as(a, system, &first, &to_shadow(as_it_is), &limits, at(8))
            .await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    unchanged(
        &suite,
        &store,
        a,
        system,
        revision,
        (system_rule.current.version, system_rule.status),
    )
    .await?;
    refused(
        &suite,
        store
            .save_rule_as(
                a,
                RuleId::new(at(9)),
                &first,
                &to_shadow(as_promoted),
                &limits,
                at(9),
            )
            .await,
        "NotFound",
        |e| matches!(e, StoreError::NotFound),
    )?;
    refused(
        &suite,
        store
            .save_rule_as(
                b,
                created.rule,
                &first,
                &to_shadow(as_promoted),
                &limits,
                at(10),
            )
            .await,
        "NotFound",
        |e| matches!(e, StoreError::NotFound),
    )?;
    unchanged(
        &suite,
        &store,
        a,
        created.rule,
        revision,
        (saved.version, RuleStatus::Active),
    )
    .await?;

    suite.case("a rule the plan suspended stays suspended whatever the caller expected");
    let suspend = RuleStatusChange {
        status: RuleStatus::Suspended,
        reason: Some(text(&suite, "Over the plan's rules")?),
    };
    let revision = suite.ok(
        "set_rule_status",
        store
            .set_rule_status(a, created.rule, &suspend, at(11))
            .await,
    )?;
    let suspended = suite.ok("rule", store.rule(a, created.rule).await)?;
    let as_suspended = ExpectedRule {
        version: saved.version,
        status: RuleStatus::Suspended,
    };
    refused(
        &suite,
        store
            .save_rule_as(
                a,
                created.rule,
                &first,
                &to_shadow(as_suspended),
                &limits,
                at(12),
            )
            .await,
        "Conflict",
        |e| matches!(e, StoreError::Conflict),
    )?;
    suite.eq(
        "the suspended rule: status, reason and body",
        &suspended,
        &suite.ok("rule", store.rule(a, created.rule).await)?,
    )?;
    unchanged(
        &suite,
        &store,
        a,
        created.rule,
        revision,
        (saved.version, RuleStatus::Suspended),
    )
    .await?;

    Ok(suite.passed())
}

/// Checks that `rule` of `tenant` still has `version` and `status`, no other version, and that
/// the tenant's config revision is still `revision`.
async fn unchanged<S: RuleStore + TenantStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    rule: RuleId,
    revision: ConfigRevision,
    (version, status): (RuleVersion, RuleStatus),
) -> Result<(), ContractFailure> {
    let stored = suite.ok("rule", store.rule(tenant, rule).await)?;
    suite.eq(
        "version and status",
        &Some((version, status)),
        &stored.map(|r| (r.current.version, r.status)),
    )?;
    let versions = suite.ok("rule_versions", store.rule_versions(tenant, rule).await)?;
    suite.eq(
        "the last stored version",
        &Some(version),
        &versions.last().map(|v| v.version),
    )?;
    let now = suite.ok("config_revision", store.config_revision(tenant).await)?;
    suite.eq("config revision", &revision, &now)
}

/// Commits `items` as one batch through `commit`.
async fn commit_items<S, C>(
    suite: &Suite,
    commit: &C,
    store: &S,
    items: Vec<BatchItem>,
) -> Result<(), ContractFailure>
where
    C: AsyncFn(&S, Batch) -> Result<(), CommitError>,
{
    let mut batch = Batch::default();
    batch.items.extend(items);
    commit(store, batch)
        .await
        .map_err(|error| suite.failure("the batch to commit", format_args!("{error:?}")))
}

/// Checks that `result` failed as `is` says, which `expected` names.
fn refused<T: fmt::Debug>(
    suite: &Suite,
    result: StoreResult<T>,
    expected: &str,
    is: impl Fn(&StoreError) -> bool,
) -> Result<(), ContractFailure> {
    match result {
        Err(error) if is(&error) => Ok(()),
        other => Err(suite.failure(
            format_args!("StoreError::{expected}"),
            format_args!("{other:?}"),
        )),
    }
}

fn rule_body(suite: &Suite, json: Value) -> Result<RuleBody, ContractFailure> {
    serde_json::from_value(json).map_err(|error| suite.failure("a rule body", error))
}

/// A trade rule following `wallet` above `floor` dollars, with `routes` when given.
fn trade_rule(wallet: &str, floor: &str, routes: Option<Value>) -> Value {
    let mut rule = json!({
        "schema": "polyzing.rule/v1", "name": "Whale trades",
        "trigger": {"kind": "trade", "wallets": {"ids": [wallet]}},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": floor},
    });
    if let (Some(routes), Some(object)) = (routes, rule.as_object_mut()) {
        object.insert("routes".to_owned(), routes);
    }
    rule
}

/// A bid-wall detector on `TOKEN` that fires on `delta_usd`.
fn depth_rule(delta_usd: &str) -> Value {
    json!({"schema": "polyzing.rule/v1", "name": "wall",
        "trigger": {"kind": "book.depth_change", "tokens": {"ids": [TOKEN]}, "side": "bid",
            "band": {"from": "best", "width": "0.02"}, "direction": "grow",
            "delta_usd": delta_usd, "window": "10s"},
        "routes": []})
}

fn text<T: std::str::FromStr>(suite: &Suite, value: &str) -> Result<T, ContractFailure>
where
    T::Err: fmt::Display,
{
    value
        .parse()
        .map_err(|error| suite.failure(format_args!("{value:?} to parse"), error))
}

fn new_destination(
    suite: &Suite,
    kind: DestinationKind,
    auto_route: bool,
    target: &str,
) -> Result<NewDestination, ContractFailure> {
    Ok(NewDestination {
        id: DestinationId::new(T0),
        kind,
        class: kind.default_class(),
        name: text(suite, "Main")?,
        auto_route,
        config: SealedConfig {
            sealed: format!("sealed:{target}").into_bytes(),
            target: target.to_owned(),
        },
        mentions: AllowedMentions::new(vec![text(suite, "123456789012345678")?], Vec::new())
            .map_err(|error| suite.failure("allowed mentions", error))?,
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    })
}

fn quiet_schedule(suite: &Suite) -> Result<QuietSchedule, ContractFailure> {
    QuietSchedule::new("UTC", Vec::new(), QuietBehaviour::Skip, Severity::Critical)
        .map_err(|error| suite.failure("a schedule", error))
}

fn member(suite: &Suite, wallet: &str, label: Option<&str>) -> Result<ListMember, ContractFailure> {
    Ok(ListMember {
        item: ListItem::Wallet(text(suite, wallet)?),
        label: label.map(|label| text(suite, label)).transpose()?,
    })
}

/// A state group that fired once at `at(8)`; an unparsable `group` is the rule's own entry.
fn state_row(
    rule: RuleId,
    generation: StateGeneration,
    group: Option<&str>,
    expires_at: Option<UtcMillis>,
    holds_open_alert: bool,
) -> RuleStateRow {
    RuleStateRow {
        key: StateKey {
            rule,
            generation,
            group: group.and_then(|group| group.parse().ok()),
        },
        entry: StateEntry {
            state: GroupState {
                fires: 1,
                last_fired_at: at(8),
            },
            expires_at,
            holds_open_alert,
        },
    }
}

/// The batch item that stores `row`.
fn replace(tenant: TenantId, row: &RuleStateRow) -> BatchItem {
    BatchItem::RuleState(RuleStateWrite {
        tenant,
        key: row.key.clone(),
        change: StateChange::Replace(row.entry),
    })
}

fn fact(suite: &Suite, n: usize) -> Result<FactKey, ContractFailure> {
    text(suite, &format!("evt:{n}"))
}

fn suppression(
    suite: &Suite,
    tenant: TenantId,
    rule: RuleId,
    n: usize,
    reason: Suppression,
) -> Result<NewSuppression, ContractFailure> {
    Ok(NewSuppression {
        tenant,
        rule,
        version: RuleVersion::FIRST,
        fact: fact(suite, n)?,
        reason,
        at: at(8),
    })
}

fn counters(
    tenant: TenantId,
    rule: RuleId,
    at: UtcMillis,
    (matches, fires, suppressions): (u32, u32, u32),
) -> BatchItem {
    BatchItem::RuleCounters(RuleCountersIncrement {
        tenant,
        rule,
        at,
        matches,
        fires,
        suppressions,
    })
}

fn day_counters(day: UtcMillis, (matches, fires, suppressions): (u64, u64, u64)) -> RuleCounters {
    RuleCounters {
        day,
        matches,
        fires,
        suppressions,
    }
}
