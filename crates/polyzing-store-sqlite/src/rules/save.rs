//! The rule save transaction (A §6.3 step 1): fills absent routes from the `auto_route`
//! destinations, compiles the body against the tenant's config as it is in this transaction,
//! checks the plan limits, and stores an immutable version with its state generation (A §6.6).

use std::collections::{HashMap, HashSet};

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationClass;
use polyzing_core::entitlements::{Action, Cap, Growth, Limits, check};
use polyzing_core::ids::{
    DestinationId, ListId, RuleId, RuleVersion, SourceId, StateGeneration, TenantId, TokenId,
};
use polyzing_core::rules::ast::{ListKind, Route, RuleBody, RuleStatus, Subjects};
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_core::rules::compile::{
    AnyRules, CompiledRule, DestinationRef, RefResolver, RuleError, RuleProblem, compile,
    state_generation_changes,
};
use polyzing_core::schedule::{QuietBehaviour, QuietSchedule};
use polyzing_store::error::StoreError;
use polyzing_store::rules::{AllowedMentions, SavedRule};
use rusqlite::{OptionalExtension, Transaction};

use super::destinations::class_at;
use super::lists::list_kind_at;
use super::{Fail, bump, count, json_at, opt_json_at, to_json, uuid_at, uuid_key, version_row};
use crate::tenancy::tenant_key;

/// The built-in system rule (A §7.3): every `system` event at `warn` or above becomes an
/// alert. Its routes are empty because the engine routes system alerts to the tenant's ops
/// destination as it is when they fire (U13), and the inbox shows them as a banner.
const SYSTEM_RULE: &str = r#"{
    "schema": "polyzing.rule/v1",
    "name": "System alerts",
    "trigger": {"kind": "system"},
    "where": {"field": "event.severity", "op": "gte", "value": "warn"},
    "routes": []
}"#;

/// The body of the built-in system rule.
pub(super) fn system_rule_body() -> Result<RuleBody, Fail> {
    serde_json::from_str(SYSTEM_RULE)
        .map_err(|error| Fail::Store(StoreError::Backend(error.into())))
}

/// Who a new rule is for.
pub(super) enum Owner<'a> {
    /// A user, under the tenant's plan limits.
    User(&'a Limits),
    /// The built-in system rule, which no plan limit refuses and which does not count against
    /// `Limits::rules`.
    System,
}

/// Creates a rule at version 1 and state generation 1.
pub(super) fn create(
    tx: &Transaction<'_>,
    tenant: TenantId,
    body: &RuleBody,
    status: RuleStatus,
    owner: &Owner<'_>,
    now: UtcMillis,
) -> Result<SavedRule, Fail> {
    let revision = bump(tx, tenant)?;
    let system_limits;
    let (limits, built_in) = match owner {
        Owner::User(limits) => {
            let existing = count(
                tx,
                "SELECT count(*) FROM rules
                 WHERE tenant_id = ?1 AND built_in = 0 AND deleted_at IS NULL",
                [tenant_key(tenant)],
            )?;
            check(
                limits,
                Action::AddRules(Growth {
                    existing,
                    adding: 1,
                }),
            )?;
            (*limits, false)
        }
        Owner::System => {
            system_limits = Limits {
                any_rules: Cap::Unlimited,
                detectors_per_token: Cap::Unlimited,
                ..Limits::default()
            };
            (&system_limits, true)
        }
    };
    let rule = RuleId::new(now);
    let checked = checked_body(tx, tenant, None, body, limits)?;
    tx.execute(
        "INSERT INTO rules (tenant_id, id, status, built_in, current_version, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        (
            tenant_key(tenant),
            uuid_key(rule.as_uuid()),
            status.as_str(),
            built_in,
            RuleVersion::FIRST.get(),
            now.as_millis(),
        ),
    )?;
    let saved = SavedRule {
        rule,
        version: RuleVersion::FIRST,
        generation: StateGeneration::FIRST,
        revision,
    };
    insert_version(tx, tenant, &saved, &checked, now)?;
    Ok(saved)
}

/// Saves `body` as the rule's next version, keeping its state generation unless the trigger,
/// where or frequency changed.
pub(super) fn save(
    tx: &Transaction<'_>,
    tenant: TenantId,
    rule: RuleId,
    body: &RuleBody,
    limits: &Limits,
    now: UtcMillis,
) -> Result<SavedRule, Fail> {
    let revision = bump(tx, tenant)?;
    let current = tx
        .query_row(
            "SELECT v.version, v.state_generation, v.body_json, v.saved_at, v.activated_at
             FROM rules r
             JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.current_version
             WHERE r.tenant_id = ?1 AND r.id = ?2 AND r.deleted_at IS NULL",
            (tenant_key(tenant), uuid_key(rule.as_uuid())),
            |row| version_row(row, 0),
        )
        .optional()?
        .ok_or(Fail::Store(StoreError::NotFound))?;
    let checked = checked_body(tx, tenant, Some((rule, &current.body)), body, limits)?;
    let generation = if state_generation_changes(&current.body, &checked.body) {
        current.generation.checked_next()
    } else {
        Some(current.generation)
    };
    let (Some(version), Some(generation)) = (current.version.checked_next(), generation) else {
        return Err(Fail::Store(StoreError::Conflict));
    };
    let saved = SavedRule {
        rule,
        version,
        generation,
        revision,
    };
    insert_version(tx, tenant, &saved, &checked, now)?;
    tx.execute(
        "UPDATE rules SET current_version = ?3, updated_at = ?4 WHERE tenant_id = ?1 AND id = ?2",
        (
            tenant_key(tenant),
            uuid_key(rule.as_uuid()),
            version.get(),
            now.as_millis(),
        ),
    )?;
    Ok(saved)
}

/// A body ready to store: absent routes filled, compiled against the tenant's config in this
/// transaction, within the detector limits.
struct Checked {
    body: RuleBody,
    compiled: CompiledRule,
}

fn checked_body(
    tx: &Transaction<'_>,
    tenant: TenantId,
    rule: Option<(RuleId, &RuleBody)>,
    body: &RuleBody,
    limits: &Limits,
) -> Result<Checked, Fail> {
    let (previous, rule) = (
        rule.map(|(_, previous)| previous),
        rule.map(|(rule, _)| rule),
    );
    let refs = SaveRefs::load(tx, tenant, rule)?;
    let mut body = body.clone();
    if body.routes.is_none() {
        body.routes = Some(refs.auto_route.iter().copied().map(Route::to).collect());
    }
    let compiled = compile(&body, &refs, limits).map_err(refusal)?;
    check_detectors(tx, tenant, rule, previous, &body, limits)?;
    Ok(Checked { body, compiled })
}

/// What a compile failure in the save transaction becomes: the first limit refused, else a
/// conflict, since the API compiled the body against the tenant's config before and something
/// changed underneath (A §6.3).
fn refusal(errors: Vec<RuleError>) -> Fail {
    let limit = errors.into_iter().find_map(|error| match error.problem {
        RuleProblem::Limit(exceeded) => Some(exceeded),
        _ => None,
    });
    Fail::Store(limit.map_or(StoreError::Conflict, StoreError::Limit))
}

/// Stores `saved`'s version of `checked` and the lists it selects.
fn insert_version(
    tx: &Transaction<'_>,
    tenant: TenantId,
    saved: &SavedRule,
    checked: &Checked,
    now: UtcMillis,
) -> Result<(), Fail> {
    let rule = uuid_key(saved.rule.as_uuid());
    tx.execute(
        "INSERT INTO rule_versions (tenant_id, rule_id, version, state_generation, body_json,
             trigger_kind, any_subject, saved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        (
            tenant_key(tenant),
            rule,
            saved.version.get(),
            saved.generation.get(),
            to_json(&checked.body)?,
            checked.body.trigger.kind.as_str(),
            checked.compiled.any_subject,
            now.as_millis(),
        ),
    )?;
    tx.execute("DELETE FROM rule_lists WHERE rule_id = ?1", [rule])?;
    let mut insert =
        tx.prepare("INSERT INTO rule_lists (tenant_id, rule_id, list_id) VALUES (?1, ?2, ?3)")?;
    for list in selected_lists(&checked.body) {
        insert.execute((tenant_key(tenant), rule, uuid_key(list.as_uuid())))?;
    }
    Ok(())
}

/// The lists a body's trigger selects, each once.
fn selected_lists(body: &RuleBody) -> Vec<ListId> {
    let trigger = &body.trigger;
    let mut lists = Vec::new();
    for subjects in [
        &trigger.wallets,
        &trigger.markets,
        &trigger.tokens,
        &trigger.tags,
        &trigger.sources,
    ] {
        if let Some(Subjects::List(list)) = subjects
            && !lists.contains(list)
        {
            lists.push(*list);
        }
    }
    lists
}

/// The tenant's config compile reads in the save transaction. Connector sources are U09's rows,
/// which the API's compile checks (U21a); a reference to one that is deleted meanwhile only
/// matches nothing. A destination's inherited quiet behaviour is that of its own schedule, else
/// of the tenant's default one (A §7.7). The instance-wide `any` cap is the operator's setting,
/// which the API checks; plan limits are checked here.
struct SaveRefs {
    destinations: Vec<SaveDestination>,
    lists: Vec<(ListId, ListKind)>,
    auto_route: Vec<DestinationId>,
    any: AnyRules,
}

/// What compile reads of one destination in the save transaction.
struct SaveDestination {
    id: DestinationId,
    class: DestinationClass,
    mentions: AllowedMentions,
    inherited_quiet: Option<QuietBehaviour>,
}

impl SaveRefs {
    /// The tenant's config; `rule` is the rule being saved, left out of the `any` counts.
    fn load(tx: &Transaction<'_>, tenant: TenantId, rule: Option<RuleId>) -> Result<Self, Fail> {
        let mut destinations = Vec::new();
        let mut auto_route = Vec::new();
        let mut rows = tx.prepare(
            "SELECT d.id, d.class, d.mentions_json, d.auto_route, s.schedule_json
             FROM destinations d
             LEFT JOIN schedules s ON s.tenant_id = d.tenant_id
                 AND s.id = coalesce(d.quiet_schedule_id,
                     (SELECT default_quiet_schedule_id FROM tenants WHERE id = d.tenant_id))
             WHERE d.tenant_id = ?1
             ORDER BY d.created_at, d.id",
        )?;
        let mut found = rows.query([tenant_key(tenant)])?;
        while let Some(row) = found.next()? {
            let id = DestinationId::from_uuid(uuid_at(row, 0)?);
            if row.get::<_, bool>(3)? {
                auto_route.push(id);
            }
            let quiet: Option<QuietSchedule> = opt_json_at(row, 4)?;
            destinations.push(SaveDestination {
                id,
                class: class_at(row, 1)?,
                mentions: json_at(row, 2)?,
                inherited_quiet: quiet.map(|schedule| schedule.behaviour()),
            });
        }
        let mut rows = tx.prepare("SELECT id, kind FROM lists WHERE tenant_id = ?1")?;
        let lists = rows
            .query_map([tenant_key(tenant)], |row| {
                Ok((ListId::from_uuid(uuid_at(row, 0)?), list_kind_at(row, 1)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let other = rule.map(|rule| uuid_key(rule.as_uuid()));
        let any = "SELECT count(*) FROM rules r
            JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.current_version
            WHERE v.any_subject = 1 AND r.deleted_at IS NULL AND r.id IS NOT ?2
                AND (?1 IS NULL OR r.tenant_id = ?1)";
        let in_tenant = count(tx, any, (Some(tenant_key(tenant)), other))?;
        let in_instance = count(tx, any, (None::<[u8; 16]>, other))?;
        Ok(Self {
            destinations,
            lists,
            auto_route,
            any: AnyRules {
                tenant: in_tenant,
                instance: in_instance,
                instance_cap: Cap::Unlimited,
            },
        })
    }
}

impl RefResolver for SaveRefs {
    fn destination(&self, id: DestinationId) -> Option<DestinationRef<'_>> {
        self.destinations
            .iter()
            .find(|destination| destination.id == id)
            .map(|destination| DestinationRef {
                class: destination.class,
                mention_roles: destination.mentions.roles(),
                mention_users: destination.mentions.users(),
                inherited_quiet: destination.inherited_quiet,
            })
    }

    fn list(&self, id: ListId) -> Option<ListKind> {
        self.lists
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, kind)| *kind)
    }

    fn has_source(&self, _id: SourceId) -> bool {
        true
    }

    fn auto_route(&self) -> &[DestinationId] {
        &self.auto_route
    }

    fn any_rules(&self) -> AnyRules {
        self.any
    }
}

/// A detector rule's key and the subjects whose tokens carry it. Rules share an observation when
/// kind, price, side, band and window match (A §6.4), so a new threshold or direction keeps the
/// key.
fn detector(body: &RuleBody) -> Result<Option<(String, &Subjects)>, Fail> {
    let trigger = &body.trigger;
    let Some(tokens) = trigger
        .tokens
        .as_ref()
        .filter(|_| trigger.kind.is_detector())
    else {
        return Ok(None);
    };
    let key = to_json(&(
        trigger.kind,
        trigger.price,
        trigger.side,
        &trigger.band,
        trigger.window,
    ))?;
    Ok(Some((key, tokens)))
}

/// The tokens `subjects` select: its ids, or the members of its tokens list.
fn tokens(
    tx: &Transaction<'_>,
    tenant: TenantId,
    subjects: &Subjects,
) -> Result<Vec<TokenId>, Fail> {
    let texts: Vec<String> = match subjects {
        Subjects::Any => Vec::new(),
        Subjects::Ids(ids) => ids.clone(),
        Subjects::List(list) => {
            let mut rows =
                tx.prepare("SELECT item FROM list_members WHERE tenant_id = ?1 AND list_id = ?2")?;
            rows.query_map((tenant_key(tenant), uuid_key(list.as_uuid())), |row| {
                row.get(0)
            })?
            .collect::<rusqlite::Result<_>>()?
        }
    };
    texts
        .iter()
        .map(|text| {
            text.parse::<TokenId>()
                .map_err(|error| Fail::Store(StoreError::Backend(error.into())))
        })
        .collect()
}

/// The detector keys on each token.
pub(super) type DetectorKeys = HashMap<TokenId, HashSet<String>>;

/// The detector keys on each token of the tenant's live rules' current versions, besides
/// `except`'s, whatever their status, so pausing and resuming never gets past the limits.
pub(super) fn detector_keys(
    tx: &Transaction<'_>,
    tenant: TenantId,
    except: Option<RuleId>,
) -> Result<DetectorKeys, Fail> {
    let mut rows = tx.prepare(
        "SELECT v.body_json FROM rules r
         JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.current_version
         WHERE r.tenant_id = ?1 AND r.deleted_at IS NULL AND r.id IS NOT ?2
             AND v.trigger_kind IN (?3, ?4)",
    )?;
    let bodies = rows
        .query_map(
            (
                tenant_key(tenant),
                except.map(|rule| uuid_key(rule.as_uuid())),
                TriggerKind::BookPriceMove.as_str(),
                TriggerKind::BookDepthChange.as_str(),
            ),
            |row| json_at::<RuleBody>(row, 0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut keys = DetectorKeys::new();
    for body in &bodies {
        add_detector(tx, tenant, body, &mut keys)?;
    }
    Ok(keys)
}

/// Adds `body`'s detector key, if it has one, to each token it selects.
fn add_detector(
    tx: &Transaction<'_>,
    tenant: TenantId,
    body: &RuleBody,
    keys: &mut DetectorKeys,
) -> Result<(), Fail> {
    if let Some((key, subjects)) = detector(body)? {
        for token in tokens(tx, tenant, subjects)? {
            keys.entry(token).or_default().insert(key.clone());
        }
    }
    Ok(())
}

/// Checks the detectors `after` adds to `before` against `Limits::book_tokens` and
/// `Limits::detectors_per_token` (A §6.5). Only new tokens and new keys count, so a change that
/// adds none passes even when the tenant is over its plan after a downgrade (A §11).
pub(super) fn check_detector_growth(
    before: &DetectorKeys,
    after: &DetectorKeys,
    limits: &Limits,
) -> Result<(), Fail> {
    let new_tokens = after
        .keys()
        .filter(|token| !before.contains_key(*token))
        .count();
    check(
        limits,
        Action::AddBookTokens(Growth {
            existing: saturating_u32(after.len().saturating_sub(new_tokens)),
            adding: saturating_u32(new_tokens),
        }),
    )?;
    for (token, keys) in after {
        let had = before.get(token);
        let new_keys = keys
            .iter()
            .filter(|key| !had.is_some_and(|had| had.contains(*key)))
            .count();
        check(
            limits,
            Action::AddDetectorsToToken(Growth {
                existing: saturating_u32(keys.len().saturating_sub(new_keys)),
                adding: saturating_u32(new_keys),
            }),
        )?;
    }
    Ok(())
}

/// Checks the detector limits for saving `body` over `previous`, the rule's current version
/// (`None` for a new rule): changing only a detector's threshold or direction keeps its key and
/// is free.
fn check_detectors(
    tx: &Transaction<'_>,
    tenant: TenantId,
    rule: Option<RuleId>,
    previous: Option<&RuleBody>,
    body: &RuleBody,
    limits: &Limits,
) -> Result<(), Fail> {
    if detector(body)?.is_none() {
        return Ok(());
    }
    let others = detector_keys(tx, tenant, rule)?;
    let mut before = others.clone();
    if let Some(previous) = previous {
        add_detector(tx, tenant, previous, &mut before)?;
    }
    let mut after = others;
    add_detector(tx, tenant, body, &mut after)?;
    check_detector_growth(&before, &after, limits)
}

fn saturating_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use polyzing_core::entitlements::Limits;
    use polyzing_core::rules::compile::compile;

    use super::*;

    #[test]
    fn the_system_rule_is_a_system_rule_that_compiles_without_any_config() {
        let body = system_rule_body().unwrap();
        assert_eq!(body.trigger.kind, TriggerKind::System);
        assert_eq!(body.routes, Some(Vec::new()));
        let refs = SaveRefs {
            destinations: Vec::new(),
            lists: Vec::new(),
            auto_route: Vec::new(),
            any: AnyRules {
                tenant: 0,
                instance: 0,
                instance_cap: Cap::Unlimited,
            },
        };
        let compiled = compile(&body, &refs, &Limits::default()).unwrap();
        assert!(!compiled.any_subject);
        assert!(compiled.routes.is_empty());
    }
}
