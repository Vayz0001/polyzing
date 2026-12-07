//! The rule editor in sections (A §9): trigger and where as a form or raw JSON, severity with a
//! `{field, op, value, level}` tier table, frequency, and routes as one form row each. U48 adds
//! dry run, explain and shadow (milestone 2).
//!
//! The page carries the rule being edited in its form fields ([`Draft`]). Every button posts the
//! whole form and gets the editor back with its change made (add or remove a row, switch trigger
//! and where between form and JSON, "+ new" destination); nothing is stored until Save. Each
//! section reads and writes only its own members of the rule, so trigger and where as JSON leave
//! the other sections as forms. Trigger and where open as a form for a connector trigger of at
//! most one source whose condition is one leaf or an `all` of leaves; anything else opens as
//! JSON, which round-trips exactly. A new rule pre-fills its routes with the `auto_route`
//! destinations, or else the only Human destination.
//!
//! "Test against last 24 h" runs the API's dry run on the draft and shows its matches, rendered.
//! "Save as shadow" saves the rule with status `shadow` in one store write: it is evaluated live
//! and records its matches as shadow suppressions, never alerts. It checks the rule with the API
//! and then saves through the store's `create_rule` or `save_rule_as`, because the API's own
//! saves keep or set the status in a separate step. A shadow rule's editor shows its matches of the
//! last hour, and "Promote" activates the saved version as it is, keeping its version id
//! (A §6.8).
//!
//! Save, the live check and "+ new" are the API's own handlers (`POST /v1/rules`,
//! `PUT /v1/rules/{id}`, `POST /v1/rules/validate`, `POST /v1/destinations`), called in process
//! with the page request's own session cookie, CSRF token and origin headers. So the API's
//! authentication, compile, limits and activation apply unchanged, and its `/validation`
//! pointers are shown in the sections they point into. Like every page form, a post needs the
//! CSRF header, which htmx sends from `hx-headers`, and answers 200 with the page, a refusal
//! included, because htmx does not swap 4xx; a form that does not read is 400. Quiet-hours
//! schedules (U23) are not edited here: a route only picks its `quiet` behaviour.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use askama::Template;
use axum::Router;
use axum::body::{Bytes, to_bytes};
use axum::extract::rejection::{BytesRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use polyzing_core::destination::DestinationClass;
use polyzing_core::ids::{RuleId, RuleVersion, SourceId, TenantId};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_core::rules::compile::{MAX_LEAVES, MAX_ROUTES, MAX_TIERS};
use polyzing_core::severity::Severity;
use polyzing_store::auth::ApiScope;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{ExpectedRule, GuardedStatus, RuleStatusChange, StoredRule};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::api_call::{ApiAnswer, HX_PUSH_URL, call_api, failed};
use super::login::page;
use super::presets::{Preset, PresetError, SourceChoice};
use super::rules::{
    Applied, Notice, PageReply, Stop, apply, page_csrf, refusal_text, store_failure,
    unreadable_form,
};
use crate::api::rules::ApiError;
use crate::api::rules_dry_run::{ShadowMatches, dry_run_answer, shadow_matches};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::{FieldError, about_blank};

/// This module's routes:
/// - `GET /rules/new`
/// - `POST /rules/new`
/// - `GET /rules/{id}/edit`
/// - `POST /rules/{id}/edit`
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new()
        .route("/rules/new", get(new_rule::<S>).post(post_new::<S>))
        .route("/rules/{id}/edit", get(edit_rule::<S>).post(post_edit::<S>))
}

// --- The rule as form fields -------------------------------------------------------------------

/// The members of a rule document a section edits; the others are kept in `extra`.
const EDITED: [&str; 8] = [
    "schema",
    "name",
    "enabled",
    "trigger",
    "where",
    "severity",
    "frequency",
    "routes",
];

/// The rule being edited, as the editor's form fields hold it: text as typed, parsed into a rule
/// document only by [`Draft::rule`].
#[derive(Default)]
struct Draft {
    name: String,
    enabled: bool,
    watch: Watch,
    severity_mode: SeverityMode,
    /// The fixed level, or the level when no tier matches.
    severity_level: String,
    tiers: Vec<TierRow>,
    frequency: FrequencyFields,
    routes: Vec<RouteRow>,
    /// The rule's other members (labels, `on_unknown`, `expires_at`) as a JSON object.
    extra: String,
    /// The name of a Discord webhook "+ new" adds.
    new_destination: String,
    /// The version and status of the stored rule the page was read at; `None` for a new rule.
    /// "Save as shadow" saves only while the rule is still so.
    based_on: Option<BasedOn>,
}

/// The version and status of a stored rule as the editor read it, carried in its form as
/// `<version>/<status>`.
#[derive(Clone, Copy)]
struct BasedOn(ExpectedRule);

impl BasedOn {
    /// The form's `<version>/<status>`; `None` when it does not read.
    fn parse(text: &str) -> Option<Self> {
        let (version, status) = text.split_once('/')?;
        Some(Self(ExpectedRule {
            version: RuleVersion::new(version.parse().ok()?)?,
            status: serde_json::from_value(Value::from(status)).ok()?,
        }))
    }
}

impl fmt::Display for BasedOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.0.version.get(), self.0.status.as_str())
    }
}

/// The trigger and where section.
enum Watch {
    Form(WatchForm),
    Json(WatchJson),
}

impl Default for Watch {
    fn default() -> Self {
        Self::Form(WatchForm::default())
    }
}

/// A connector trigger and a condition that holds when every row does.
#[derive(Default)]
struct WatchForm {
    /// A source id, `any`, or empty when none is chosen.
    source: String,
    /// Comma-separated kinds or trailing globs; empty matches every kind.
    event_kinds: String,
    conditions: Vec<LeafRow>,
}

struct WatchJson {
    trigger: String,
    /// Empty when the rule has no condition.
    condition: String,
}

/// A `{field, op, value}` leaf. The value is the text itself, or JSON when it starts with `[`,
/// `{` or `"`: a list, or text that itself starts with one of those.
#[derive(Default)]
struct LeafRow {
    field: String,
    op: String,
    value: String,
}

/// A severity tier: a leaf, or any other condition as JSON in `when`.
#[derive(Default)]
struct TierRow {
    leaf: LeafRow,
    when: String,
    level: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SeverityMode {
    /// Left out: `from_event` for connector and system triggers, `info` for the others.
    #[default]
    Default,
    FromEvent,
    Fixed,
    Tiered,
}

impl SeverityMode {
    const ALL: [(Self, &'static str, &'static str); 4] = [
        (Self::Default, "default", "The trigger's default"),
        (Self::FromEvent, "from_event", "From the event"),
        (Self::Fixed, "fixed", "This level"),
        (
            Self::Tiered,
            "tiered",
            "By the tiers below, else this level",
        ),
    ];

    fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|(_, name, _)| *name == text)
            .map(|(mode, _, _)| mode)
    }
}

#[derive(Default)]
struct FrequencyFields {
    mode: String,
    window: String,
    group_by: Vec<String>,
    max_fires: String,
    max_age: String,
    clear_after: String,
    clear_ratio: String,
}

#[derive(Default)]
struct RouteRow {
    destination: String,
    delivery: String,
    min_severity: String,
    quiet: String,
    silent_below: String,
    notify_clear: String,
    mention_roles: Vec<String>,
    /// User mentions are kept as they are; the editor offers roles (A §9).
    mention_users: String,
    mention_min: String,
    style: String,
    fields: String,
    /// `format.fields: []`: show no fields, which an empty `fields` text cannot say.
    no_fields: bool,
    include_event: String,
}

/// What a button asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    /// Show the form again, as a changed destination's mention roles need. Enter in a field does
    /// this too, so it never saves by accident.
    Refresh,
    Validate,
    Save,
    /// "Test against last 24 h": a dry run of the draft.
    DryRun,
    /// "Save as shadow": save, with status `shadow`.
    SaveShadow,
    /// Activate a shadow rule's saved version.
    Promote,
    AddCondition,
    RemoveCondition(usize),
    AddTier,
    RemoveTier(usize),
    AddRoute,
    RemoveRoute(usize),
    ToJson,
    ToForm,
    NewDestination,
}

impl Action {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "" | "refresh" => Self::Refresh,
            "validate" => Self::Validate,
            "save" => Self::Save,
            "dry_run" => Self::DryRun,
            "save_shadow" => Self::SaveShadow,
            "promote" => Self::Promote,
            "add_condition" => Self::AddCondition,
            "add_tier" => Self::AddTier,
            "add_route" => Self::AddRoute,
            "to_json" => Self::ToJson,
            "to_form" => Self::ToForm,
            "new_destination" => Self::NewDestination,
            _ => {
                let (verb, index) = text.split_once('.')?;
                let index = index.parse().ok()?;
                match verb {
                    "remove_condition" => Self::RemoveCondition(index),
                    "remove_tier" => Self::RemoveTier(index),
                    "remove_route" => Self::RemoveRoute(index),
                    _ => return None,
                }
            }
        })
    }
}

// --- From a rule document to the form ----------------------------------------------------------

/// A member as form text: a string as it is, anything else as JSON, absent as empty.
fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// A list of strings, or `None` when it is not one.
fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

/// A list of strings as comma-separated text.
fn list_text(value: Option<&Value>) -> String {
    value.and_then(strings).unwrap_or_default().join(", ")
}

/// Comma-separated text as its non-empty items.
fn split_list(text: &str) -> Vec<&str> {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect()
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

/// A leaf operand as row text, the inverse of [`operand`]; `None` for a value the row cannot
/// show exactly, such as a number.
fn operand_text(value: &Value) -> Option<String> {
    match value {
        // A text input drops line breaks, so text holding a control character is shown as JSON.
        Value::String(text)
            if !text.is_empty()
                && !text.starts_with(['[', '{', '"'])
                && !text.chars().any(char::is_control) =>
        {
            Some(text.clone())
        }
        Value::String(_) | Value::Array(_) => Some(value.to_string()),
        _ => None,
    }
}

/// Row text as a leaf operand: none when empty, JSON when it starts with `[`, `{` or `"`,
/// else the text.
fn operand(text: &str) -> Result<Option<Value>, String> {
    if text.is_empty() {
        Ok(None)
    } else if text.starts_with(['[', '{', '"']) {
        serde_json::from_str(text)
            .map(Some)
            .map_err(|error| format!("not JSON: {error}"))
    } else {
        Ok(Some(Value::String(text.to_owned())))
    }
}

impl Draft {
    /// The draft of a rule document: a stored version or a preset.
    fn of(rule: &Value) -> Self {
        let member = |name: &str| rule.get(name);
        let extra: Map<String, Value> = rule
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, _)| !EDITED.contains(&name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let (severity_mode, severity_level, tiers) = severity_of(member("severity"));
        Self {
            name: text(member("name")),
            enabled: member("enabled").and_then(Value::as_bool).unwrap_or(true),
            watch: Watch::of(member("trigger").unwrap_or(&Value::Null), member("where")),
            severity_mode,
            severity_level,
            tiers,
            frequency: FrequencyFields::of(member("frequency")),
            routes: member("routes")
                .and_then(Value::as_array)
                .map(|routes| routes.iter().map(RouteRow::of).collect())
                .unwrap_or_default(),
            extra: if extra.is_empty() {
                String::new()
            } else {
                Value::Object(extra).to_string()
            },
            new_destination: String::new(),
            based_on: None,
        }
    }
}

impl Watch {
    fn of(trigger: &Value, condition: Option<&Value>) -> Self {
        WatchForm::of(trigger, condition).map_or_else(
            || {
                Self::Json(WatchJson {
                    trigger: pretty(trigger),
                    condition: condition.map(pretty).unwrap_or_default(),
                })
            },
            Self::Form,
        )
    }
}

impl WatchForm {
    /// The form of a trigger and condition, when the form shows them exactly.
    fn of(trigger: &Value, condition: Option<&Value>) -> Option<Self> {
        let trigger = trigger.as_object()?;
        let known = |name: &String| matches!(name.as_str(), "kind" | "sources" | "event_kinds");
        if trigger.get("kind")? != "connector" || !trigger.keys().all(known) {
            return None;
        }
        let source = match trigger.get("sources") {
            None => String::new(),
            Some(Value::String(any)) if any == "any" => any.clone(),
            Some(Value::Object(selector)) if selector.len() == 1 => {
                match selector.get("ids")?.as_array()?.as_slice() {
                    [Value::String(id)] => id.clone(),
                    _ => return None,
                }
            }
            Some(_) => return None,
        };
        let event_kinds = match trigger.get("event_kinds") {
            None => String::new(),
            Some(kinds) => {
                let kinds = strings(kinds)?;
                let exact = |kind: &String| !kind.is_empty() && split_list(kind) == [kind];
                if kinds.is_empty() || !kinds.iter().all(exact) {
                    return None;
                }
                kinds.join(", ")
            }
        };
        let conditions = match condition {
            None => Vec::new(),
            Some(Value::Object(group)) if group.len() == 1 && group.contains_key("all") => {
                let leaves = group.get("all")?.as_array()?;
                if leaves.len() < 2 {
                    return None;
                }
                leaves.iter().map(LeafRow::of).collect::<Option<_>>()?
            }
            Some(leaf) => vec![LeafRow::of(leaf)?],
        };
        Some(Self {
            source,
            event_kinds,
            conditions,
        })
    }
}

impl LeafRow {
    fn of(leaf: &Value) -> Option<Self> {
        let leaf = leaf.as_object()?;
        if !leaf
            .keys()
            .all(|name| matches!(name.as_str(), "field" | "op" | "value"))
        {
            return None;
        }
        Some(Self {
            field: leaf.get("field")?.as_str()?.to_owned(),
            op: leaf.get("op")?.as_str()?.to_owned(),
            value: match leaf.get("value") {
                None => String::new(),
                Some(value) => operand_text(value)?,
            },
        })
    }

    fn is_blank(&self) -> bool {
        self.field.is_empty() && self.op.is_empty() && self.value.is_empty()
    }
}

fn severity_of(spec: Option<&Value>) -> (SeverityMode, String, Vec<TierRow>) {
    let info = Severity::Info.as_str().to_owned();
    match spec {
        None => (SeverityMode::Default, info, Vec::new()),
        Some(Value::String(from)) if from == "from_event" => {
            (SeverityMode::FromEvent, info, Vec::new())
        }
        Some(Value::String(level)) => (SeverityMode::Fixed, level.clone(), Vec::new()),
        Some(tiered) => {
            let tiers = tiered
                .get("tiers")
                .and_then(Value::as_array)
                .map(|tiers| tiers.iter().map(TierRow::of).collect())
                .unwrap_or_default();
            (SeverityMode::Tiered, text(tiered.get("default")), tiers)
        }
    }
}

impl TierRow {
    fn of(tier: &Value) -> Self {
        let when = tier.get("when");
        let level = text(tier.get("level"));
        match when.and_then(LeafRow::of) {
            Some(leaf) => Self {
                leaf,
                when: String::new(),
                level,
            },
            None => Self {
                leaf: LeafRow::default(),
                when: when.map(Value::to_string).unwrap_or_default(),
                level,
            },
        }
    }
}

impl FrequencyFields {
    fn of(frequency: Option<&Value>) -> Self {
        let Some(frequency) = frequency else {
            return Self::default();
        };
        let member = |name: &str| text(frequency.get(name));
        Self {
            mode: member("mode"),
            window: member("window"),
            group_by: frequency
                .get("group_by")
                .and_then(strings)
                .unwrap_or_default(),
            max_fires: member("max_fires"),
            max_age: member("max_age"),
            clear_after: member("clear_after"),
            clear_ratio: member("clear_ratio"),
        }
    }
}

impl RouteRow {
    fn to(destination: String) -> Self {
        Self {
            destination,
            ..Self::default()
        }
    }

    fn of(route: &Value) -> Self {
        let mention = |name: &str| route.get("mention").and_then(|mention| mention.get(name));
        let format = |name: &str| route.get("format").and_then(|format| format.get(name));
        Self {
            destination: text(route.get("destination")),
            delivery: text(
                route
                    .get("delivery")
                    .and_then(|delivery| delivery.get("mode")),
            ),
            min_severity: text(route.get("min_severity")),
            quiet: text(route.get("quiet")),
            silent_below: text(route.get("silent_below")),
            notify_clear: text(route.get("notify_clear")),
            mention_roles: mention("roles").and_then(strings).unwrap_or_default(),
            mention_users: list_text(mention("users")),
            mention_min: text(mention("min_severity")),
            style: text(format("style")),
            fields: list_text(format("fields")),
            no_fields: format("fields")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty),
            include_event: text(format("include_event")),
        }
    }
}

// --- From the form to a rule document ----------------------------------------------------------

/// Every problem found turning the form into a rule document, so one pass reports them all.
#[derive(Default)]
struct Problems(Vec<FieldError>);

impl Problems {
    fn add(&mut self, pointer: impl Into<String>, detail: impl Into<String>) {
        self.0.push(FieldError {
            pointer: pointer.into(),
            detail: detail.into(),
        });
    }

    /// The JSON in `text`, or a problem at `pointer`.
    fn json(&mut self, text: &str, pointer: &str) -> Option<Value> {
        match serde_json::from_str(text) {
            Ok(value) => Some(value),
            Err(error) => {
                self.add(pointer, format!("not JSON: {error}"));
                None
            }
        }
    }

    /// `yes`, `no` or unset from a select, or a problem at `pointer`.
    fn flag(&mut self, text: &str, pointer: String) -> Option<Value> {
        match text {
            "" => None,
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            _ => {
                self.add(pointer, "expected yes or no");
                None
            }
        }
    }
}

/// Sets `name` to `text` unless the text is empty.
fn put(object: &mut Map<String, Value>, name: &str, text: &str) {
    if !text.is_empty() {
        object.insert(name.to_owned(), Value::String(text.to_owned()));
    }
}

impl Draft {
    /// The rule document the form describes, or every problem with pointers into it.
    fn rule(&self) -> Result<Value, Vec<FieldError>> {
        let mut problems = Problems::default();
        let mut rule = Map::new();
        rule.insert("schema".to_owned(), json!("polyzing.rule/v1"));
        rule.insert("name".to_owned(), json!(self.name));
        rule.insert("enabled".to_owned(), json!(self.enabled));
        let (trigger, condition) = self.watch.json(&mut problems);
        if let Some(trigger) = trigger {
            rule.insert("trigger".to_owned(), trigger);
        }
        if let Some(condition) = condition {
            rule.insert("where".to_owned(), condition);
        }
        if let Some(severity) = self.severity(&mut problems) {
            rule.insert("severity".to_owned(), severity);
        }
        if let Some(frequency) = self.frequency.json(&mut problems) {
            rule.insert("frequency".to_owned(), frequency);
        }
        let routes = self.routes.iter().enumerate();
        let routes = routes.map(|(index, route)| route.json(index, &mut problems));
        rule.insert("routes".to_owned(), Value::Array(routes.collect()));
        self.add_extra(&mut rule, &mut problems);
        if problems.0.is_empty() {
            Ok(Value::Object(rule))
        } else {
            Err(problems.0)
        }
    }

    fn severity(&self, problems: &mut Problems) -> Option<Value> {
        let tiers = &self.tiers;
        if self.severity_mode != SeverityMode::Tiered && !tiers.is_empty() {
            problems.add(
                "/severity",
                "Tiers apply only when severity is set by tiers: choose that, or remove them.",
            );
        }
        match self.severity_mode {
            SeverityMode::Default => None,
            SeverityMode::FromEvent => Some(json!("from_event")),
            SeverityMode::Fixed => Some(json!(self.severity_level)),
            SeverityMode::Tiered => {
                let tiers = tiers.iter().enumerate();
                let tiers: Vec<_> = tiers
                    .map(|(index, tier)| tier.json(index, problems))
                    .collect();
                Some(json!({"default": self.severity_level, "tiers": tiers}))
            }
        }
    }

    /// The other members, which must not set what a section sets.
    fn add_extra(&self, rule: &mut Map<String, Value>, problems: &mut Problems) {
        if self.extra.trim().is_empty() {
            return;
        }
        match serde_json::from_str(&self.extra) {
            Ok(Value::Object(members)) => {
                for (name, value) in members {
                    if EDITED.contains(&name.as_str()) {
                        problems.add(
                            format!("/{name}"),
                            "is set in its own section, not in the other settings",
                        );
                    } else {
                        rule.insert(name, value);
                    }
                }
            }
            Ok(_) => problems.add("", "the other settings must be a JSON object"),
            Err(error) => problems.add("", format!("the other settings are not JSON: {error}")),
        }
    }
}

impl Watch {
    /// The trigger and the condition, if any.
    fn json(&self, problems: &mut Problems) -> (Option<Value>, Option<Value>) {
        match self {
            Self::Form(form) => (Some(form.trigger()), form.condition(problems)),
            Self::Json(json) => json.json(problems),
        }
    }
}

impl WatchJson {
    fn json(&self, problems: &mut Problems) -> (Option<Value>, Option<Value>) {
        let trigger = if self.trigger.trim().is_empty() {
            problems.add("/trigger", "required");
            None
        } else {
            problems.json(&self.trigger, "/trigger")
        };
        let condition = if self.condition.trim().is_empty() {
            None
        } else {
            problems.json(&self.condition, "/where")
        };
        (trigger, condition)
    }
}

impl WatchForm {
    fn trigger(&self) -> Value {
        let mut trigger = Map::new();
        trigger.insert("kind".to_owned(), json!("connector"));
        match self.source.as_str() {
            "" => {}
            "any" => {
                trigger.insert("sources".to_owned(), json!("any"));
            }
            id => {
                trigger.insert("sources".to_owned(), json!({"ids": [id]}));
            }
        }
        let kinds = split_list(&self.event_kinds);
        if !kinds.is_empty() {
            trigger.insert("event_kinds".to_owned(), json!(kinds));
        }
        Value::Object(trigger)
    }

    /// One row is the condition; more must all hold. Every row shown is a leaf, so a pointer's
    /// index is the row's own, and an empty row is a problem rather than skipped.
    fn condition(&self, problems: &mut Problems) -> Option<Value> {
        match self.conditions.as_slice() {
            [] => None,
            [row] => Some(row.json("/where", problems)),
            rows => {
                let leaves = rows.iter().enumerate();
                let leaves: Vec<_> = leaves
                    .map(|(index, row)| row.json(&format!("/where/all/{index}"), problems))
                    .collect();
                Some(json!({ "all": leaves }))
            }
        }
    }
}

impl LeafRow {
    fn json(&self, pointer: &str, problems: &mut Problems) -> Value {
        if self.is_blank() {
            problems.add(pointer, "an empty row: fill it in or remove it");
        }
        let mut leaf = Map::new();
        leaf.insert("field".to_owned(), json!(self.field));
        leaf.insert("op".to_owned(), json!(self.op));
        match operand(&self.value) {
            Ok(Some(value)) => {
                leaf.insert("value".to_owned(), value);
            }
            Ok(None) => {}
            Err(detail) => problems.add(format!("{pointer}/value"), detail),
        }
        Value::Object(leaf)
    }
}

impl TierRow {
    fn json(&self, index: usize, problems: &mut Problems) -> Value {
        let pointer = format!("/severity/tiers/{index}/when");
        let when = if self.when.trim().is_empty() {
            // An empty tier is a problem at its own index, as for conditions.
            self.leaf.json(&pointer, problems)
        } else {
            problems.json(&self.when, &pointer).unwrap_or(Value::Null)
        };
        json!({"when": when, "level": self.level})
    }
}

impl FrequencyFields {
    fn json(&self, problems: &mut Problems) -> Option<Value> {
        let mut frequency = Map::new();
        put(&mut frequency, "mode", &self.mode);
        put(&mut frequency, "window", &self.window);
        if !self.group_by.is_empty() {
            frequency.insert("group_by".to_owned(), json!(self.group_by));
        }
        if !self.max_fires.is_empty() {
            match self.max_fires.trim().parse::<u32>() {
                Ok(fires) => {
                    frequency.insert("max_fires".to_owned(), json!(fires));
                }
                Err(_) => problems.add("/frequency/max_fires", "expected a whole number of fires"),
            }
        }
        put(&mut frequency, "max_age", &self.max_age);
        put(&mut frequency, "clear_after", &self.clear_after);
        put(&mut frequency, "clear_ratio", &self.clear_ratio);
        (!frequency.is_empty()).then_some(Value::Object(frequency))
    }
}

impl RouteRow {
    fn json(&self, index: usize, problems: &mut Problems) -> Value {
        let mut route = Map::new();
        put(&mut route, "destination", &self.destination);
        put(&mut route, "min_severity", &self.min_severity);
        if !self.delivery.is_empty() {
            route.insert("delivery".to_owned(), json!({"mode": self.delivery}));
        }
        put(&mut route, "quiet", &self.quiet);
        put(&mut route, "silent_below", &self.silent_below);
        let pointer = |member: &str| format!("/routes/{index}/{member}");
        if let Some(flag) = problems.flag(&self.notify_clear, pointer("notify_clear")) {
            route.insert("notify_clear".to_owned(), flag);
        }
        let mut mention = Map::new();
        let roles: Vec<&str> = self
            .mention_roles
            .iter()
            .map(|role| role.trim())
            .filter(|role| !role.is_empty())
            .collect();
        if !roles.is_empty() {
            mention.insert("roles".to_owned(), json!(roles));
        }
        let users = split_list(&self.mention_users);
        if !users.is_empty() {
            mention.insert("users".to_owned(), json!(users));
        }
        put(&mut mention, "min_severity", &self.mention_min);
        if !mention.is_empty() {
            route.insert("mention".to_owned(), Value::Object(mention));
        }
        let mut format = Map::new();
        put(&mut format, "style", &self.style);
        let fields = split_list(&self.fields);
        match (self.no_fields, fields.is_empty()) {
            (true, true) => {
                format.insert("fields".to_owned(), json!([]));
            }
            (true, false) => problems.add(
                pointer("format/fields"),
                "Untick \"show no fields\", or clear the fields listed.",
            ),
            (false, false) => {
                format.insert("fields".to_owned(), json!(fields));
            }
            (false, true) => {}
        }
        if let Some(flag) = problems.flag(&self.include_event, pointer("format/include_event")) {
            format.insert("include_event".to_owned(), flag);
        }
        if !format.is_empty() {
            route.insert("format".to_owned(), Value::Object(format));
        }
        Value::Object(route)
    }
}

// --- Reading the posted form -------------------------------------------------------------------

/// The posted fields by name, every value of each. Each field is taken once; any left over is
/// unknown and the form does not read, as on every page form.
struct Fields(BTreeMap<String, Vec<String>>);

impl Fields {
    fn read(body: &[u8]) -> Self {
        let mut fields: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, value) in url::form_urlencoded::parse(body) {
            fields
                .entry(name.into_owned())
                .or_default()
                .push(value.into_owned());
        }
        Self(fields)
    }

    /// The value of `name`, empty when it was not sent; sent twice, the form does not read.
    fn one(&mut self, name: &str) -> Result<String, Stop> {
        match self.0.remove(name).map(<[String; 1]>::try_from) {
            None => Ok(String::new()),
            Some(Ok([value])) => Ok(value),
            Some(Err(_)) => Err(unreadable_form()),
        }
    }

    /// A checkbox: ticked when sent.
    fn ticked(&mut self, name: &str) -> Result<bool, Stop> {
        Ok(!self.one(name)?.is_empty())
    }

    fn many(&mut self, name: &str) -> Vec<String> {
        self.0.remove(name).unwrap_or_default()
    }

    /// The rows named `<name>.<index>.<member>`, in index order, each read by `row` from its
    /// prefix. An index of `max` or more is a form that does not read.
    fn rows<T>(
        &mut self,
        name: &str,
        max: usize,
        mut row: impl FnMut(&mut Self, &str) -> Result<T, Stop>,
    ) -> Result<Vec<T>, Stop> {
        let prefix = format!("{name}.");
        let mut indices = BTreeSet::new();
        for key in self.0.keys() {
            let Some(rest) = key.strip_prefix(&prefix) else {
                continue;
            };
            let (index, _) = rest.split_once('.').ok_or_else(unreadable_form)?;
            let index: usize = index.parse().map_err(|_| unreadable_form())?;
            if index >= max {
                return Err(unreadable_form());
            }
            indices.insert(index);
        }
        indices
            .into_iter()
            .map(|index| row(self, &format!("{prefix}{index}.")))
            .collect()
    }

    fn finish(self) -> Result<(), Stop> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(unreadable_form())
        }
    }
}

impl LeafRow {
    fn read(fields: &mut Fields, at: &str) -> Result<Self, Stop> {
        Ok(Self {
            field: fields.one(&format!("{at}field"))?,
            op: fields.one(&format!("{at}op"))?,
            value: fields.one(&format!("{at}value"))?,
        })
    }
}

impl TierRow {
    fn read(fields: &mut Fields, at: &str) -> Result<Self, Stop> {
        Ok(Self {
            leaf: LeafRow::read(fields, at)?,
            when: fields.one(&format!("{at}when"))?,
            level: fields.one(&format!("{at}level"))?,
        })
    }
}

impl RouteRow {
    fn read(fields: &mut Fields, at: &str) -> Result<Self, Stop> {
        let mut one = |member: &str| fields.one(&format!("{at}{member}"));
        Ok(Self {
            destination: one("destination")?,
            delivery: one("delivery")?,
            min_severity: one("min_severity")?,
            quiet: one("quiet")?,
            silent_below: one("silent_below")?,
            notify_clear: one("notify_clear")?,
            mention_users: one("mention_users")?,
            mention_min: one("mention_min")?,
            style: one("style")?,
            fields: one("fields")?,
            no_fields: !one("no_fields")?.is_empty(),
            include_event: one("include_event")?,
            mention_roles: fields.many(&format!("{at}mention_roles")),
        })
    }
}

/// A posted editor form.
struct Posted {
    draft: Draft,
    action: Action,
    /// The new Discord webhook's URL. It holds the webhook's token, so it is read for "+ new"
    /// and never shown again.
    new_destination_url: String,
}

impl Posted {
    fn read(body: &[u8]) -> Result<Self, Stop> {
        let mut fields = Fields::read(body);
        let action = Action::parse(&fields.one("action")?).ok_or_else(unreadable_form)?;
        let watch = match fields.one("tw_mode")?.as_str() {
            "form" => Watch::Form(WatchForm {
                source: fields.one("source")?,
                event_kinds: fields.one("event_kinds")?,
                conditions: fields.rows("cond", MAX_LEAVES, LeafRow::read)?,
            }),
            "json" => Watch::Json(WatchJson {
                trigger: fields.one("trigger_json")?,
                condition: fields.one("where_json")?,
            }),
            _ => return Err(unreadable_form()),
        };
        let severity_mode =
            SeverityMode::parse(&fields.one("severity_mode")?).ok_or_else(unreadable_form)?;
        let draft = Draft {
            name: fields.one("name")?,
            enabled: fields.ticked("enabled")?,
            watch,
            severity_mode,
            severity_level: fields.one("severity_level")?,
            tiers: fields.rows("tier", MAX_TIERS, TierRow::read)?,
            frequency: FrequencyFields {
                mode: fields.one("freq_mode")?,
                window: fields.one("freq_window")?,
                group_by: fields.many("freq_group_by"),
                max_fires: fields.one("freq_max_fires")?,
                max_age: fields.one("freq_max_age")?,
                clear_after: fields.one("freq_clear_after")?,
                clear_ratio: fields.one("freq_clear_ratio")?,
            },
            routes: fields.rows("route", MAX_ROUTES, RouteRow::read)?,
            extra: fields.one("extra")?,
            new_destination: fields.one("new_dest_name")?,
            based_on: match fields.one("based_on")?.as_str() {
                "" => None,
                text => Some(BasedOn::parse(text).ok_or_else(unreadable_form)?),
            },
        };
        let new_destination_url = fields.one("new_dest_url")?;
        fields.finish()?;
        Ok(Self {
            draft,
            action,
            new_destination_url,
        })
    }
}

// --- The page ----------------------------------------------------------------------------------

/// The draft with what the last action found.
struct View {
    draft: Draft,
    notice: Option<Notice>,
    errors: Vec<FieldError>,
    /// The rule's summary when the API's check passed.
    valid: Option<String>,
    /// The draft's dry run, when one was asked for and ran.
    dry_run: Option<DryRunView>,
}

impl View {
    const fn of(draft: Draft) -> Self {
        Self {
            draft,
            notice: None,
            errors: Vec::new(),
            valid: None,
            dry_run: None,
        }
    }

    fn problems(&mut self, errors: Vec<FieldError>) {
        let count = errors.len();
        self.notice = Some(Notice::error(format!(
            "The rule has {count} problem{}: see the marked sections.",
            if count == 1 { "" } else { "s" }
        )));
        self.errors = errors;
    }

    /// Applies a button that changes the form only. A row that is not there, or a button the
    /// section does not show, is a form that does not read.
    fn edit(&mut self, action: Action) -> Result<(), Stop> {
        let draft = &mut self.draft;
        let full = |what: &str, max: usize| {
            Some(Notice::error(format!("A rule has at most {max} {what}.")))
        };
        match (action, &mut draft.watch) {
            (Action::AddCondition, Watch::Form(form)) if form.conditions.len() < MAX_LEAVES => {
                form.conditions.push(LeafRow::default());
            }
            (Action::AddCondition, Watch::Form(_)) => self.notice = full("conditions", MAX_LEAVES),
            (Action::RemoveCondition(index), Watch::Form(form))
                if index < form.conditions.len() =>
            {
                form.conditions.remove(index);
            }
            (Action::AddTier, _) if draft.tiers.len() < MAX_TIERS => draft.tiers.push(TierRow {
                level: Severity::Info.as_str().to_owned(),
                ..TierRow::default()
            }),
            (Action::AddTier, _) => self.notice = full("severity tiers", MAX_TIERS),
            (Action::RemoveTier(index), _) if index < draft.tiers.len() => {
                draft.tiers.remove(index);
            }
            (Action::AddRoute, _) if draft.routes.len() < MAX_ROUTES => {
                draft.routes.push(RouteRow::default());
            }
            (Action::AddRoute, _) => self.notice = full("routes", MAX_ROUTES),
            (Action::RemoveRoute(index), _) if index < draft.routes.len() => {
                draft.routes.remove(index);
            }
            (Action::ToJson, Watch::Form(form)) => {
                let mut problems = Problems::default();
                let condition = form.condition(&mut problems);
                if problems.0.is_empty() {
                    draft.watch = Watch::Json(WatchJson {
                        trigger: pretty(&form.trigger()),
                        condition: condition.as_ref().map(pretty).unwrap_or_default(),
                    });
                } else {
                    self.problems(problems.0);
                }
            }
            (Action::ToForm, Watch::Json(json)) => {
                let mut problems = Problems::default();
                let (trigger, condition) = json.json(&mut problems);
                let form = trigger.and_then(|trigger| WatchForm::of(&trigger, condition.as_ref()));
                match form {
                    _ if !problems.0.is_empty() => self.problems(problems.0),
                    Some(form) => draft.watch = Watch::Form(form),
                    None => {
                        self.notice = Some(Notice::error(
                            "This trigger and condition do not fit the form, which shows a \
                             connector trigger of one source or every source, and conditions \
                             that must all hold. Keep editing them as JSON.",
                        ));
                    }
                }
            }
            _ => return Err(unreadable_form()),
        }
        Ok(())
    }
}

/// A destination a route can pick.
struct DestinationChoice {
    id: String,
    name: String,
    class: DestinationClass,
    auto_route: bool,
    /// The role ids routes to it may mention.
    roles: Vec<String>,
}

/// The tenant's destinations and connector sources, for the selects.
struct Refs {
    destinations: Vec<DestinationChoice>,
    sources: Vec<SourceChoice>,
}

impl Refs {
    async fn load<S: WebStore>(ctx: &AppCtx<S>, tenant: TenantId) -> Result<Self, Stop> {
        let (destinations, sources) =
            tokio::try_join!(ctx.store.destinations(tenant), ctx.store.sources(tenant))
                .map_err(store_failure)?;
        Ok(Self {
            destinations: destinations
                .into_iter()
                .map(|destination| DestinationChoice {
                    id: destination.id.to_string(),
                    name: destination.name.to_string(),
                    class: destination.class,
                    auto_route: destination.auto_route,
                    roles: destination
                        .mentions
                        .roles()
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                })
                .collect(),
            sources: sources
                .into_iter()
                .map(|source| SourceChoice {
                    id: source.id.to_string(),
                    name: source.name.to_string(),
                })
                .collect(),
        })
    }

    /// A new rule's routes: the `auto_route` destinations, or else the only Human one.
    fn prefill(&self) -> Vec<RouteRow> {
        let auto: Vec<RouteRow> = self
            .destinations
            .iter()
            .filter(|destination| destination.auto_route)
            .take(MAX_ROUTES)
            .map(|destination| RouteRow::to(destination.id.clone()))
            .collect();
        if !auto.is_empty() {
            return auto;
        }
        let mut human = self
            .destinations
            .iter()
            .filter(|destination| destination.class == DestinationClass::Human);
        match (human.next(), human.next()) {
            (Some(only), None) => vec![RouteRow::to(only.id.clone())],
            _ => Vec::new(),
        }
    }
}

/// An option of a select, or a checkbox.
struct Choice {
    value: String,
    label: String,
    selected: bool,
}

/// `options` as choices with `current` selected. A current value that is not an option is
/// added, so the form keeps it and the check can say what is wrong with it.
fn choices<'a>(
    options: impl IntoIterator<Item = (&'a str, &'a str)>,
    current: &str,
) -> Vec<Choice> {
    let mut choices: Vec<Choice> = options
        .into_iter()
        .map(|(value, label)| Choice {
            value: value.to_owned(),
            label: label.to_owned(),
            selected: value == current,
        })
        .collect();
    if !current.is_empty() && !choices.iter().any(|choice| choice.selected) {
        choices.push(Choice {
            value: current.to_owned(),
            label: current.to_owned(),
            selected: true,
        });
    }
    choices
}

/// One route row as the template shows it.
struct RouteView<'a> {
    index: usize,
    route: &'a RouteRow,
    destinations: Vec<Choice>,
    /// The roles the chosen destination allows, and any the route names besides.
    roles: Vec<Choice>,
    errors: Vec<&'a FieldError>,
}

#[derive(Template)]
#[template(path = "rule_edit.html")]
struct EditorPage {
    csrf: String,
    heading: &'static str,
    /// An existing rule's status; `None` for a new rule, whose `enabled` box sets it.
    status: Option<&'static str>,
    /// Where the form posts: this page.
    post_to: String,
    draft: Draft,
    refs: Refs,
    notice: Option<Notice>,
    errors: Vec<FieldError>,
    valid: Option<String>,
    trigger_kind: Option<TriggerKind>,
    dry_run: Option<DryRunView>,
    /// A shadow rule's matches; `None` for a rule that is not in shadow.
    shadow: Option<ShadowPanel>,
}

impl EditorPage {
    fn can_add_condition(&self) -> bool {
        matches!(&self.draft.watch, Watch::Form(form) if form.conditions.len() < MAX_LEAVES)
    }

    fn can_add_tier(&self) -> bool {
        self.draft.tiers.len() < MAX_TIERS
    }

    fn can_add_route(&self) -> bool {
        self.draft.routes.len() < MAX_ROUTES
    }

    /// The errors at `pointer` itself.
    fn errors_at(&self, pointer: &str) -> Vec<&FieldError> {
        self.errors
            .iter()
            .filter(|error| error.pointer == pointer)
            .collect()
    }

    /// The errors at `pointer` or inside it.
    fn errors_in(&self, pointer: &str) -> Vec<&FieldError> {
        let inside = format!("{pointer}/");
        self.errors
            .iter()
            .filter(|error| error.pointer == pointer || error.pointer.starts_with(&inside))
            .collect()
    }

    fn routes(&self) -> Vec<RouteView<'_>> {
        self.draft
            .routes
            .iter()
            .enumerate()
            .map(|(index, route)| {
                let chosen = self
                    .refs
                    .destinations
                    .iter()
                    .find(|destination| destination.id == route.destination);
                let labels: Vec<(String, String)> = self
                    .refs
                    .destinations
                    .iter()
                    .map(|destination| {
                        let class = match destination.class {
                            DestinationClass::Human => "people",
                            DestinationClass::Machine => "programs",
                        };
                        (
                            destination.id.clone(),
                            format!("{} (for {class})", destination.name),
                        )
                    })
                    .collect();
                let options = std::iter::once(("", "Choose a destination")).chain(
                    labels
                        .iter()
                        .map(|(id, label)| (id.as_str(), label.as_str())),
                );
                // The route's roles first, in its order, so the form submits them as they are.
                let allowed = chosen
                    .map(|destination| destination.roles.as_slice())
                    .unwrap_or_default();
                let mut roles: Vec<Choice> = route
                    .mention_roles
                    .iter()
                    .map(|role| Choice {
                        value: role.clone(),
                        label: if allowed.contains(role) {
                            role.clone()
                        } else {
                            format!("{role} (not allowed by this destination)")
                        },
                        selected: true,
                    })
                    .collect();
                roles.extend(
                    allowed
                        .iter()
                        .filter(|role| !route.mention_roles.contains(role))
                        .map(|role| Choice {
                            value: role.clone(),
                            label: role.clone(),
                            selected: false,
                        }),
                );
                RouteView {
                    index,
                    route,
                    destinations: choices(options, &route.destination),
                    roles,
                    errors: self.errors_in(&format!("/routes/{index}")),
                }
            })
            .collect()
    }

    fn sources(&self) -> Vec<Choice> {
        let Watch::Form(form) = &self.draft.watch else {
            return Vec::new();
        };
        let fixed = [("", "Choose a source"), ("any", "Every source")];
        let sources = self
            .refs
            .sources
            .iter()
            .map(|source| (source.id.as_str(), source.name.as_str()));
        choices(fixed.into_iter().chain(sources), &form.source)
    }

    fn severity_modes(&self) -> Vec<Choice> {
        SeverityMode::ALL
            .into_iter()
            .map(|(mode, value, label)| Choice {
                value: value.to_owned(),
                label: label.to_owned(),
                selected: mode == self.draft.severity_mode,
            })
            .collect()
    }

    /// The levels, after an unset option labelled `unset` unless that is empty.
    fn levels(&self, current: &str, unset: &str) -> Vec<Choice> {
        let unset = (!unset.is_empty()).then_some(("", unset));
        let levels = Severity::ALL.map(|level| (level.as_str(), level.as_str()));
        choices(unset.into_iter().chain(levels), current)
    }

    fn deliveries(&self, current: &str) -> Vec<Choice> {
        let options = [
            ("", "Immediate (default)"),
            ("immediate", "Immediate"),
            ("digest", "In the destination's digest"),
        ];
        choices(options, current)
    }

    fn quiet_options(&self, current: &str) -> Vec<Choice> {
        let options = [
            (
                "",
                "Default: the destination's quiet hours, none for programs",
            ),
            ("inherit", "The destination's quiet hours"),
            ("ignore", "Ignore quiet hours"),
            ("skip", "Skip during quiet hours"),
            ("digest", "Digest during quiet hours"),
            ("silent", "Send silently during quiet hours"),
        ];
        choices(options, current)
    }

    fn yes_no(&self, current: &str, unset: &str) -> Vec<Choice> {
        choices([("", unset), ("true", "Yes"), ("false", "No")], current)
    }

    fn styles(&self, current: &str) -> Vec<Choice> {
        let options = [
            ("", "The destination's default"),
            ("compact", "Compact"),
            ("detailed", "Detailed"),
        ];
        choices(options, current)
    }

    fn frequency_modes(&self) -> Vec<Choice> {
        let options = [
            ("", "Every time (default)"),
            ("every_time", "Every time"),
            ("once", "Once, then pause the rule"),
            ("cooldown", "At most once per window"),
        ];
        choices(options, &self.draft.frequency.mode)
    }

    /// The keys the form groups by, in its order so it submits them as they are, then the
    /// other keys the trigger's cooldowns can group by.
    fn group_keys(&self) -> Vec<Choice> {
        let selected = &self.draft.frequency.group_by;
        let ticked = selected.iter().map(|name| Choice {
            value: name.clone(),
            label: name.clone(),
            selected: true,
        });
        let others = self
            .trigger_kind
            .map(TriggerKind::group_keys)
            .unwrap_or_default()
            .iter()
            .map(|key| key.as_str())
            .filter(|name| !selected.iter().any(|ticked| ticked == name))
            .map(|name| Choice {
                value: name.to_owned(),
                label: name.to_owned(),
                selected: false,
            });
        ticked.chain(others).collect()
    }

    /// Whether the detector settings are shown: for a detector trigger, or when set.
    fn detector(&self) -> bool {
        let frequency = &self.draft.frequency;
        self.trigger_kind.is_some_and(TriggerKind::is_detector)
            || !frequency.clear_after.is_empty()
            || !frequency.clear_ratio.is_empty()
    }
}

/// The trigger kind the draft names, if it reads.
fn trigger_kind(watch: &Watch) -> Option<TriggerKind> {
    match watch {
        Watch::Form(_) => Some(TriggerKind::Connector),
        Watch::Json(json) => {
            let trigger: Value = serde_json::from_str(&json.trigger).ok()?;
            serde_json::from_value(trigger.get("kind")?.clone()).ok()
        }
    }
}

/// A dry run's answer as the editor shows it.
struct DryRunView {
    coverage: String,
    scanned: u64,
    truncated: bool,
    unreadable: u64,
    matches: u64,
    fires: u64,
    suppressed: u64,
    per_day: u64,
    /// Why 0 matches says nothing, when no stored data covers the trigger kind.
    hint: Option<String>,
    /// Where the engine, deciding batches, can differ from a dry run's events decided alone.
    note: String,
    results: Vec<DryRunRow>,
}

/// One matched event of a dry run.
struct DryRunRow {
    occurred_at: String,
    /// What the rule would do: fire, or be stopped by a frequency limit.
    decision: String,
    reason: Option<String>,
    /// The alert as it would read; `None` when it could not be rendered.
    rendered: Option<String>,
}

impl DryRunView {
    /// The view of a dry run's answer. The answer is this process's own, so a member that is
    /// missing is a bug, answered 500.
    fn of(answer: &Value) -> Result<Self, Stop> {
        let count = |name: &str| {
            answer
                .get(name)
                .and_then(Value::as_u64)
                .ok_or_else(|| failed(&format!("a dry run's answer has no {name}")))
        };
        let flag = |name: &str| {
            answer
                .get(name)
                .and_then(Value::as_bool)
                .ok_or_else(|| failed(&format!("a dry run's answer has no {name}")))
        };
        let results = answer
            .get("results")
            .and_then(Value::as_array)
            .ok_or_else(|| failed(&"a dry run's answer has no results"))?
            .iter()
            .map(DryRunRow::of)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            coverage: text(answer.get("coverage")),
            scanned: count("scanned")?,
            truncated: flag("truncated")?,
            unreadable: count("unreadable")?,
            matches: count("matches")?,
            fires: count("fires")?,
            suppressed: count("suppressed")?,
            per_day: count("estimated_fires_per_day")?,
            hint: answer
                .get("hint")
                .and_then(Value::as_str)
                .map(str::to_owned),
            note: answer
                .get("note")
                .and_then(Value::as_str)
                .ok_or_else(|| failed(&"a dry run's answer has no note"))?
                .to_owned(),
            results,
        })
    }
}

impl DryRunRow {
    fn of(result: &Value) -> Result<Self, Stop> {
        let trace = result
            .get("trace")
            .ok_or_else(|| failed(&"a dry run's match has no trace"))?;
        let decision = match trace.get("decision").and_then(Value::as_str) {
            Some("fires") => "Would fire",
            Some("suppressed") => "Matched, stopped by the rule's frequency limits",
            _ => return Err(failed(&"a dry run's match neither fires nor is suppressed")),
        };
        Ok(Self {
            occurred_at: text(result.get("occurred_at")),
            decision: decision.to_owned(),
            reason: trace
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned),
            rendered: result
                .get("rendered")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

/// A shadow rule's panel: its matches of the last hour, or why they cannot be shown.
enum ShadowPanel {
    Counted(ShadowMatches),
    /// The read failed or timed out; logged, and the page still shows.
    Unreadable,
}

/// The shadow panel of the tenant's rule `id`.
async fn shadow_panel<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: RuleId,
) -> Result<ShadowPanel, Stop> {
    let rule = stored_rule(ctx, tenant, id).await?;
    Ok(match shadow_matches(ctx, tenant, &rule).await {
        Ok(counted) => ShadowPanel::Counted(counted),
        Err(error) => {
            tracing::warn!(%error, rule = %id, "a shadow rule's matches could not be read");
            ShadowPanel::Unreadable
        }
    })
}

/// Which rule the editor saves.
#[derive(Clone, Copy)]
enum Target {
    New,
    /// The rule and its status, which saving keeps.
    Existing(RuleId, RuleStatus),
    /// A rule deleted since its page was read: "Save as shadow" answers with a notice and keeps
    /// the draft; every other button is 404, as reading the page is.
    Deleted(RuleId),
}

impl Target {
    fn page(self) -> String {
        match self {
            Self::New => "/rules/new".to_owned(),
            Self::Existing(id, _) | Self::Deleted(id) => format!("/rules/{id}/edit"),
        }
    }
}

async fn render<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    target: Target,
    view: View,
) -> PageReply {
    let shadow = async {
        match target {
            Target::Existing(id, RuleStatus::Shadow) => {
                shadow_panel(ctx, tenant, id).await.map(Some)
            }
            _ => Ok(None),
        }
    };
    let (refs, shadow) = tokio::try_join!(Refs::load(ctx, tenant), shadow)?;
    let template = EditorPage {
        csrf,
        heading: match target {
            Target::New => "New rule",
            Target::Existing(..) | Target::Deleted(_) => "Edit rule",
        },
        status: match target {
            Target::New | Target::Deleted(_) => None,
            Target::Existing(_, status) => Some(status.as_str()),
        },
        post_to: target.page(),
        trigger_kind: trigger_kind(&view.draft.watch),
        draft: view.draft,
        refs,
        notice: view.notice,
        errors: view.errors,
        valid: view.valid,
        dry_run: view.dry_run,
        shadow,
    };
    Ok(page(StatusCode::OK, &template))
}

// --- Handlers ----------------------------------------------------------------------------------

fn not_found() -> Stop {
    Stop::from(about_blank(StatusCode::NOT_FOUND, None))
}

/// The rule id in a path; one that does not parse names nothing, so it is 404.
fn rule_id(text: &str) -> Result<RuleId, Stop> {
    text.parse().map_err(|_| not_found())
}

/// The tenant's rule `id`, or 404.
async fn stored_rule<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    id: RuleId,
) -> Result<StoredRule, Stop> {
    ctx.store
        .rule(tenant, id)
        .await
        .map_err(store_failure)?
        .ok_or_else(not_found)
}

/// The draft of a stored rule's current version.
fn draft_of(rule: &StoredRule) -> Result<Draft, Stop> {
    let body = serde_json::to_value(&rule.current.body).map_err(|error| failed(&error))?;
    Ok(Draft {
        based_on: Some(BasedOn(ExpectedRule {
            version: rule.current.version,
            status: rule.status,
        })),
        ..Draft::of(&body)
    })
}

/// The query of `GET /rules/new`: a preset, and the connector source it watches.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewQuery {
    preset: Option<String>,
    source: Option<String>,
}

/// `GET /rules/new`: a blank rule or a preset, its routes pre-filled.
async fn new_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    query: Result<Query<NewQuery>, QueryRejection>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let Query(query) = query.map_err(|_| Stop::from(about_blank(StatusCode::BAD_REQUEST, None)))?;
    let blank = json!({"schema": "polyzing.rule/v1", "name": "", "trigger": {"kind": "connector"}});
    let (rule, notice) = match query.preset.as_deref().map(Preset::from_id) {
        None => (blank, None),
        Some(None) => return Err(not_found()),
        Some(Some(preset)) => match query.source.as_deref().map(str::parse::<SourceId>) {
            Some(Err(_)) => (
                blank,
                Some(Notice::error(
                    "That source id is not valid: pick a source on the rules page.",
                )),
            ),
            source => match preset.rule_json(source.and_then(Result::ok)) {
                Ok(rule) => (rule, None),
                Err(PresetError::SourceRequired) => (
                    blank,
                    Some(Notice::error(
                        "This preset watches a connector source: pick one on the rules page.",
                    )),
                ),
            },
        },
    };
    let tenant = principal.tenant();
    let mut view = View::of(Draft::of(&rule));
    if rule.get("routes").is_none() {
        view.draft.routes = Refs::load(&ctx, tenant).await?.prefill();
    }
    view.notice = notice;
    render(&ctx, tenant, csrf, Target::New, view).await
}

/// `GET /rules/{id}/edit`.
async fn edit_rule<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
) -> PageReply {
    let csrf = page_csrf(&principal)?;
    let tenant = principal.tenant();
    let rule = stored_rule(&ctx, tenant, rule_id(&id)?).await?;
    let view = View::of(draft_of(&rule)?);
    render(
        &ctx,
        tenant,
        csrf,
        Target::Existing(rule.id, rule.status),
        view,
    )
    .await
}

/// `POST /rules/new`.
async fn post_new<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> PageReply {
    submit(&ctx, &principal, &headers, Target::New, body).await
}

/// `POST /rules/{id}/edit`.
async fn post_edit<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> PageReply {
    let id = rule_id(&id)?;
    let target = match ctx
        .store
        .rule(principal.tenant(), id)
        .await
        .map_err(store_failure)?
    {
        Some(rule) => Target::Existing(rule.id, rule.status),
        None => Target::Deleted(id),
    };
    submit(&ctx, &principal, &headers, target, body).await
}

/// Applies the button pressed on a posted editor and answers with the editor again.
async fn submit<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    headers: &HeaderMap,
    mut target: Target,
    body: Result<Bytes, BytesRejection>,
) -> PageReply {
    let csrf = page_csrf(principal)?;
    let tenant = principal.tenant();
    let body = body.map_err(|rejection| Stop::from(rejection.into_response()))?;
    let Posted {
        draft,
        action,
        new_destination_url,
    } = Posted::read(&body)?;
    if matches!(target, Target::Deleted(_)) && !matches!(action, Action::SaveShadow) {
        return Err(not_found());
    }
    let mut view = View::of(draft);
    match action {
        Action::Refresh => {}
        Action::Validate => validate(ctx, headers, &mut view).await?,
        Action::Save => {
            if let Some(saved) = save(ctx, headers, target, &mut view).await? {
                return show_saved(ctx, tenant, csrf, saved).await;
            }
        }
        Action::DryRun => dry_run(ctx, principal, &mut view).await?,
        Action::SaveShadow => {
            match save_shadow(ctx, principal, headers, target, &mut view).await? {
                Shadowed::Saved(id, applied) => {
                    return show_rule(ctx, tenant, csrf, id, |rule| {
                        applied.notice(format!(
                            "Saved {} as a shadow rule: it records its matches and never alerts.",
                            rule.current.body.name
                        ))
                    })
                    .await;
                }
                Shadowed::NotSaved => {}
                // Shown without the rule: there is no shadow panel left to read.
                Shadowed::Deleted(id) => target = Target::Deleted(id),
            }
        }
        Action::Promote => {
            let Target::Existing(id, _) = target else {
                return Err(unreadable_form());
            };
            let answer = set_status(ctx, headers, id, RuleStatus::Active).await?;
            if answer.is_success() {
                let applied = answer.applied();
                return show_rule(ctx, tenant, csrf, id, |rule| {
                    applied.notice(format!(
                        "Promoted {}: version {} is active.",
                        rule.current.body.name,
                        rule.current.version.get()
                    ))
                })
                .await;
            }
            show_refusal(&answer, &mut view, "The rule was not promoted")?;
        }
        Action::NewDestination => {
            add_destination(ctx, headers, &mut view, &new_destination_url).await?;
        }
        edit => view.edit(edit)?,
    }
    render(ctx, tenant, csrf, target, view).await
}

/// The live check: the API's validator on the rule the form describes.
async fn validate<S: WebStore>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
    view: &mut View,
) -> Result<(), Stop> {
    let rule = match view.draft.rule() {
        Ok(rule) => rule,
        Err(errors) => {
            view.problems(errors);
            return Ok(());
        }
    };
    let answer = call_api(
        ctx,
        headers,
        Method::POST,
        "/v1/rules/validate",
        Some(&rule),
    )
    .await?;
    if answer.status.is_success() {
        view.valid = Some(text(answer.body.get("summary")));
        Ok(())
    } else {
        show_refusal(&answer, view, "The rule was not checked")
    }
}

/// Saves the rule through the API; the saved rule and its activation, or `None` when the API
/// refused it, which `view` then shows.
async fn save<S: WebStore>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
    target: Target,
    view: &mut View,
) -> Result<Option<(RuleId, Applied)>, Stop> {
    let rule = match view.draft.rule() {
        Ok(rule) => rule,
        Err(errors) => {
            view.problems(errors);
            return Ok(None);
        }
    };
    let (method, uri) = match target {
        Target::New => (Method::POST, "/v1/rules".to_owned()),
        Target::Existing(id, _) | Target::Deleted(id) => (Method::PUT, format!("/v1/rules/{id}")),
    };
    let answer = call_api(ctx, headers, method, &uri, Some(&rule)).await?;
    if !answer.status.is_success() {
        show_refusal(&answer, view, "The rule was not saved")?;
        return Ok(None);
    }
    let id = answer
        .body
        .get("id")
        .and_then(Value::as_str)
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| failed(&"a saved rule's answer has no id"))?;
    Ok(Some((id, answer.applied())))
}

/// The editor of a rule just saved, read back from the store, at its own address.
async fn show_saved<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    (id, applied): (RuleId, Applied),
) -> PageReply {
    show_rule(ctx, tenant, csrf, id, |rule| {
        applied.notice(format!("Saved {}.", rule.current.body.name))
    })
    .await
}

/// The editor of the rule `id` read back from the store, at its own address, with the notice
/// `notice` makes of it.
async fn show_rule<S: WebStore>(
    ctx: &AppCtx<S>,
    tenant: TenantId,
    csrf: String,
    id: RuleId,
    notice: impl FnOnce(&StoredRule) -> Notice,
) -> PageReply {
    let rule = stored_rule(ctx, tenant, id).await?;
    let mut view = View::of(draft_of(&rule)?);
    view.notice = Some(notice(&rule));
    let target = Target::Existing(id, rule.status);
    let mut response = render(ctx, tenant, csrf, target, view).await?;
    if let Ok(address) = HeaderValue::from_str(&target.page()) {
        response.headers_mut().insert(HX_PUSH_URL, address);
    }
    Ok(response)
}

/// "Test against last 24 h": the API's dry run of the rule the form describes, shown with its
/// matches. It reads only, so it is called as the page's principal without the CSRF check.
async fn dry_run<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    view: &mut View,
) -> Result<(), Stop> {
    let rule = match view.draft.rule() {
        Ok(rule) => rule,
        Err(errors) => {
            view.problems(errors);
            return Ok(());
        }
    };
    let answer = in_process(dry_run_answer(ctx, principal, &json!({"rule": rule})).await).await?;
    if answer.is_success() {
        view.dry_run = Some(DryRunView::of(&answer.body)?);
        return Ok(());
    }
    // The request carries the rule at /rule; the sections show pointers into the rule.
    let mut answer = answer;
    let errors = answer.body.get_mut("errors").and_then(Value::as_array_mut);
    for pointer in errors
        .into_iter()
        .flatten()
        .filter_map(|error| error.get_mut("pointer"))
    {
        if let Some(inner) = pointer.as_str().and_then(|text| text.strip_prefix("/rule")) {
            *pointer = Value::from(inner);
        }
    }
    show_refusal(&answer, view, "The rule was not tested")
}

/// An API answer made in process, read back as the page reads `call_api`'s.
async fn in_process(result: Result<Value, ApiError>) -> Result<ApiAnswer, Stop> {
    /// A problem document is a few KiB at most.
    const PROBLEM_LIMIT: usize = 64 * 1024;
    let response = match result {
        Ok(body) => {
            return Ok(ApiAnswer {
                status: StatusCode::OK,
                body,
            });
        }
        Err(error) => error.into_response(),
    };
    let status = response.status();
    let bytes = to_bytes(response.into_body(), PROBLEM_LIMIT)
        .await
        .map_err(|error| failed(&error))?;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).map_err(|error| failed(&error))?
    };
    Ok(ApiAnswer { status, body })
}

/// "Save as shadow": the rule saved with status `shadow` in one store write, so no version of it
/// alerts on the way. A new rule is created in shadow. An existing rule's next version and its
/// shadow status are saved together, and only while the rule is still at the version and status
/// the page was read at ([`Draft::based_on`]): a save or Promote made since then is a conflict
/// the page shows, and nothing is saved. A rule deleted since then, found before the write or
/// by it, is a notice too, and the draft stays on the page. The API's check runs first, so its
/// problems show in their sections; whatever was not saved, `view` shows why.
async fn save_shadow<S: WebStore>(
    ctx: &AppCtx<S>,
    principal: &Principal,
    headers: &HeaderMap,
    target: Target,
    view: &mut View,
) -> Result<Shadowed, Stop> {
    // An existing rule's form must say what it was read at, whatever the rule it holds.
    let existing = match target {
        Target::New => {
            view.draft.enabled = false;
            None
        }
        Target::Existing(id, _) => Some((id, view.draft.based_on.ok_or_else(unreadable_form)?.0)),
        Target::Deleted(id) => return Ok(deleted(view, id)),
    };
    validate(ctx, headers, view).await?;
    if view.valid.is_none() {
        return Ok(Shadowed::NotSaved);
    }
    view.valid = None;
    principal
        .require(ApiScope::RulesWrite)
        .map_err(|problem| Stop::from(problem.into_response()))?;
    let body: RuleBody = match view.draft.rule() {
        Ok(rule) => serde_json::from_value(rule).map_err(|error| failed(&error))?,
        Err(errors) => {
            view.problems(errors);
            return Ok(Shadowed::NotSaved);
        }
    };
    let tenant = principal.tenant();
    let limits = ctx.entitlements.limits(tenant);
    let now = ctx.clock.now();
    let saved = match existing {
        None => {
            ctx.store
                .create_rule(tenant, &body, RuleStatus::Shadow, &limits, now)
                .await
        }
        Some((id, expected)) => {
            let Some(current) = ctx.store.rule(tenant, id).await.map_err(store_failure)? else {
                return Ok(deleted(view, id));
            };
            if let Some(refused) = unshadowable(&current) {
                view.notice = Some(Notice::error(refused));
                return Ok(Shadowed::NotSaved);
            }
            let shadow = GuardedStatus {
                expected,
                change: RuleStatusChange {
                    status: RuleStatus::Shadow,
                    reason: None,
                },
            };
            ctx.store
                .save_rule_as(tenant, id, &body, &shadow, &limits, now)
                .await
        }
    };
    match saved {
        Ok(saved) => Ok(Shadowed::Saved(
            saved.rule,
            apply(ctx, tenant, saved.revision).await,
        )),
        Err(StoreError::Conflict) => {
            view.notice = Some(Notice::error(match existing {
                None => NO_LONGER_COMPILES,
                Some(_) => CHANGED_SINCE_READ,
            }));
            Ok(Shadowed::NotSaved)
        }
        // Deleted between the read above and the write.
        Err(StoreError::NotFound) if let Some((id, _)) = existing => Ok(deleted(view, id)),
        Err(error) => match refusal_text(&error) {
            Some(refused) => {
                view.notice = Some(Notice::error(format!("The rule was not saved: {refused}")));
                Ok(Shadowed::NotSaved)
            }
            None => Err(store_failure(error)),
        },
    }
}

/// What "Save as shadow" did.
enum Shadowed {
    /// The rule was saved in shadow: its id and activation.
    Saved(RuleId, Applied),
    /// Nothing was saved; the view says why.
    NotSaved,
    /// Nothing was saved: the rule was deleted since the page was read, as the view says.
    Deleted(RuleId),
}

/// Tells `view` that the rule `id` was deleted since its page was read.
fn deleted(view: &mut View, id: RuleId) -> Shadowed {
    view.notice = Some(Notice::error(DELETED_SINCE_READ));
    Shadowed::Deleted(id)
}

/// What "Save as shadow" answers for a rule deleted since the page was read.
const DELETED_SINCE_READ: &str = "Nothing was saved: this rule was deleted since the page was \
    read. Copy what you need from the form; saving it again needs a new rule.";

/// What "Save as shadow" answers when the rule changed since the page was read, or the config it
/// compiles against changed under the save.
const CHANGED_SINCE_READ: &str = "Nothing was saved: this rule changed since the page was read \
    (it was saved, promoted or paused elsewhere), or a destination or list it uses changed. \
    Open the rule again to see it as it is now.";

/// What "Save as shadow" answers when a new rule no longer compiles in the save.
const NO_LONGER_COMPILES: &str = "Nothing was saved: a destination or list the rule uses \
    changed while it was being saved. Check it again.";

/// Why `rule` cannot be put in shadow, if it cannot.
const fn unshadowable(rule: &StoredRule) -> Option<&'static str> {
    if rule.built_in {
        Some("The built-in system rule cannot be edited.")
    } else if matches!(rule.status, RuleStatus::Suspended) {
        Some("The rule is suspended by the plan; its status cannot change.")
    } else {
        None
    }
}

/// Sets the rule's status through the API: `POST /v1/rules/{id}/status`.
async fn set_status<S: WebStore>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
    id: RuleId,
    status: RuleStatus,
) -> Result<ApiAnswer, Stop> {
    let body = json!({"status": status.as_str()});
    call_api(
        ctx,
        headers,
        Method::POST,
        &format!("/v1/rules/{id}/status"),
        Some(&body),
    )
    .await
}

/// "+ new": a Discord webhook made through the destinations API, and a route to it.
async fn add_destination<S: WebStore>(
    ctx: &AppCtx<S>,
    headers: &HeaderMap,
    view: &mut View,
    url: &str,
) -> Result<(), Stop> {
    let name = view.draft.new_destination.trim().to_owned();
    if name.is_empty() || url.trim().is_empty() {
        view.notice = Some(Notice::error(
            "To add a Discord webhook, give it a name and paste its URL.",
        ));
        return Ok(());
    }
    if view.draft.routes.len() >= MAX_ROUTES {
        view.notice = Some(Notice::error(format!(
            "A rule has at most {MAX_ROUTES} routes: remove one first."
        )));
        return Ok(());
    }
    let destination =
        json!({"kind": "discord_webhook", "name": name, "config": {"url": url.trim()}});
    let answer = call_api(
        ctx,
        headers,
        Method::POST,
        "/v1/destinations",
        Some(&destination),
    )
    .await?;
    if !answer.status.is_success() {
        let mut details: Vec<String> = answer
            .errors()
            .into_iter()
            .map(|error| format!("{} {}", error.pointer, error.detail))
            .collect();
        if details.is_empty() {
            details.push(answer.detail());
        }
        view.notice = Some(Notice::error(format!(
            "The Discord webhook was not added: {}",
            details.join("; ")
        )));
        return answer.internal();
    }
    let id = text(answer.body.get("id"));
    view.draft.routes.push(RouteRow::to(id));
    view.draft.new_destination.clear();
    view.notice = Some(Notice::ok(format!(
        "Added the Discord webhook {name} and a route to it. Save the rule to keep the route."
    )));
    Ok(())
}

/// Shows a refusal on `view`: the pointers in their sections, else the problem's detail.
fn show_refusal(answer: &ApiAnswer, view: &mut View, what: &str) -> Result<(), Stop> {
    answer.internal()?;
    let errors = answer.errors();
    if errors.is_empty() {
        view.notice = Some(Notice::error(format!("{what}: {}", answer.detail())));
    } else {
        view.problems(errors);
    }
    Ok(())
}
