//! Route formats for Human renderers: style, fields and order, with destination defaults
//! (A §7.9), and the layout that the text and Discord renderers both draw.
//!
//! A route's format is resolved once, at commit, into a [`RenderSpec`] stored on the delivery row
//! as `render_spec`, so a retry renders the same bytes whatever is edited later (A §7.2).

use std::num::NonZeroUsize;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::clock::UtcMillis;
use crate::destination::DestinationClass;
use crate::event::alert::{AlertTransition, TransitionKind};
use crate::ids::{AlertId, RuleId};
use crate::money::{Bps, SignedUsdc, parse_strict};
use crate::render::escape::{multi_line, single_line};
use crate::rules::ast::{FormatStyle, Mention, RouteFormat};
use crate::rules::catalog::{FieldId, FieldType, TriggerKind};
use crate::rules::compile::CompiledRoute;
use crate::rules::policy::Notify;
use crate::severity::Severity;
use crate::time::{format_rfc3339, parse_rfc3339};

/// A route's format resolved at commit for its destination's class.
///
/// Stored as JSON: `{"class":"human","style":"compact","fields":["wallet"]}` or
/// `{"class":"machine","include_event":false}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum RenderSpec {
    /// A message for people: Discord or plain text.
    Human(HumanFormat),
    /// The canonical `polyzing.alert/v1` payload, which `style` and `fields` never shape.
    Machine(MachineFormat),
}

/// How a Human message is laid out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanFormat {
    /// Compact or detailed.
    pub style: FormatStyle,
    /// The catalog fields shown under the headline, in order.
    pub fields: Vec<FieldId>,
}

/// The one option of Machine payloads (A §7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineFormat {
    /// Whether the payload carries the `polyzing.event/v1` event.
    pub include_event: bool,
}

impl RenderSpec {
    /// The format of a route to a destination of `class` for alerts of `kind`: each part
    /// from the route, else the destination's default, else the built-in default (compact
    /// with [`default_fields`], no event).
    ///
    /// A destination default serves rules of every trigger kind, so its fields that `kind`
    /// does not produce are dropped, and the built-in fields apply when none is left. A
    /// route's own fields were checked against its trigger at save and are kept as written.
    #[must_use]
    pub fn resolve(
        kind: TriggerKind,
        class: DestinationClass,
        route: Option<&RouteFormat>,
        destination: Option<&RouteFormat>,
    ) -> Self {
        match class {
            DestinationClass::Machine => Self::Machine(MachineFormat {
                include_event: route
                    .and_then(|format| format.include_event)
                    .or_else(|| destination.and_then(|format| format.include_event))
                    .unwrap_or(false),
            }),
            DestinationClass::Human => {
                let style = route
                    .and_then(|format| format.style)
                    .or_else(|| destination.and_then(|format| format.style))
                    .unwrap_or(FormatStyle::Compact);
                let inherited = || {
                    destination
                        .and_then(|format| format.fields.as_ref())
                        .map(|fields| {
                            fields
                                .iter()
                                .filter(|field| field.applies_to(kind))
                                .cloned()
                                .collect::<Vec<_>>()
                        })
                        .filter(|fields| !fields.is_empty())
                };
                let fields = route
                    .and_then(|format| format.fields.clone())
                    .or_else(inherited)
                    .unwrap_or_else(|| default_fields(kind, style));
                Self::Human(HumanFormat { style, fields })
            }
        }
    }
}

/// The fields a Human message of `kind` shows when neither route nor destination picks them:
/// a few for `compact`, every catalog field of the kind for `detailed`.
#[must_use]
pub fn default_fields(kind: TriggerKind, style: FormatStyle) -> Vec<FieldId> {
    use FieldId as F;
    let fields: &[FieldId] = match (kind, style) {
        (TriggerKind::Trade | TriggerKind::PositionChanged, FormatStyle::Compact) => {
            &[F::MarketQuestion, F::Wallet]
        }
        (TriggerKind::Trade, FormatStyle::Detailed) => &[
            F::TradeNotionalUsd,
            F::TradePrice,
            F::TradeSize,
            F::TradeSide,
            F::TradeRole,
            F::MarketQuestion,
            F::MarketOutcome,
            F::Wallet,
            F::WalletIsNew,
            F::Market,
            F::Token,
            F::MarketTags,
            F::MarketEndDate,
            F::MarketNegRisk,
        ],
        (TriggerKind::PositionChanged, FormatStyle::Detailed) => &[
            F::PositionAction,
            F::PositionSize,
            F::PositionCostUsd,
            F::PositionChangePct,
            F::FillSide,
            F::FillSize,
            F::FillPrice,
            F::FillNotionalUsd,
            F::MarketQuestion,
            F::MarketOutcome,
            F::Wallet,
            F::WalletIsNew,
            F::Market,
            F::Token,
            F::MarketTags,
            F::MarketEndDate,
            F::MarketNegRisk,
        ],
        (TriggerKind::BookPriceMove | TriggerKind::BookDepthChange, FormatStyle::Compact) => &[],
        (TriggerKind::BookPriceMove | TriggerKind::BookDepthChange, FormatStyle::Detailed) => {
            &[F::Token]
        }
        (TriggerKind::MarketCreated, FormatStyle::Compact) => &[F::MarketEndDate],
        (TriggerKind::MarketCreated, FormatStyle::Detailed) => &[
            F::MarketQuestion,
            F::Market,
            F::MarketTags,
            F::MarketEndDate,
            F::MarketNegRisk,
        ],
        (TriggerKind::MarketResolution, FormatStyle::Compact) => &[F::Market],
        (TriggerKind::MarketResolution, FormatStyle::Detailed) => {
            &[F::MarketStage, F::MarketOutcome, F::Market]
        }
        (TriggerKind::Connector, FormatStyle::Compact) => &[F::EventBody, F::EventKind],
        (TriggerKind::Connector, FormatStyle::Detailed) => &[
            F::EventKind,
            F::EventSeverity,
            F::EventTitle,
            F::EventBody,
            F::EventTags,
            F::Source,
            F::Wallet,
            F::Market,
            F::Token,
            F::MarketQuestion,
            F::MarketOutcome,
            F::MarketTags,
            F::MarketEndDate,
            F::MarketNegRisk,
        ],
        (TriggerKind::System, FormatStyle::Compact) => &[F::EventKind],
        (TriggerKind::System, FormatStyle::Detailed) => {
            &[F::EventKind, F::EventSeverity, F::EventTitle]
        }
    };
    fields.to_vec()
}

/// The mention a transition pings with, if any: only a firing pings, only at or above the
/// mention's `min_severity`, and only when it names someone. Corrections never ping.
#[must_use]
pub fn pinged(
    mention: Option<&Mention>,
    severity: Severity,
    kind: TransitionKind,
) -> Option<&Mention> {
    mention.filter(|mention| {
        kind == TransitionKind::Fired
            && mention.min_severity.is_none_or(|lowest| severity >= lowest)
            && !(mention.roles.is_empty() && mention.users.is_empty())
    })
}

/// Whether a send to `route` raises a push notification (A §7.4): silent below the route's
/// `silent_below` or when `quiet` hours with behaviour `silent` apply (route policy passes
/// [`Notify::Silent`] then), but never when the message pings someone, and never for a Machine
/// destination.
#[must_use]
pub fn notify(
    route: &CompiledRoute,
    severity: Severity,
    kind: TransitionKind,
    quiet: Notify,
) -> Notify {
    let pings = pinged(route.mention.as_ref(), severity, kind).is_some();
    let below = route.silent_below.is_some_and(|level| severity < level);
    if route.class == DestinationClass::Human && !pings && (below || quiet == Notify::Silent) {
        Notify::Silent
    } else {
        Notify::Push
    }
}

/// Why an alert could not be rendered. Each is a bug upstream: the delivery fails as
/// `failed(render)`, which pages the operator (A §7.1).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    /// The facts lack a key their trigger kind always has.
    #[error("the facts lack {0:?}")]
    MissingFact(String),
    /// A fact has the wrong JSON type or an invalid value.
    #[error("the fact {0:?} has the wrong type or an invalid value")]
    BadFact(String),
    /// The route includes the event, but it was not given.
    #[error("the route includes the event, but none was given")]
    MissingEvent,
    /// A time outside the years 0000 to 9999.
    #[error("a time is outside the years 0000 to 9999")]
    TimeOutOfRange,
    /// A digest with no member.
    #[error("a digest needs at least one member")]
    EmptyDigest,
    /// A mention id of 0, which no Discord role or user has.
    #[error("a mention id is 0")]
    BadMention,
}

/// One alert transition as a Human renderer reads it: the transition, its rule's trigger kind
/// and name, from the rule version the alert was made with.
#[derive(Clone, Copy, Debug)]
pub struct HumanAlert<'a> {
    /// The transition, with its facts.
    pub transition: &'a AlertTransition,
    /// The rule's trigger kind, which decides the facts' keys.
    pub trigger: TriggerKind,
    /// The rule's name.
    pub rule_name: &'a str,
}

/// What a Human message shows, before a renderer escapes and limits it. Every string is the
/// raw text, on one line except a connector event's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The transition's kind.
    pub kind: TransitionKind,
    /// The alert's severity at this transition.
    pub severity: Severity,
    /// The style.
    pub style: FormatStyle,
    /// The rule's name, prefixed for a correction: `Updated: Big trades`.
    pub title: String,
    /// One line about the fact: `Taker buy: 125,000 Yes at 0.50 for $62,500.00`.
    pub headline: String,
    /// The format's fields with their values; `compact` leaves out unknown ones.
    pub fields: Vec<LayoutField>,
    /// The connector event's `url`.
    pub link: Option<String>,
    /// The "Open in PolyZing" link, present only when `PUBLIC_URL` is set.
    pub open: Option<String>,
    /// When the transition was committed.
    pub at: UtcMillis,
}

/// One field of a [`Layout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutField {
    /// What the value is: `Notional`.
    pub label: String,
    /// The value for people: `$62,500.00`, `unknown` for an unknown one.
    pub value: String,
}

/// The layout of `alert` in `format`, linking to PolyZing when `public_url` is set.
///
/// # Errors
///
/// [`RenderError`] when the facts do not match the trigger kind's catalog.
pub fn layout(
    alert: &HumanAlert<'_>,
    format: &HumanFormat,
    public_url: Option<&Url>,
) -> Result<Layout, RenderError> {
    let transition = alert.transition;
    let facts = Facts(&transition.facts);
    let mut fields = Vec::with_capacity(format.fields.len());
    for field in &format.fields {
        let value = field_value(&facts, field)?;
        match (value, format.style) {
            (Some(value), _) => fields.push(LayoutField {
                label: label(field),
                value,
            }),
            (None, FormatStyle::Detailed) => fields.push(LayoutField {
                label: label(field),
                value: UNKNOWN.to_owned(),
            }),
            (None, FormatStyle::Compact) => {}
        }
    }
    let link = match alert.trigger {
        TriggerKind::Connector => facts.optional_text("url")?.map(single_line),
        _ => None,
    };
    Ok(Layout {
        kind: transition.kind,
        severity: transition.severity,
        style: format.style,
        title: title(transition.kind, alert.rule_name),
        headline: headline(alert.trigger, &facts)?,
        fields,
        link,
        open: public_url.map(|base| alert_link(base, transition.alert_id)),
        at: transition.at,
    })
}

/// The alert's page in the web app: `<PUBLIC_URL>/alerts/<alert id>`.
#[must_use]
pub fn alert_link(public_url: &Url, alert: AlertId) -> String {
    format!("{}/alerts/{alert}", base(public_url))
}

/// The inbox in the web app: `<PUBLIC_URL>/`.
#[must_use]
pub fn inbox_link(public_url: &Url) -> String {
    format!("{}/", base(public_url))
}

fn base(public_url: &Url) -> &str {
    public_url.as_str().trim_end_matches('/')
}

/// What a digest message shows: its members grouped by rule, then by wallet or market
/// (A §7.7), cut at the destination's `digest_max_items`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestLayout {
    /// `Digest: 3 alerts`.
    pub title: String,
    /// The highest severity among the members.
    pub severity: Severity,
    /// The members shown, by rule, in the order each rule first appears.
    pub sections: Vec<DigestSection>,
    /// How many members were left out: "and N more".
    pub more: usize,
    /// The inbox link, present only when `PUBLIC_URL` is set.
    pub open: Option<String>,
}

/// One rule's members in a [`DigestLayout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestSection {
    /// The rule's name.
    pub rule: String,
    /// One line per member: its wallet or market, shortened, and its headline, prefixed for a
    /// correction.
    pub lines: Vec<String>,
}

/// The layout of a digest of `members`, showing at most `max_items` of them.
///
/// # Errors
///
/// [`RenderError::EmptyDigest`] for no member (an empty window sends nothing), else as
/// [`layout`].
pub fn digest_layout(
    members: &[HumanAlert<'_>],
    max_items: NonZeroUsize,
    public_url: Option<&Url>,
) -> Result<DigestLayout, RenderError> {
    let severity = members
        .iter()
        .map(|member| member.transition.severity)
        .max()
        .ok_or(RenderError::EmptyDigest)?;
    let mut rules: Vec<RuleMembers<'_>> = Vec::new();
    for member in members {
        let facts = Facts(&member.transition.facts);
        let group = group_key(&facts);
        let about = if group.is_empty() {
            String::new()
        } else {
            format!("{} · ", short_id(&group))
        };
        let line = format!(
            "{about}{}{}",
            prefix(member.transition.kind),
            headline(member.trigger, &facts)?
        );
        let rule = member.transition.rule_id;
        match rules.iter_mut().find(|members| members.rule == rule) {
            Some(members) => members.lines.push((group, line)),
            None => rules.push(RuleMembers {
                rule,
                name: member.rule_name,
                lines: vec![(group, line)],
            }),
        }
    }
    let mut room = max_items.get();
    let mut sections = Vec::new();
    for RuleMembers {
        name, mut lines, ..
    } in rules
    {
        if room == 0 {
            break;
        }
        lines.sort_by(|a, b| a.0.cmp(&b.0));
        let shown: Vec<String> = lines.into_iter().take(room).map(|(_, line)| line).collect();
        room -= shown.len();
        sections.push(DigestSection {
            rule: single_line(name),
            lines: shown,
        });
    }
    let shown: usize = sections.iter().map(|section| section.lines.len()).sum();
    let noun = if members.len() == 1 {
        "alert"
    } else {
        "alerts"
    };
    Ok(DigestLayout {
        title: format!("Digest: {} {noun}", members.len()),
        severity,
        sections,
        more: members.len() - shown,
        open: public_url.map(inbox_link),
    })
}

/// One rule's digest members, each with its group key and line.
struct RuleMembers<'a> {
    rule: RuleId,
    name: &'a str,
    lines: Vec<(String, String)>,
}

/// The wallet a member is about, else its market: members of one rule sort by it, so a
/// wallet's or a market's alerts sit together.
fn group_key(facts: &Facts<'_>) -> String {
    ["wallet", "market"]
        .into_iter()
        .find_map(|key| facts.0.get(key).and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned()
}

/// `0x1111…1111` for a long id; shorter text as it is.
fn short_id(id: &str) -> String {
    let count = id.chars().count();
    if count <= 14 {
        return single_line(id);
    }
    let head: String = id.chars().take(6).collect();
    let tail: String = id.chars().skip(count - 4).collect();
    single_line(&format!("{head}\u{2026}{tail}"))
}

const UNKNOWN: &str = "unknown";

const fn prefix(kind: TransitionKind) -> &'static str {
    match kind {
        TransitionKind::Fired => "",
        TransitionKind::Updated => "Updated: ",
        TransitionKind::Cleared => "Cleared: ",
        TransitionKind::Retracted => "Retracted: ",
    }
}

fn title(kind: TransitionKind, rule_name: &str) -> String {
    format!("{}{}", prefix(kind), single_line(rule_name))
}

fn headline(kind: TriggerKind, facts: &Facts<'_>) -> Result<String, RenderError> {
    Ok(match kind {
        TriggerKind::Trade => format!(
            "{} {}: {} at {} for {}",
            capitalized(facts.text("role")?),
            facts.text("side")?,
            holding(facts, "size")?,
            price(facts.decimal("price")?),
            usd(facts.decimal("notional_usd")?),
        ),
        TriggerKind::PositionChanged => format!(
            "{}: {} to {}",
            capitalized(&facts.text("action")?.replace('_', " ")),
            shares(facts.decimal("size_before")?),
            holding(facts, "size")?,
        ),
        TriggerKind::BookPriceMove => {
            let now = facts.decimal("price")?;
            let before = facts.decimal("reference_price")?;
            format!(
                "Price {} {} to {} from {} within {}",
                direction(now, before),
                price(facts.decimal("move")?.saturating_abs()),
                price(now),
                price(before),
                facts.text("window")?,
            )
        }
        TriggerKind::BookDepthChange => {
            let now = facts.decimal("depth_usd")?;
            let before = facts.decimal("reference_depth_usd")?;
            format!(
                "{} depth {} to {} from {} within {}",
                capitalized(facts.text("side")?),
                direction(now, before),
                usd(now),
                usd(before),
                facts.text("window")?,
            )
        }
        TriggerKind::MarketCreated => {
            format!(
                "New market: {}",
                single_line(facts.text("market_question")?)
            )
        }
        TriggerKind::MarketResolution => {
            let stage = match facts.text("stage")? {
                "proposed" => "Resolution proposed",
                "disputed" => "Resolution disputed",
                "resolved" => "Resolved",
                "closed" => "Market closed",
                _ => return Err(RenderError::BadFact("stage".to_owned())),
            };
            match facts.optional_text("market_outcome")? {
                Some(outcome) => format!("{stage}: {}", single_line(outcome)),
                None => stage.to_owned(),
            }
        }
        TriggerKind::Connector | TriggerKind::System => single_line(facts.text("title")?),
    })
}

/// `125,000 Yes`, or `125,000 shares` when the outcome is unknown.
fn holding(facts: &Facts<'_>, key: &'static str) -> Result<String, RenderError> {
    let size = shares(facts.decimal(key)?);
    Ok(match facts.optional_text("market_outcome")? {
        Some(outcome) => format!("{size} {}", single_line(outcome)),
        None => format!("{size} shares"),
    })
}

const fn direction(now: i64, before: i64) -> &'static str {
    if now < before { "fell" } else { "rose" }
}

fn label(field: &FieldId) -> String {
    let fixed = match field {
        FieldId::Wallet => "Wallet",
        FieldId::Market => "Market",
        FieldId::Token => "Token",
        FieldId::Source => "Source",
        FieldId::TradeRole => "Role",
        FieldId::TradeSide => "Side",
        FieldId::TradePrice => "Price",
        FieldId::TradeSize => "Size",
        FieldId::TradeNotionalUsd => "Notional",
        FieldId::FillNotionalUsd => "Fill notional",
        FieldId::FillPrice => "Fill price",
        FieldId::FillSize => "Fill size",
        FieldId::FillSide => "Fill side",
        FieldId::PositionAction => "Action",
        FieldId::PositionSize => "Position",
        FieldId::PositionCostUsd => "Position cost",
        FieldId::PositionChangePct => "Change",
        FieldId::WalletIsNew => "New wallet",
        FieldId::MarketNegRisk => "Neg risk",
        FieldId::MarketQuestion => "Question",
        FieldId::MarketOutcome => "Outcome",
        FieldId::MarketTags => "Market tags",
        FieldId::MarketEndDate => "Ends",
        FieldId::MarketStage => "Stage",
        FieldId::EventKind => "Kind",
        FieldId::EventSeverity => "Event severity",
        FieldId::EventTitle => "Title",
        FieldId::EventBody => "Body",
        FieldId::EventTags => "Tags",
        FieldId::EventAmount(name) => return format!("Amount {name}"),
    };
    fixed.to_owned()
}

/// The value of `field` for people, or `None` when it is unknown.
fn field_value(facts: &Facts<'_>, field: &FieldId) -> Result<Option<String>, RenderError> {
    let key = field.facts_key();
    let value = match field {
        FieldId::EventAmount(name) => match facts.get(key)? {
            Value::Object(amounts) => amounts.get(name.as_str()).unwrap_or(&Value::Null),
            _ => return Err(RenderError::BadFact(key.to_owned())),
        },
        _ => facts.get(key)?,
    };
    if value.is_null() {
        return Ok(None);
    }
    let bad = || RenderError::BadFact(key.to_owned());
    let text = || value.as_str().ok_or_else(bad);
    Ok(Some(match field.field_type() {
        FieldType::Usd | FieldType::SignedUsd => usd(decimal(text()?).ok_or_else(bad)?),
        FieldType::Price => price(decimal(text()?).ok_or_else(bad)?),
        FieldType::Shares => shares(decimal(text()?).ok_or_else(bad)?),
        FieldType::Pct => {
            let pct = text()?;
            parse_strict::<Bps>(pct).map_err(|_| bad())?;
            format!("{pct}%")
        }
        FieldType::Bool => match value.as_bool().ok_or_else(bad)? {
            true => "yes".to_owned(),
            false => "no".to_owned(),
        },
        FieldType::Time => day_and_minute(text()?).ok_or_else(bad)?,
        FieldType::TagSet => {
            let tags = value.as_array().ok_or_else(bad)?;
            let names = tags
                .iter()
                .map(|tag| tag.as_str().map(single_line))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(bad)?;
            if names.is_empty() {
                "none".to_owned()
            } else {
                names.join(", ")
            }
        }
        FieldType::Text if *field == FieldId::EventBody => multi_line(text()?),
        FieldType::Text | FieldType::Enum(_) | FieldType::Id(_) => single_line(text()?),
    }))
}

/// `2025-12-02 00:00 UTC` for an RFC 3339 time.
fn day_and_minute(text: &str) -> Option<String> {
    let canonical = format_rfc3339(parse_rfc3339(text).ok()?).ok()?;
    Some(format!(
        "{} {} UTC",
        canonical.get(..10)?,
        canonical.get(11..16)?
    ))
}

/// The facts of one transition, read by key.
struct Facts<'a>(&'a Map<String, Value>);

impl Facts<'_> {
    fn get(&self, key: &str) -> Result<&Value, RenderError> {
        self.0
            .get(key)
            .ok_or_else(|| RenderError::MissingFact(key.to_owned()))
    }

    fn text(&self, key: &str) -> Result<&str, RenderError> {
        self.get(key)?
            .as_str()
            .ok_or_else(|| RenderError::BadFact(key.to_owned()))
    }

    fn optional_text(&self, key: &str) -> Result<Option<&str>, RenderError> {
        match self.get(key)? {
            Value::Null => Ok(None),
            Value::String(text) => Ok(Some(text)),
            _ => Err(RenderError::BadFact(key.to_owned())),
        }
    }

    /// A decimal fact in micro-units.
    fn decimal(&self, key: &str) -> Result<i64, RenderError> {
        decimal(self.text(key)?).ok_or_else(|| RenderError::BadFact(key.to_owned()))
    }
}

fn decimal(text: &str) -> Option<i64> {
    parse_strict::<SignedUsdc>(text)
        .ok()
        .map(SignedUsdc::as_micros)
}

/// `$62,500.00`, `-$0.25`, `$1.234567`: dollars with every significant place, at least two.
#[must_use]
pub fn usd(micros: i64) -> String {
    let sign = if micros < 0 { "-" } else { "" };
    format!("{sign}${}", grouped(micros.unsigned_abs(), 2))
}

/// `0.50`, `0.425`: a price with every significant place, at least two.
#[must_use]
pub fn price(micros: i64) -> String {
    signed(micros, 2)
}

/// `125,000`, `12.5`: shares with every significant place.
#[must_use]
pub fn shares(micros: i64) -> String {
    signed(micros, 0)
}

fn signed(micros: i64, min_places: usize) -> String {
    let sign = if micros < 0 { "-" } else { "" };
    format!("{sign}{}", grouped(micros.unsigned_abs(), min_places))
}

/// `micros` millionths with thousands separators and the fraction's trailing zeros dropped
/// down to `min_places`. Exact: no rounding.
fn grouped(micros: u64, min_places: usize) -> String {
    let whole = (micros / 1_000_000).to_string();
    let mut fraction = format!("{:06}", micros % 1_000_000);
    while fraction.len() > min_places && fraction.ends_with('0') {
        fraction.pop();
    }
    let mut out = String::with_capacity(whole.len() + whole.len() / 3 + fraction.len() + 1);
    for (index, digit) in whole.chars().enumerate() {
        if index > 0 && (whole.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    if !fraction.is_empty() {
        out.push('.');
        out.push_str(&fraction);
    }
    out
}

fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}
