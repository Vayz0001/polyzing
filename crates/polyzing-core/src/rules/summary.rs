//! One-line human summaries of rules for lists and validation replies.
//!
//! A summary reads the rule as written, so it works for any parsed body: `Taker trades in 1
//! market where trade.notional_usd > 50000; at most once per 5m per wallet; severity info,
//! critical if trade.notional_usd > 1000000; 1 route`.

use crate::rules::ast::{
    BookPrice, Condition, Direction, Frequency, FrequencyMode, Leaf, RoleParam, RuleBody,
    SeveritySpec, Subjects, Trigger, TriggerSide,
};
use crate::rules::catalog::{Op, TriggerKind};
use serde_json::Value;

/// The rule in one line: trigger and subjects, `where`, frequency, severity and routes.
#[must_use]
pub fn summary(body: &RuleBody) -> String {
    let mut what = trigger(&body.trigger);
    if let Some(condition) = &body.condition {
        what.push_str(" where ");
        what.push_str(&condition_text(condition, false));
    }
    let parts = [
        what,
        frequency(body.frequency.as_ref()),
        severity(body.severity.as_ref(), body.trigger.kind),
        routes(body.routes.as_deref().map(<[_]>::len)),
    ];
    parts.join("; ")
}

fn trigger(trigger: &Trigger) -> String {
    let subjects = subjects(trigger);
    let head = match trigger.kind {
        TriggerKind::Trade => {
            let noun = match trigger.side {
                Some(TriggerSide::Buy) => "buys",
                Some(TriggerSide::Sell) => "sells",
                _ => "trades",
            };
            match trigger.role {
                Some(RoleParam::Taker) => format!("Taker {noun}"),
                Some(RoleParam::Maker) => format!("Maker {noun}"),
                Some(RoleParam::Either) | None => capitalized(noun),
            }
        }
        TriggerKind::PositionChanged => match &trigger.actions {
            Some(actions) => {
                let names: Vec<_> = actions.iter().map(|action| action.as_str()).collect();
                format!("Position changes ({})", names.join(", "))
            }
            None => "Position changes".to_owned(),
        },
        TriggerKind::BookPriceMove => {
            let price = match trigger.price {
                Some(BookPrice::BestAsk) => "Best ask",
                _ => "Best bid",
            };
            let moves = match trigger.direction {
                Some(Direction::Up) => "rises",
                Some(Direction::Down) => "falls",
                _ => "moves",
            };
            let delta = trigger
                .delta
                .map_or_else(String::new, |delta| plain(&delta.to_string()));
            format!("{price} {moves} {delta}{}", window(trigger))
        }
        TriggerKind::BookDepthChange => {
            let side = match trigger.side {
                Some(TriggerSide::Ask) => "Ask",
                _ => "Bid",
            };
            let width = trigger
                .band
                .map_or_else(String::new, |band| plain(&band.width.to_string()));
            let change = match trigger.direction {
                Some(Direction::Shrink) => "shrinks",
                _ => "grows",
            };
            let delta = trigger
                .delta_usd
                .map_or_else(String::new, |delta| plain(&delta.to_string()));
            format!(
                "{side} depth within {width} of best {change} by ${delta}{}",
                window(trigger)
            )
        }
        TriggerKind::MarketCreated => "New markets".to_owned(),
        TriggerKind::MarketResolution => match &trigger.stages {
            Some(stages) => {
                let names: Vec<_> = stages.iter().map(|stage| stage.as_str()).collect();
                format!("Market resolutions ({})", names.join(", "))
            }
            None => "Market resolutions".to_owned(),
        },
        TriggerKind::Connector | TriggerKind::System => {
            let noun = if trigger.kind == TriggerKind::System {
                "System events"
            } else {
                "Events"
            };
            match &trigger.event_kinds {
                Some(kinds) => {
                    let names: Vec<_> = kinds.iter().map(ToString::to_string).collect();
                    format!("{noun} {}", names.join(", "))
                }
                None => noun.to_owned(),
            }
        }
    };
    subjects
        .into_iter()
        .fold(head, |text, subject| text + " " + &subject)
}

fn window(trigger: &Trigger) -> String {
    trigger
        .window
        .map_or_else(String::new, |window| format!(" within {window}"))
}

/// The trigger's subject selectors as phrases, in a fixed order.
fn subjects(trigger: &Trigger) -> Vec<String> {
    let selectors = [
        (&trigger.wallets, "by", "wallet"),
        (&trigger.markets, "in", "market"),
        (&trigger.tokens, "on", "token"),
        (&trigger.tags, "tagged", "tag"),
        (&trigger.sources, "from", "source"),
    ];
    selectors
        .into_iter()
        .filter_map(|(subjects, word, noun)| {
            Some(match subjects.as_ref()? {
                Subjects::Any => format!("{word} any {noun}"),
                Subjects::List(list) => format!("{word} {noun}s in {list}"),
                Subjects::Ids(ids) if noun == "tag" && ids.len() <= 3 => {
                    format!("{word} {}", ids.join(", "))
                }
                Subjects::Ids(ids) => {
                    let plural = if ids.len() == 1 { "" } else { "s" };
                    format!("{word} {} {noun}{plural}", ids.len())
                }
            })
        })
        .collect()
}

fn condition_text(condition: &Condition, nested: bool) -> String {
    let group = |children: &[Condition], joiner: &str| {
        let parts: Vec<_> = children
            .iter()
            .map(|child| condition_text(child, true))
            .collect();
        let text = parts.join(joiner);
        if nested && children.len() > 1 {
            format!("({text})")
        } else {
            text
        }
    };
    match condition {
        Condition::All(children) => group(children, " and "),
        Condition::Any(children) => group(children, " or "),
        Condition::Not(child) => format!("not ({})", condition_text(child, false)),
        Condition::Leaf(leaf) => leaf_text(leaf),
    }
}

fn leaf_text(leaf: &Leaf) -> String {
    let op = match leaf.op {
        Op::Eq => "=",
        Op::Ne => "!=",
        Op::Gt => ">",
        Op::Gte => ">=",
        Op::Lt => "<",
        Op::Lte => "<=",
        Op::Between => "between",
        Op::CrossesAbove => "crosses above",
        Op::CrossesBelow => "crosses below",
        Op::In => "in",
        Op::NotIn => "not in",
        Op::ContainsAny => "contains any of",
        Op::ContainsAll => "contains all of",
        Op::ContainsNone => "contains none of",
        Op::ContainsText => "contains",
        Op::StartsWith => "starts with",
        Op::Glob => "matches",
        Op::Before => "before",
        Op::After => "after",
        Op::Within => "within",
        Op::IsTrue => "is true",
        Op::IsFalse => "is false",
    };
    let quoted = matches!(leaf.op, Op::ContainsText | Op::StartsWith | Op::Glob);
    match &leaf.value {
        Some(value) => format!("{} {op} {}", leaf.field, value_text(value, quoted)),
        None => format!("{} {op}", leaf.field),
    }
}

fn value_text(value: &Value, quoted: bool) -> String {
    match value {
        Value::String(text) if quoted => format!("{text:?}"),
        Value::String(text) => text.clone(),
        Value::Array(items) => {
            let parts: Vec<_> = items.iter().map(|item| value_text(item, quoted)).collect();
            format!("[{}]", parts.join(", "))
        }
        other => other.to_string(),
    }
}

fn frequency(frequency: Option<&Frequency>) -> String {
    let Some(frequency) = frequency else {
        return "every time".to_owned();
    };
    let mut text = match (frequency.mode, frequency.window) {
        (FrequencyMode::EveryTime, _) => "every time".to_owned(),
        (FrequencyMode::Once, _) => "once".to_owned(),
        (FrequencyMode::Cooldown, Some(window)) => format!("at most once per {window}"),
        (FrequencyMode::Cooldown, None) => "cooldown".to_owned(),
    };
    if !frequency.group_by.is_empty() {
        let keys: Vec<_> = frequency.group_by.iter().map(|key| key.as_str()).collect();
        text.push_str(&format!(" per {}", keys.join(", ")));
    }
    if let Some(max) = frequency.max_fires {
        text.push_str(&format!(", at most {max} fires"));
    }
    if let Some(age) = frequency.max_age {
        text.push_str(&format!(", max age {age}"));
    }
    text
}

fn severity(severity: Option<&SeveritySpec>, kind: TriggerKind) -> String {
    match severity {
        None if matches!(kind, TriggerKind::Connector | TriggerKind::System) => {
            "severity from event".to_owned()
        }
        None => "severity info".to_owned(),
        Some(SeveritySpec::Fixed(level)) => format!("severity {level}"),
        Some(SeveritySpec::FromEvent) => "severity from event".to_owned(),
        Some(SeveritySpec::Tiered(tiered)) => {
            tiered
                .tiers
                .iter()
                .fold(format!("severity {}", tiered.default), |text, tier| {
                    format!(
                        "{text}, {} if {}",
                        tier.level,
                        condition_text(&tier.when, false)
                    )
                })
        }
    }
}

fn routes(count: Option<usize>) -> String {
    match count {
        None => "auto routes".to_owned(),
        Some(0) => "no destination routes (inbox, SSE and pull)".to_owned(),
        Some(1) => "1 route".to_owned(),
        Some(count) => format!("{count} routes"),
    }
}

/// A decimal without trailing zeros: `20000.000000` is `20000`, `0.050000` is `0.05`.
fn plain(decimal: &str) -> String {
    if decimal.contains('.') {
        decimal
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    } else {
        decimal.to_owned()
    }
}

fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}
