//! U15a: renderer goldens, Discord limits, escaping and the silent flag.
//! U49 (milestone 3): Slack and ntfy body goldens.
//!
//! The `alert_*.json` goldens are files in docs/openapi/examples, documented in
//! docs/openapi.yaml; U00b3's payload test checks them against docs/openapi/payloads.schema.json. After a deliberate
//! payload change, run the tests with UPDATE_GOLDENS=1 to rewrite them, then review the diff.
//! The Human goldens are inline below.

use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationClass;
use polyzing_core::event::alert::{AlertTransition, TransitionKind, alert_id, transition_id};
use polyzing_core::ids::{DestinationId, RuleId, RuleVersion, TenantId};
use polyzing_core::render::discord::{self, DiscordMessage};
use polyzing_core::render::escape::{markdown, truncate};
use polyzing_core::render::format::{
    HumanAlert, HumanFormat, MachineFormat, RenderError, RenderSpec, default_fields, notify,
    pinged, price, shares, usd,
};
use polyzing_core::render::{json, text};
use polyzing_core::rules::ast::{
    DeliveryMode, FormatStyle, Mention, MentionId, RouteFormat, RouteQuiet,
};
use polyzing_core::rules::catalog::{FieldId, TriggerKind, example_envelope, example_facts};
use polyzing_core::rules::compile::CompiledRoute;
use polyzing_core::rules::policy::Notify;
use polyzing_core::severity::Severity;
use serde_json::{Map, Value, json};
use url::Url;
use uuid::Uuid;

const UUID: Uuid = Uuid::from_u128(0x0190_f0e4_b9a8_7c3d_8e2f_1a2b_3c4d_5e6f);
/// 2025-11-30T12:00:01.000Z, a second after the example events.
const FIRED_AT: UtcMillis = UtcMillis::from_millis(1_764_504_001_000);
/// A minute later.
const CORRECTED_AT: UtcMillis = UtcMillis::from_millis(1_764_504_061_000);

const KINDS: [TriggerKind; 8] = TriggerKind::ALL;
const STYLES: [FormatStyle; 2] = [FormatStyle::Compact, FormatStyle::Detailed];

#[cfg(test)]
fn rule() -> RuleId {
    RuleId::from_uuid(UUID)
}

#[cfg(test)]
fn version(n: u32) -> RuleVersion {
    RuleVersion::new(n).unwrap()
}

/// Transition `n` of the example alert of `kind`, of type `what`, with `facts`.
#[cfg(test)]
fn transition_with(
    kind: TriggerKind,
    what: TransitionKind,
    n: u32,
    severity: Severity,
    facts: Map<String, Value>,
) -> AlertTransition {
    let fact = example_envelope(kind).unwrap().fact_key;
    let alert = alert_id(TenantId::from_uuid(UUID), rule(), &fact);
    let n = NonZeroU32::new(n).unwrap();
    AlertTransition {
        alert_id: alert,
        id: transition_id(alert, n),
        n,
        kind: what,
        at: if n.get() == 1 { FIRED_AT } else { CORRECTED_AT },
        rule_id: rule(),
        rule_version: version(3),
        severity,
        facts,
        corrects: None,
    }
}

/// The severity each example rule gives its alerts.
const fn severity_of(kind: TriggerKind) -> Severity {
    match kind {
        TriggerKind::Trade | TriggerKind::BookPriceMove | TriggerKind::Connector => Severity::Warn,
        TriggerKind::MarketResolution | TriggerKind::System => Severity::Error,
        TriggerKind::PositionChanged
        | TriggerKind::BookDepthChange
        | TriggerKind::MarketCreated => Severity::Info,
    }
}

#[cfg(test)]
fn fired(kind: TriggerKind) -> AlertTransition {
    transition_with(
        kind,
        TransitionKind::Fired,
        1,
        severity_of(kind),
        example_facts(kind).unwrap(),
    )
}

/// A late fill: three fills where the firing saw two.
#[cfg(test)]
fn updated_trade() -> AlertTransition {
    let mut facts = example_facts(TriggerKind::Trade).unwrap();
    facts.insert("fills".into(), 3.into());
    facts.insert("size".into(), "150000.000000".into());
    facts.insert("notional_usd".into(), "75000.000000".into());
    transition_with(
        TriggerKind::Trade,
        TransitionKind::Updated,
        2,
        Severity::Warn,
        facts,
    )
}

/// The price came back: the detector's cleared edge.
#[cfg(test)]
fn cleared_price_move() -> AlertTransition {
    let mut facts = example_facts(TriggerKind::BookPriceMove).unwrap();
    facts.insert("edge".into(), "cleared".into());
    facts.insert("price".into(), "0.470000".into());
    facts.insert("move".into(), "0.010000".into());
    transition_with(
        TriggerKind::BookPriceMove,
        TransitionKind::Cleared,
        2,
        Severity::Warn,
        facts,
    )
}

/// A reorg dropped the trade before its firing was sent: the retraction names it.
#[cfg(test)]
fn retracted_trade() -> AlertTransition {
    let mut retracted = transition_with(
        TriggerKind::Trade,
        TransitionKind::Retracted,
        2,
        Severity::Warn,
        example_facts(TriggerKind::Trade).unwrap(),
    );
    retracted.corrects = Some(fired(TriggerKind::Trade).id);
    retracted
}

const fn rule_name(kind: TriggerKind) -> &'static str {
    match kind {
        TriggerKind::Trade => "Big trades",
        TriggerKind::PositionChanged => "Wallet opens",
        TriggerKind::BookPriceMove => "Price drops",
        TriggerKind::BookDepthChange => "Bid wall",
        TriggerKind::MarketCreated => "New weather markets",
        TriggerKind::MarketResolution => "Resolving markets",
        TriggerKind::Connector => "App fills",
        TriggerKind::System => "System warnings",
    }
}

#[cfg(test)]
fn human(transition: &AlertTransition, kind: TriggerKind) -> HumanAlert<'_> {
    HumanAlert {
        transition,
        trigger: kind,
        rule_name: rule_name(kind),
    }
}

#[cfg(test)]
fn style_format(kind: TriggerKind, style: FormatStyle) -> HumanFormat {
    HumanFormat {
        style,
        fields: default_fields(kind, style),
    }
}

#[cfg(test)]
fn public_url() -> Url {
    Url::parse("https://polyzing.example.com/").unwrap()
}

/// Every transition the goldens cover, by name, with its trigger kind.
#[cfg(test)]
fn transitions() -> Vec<(String, TriggerKind, AlertTransition)> {
    let mut all: Vec<_> = KINDS
        .into_iter()
        .map(|kind| (format!("fired {kind}"), kind, fired(kind)))
        .collect();
    all.push(("updated trade".into(), TriggerKind::Trade, updated_trade()));
    all.push((
        "cleared book.price_move".into(),
        TriggerKind::BookPriceMove,
        cleared_price_move(),
    ));
    all.push((
        "retracted trade".into(),
        TriggerKind::Trade,
        retracted_trade(),
    ));
    all
}

#[cfg(test)]
fn discord_json(message: &DiscordMessage) -> String {
    serde_json::to_string_pretty(message).unwrap()
}

#[cfg(test)]
fn style_name(style: FormatStyle) -> &'static str {
    match style {
        FormatStyle::Compact => "compact",
        FormatStyle::Detailed => "detailed",
    }
}

/// Every transition in both styles as plain text.
#[cfg(test)]
fn text_catalogue() -> String {
    let mut out = String::new();
    for (name, kind, transition) in transitions() {
        for style in STYLES {
            let format = style_format(kind, style);
            let rendered = text::alert(&human(&transition, kind), &format, None).unwrap();
            out.push_str(&format!("== {name} {}\n{rendered}\n", style_name(style)));
        }
    }
    out
}

/// Every transition in both styles as Discord JSON, one line each.
#[cfg(test)]
fn discord_catalogue() -> String {
    let mut out = String::new();
    for (name, kind, transition) in transitions() {
        for style in STYLES {
            let format = style_format(kind, style);
            let message =
                discord::alert(&human(&transition, kind), &format, None, Notify::Push, None)
                    .unwrap();
            let line = serde_json::to_string(&message).unwrap();
            out.push_str(&format!("== {name} {}\n{line}\n", style_name(style)));
        }
    }
    out
}

#[cfg(test)]
fn trade_with_mention() -> DiscordMessage {
    let transition = fired(TriggerKind::Trade);
    discord::alert(
        &human(&transition, TriggerKind::Trade),
        &style_format(TriggerKind::Trade, FormatStyle::Compact),
        Some(&ping(None)),
        Notify::Push,
        Some(&public_url()),
    )
    .unwrap()
}

/// Pings one role and one user at or above `min_severity`.
#[cfg(test)]
fn ping(min_severity: Option<Severity>) -> Mention {
    Mention {
        roles: vec!["123456789012345678".parse::<MentionId>().unwrap()],
        users: vec!["223456789012345678".parse::<MentionId>().unwrap()],
        min_severity,
    }
}

/// The digest members: two rules, the first with two wallets, out of order.
#[cfg(test)]
fn digest_members() -> Vec<AlertTransition> {
    let mut other_wallet = example_facts(TriggerKind::Trade).unwrap();
    other_wallet.insert(
        "wallet".into(),
        "0x2222222222222222222222222222222222222222".into(),
    );
    let mut position = fired(TriggerKind::PositionChanged);
    position.rule_id = RuleId::from_uuid(Uuid::from_u128(7));
    vec![
        transition_with(
            TriggerKind::Trade,
            TransitionKind::Fired,
            1,
            Severity::Warn,
            other_wallet,
        ),
        position,
        fired(TriggerKind::Trade),
        updated_trade(),
    ]
}

#[cfg(test)]
fn digest_humans(members: &[AlertTransition]) -> Vec<HumanAlert<'_>> {
    members
        .iter()
        .map(|member| {
            let kind = if member.facts.contains_key("action") {
                TriggerKind::PositionChanged
            } else {
                TriggerKind::Trade
            };
            human(member, kind)
        })
        .collect()
}

#[cfg(test)]
fn items(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

/// Asserts `actual` equals the inline golden `name`, first writing it to the directory in
/// U15A_DUMP when that is set.
#[cfg(test)]
fn inline_golden(name: &str, actual: &str, expected: &str) {
    if let Some(dir) = std::env::var_os("U15A_DUMP") {
        std::fs::write(PathBuf::from(dir).join(name), actual).unwrap();
    }
    assert_eq!(actual, expected, "{name}");
}

/// Compares `value`, pretty-printed, with the example file `name` byte for byte.
#[cfg(test)]
fn golden_file(name: &str, value: &Value) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/openapi/examples")
        .join(format!("{name}.json"));
    let rendered = serde_json::to_string_pretty(value).unwrap() + "\n";
    if std::env::var_os("UPDATE_GOLDENS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    let expected = std::fs::read_to_string(&path).expect("golden file; UPDATE_GOLDENS=1 writes it");
    assert_eq!(rendered, expected, "{name}");
}

const PLAIN: MachineFormat = MachineFormat {
    include_event: false,
};
const WITH_EVENT: MachineFormat = MachineFormat {
    include_event: true,
};

#[test]
fn alert_examples_equal_their_goldens_for_every_transition_type_and_trigger_kind() {
    let connector = example_envelope(TriggerKind::Connector).unwrap();
    let mut examples: Vec<(String, Value)> = KINDS
        .into_iter()
        .map(|kind| {
            let name = format!("alert_fired_{}", kind.as_str().replace('.', "_"));
            // Raw forwarding: a connector rule routed with include_event (A §7.5).
            let (format, event) = match kind {
                TriggerKind::Connector => (WITH_EVENT, Some(&connector)),
                _ => (PLAIN, None),
            };
            (
                name,
                json::alert_payload(&fired(kind), format, event).unwrap(),
            )
        })
        .collect();
    for (name, transition) in [
        ("alert_updated_trade", updated_trade()),
        ("alert_cleared_book_price_move", cleared_price_move()),
        ("alert_retracted_trade", retracted_trade()),
    ] {
        examples.push((
            name.into(),
            json::alert_payload(&transition, PLAIN, None).unwrap(),
        ));
    }
    let types: Vec<&str> = examples
        .iter()
        .map(|(_, payload)| payload["type"].as_str().unwrap())
        .collect();
    for kind in TransitionKind::ALL {
        assert!(types.contains(&kind.type_name()), "{kind:?}");
    }
    for (name, payload) in &examples {
        golden_file(name, payload);
    }
    assert_eq!(examples.len(), 11);
}

#[test]
fn machine_payloads_carry_the_full_facts_and_the_event_only_when_included() {
    let transition = fired(TriggerKind::Connector);
    let event = example_envelope(TriggerKind::Connector).unwrap();
    let plain = json::alert_payload(&transition, PLAIN, Some(&event)).unwrap();
    assert!(plain.get("event").is_none());
    assert_eq!(plain["facts"], Value::Object(transition.facts.clone()));
    let with_event = json::alert_payload(&transition, WITH_EVENT, Some(&event)).unwrap();
    assert_eq!(with_event["event"]["type"], "connector");
    assert_eq!(
        json::alert_payload(&transition, WITH_EVENT, None),
        Err(RenderError::MissingEvent)
    );
    // The body is the payload as compact JSON with sorted keys.
    let body = json::alert_body(&transition, PLAIN, None).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), plain);
    assert!(!body.contains(&b'\n'));
    assert!(body.starts_with(br#"{"alert_id":"alr_"#));
}

#[test]
fn text_goldens_cover_every_transition_type_style_and_trigger_kind() {
    inline_golden("TEXT_GOLDEN", &text_catalogue(), TEXT_GOLDEN);
}

#[test]
fn discord_goldens_cover_every_transition_type_style_and_trigger_kind() {
    inline_golden("DISCORD_GOLDEN", &discord_catalogue(), DISCORD_GOLDEN);
    inline_golden(
        "DISCORD_TRADE_GOLDEN",
        &discord_json(&trade_with_mention()),
        DISCORD_TRADE_GOLDEN,
    );
}

#[cfg(test)]
fn human_part(spec: RenderSpec) -> HumanFormat {
    match spec {
        RenderSpec::Human(format) => Some(format),
        RenderSpec::Machine(_) => None,
    }
    .unwrap()
}

#[cfg(test)]
fn machine_part(spec: RenderSpec) -> MachineFormat {
    match spec {
        RenderSpec::Machine(format) => Some(format),
        RenderSpec::Human(_) => None,
    }
    .unwrap()
}

#[test]
fn two_formats_render_one_human_alert_differently_and_never_touch_the_machine_payload() {
    let transition = fired(TriggerKind::Trade);
    let alert = human(&transition, TriggerKind::Trade);
    let wallet_first = RouteFormat {
        style: Some(FormatStyle::Detailed),
        fields: Some(vec![FieldId::Wallet, FieldId::TradeNotionalUsd]),
        include_event: None,
    };
    let price_only = RouteFormat {
        style: Some(FormatStyle::Compact),
        fields: Some(vec![FieldId::TradePrice]),
        include_event: None,
    };
    let rendered: Vec<(String, DiscordMessage)> = [&wallet_first, &price_only]
        .into_iter()
        .map(|route| {
            let format = human_part(RenderSpec::resolve(
                TriggerKind::Trade,
                DestinationClass::Human,
                Some(route),
                None,
            ));
            (
                text::alert(&alert, &format, None).unwrap(),
                discord::alert(&alert, &format, None, Notify::Push, None).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rendered[0].0,
        "[warn] Big trades\nTaker buy: 125,000 Yes at 0.50 for $62,500.00\n\
         Wallet: 0x1111111111111111111111111111111111111111\nNotional: $62,500.00"
    );
    assert_eq!(
        rendered[1].0,
        "[warn] Big trades\nTaker buy: 125,000 Yes at 0.50 for $62,500.00\nPrice: 0.50"
    );
    assert_ne!(rendered[0].1, rendered[1].1);

    let bodies: Vec<Vec<u8>> = [
        &wallet_first,
        &price_only,
        &RouteFormat {
            style: None,
            fields: None,
            include_event: None,
        },
    ]
    .into_iter()
    .map(|route| {
        let format = machine_part(RenderSpec::resolve(
            TriggerKind::Trade,
            DestinationClass::Machine,
            Some(route),
            Some(&wallet_first),
        ));
        json::alert_body(&transition, format, None).unwrap()
    })
    .collect();
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(bodies[1], bodies[2]);
}

#[cfg(test)]
fn route_format(
    style: Option<FormatStyle>,
    fields: Option<Vec<FieldId>>,
    include_event: Option<bool>,
) -> RouteFormat {
    RouteFormat {
        style,
        fields,
        include_event,
    }
}

#[test]
fn a_route_format_takes_each_part_from_the_route_then_the_destination_then_the_default() {
    use DestinationClass::{Human, Machine};
    use TriggerKind::{System, Trade};
    let resolve = RenderSpec::resolve;
    let human_spec = |style, fields| RenderSpec::Human(HumanFormat { style, fields });

    assert_eq!(
        resolve(Trade, Human, None, None),
        human_spec(
            FormatStyle::Compact,
            default_fields(Trade, FormatStyle::Compact)
        )
    );
    let destination = route_format(
        Some(FormatStyle::Detailed),
        Some(vec![FieldId::EventKind, FieldId::Wallet]),
        Some(true),
    );
    // The destination's style applies; its fields that trades lack are dropped.
    assert_eq!(
        resolve(Trade, Human, None, Some(&destination)),
        human_spec(FormatStyle::Detailed, vec![FieldId::Wallet])
    );
    // No field left for the kind: the built-in fields of the resolved style.
    let only_trade_fields = route_format(None, Some(vec![FieldId::TradePrice]), None);
    assert_eq!(
        resolve(System, Human, None, Some(&only_trade_fields)),
        human_spec(
            FormatStyle::Compact,
            default_fields(System, FormatStyle::Compact)
        )
    );
    // The route wins part by part, and an explicit empty list shows no field.
    let route = route_format(Some(FormatStyle::Compact), Some(Vec::new()), None);
    assert_eq!(
        resolve(Trade, Human, Some(&route), Some(&destination)),
        human_spec(FormatStyle::Compact, Vec::new())
    );
    let style_only = route_format(Some(FormatStyle::Compact), None, None);
    assert_eq!(
        resolve(Trade, Human, Some(&style_only), Some(&destination)),
        human_spec(FormatStyle::Compact, vec![FieldId::Wallet])
    );

    assert_eq!(
        resolve(Trade, Machine, None, None),
        RenderSpec::Machine(PLAIN)
    );
    assert_eq!(
        resolve(Trade, Machine, None, Some(&destination)),
        RenderSpec::Machine(WITH_EVENT)
    );
    let off = route_format(Some(FormatStyle::Detailed), None, Some(false));
    assert_eq!(
        resolve(Trade, Machine, Some(&off), Some(&destination)),
        RenderSpec::Machine(PLAIN)
    );
}

#[test]
fn render_specs_round_trip_through_their_stored_json() {
    let human_spec = RenderSpec::Human(HumanFormat {
        style: FormatStyle::Detailed,
        fields: vec![FieldId::Wallet, "event.amount.fee".parse().unwrap()],
    });
    let stored = serde_json::to_value(&human_spec).unwrap();
    assert_eq!(
        stored,
        json!({"class": "human", "style": "detailed", "fields": ["wallet", "event.amount.fee"]})
    );
    assert_eq!(
        serde_json::from_value::<RenderSpec>(stored).unwrap(),
        human_spec
    );
    let machine = RenderSpec::Machine(WITH_EVENT);
    let stored = serde_json::to_value(machine.clone()).unwrap();
    assert_eq!(stored, json!({"class": "machine", "include_event": true}));
    assert_eq!(
        serde_json::from_value::<RenderSpec>(stored).unwrap(),
        machine
    );
    for bad in [
        json!({"class": "human", "style": "compact", "fields": [], "extra": 1}),
        json!({"class": "machine", "include_event": true, "style": "compact"}),
        json!({"class": "human", "style": "compact", "fields": ["no.such_field"]}),
        json!({"class": "robot", "include_event": true}),
        json!({"style": "compact", "fields": []}),
    ] {
        assert!(
            serde_json::from_value::<RenderSpec>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn default_fields_belong_to_their_kind_and_detailed_lists_every_catalog_field_once() {
    let names = [
        "wallet",
        "market",
        "token",
        "source",
        "trade.role",
        "trade.side",
        "trade.price",
        "trade.size",
        "trade.notional_usd",
        "fill.notional_usd",
        "fill.price",
        "fill.size",
        "fill.side",
        "position.action",
        "position.size",
        "position.cost_usd",
        "position.change_pct",
        "wallet.is_new",
        "market.neg_risk",
        "market.question",
        "market.outcome",
        "market.tags",
        "market.end_date",
        "market.stage",
        "event.kind",
        "event.severity",
        "event.title",
        "event.body",
        "event.tags",
    ];
    let catalog: Vec<FieldId> = names.iter().map(|name| name.parse().unwrap()).collect();
    for kind in KINDS {
        let detailed = default_fields(kind, FormatStyle::Detailed);
        let mut expected: Vec<_> = catalog.iter().filter(|f| f.applies_to(kind)).collect();
        let mut got: Vec<_> = detailed.iter().collect();
        expected.sort();
        got.sort();
        assert_eq!(got, expected, "{kind}");
        for field in default_fields(kind, FormatStyle::Compact) {
            assert!(detailed.contains(&field), "{kind} {field}");
        }
    }
}

#[test]
fn every_immediate_render_links_to_polyzing_exactly_when_public_url_is_set() {
    let under_a_path = Url::parse("https://example.com/polyzing/").unwrap();
    for (name, kind, transition) in transitions() {
        let alert = human(&transition, kind);
        let page = format!(
            "https://example.com/polyzing/alerts/{}",
            transition.alert_id
        );
        for style in STYLES {
            let format = style_format(kind, style);
            for url in [None, Some(&under_a_path)] {
                let text = text::alert(&alert, &format, url).unwrap();
                let message = discord::alert(&alert, &format, None, Notify::Push, url).unwrap();
                let embed = serde_json::to_string(&message).unwrap();
                assert_eq!(text.contains(&page), url.is_some(), "{name} {text}");
                assert_eq!(embed.contains(&page), url.is_some(), "{name} {embed}");
                assert_eq!(text.contains("Open in PolyZing"), url.is_some(), "{name}");
                assert_eq!(embed.contains("Open in PolyZing"), url.is_some(), "{name}");
            }
        }
    }
    let members = digest_members();
    let humans = digest_humans(&members);
    let digest = text::digest(&humans, items(10), Some(&under_a_path)).unwrap();
    assert!(digest.ends_with("Open in PolyZing: https://example.com/polyzing/"));
    let digest = text::digest(&humans, items(10), None).unwrap();
    assert!(!digest.contains("Open in PolyZing"));
}

#[cfg(test)]
fn route(class: DestinationClass, mention: Option<Mention>) -> CompiledRoute {
    CompiledRoute {
        destination: DestinationId::from_uuid(UUID),
        class,
        min_severity: Severity::Info,
        delivery: DeliveryMode::Immediate,
        quiet: RouteQuiet::Inherit,
        silent_below: Some(Severity::Error),
        notify_clear: false,
        mention,
        format: None,
    }
}

const SUPPRESS_NOTIFICATIONS: u64 = 4096;

/// The message's flags as Discord receives them.
#[cfg(test)]
fn flags(message: &DiscordMessage) -> u64 {
    serde_json::to_value(message).unwrap()["flags"]
        .as_u64()
        .unwrap_or(0)
}

#[test]
fn a_critical_alert_with_a_mention_is_never_silent_while_an_info_alert_on_the_route_is() {
    let route = route(
        DestinationClass::Human,
        Some(ping(Some(Severity::Critical))),
    );
    let format = style_format(TriggerKind::Trade, FormatStyle::Compact);
    let render = |severity: Severity, quiet: Notify| {
        let mut transition = fired(TriggerKind::Trade);
        transition.severity = severity;
        let notify = notify(&route, severity, TransitionKind::Fired, quiet);
        let message = discord::alert(
            &human(&transition, TriggerKind::Trade),
            &format,
            route.mention.as_ref(),
            notify,
            None,
        )
        .unwrap();
        (notify, message)
    };

    let (notify_critical, critical) = render(Severity::Critical, Notify::Push);
    assert_eq!(notify_critical, Notify::Push);
    assert_eq!(flags(&critical), 0);
    assert_eq!(
        critical.content,
        "<@&123456789012345678> <@223456789012345678>"
    );
    // Quiet hours with behaviour silent never silence a message that pings.
    let (notify_quiet, critical_quiet) = render(Severity::Critical, Notify::Silent);
    assert_eq!(notify_quiet, Notify::Push);
    assert_eq!(flags(&critical_quiet), 0);

    let (notify_info, info) = render(Severity::Info, Notify::Push);
    assert_eq!(notify_info, Notify::Silent);
    assert_eq!(flags(&info), SUPPRESS_NOTIFICATIONS);
    assert_eq!(info.content, "");
    assert_eq!(info.allowed_mentions, Default::default());
    // At silent_below the message pushes again; below the mention's level it pings nobody.
    let (notify_error, error) = render(Severity::Error, Notify::Push);
    assert_eq!(notify_error, Notify::Push);
    assert_eq!((flags(&error), error.content.as_str()), (0, ""));
    let (_, error_quiet) = render(Severity::Error, Notify::Silent);
    assert_eq!(flags(&error_quiet), SUPPRESS_NOTIFICATIONS);

    // Machine destinations always push.
    let machine = self::route(DestinationClass::Machine, None);
    assert_eq!(
        notify(
            &machine,
            Severity::Info,
            TransitionKind::Fired,
            Notify::Silent
        ),
        Notify::Push
    );
    // A renderer handed Silent for a message that pings still sends it loud.
    let transition = fired(TriggerKind::Trade);
    let message = discord::alert(
        &human(&transition, TriggerKind::Trade),
        &format,
        Some(&ping(None)),
        Notify::Silent,
        None,
    )
    .unwrap();
    assert_eq!(flags(&message), 0);
    assert!(!message.content.is_empty());
}

#[test]
fn only_firings_at_or_above_the_mention_level_ping() {
    let mention = ping(Some(Severity::Warn));
    assert!(pinged(Some(&mention), Severity::Warn, TransitionKind::Fired).is_some());
    assert!(pinged(Some(&mention), Severity::Info, TransitionKind::Fired).is_none());
    assert!(pinged(None, Severity::Critical, TransitionKind::Fired).is_none());
    let nobody = Mention {
        roles: Vec::new(),
        users: Vec::new(),
        min_severity: None,
    };
    assert!(pinged(Some(&nobody), Severity::Critical, TransitionKind::Fired).is_none());
    for correction in [
        TransitionKind::Updated,
        TransitionKind::Cleared,
        TransitionKind::Retracted,
    ] {
        assert!(pinged(Some(&mention), Severity::Critical, correction).is_none());
    }
    let transition = updated_trade();
    let message = discord::alert(
        &human(&transition, TriggerKind::Trade),
        &style_format(TriggerKind::Trade, FormatStyle::Compact),
        Some(&mention),
        Notify::Push,
        None,
    )
    .unwrap();
    assert_eq!(message.content, "");
    assert_eq!(message.allowed_mentions, Default::default());
}

/// A connector alert whose title, body and rule name are `title`, `body` and `rule`.
#[cfg(test)]
fn connector_alert(title: &str, body: &str) -> AlertTransition {
    let mut facts = example_facts(TriggerKind::Connector).unwrap();
    facts.insert("title".into(), title.into());
    facts.insert("body".into(), body.into());
    transition_with(
        TriggerKind::Connector,
        TransitionKind::Fired,
        1,
        Severity::Warn,
        facts,
    )
}

#[cfg(test)]
fn embed_total(message: &DiscordMessage) -> usize {
    let embed = &message.embeds[0];
    let count = |text: &Option<String>| text.as_deref().map_or(0, |t| t.chars().count());
    count(&embed.title)
        + count(&embed.description)
        + embed.footer.as_ref().map_or(0, |f| f.text.chars().count())
        + embed
            .fields
            .iter()
            .map(|f| f.name.chars().count() + f.value.chars().count())
            .sum::<usize>()
}

#[test]
fn discord_limits_truncate_with_an_ellipsis() {
    let long_name = "N".repeat(300);
    let transition = connector_alert(&"t".repeat(200), &"b".repeat(2_000));
    let alert = HumanAlert {
        transition: &transition,
        trigger: TriggerKind::Connector,
        rule_name: &long_name,
    };
    let url = public_url();
    let body_once = HumanFormat {
        style: FormatStyle::Detailed,
        fields: vec![FieldId::EventBody],
    };
    let message = discord::alert(&alert, &body_once, None, Notify::Push, Some(&url)).unwrap();
    let embed = &message.embeds[0];
    let title = embed.title.as_deref().unwrap();
    assert_eq!(title.chars().count(), discord::TITLE_MAX);
    assert!(title.ends_with("N\u{2026}"));
    let value = &embed.fields[0].value;
    assert_eq!(value.chars().count(), discord::FIELD_VALUE_MAX);
    assert!(value.ends_with("b\u{2026}"));

    // Thirty copies of a 2,000-character body: 25 fields at most, 6,000 characters in all,
    // the last field cut to fit, and the PolyZing link intact.
    let body_many = HumanFormat {
        style: FormatStyle::Compact,
        fields: vec![FieldId::EventBody; 30],
    };
    let message = discord::alert(&alert, &body_many, None, Notify::Push, Some(&url)).unwrap();
    let embed = &message.embeds[0];
    assert!(embed.fields.len() <= discord::FIELDS_MAX);
    assert_eq!(embed_total(&message), discord::EMBED_TOTAL_MAX);
    let last = embed.fields.last().unwrap();
    assert!(last.value.ends_with('\u{2026}'));
    assert!(last.value.chars().count() < discord::FIELD_VALUE_MAX);
    assert!(embed.description.as_deref().unwrap().ends_with(&format!(
        "[Open in PolyZing]({})",
        polyzing_core::render::format::alert_link(&url, transition.alert_id)
    )));
    let thirty_short = HumanFormat {
        style: FormatStyle::Compact,
        fields: vec![FieldId::EventKind; 30],
    };
    let message = discord::alert(&alert, &thirty_short, None, Notify::Push, None).unwrap();
    assert_eq!(message.embeds[0].fields.len(), discord::FIELDS_MAX);

    // A digest longer than a description keeps its link and ends its text with an ellipsis.
    let members: Vec<AlertTransition> = (0..60)
        .map(|_| connector_alert(&"x".repeat(200), "b"))
        .collect();
    let humans: Vec<HumanAlert<'_>> = members
        .iter()
        .map(|member| human(member, TriggerKind::Connector))
        .collect();
    let message = discord::digest(&humans, items(60), Notify::Push, Some(&url)).unwrap();
    let description = message.embeds[0].description.as_deref().unwrap();
    assert_eq!(description.chars().count(), discord::DESCRIPTION_MAX);
    assert!(description.ends_with("\u{2026}\n\n[Open in PolyZing](https://polyzing.example.com/)"));
    assert!(embed_total(&message) <= discord::EMBED_TOTAL_MAX);
}

#[test]
fn markdown_and_mentions_are_escaped() {
    assert_eq!(
        markdown("**bold** _it_ ~~s~~ `c` ||spoiler|| [x](https://e.com) @everyone <@123> <@&4>"),
        "\\*\\*bold\\*\\* \\_it\\_ \\~\\~s\\~\\~ \\`c\\` \\|\\|spoiler\\|\\| \\[x\\](https://e.com) \\@everyone \\<\\@123\\> \\<\\@&4\\>"
    );
    assert_eq!(
        markdown("# head\n- item\n  > quote\n12. numbered\n-# small\na - b # c 1. d 3.5"),
        "\\# head\n\\- item\n  \\> quote\n12\\. numbered\n\\-# small\na - b # c 1. d 3.5"
    );
    assert_eq!(markdown("back\\slash"), "back\\\\slash");
    assert_eq!(markdown(""), "");
    assert_eq!(markdown("12."), "12\\.");

    let transition = connector_alert("@everyone **pwned** <@&1>", "line one\r\n# line two");
    let alert = human(&transition, TriggerKind::Connector);
    let format = HumanFormat {
        style: FormatStyle::Detailed,
        fields: vec![FieldId::EventBody],
    };
    let message = discord::alert(&alert, &format, None, Notify::Push, None).unwrap();
    let embed = &message.embeds[0];
    assert_eq!(
        embed.description.as_deref(),
        Some("\\@everyone \\*\\*pwned\\*\\* \\<\\@&1\\>")
    );
    assert_eq!(embed.fields[0].value, "line one\n\\# line two");
    assert_eq!(message.content, "");
    assert_eq!(
        serde_json::to_value(&message.allowed_mentions).unwrap(),
        json!({"parse": []})
    );
    // Plain text has no markup: the text stays as written, on its lines.
    let text = text::alert(&alert, &format, None).unwrap();
    assert!(text.contains("@everyone **pwned** <@&1>"));
    assert!(text.contains("Body: line one\n# line two"));
}

#[test]
fn control_characters_never_break_a_one_line_value() {
    let mut facts = example_facts(TriggerKind::Trade).unwrap();
    facts.insert("market_question".into(), "Will\nit\train?".into());
    let transition = transition_with(
        TriggerKind::Trade,
        TransitionKind::Fired,
        1,
        Severity::Warn,
        facts,
    );
    let alert = HumanAlert {
        transition: &transition,
        trigger: TriggerKind::Trade,
        rule_name: "Big\ntrades\u{7}",
    };
    let format = HumanFormat {
        style: FormatStyle::Detailed,
        fields: vec![FieldId::MarketQuestion],
    };
    assert_eq!(
        text::alert(&alert, &format, None).unwrap(),
        "[warn] Big trades \nTaker buy: 125,000 Yes at 0.50 for $62,500.00\nQuestion: Will it rain?"
    );
}

#[test]
fn truncation_counts_characters_and_ends_with_an_ellipsis() {
    assert_eq!(truncate("", 0), "");
    assert_eq!(truncate("abc", 0), "");
    assert_eq!(truncate("abc", 1), "\u{2026}");
    assert_eq!(truncate("abc", 3), "abc");
    assert_eq!(truncate("abcd", 3), "ab\u{2026}");
    assert_eq!(
        truncate("\u{e9}\u{e9}\u{e9}\u{e9}", 3),
        "\u{e9}\u{e9}\u{2026}"
    );
}

#[test]
fn amounts_are_exact_decimals_with_thousands_separators() {
    assert_eq!(usd(0), "$0.00");
    assert_eq!(usd(1), "$0.000001");
    assert_eq!(usd(-250_000), "-$0.25");
    assert_eq!(usd(62_500_000_000), "$62,500.00");
    assert_eq!(usd(1_234_567_890_123), "$1,234,567.890123");
    assert_eq!(usd(i64::MAX), "$9,223,372,036,854.775807");
    assert_eq!(usd(i64::MIN), "-$9,223,372,036,854.775808");
    assert_eq!(price(500_000), "0.50");
    assert_eq!(price(425_000), "0.425");
    assert_eq!(price(1_000_000), "1.00");
    assert_eq!(shares(0), "0");
    assert_eq!(shares(999_000_000), "999");
    assert_eq!(shares(1_000_500_000), "1,000.5");
}

#[test]
fn amount_fields_are_read_from_the_amounts_object() {
    let transition = fired(TriggerKind::Connector);
    let alert = human(&transition, TriggerKind::Connector);
    let format = HumanFormat {
        style: FormatStyle::Detailed,
        fields: vec![
            "event.amount.notional".parse().unwrap(),
            "event.amount.fee".parse().unwrap(),
        ],
    };
    let text = text::alert(&alert, &format, None).unwrap();
    assert!(text.ends_with(
        "Amount notional: $12,000.00\nAmount fee: unknown\nLink: https://app.example.com/fills/42"
    ));
    let compact = HumanFormat {
        style: FormatStyle::Compact,
        ..format
    };
    let text = text::alert(&alert, &compact, None).unwrap();
    assert!(text.contains("\nAmount notional: $12,000.00\n"), "{text}");
    assert!(!text.contains("fee"));
}

#[test]
fn a_digest_groups_by_rule_then_wallet_and_stops_at_max_items() {
    let members = digest_members();
    let humans = digest_humans(&members);
    let url = public_url();
    inline_golden(
        "DIGEST_TEXT_GOLDEN",
        &text::digest(&humans, items(3), Some(&url)).unwrap(),
        DIGEST_TEXT_GOLDEN,
    );
    let message = discord::digest(&humans, items(10), Notify::Push, None).unwrap();
    inline_golden(
        "DIGEST_DISCORD_GOLDEN",
        &discord_json(&message),
        DIGEST_DISCORD_GOLDEN,
    );
    let silent = discord::digest(&humans, items(10), Notify::Silent, None).unwrap();
    assert_eq!(flags(&silent), SUPPRESS_NOTIFICATIONS);

    let one = text::digest(&humans[1..2], items(1), None).unwrap();
    assert_eq!(
        one,
        "Digest: 1 alert\n\nWallet opens\n- 0x1111\u{2026}1111 \u{b7} Open: 0 to 12,500 Yes"
    );
    let cut = text::digest(&humans, items(1), None).unwrap();
    assert!(cut.ends_with("\n\nand 3 more"), "{cut}");
    assert_eq!(
        text::digest(&[], items(1), None),
        Err(RenderError::EmptyDigest)
    );
    assert_eq!(
        discord::digest(&[], items(1), Notify::Push, None),
        Err(RenderError::EmptyDigest)
    );
}

#[test]
fn facts_that_do_not_match_the_catalog_fail_the_render() {
    let format = style_format(TriggerKind::Trade, FormatStyle::Detailed);
    let broken = |edit: &dyn Fn(&mut Map<String, Value>)| {
        let mut facts = example_facts(TriggerKind::Trade).unwrap();
        edit(&mut facts);
        let transition = transition_with(
            TriggerKind::Trade,
            TransitionKind::Fired,
            1,
            Severity::Warn,
            facts,
        );
        text::alert(&human(&transition, TriggerKind::Trade), &format, None)
    };
    assert_eq!(
        broken(&|facts| drop(facts.remove("price"))),
        Err(RenderError::MissingFact("price".into()))
    );
    assert_eq!(
        broken(&|facts| drop(facts.insert("price".into(), 0.5.into()))),
        Err(RenderError::BadFact("price".into()))
    );
    assert_eq!(
        broken(&|facts| drop(facts.insert("notional_usd".into(), "1e5".into()))),
        Err(RenderError::BadFact("notional_usd".into()))
    );
    assert_eq!(
        broken(&|facts| drop(facts.insert("market_tags".into(), json!([1])))),
        Err(RenderError::BadFact("market_tags".into()))
    );
    assert_eq!(
        broken(&|facts| drop(facts.insert("market_end_date".into(), "tomorrow".into()))),
        Err(RenderError::BadFact("market_end_date".into()))
    );
    let mut facts = example_facts(TriggerKind::MarketResolution).unwrap();
    facts.insert("stage".into(), "maybe".into());
    let transition = transition_with(
        TriggerKind::MarketResolution,
        TransitionKind::Fired,
        1,
        Severity::Warn,
        facts,
    );
    assert_eq!(
        text::alert(
            &human(&transition, TriggerKind::MarketResolution),
            &style_format(TriggerKind::MarketResolution, FormatStyle::Compact),
            None
        ),
        Err(RenderError::BadFact("stage".into()))
    );
    let transition = fired(TriggerKind::Trade);
    let zero = Mention {
        roles: vec![MentionId::new(0)],
        users: Vec::new(),
        min_severity: None,
    };
    assert_eq!(
        discord::alert(
            &human(&transition, TriggerKind::Trade),
            &format,
            Some(&zero),
            Notify::Push,
            None
        ),
        Err(RenderError::BadMention)
    );
}

// Reviewed renders. With U15A_DUMP=<dir> set, each golden test writes what it rendered to
// <dir>/<golden name> for review after a deliberate change.

const TEXT_GOLDEN: &str = r##"== fired trade compact
[warn] Big trades
Taker buy: 125,000 Yes at 0.50 for $62,500.00
Question: Will it rain in Lisbon on 1 December? | Wallet: 0x1111111111111111111111111111111111111111
== fired trade detailed
[warn] Big trades
Taker buy: 125,000 Yes at 0.50 for $62,500.00
Notional: $62,500.00
Price: 0.50
Size: 125,000
Side: buy
Role: taker
Question: Will it rain in Lisbon on 1 December?
Outcome: Yes
Wallet: 0x1111111111111111111111111111111111111111
New wallet: unknown
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
Token: 71291600040229971300002528024956868756719167029433602173313100742126907268509
Market tags: weather, europe
Ends: 2025-12-02 00:00 UTC
Neg risk: unknown
== fired position.changed compact
[info] Wallet opens
Open: 0 to 12,500 Yes
Question: Will it rain in Lisbon on 1 December? | Wallet: 0x1111111111111111111111111111111111111111
== fired position.changed detailed
[info] Wallet opens
Open: 0 to 12,500 Yes
Action: open
Position: 12,500
Position cost: unknown
Change: unknown
Fill side: unknown
Fill size: unknown
Fill price: unknown
Fill notional: unknown
Question: Will it rain in Lisbon on 1 December?
Outcome: Yes
Wallet: 0x1111111111111111111111111111111111111111
New wallet: unknown
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
Token: 71291600040229971300002528024956868756719167029433602173313100742126907268509
Market tags: weather, europe
Ends: 2025-12-02 00:00 UTC
Neg risk: unknown
== fired book.price_move compact
[warn] Price drops
Price fell 0.06 to 0.42 from 0.48 within 1m
== fired book.price_move detailed
[warn] Price drops
Price fell 0.06 to 0.42 from 0.48 within 1m
Token: 71291600040229971300002528024956868756719167029433602173313100742126907268509
== fired book.depth_change compact
[info] Bid wall
Bid depth rose to $52,000.00 from $30,000.00 within 10s
== fired book.depth_change detailed
[info] Bid wall
Bid depth rose to $52,000.00 from $30,000.00 within 10s
Token: 71291600040229971300002528024956868756719167029433602173313100742126907268509
== fired market.created compact
[info] New weather markets
New market: Will it rain in Lisbon on 1 December?
Ends: 2025-12-02 00:00 UTC
== fired market.created detailed
[info] New weather markets
New market: Will it rain in Lisbon on 1 December?
Question: Will it rain in Lisbon on 1 December?
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
Market tags: weather, europe
Ends: 2025-12-02 00:00 UTC
Neg risk: unknown
== fired market.resolution compact
[error] Resolving markets
Resolution proposed: Yes
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
== fired market.resolution detailed
[error] Resolving markets
Resolution proposed: Yes
Stage: proposed
Outcome: Yes
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
== fired connector compact
[warn] App fills
Filled 12,000 YES
Kind: app.fill
Link: https://app.example.com/fills/42
== fired connector detailed
[warn] App fills
Filled 12,000 YES
Kind: app.fill
Event severity: warn
Title: Filled 12,000 YES
Body: unknown
Tags: prod
Source: src_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f
Wallet: 0x1111111111111111111111111111111111111111
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
Token: unknown
Question: unknown
Outcome: unknown
Market tags: unknown
Ends: unknown
Neg risk: unknown
Link: https://app.example.com/fills/42
== fired system compact
[error] System warnings
Destination disabled after repeated failures
Kind: system.destination_disabled
== fired system detailed
[error] System warnings
Destination disabled after repeated failures
Kind: system.destination_disabled
Event severity: warn
Title: Destination disabled after repeated failures
== updated trade compact
[warn] Updated: Big trades
Taker buy: 150,000 Yes at 0.50 for $75,000.00
Question: Will it rain in Lisbon on 1 December? | Wallet: 0x1111111111111111111111111111111111111111
== updated trade detailed
[warn] Updated: Big trades
Taker buy: 150,000 Yes at 0.50 for $75,000.00
Notional: $75,000.00
Price: 0.50
Size: 150,000
Side: buy
Role: taker
Question: Will it rain in Lisbon on 1 December?
Outcome: Yes
Wallet: 0x1111111111111111111111111111111111111111
New wallet: unknown
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
Token: 71291600040229971300002528024956868756719167029433602173313100742126907268509
Market tags: weather, europe
Ends: 2025-12-02 00:00 UTC
Neg risk: unknown
== cleared book.price_move compact
[warn] Cleared: Price drops
Price fell 0.01 to 0.47 from 0.48 within 1m
== cleared book.price_move detailed
[warn] Cleared: Price drops
Price fell 0.01 to 0.47 from 0.48 within 1m
Token: 71291600040229971300002528024956868756719167029433602173313100742126907268509
== retracted trade compact
[warn] Retracted: Big trades
Taker buy: 125,000 Yes at 0.50 for $62,500.00
Question: Will it rain in Lisbon on 1 December? | Wallet: 0x1111111111111111111111111111111111111111
== retracted trade detailed
[warn] Retracted: Big trades
Taker buy: 125,000 Yes at 0.50 for $62,500.00
Notional: $62,500.00
Price: 0.50
Size: 125,000
Side: buy
Role: taker
Question: Will it rain in Lisbon on 1 December?
Outcome: Yes
Wallet: 0x1111111111111111111111111111111111111111
New wallet: unknown
Market: 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
Token: 71291600040229971300002528024956868756719167029433602173313100742126907268509
Market tags: weather, europe
Ends: 2025-12-02 00:00 UTC
Neg risk: unknown
"##;

const DISCORD_GOLDEN: &str = r##"== fired trade compact
{"embeds":[{"color":15844367,"description":"Taker buy: 125,000 Yes at 0.50 for $62,500.00","fields":[{"inline":true,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":true,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"}],"footer":{"text":"warn · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Big trades"}],"allowed_mentions":{"parse":[]}}
== fired trade detailed
{"embeds":[{"color":15844367,"description":"Taker buy: 125,000 Yes at 0.50 for $62,500.00","fields":[{"inline":false,"name":"Notional","value":"$62,500.00"},{"inline":false,"name":"Price","value":"0.50"},{"inline":false,"name":"Size","value":"125,000"},{"inline":false,"name":"Side","value":"buy"},{"inline":false,"name":"Role","value":"taker"},{"inline":false,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":false,"name":"Outcome","value":"Yes"},{"inline":false,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"},{"inline":false,"name":"New wallet","value":"unknown"},{"inline":false,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"inline":false,"name":"Token","value":"71291600040229971300002528024956868756719167029433602173313100742126907268509"},{"inline":false,"name":"Market tags","value":"weather, europe"},{"inline":false,"name":"Ends","value":"2025-12-02 00:00 UTC"},{"inline":false,"name":"Neg risk","value":"unknown"}],"footer":{"text":"warn · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Big trades"}],"allowed_mentions":{"parse":[]}}
== fired position.changed compact
{"embeds":[{"color":9807270,"description":"Open: 0 to 12,500 Yes","fields":[{"inline":true,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":true,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"}],"footer":{"text":"info · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Wallet opens"}],"allowed_mentions":{"parse":[]}}
== fired position.changed detailed
{"embeds":[{"color":9807270,"description":"Open: 0 to 12,500 Yes","fields":[{"inline":false,"name":"Action","value":"open"},{"inline":false,"name":"Position","value":"12,500"},{"inline":false,"name":"Position cost","value":"unknown"},{"inline":false,"name":"Change","value":"unknown"},{"inline":false,"name":"Fill side","value":"unknown"},{"inline":false,"name":"Fill size","value":"unknown"},{"inline":false,"name":"Fill price","value":"unknown"},{"inline":false,"name":"Fill notional","value":"unknown"},{"inline":false,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":false,"name":"Outcome","value":"Yes"},{"inline":false,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"},{"inline":false,"name":"New wallet","value":"unknown"},{"inline":false,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"inline":false,"name":"Token","value":"71291600040229971300002528024956868756719167029433602173313100742126907268509"},{"inline":false,"name":"Market tags","value":"weather, europe"},{"inline":false,"name":"Ends","value":"2025-12-02 00:00 UTC"},{"inline":false,"name":"Neg risk","value":"unknown"}],"footer":{"text":"info · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Wallet opens"}],"allowed_mentions":{"parse":[]}}
== fired book.price_move compact
{"embeds":[{"color":15844367,"description":"Price fell 0.06 to 0.42 from 0.48 within 1m","footer":{"text":"warn · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Price drops"}],"allowed_mentions":{"parse":[]}}
== fired book.price_move detailed
{"embeds":[{"color":15844367,"description":"Price fell 0.06 to 0.42 from 0.48 within 1m","fields":[{"inline":false,"name":"Token","value":"71291600040229971300002528024956868756719167029433602173313100742126907268509"}],"footer":{"text":"warn · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Price drops"}],"allowed_mentions":{"parse":[]}}
== fired book.depth_change compact
{"embeds":[{"color":9807270,"description":"Bid depth rose to $52,000.00 from $30,000.00 within 10s","footer":{"text":"info · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Bid wall"}],"allowed_mentions":{"parse":[]}}
== fired book.depth_change detailed
{"embeds":[{"color":9807270,"description":"Bid depth rose to $52,000.00 from $30,000.00 within 10s","fields":[{"inline":false,"name":"Token","value":"71291600040229971300002528024956868756719167029433602173313100742126907268509"}],"footer":{"text":"info · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Bid wall"}],"allowed_mentions":{"parse":[]}}
== fired market.created compact
{"embeds":[{"color":9807270,"description":"New market: Will it rain in Lisbon on 1 December?","fields":[{"inline":true,"name":"Ends","value":"2025-12-02 00:00 UTC"}],"footer":{"text":"info · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"New weather markets"}],"allowed_mentions":{"parse":[]}}
== fired market.created detailed
{"embeds":[{"color":9807270,"description":"New market: Will it rain in Lisbon on 1 December?","fields":[{"inline":false,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":false,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"inline":false,"name":"Market tags","value":"weather, europe"},{"inline":false,"name":"Ends","value":"2025-12-02 00:00 UTC"},{"inline":false,"name":"Neg risk","value":"unknown"}],"footer":{"text":"info · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"New weather markets"}],"allowed_mentions":{"parse":[]}}
== fired market.resolution compact
{"embeds":[{"color":15105570,"description":"Resolution proposed: Yes","fields":[{"inline":true,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}],"footer":{"text":"error · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Resolving markets"}],"allowed_mentions":{"parse":[]}}
== fired market.resolution detailed
{"embeds":[{"color":15105570,"description":"Resolution proposed: Yes","fields":[{"inline":false,"name":"Stage","value":"proposed"},{"inline":false,"name":"Outcome","value":"Yes"},{"inline":false,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}],"footer":{"text":"error · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"Resolving markets"}],"allowed_mentions":{"parse":[]}}
== fired connector compact
{"embeds":[{"color":15844367,"description":"Filled 12,000 YES","fields":[{"inline":true,"name":"Kind","value":"app.fill"}],"footer":{"text":"warn · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"App fills","url":"https://app.example.com/fills/42"}],"allowed_mentions":{"parse":[]}}
== fired connector detailed
{"embeds":[{"color":15844367,"description":"Filled 12,000 YES","fields":[{"inline":false,"name":"Kind","value":"app.fill"},{"inline":false,"name":"Event severity","value":"warn"},{"inline":false,"name":"Title","value":"Filled 12,000 YES"},{"inline":false,"name":"Body","value":"unknown"},{"inline":false,"name":"Tags","value":"prod"},{"inline":false,"name":"Source","value":"src\\_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f"},{"inline":false,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"},{"inline":false,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"inline":false,"name":"Token","value":"unknown"},{"inline":false,"name":"Question","value":"unknown"},{"inline":false,"name":"Outcome","value":"unknown"},{"inline":false,"name":"Market tags","value":"unknown"},{"inline":false,"name":"Ends","value":"unknown"},{"inline":false,"name":"Neg risk","value":"unknown"}],"footer":{"text":"warn · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"App fills","url":"https://app.example.com/fills/42"}],"allowed_mentions":{"parse":[]}}
== fired system compact
{"embeds":[{"color":15105570,"description":"Destination disabled after repeated failures","fields":[{"inline":true,"name":"Kind","value":"system.destination\\_disabled"}],"footer":{"text":"error · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"System warnings"}],"allowed_mentions":{"parse":[]}}
== fired system detailed
{"embeds":[{"color":15105570,"description":"Destination disabled after repeated failures","fields":[{"inline":false,"name":"Kind","value":"system.destination\\_disabled"},{"inline":false,"name":"Event severity","value":"warn"},{"inline":false,"name":"Title","value":"Destination disabled after repeated failures"}],"footer":{"text":"error · alert.fired"},"type":"rich","timestamp":"2025-11-30T12:00:01.000000+00:00","title":"System warnings"}],"allowed_mentions":{"parse":[]}}
== updated trade compact
{"embeds":[{"color":15844367,"description":"Taker buy: 150,000 Yes at 0.50 for $75,000.00","fields":[{"inline":true,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":true,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"}],"footer":{"text":"warn · alert.updated"},"type":"rich","timestamp":"2025-11-30T12:01:01.000000+00:00","title":"Updated: Big trades"}],"allowed_mentions":{"parse":[]}}
== updated trade detailed
{"embeds":[{"color":15844367,"description":"Taker buy: 150,000 Yes at 0.50 for $75,000.00","fields":[{"inline":false,"name":"Notional","value":"$75,000.00"},{"inline":false,"name":"Price","value":"0.50"},{"inline":false,"name":"Size","value":"150,000"},{"inline":false,"name":"Side","value":"buy"},{"inline":false,"name":"Role","value":"taker"},{"inline":false,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":false,"name":"Outcome","value":"Yes"},{"inline":false,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"},{"inline":false,"name":"New wallet","value":"unknown"},{"inline":false,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"inline":false,"name":"Token","value":"71291600040229971300002528024956868756719167029433602173313100742126907268509"},{"inline":false,"name":"Market tags","value":"weather, europe"},{"inline":false,"name":"Ends","value":"2025-12-02 00:00 UTC"},{"inline":false,"name":"Neg risk","value":"unknown"}],"footer":{"text":"warn · alert.updated"},"type":"rich","timestamp":"2025-11-30T12:01:01.000000+00:00","title":"Updated: Big trades"}],"allowed_mentions":{"parse":[]}}
== cleared book.price_move compact
{"embeds":[{"color":15844367,"description":"Price fell 0.01 to 0.47 from 0.48 within 1m","footer":{"text":"warn · alert.cleared"},"type":"rich","timestamp":"2025-11-30T12:01:01.000000+00:00","title":"Cleared: Price drops"}],"allowed_mentions":{"parse":[]}}
== cleared book.price_move detailed
{"embeds":[{"color":15844367,"description":"Price fell 0.01 to 0.47 from 0.48 within 1m","fields":[{"inline":false,"name":"Token","value":"71291600040229971300002528024956868756719167029433602173313100742126907268509"}],"footer":{"text":"warn · alert.cleared"},"type":"rich","timestamp":"2025-11-30T12:01:01.000000+00:00","title":"Cleared: Price drops"}],"allowed_mentions":{"parse":[]}}
== retracted trade compact
{"embeds":[{"color":15844367,"description":"Taker buy: 125,000 Yes at 0.50 for $62,500.00","fields":[{"inline":true,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":true,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"}],"footer":{"text":"warn · alert.retracted"},"type":"rich","timestamp":"2025-11-30T12:01:01.000000+00:00","title":"Retracted: Big trades"}],"allowed_mentions":{"parse":[]}}
== retracted trade detailed
{"embeds":[{"color":15844367,"description":"Taker buy: 125,000 Yes at 0.50 for $62,500.00","fields":[{"inline":false,"name":"Notional","value":"$62,500.00"},{"inline":false,"name":"Price","value":"0.50"},{"inline":false,"name":"Size","value":"125,000"},{"inline":false,"name":"Side","value":"buy"},{"inline":false,"name":"Role","value":"taker"},{"inline":false,"name":"Question","value":"Will it rain in Lisbon on 1 December?"},{"inline":false,"name":"Outcome","value":"Yes"},{"inline":false,"name":"Wallet","value":"0x1111111111111111111111111111111111111111"},{"inline":false,"name":"New wallet","value":"unknown"},{"inline":false,"name":"Market","value":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"inline":false,"name":"Token","value":"71291600040229971300002528024956868756719167029433602173313100742126907268509"},{"inline":false,"name":"Market tags","value":"weather, europe"},{"inline":false,"name":"Ends","value":"2025-12-02 00:00 UTC"},{"inline":false,"name":"Neg risk","value":"unknown"}],"footer":{"text":"warn · alert.retracted"},"type":"rich","timestamp":"2025-11-30T12:01:01.000000+00:00","title":"Retracted: Big trades"}],"allowed_mentions":{"parse":[]}}
"##;

const DISCORD_TRADE_GOLDEN: &str = r##"{
  "content": "<@&123456789012345678> <@223456789012345678>",
  "embeds": [
    {
      "color": 15844367,
      "description": "Taker buy: 125,000 Yes at 0.50 for $62,500.00\n\n[Open in PolyZing](https://polyzing.example.com/alerts/alr_8999d86ebf13829c87e418ce930720d2)",
      "fields": [
        {
          "inline": true,
          "name": "Question",
          "value": "Will it rain in Lisbon on 1 December?"
        },
        {
          "inline": true,
          "name": "Wallet",
          "value": "0x1111111111111111111111111111111111111111"
        }
      ],
      "footer": {
        "text": "warn · alert.fired"
      },
      "type": "rich",
      "timestamp": "2025-11-30T12:00:01.000000+00:00",
      "title": "Big trades"
    }
  ],
  "allowed_mentions": {
    "parse": [],
    "roles": [
      "123456789012345678"
    ],
    "users": [
      "223456789012345678"
    ]
  }
}"##;

const DIGEST_TEXT_GOLDEN: &str = r##"Digest: 4 alerts

Big trades
- 0x1111…1111 · Taker buy: 125,000 Yes at 0.50 for $62,500.00
- 0x1111…1111 · Updated: Taker buy: 150,000 Yes at 0.50 for $75,000.00
- 0x2222…2222 · Taker buy: 125,000 Yes at 0.50 for $62,500.00

and 1 more

Open in PolyZing: https://polyzing.example.com/"##;

const DIGEST_DISCORD_GOLDEN: &str = r##"{
  "embeds": [
    {
      "color": 15844367,
      "description": "**Big trades**\n- 0x1111…1111 · Taker buy: 125,000 Yes at 0.50 for $62,500.00\n- 0x1111…1111 · Updated: Taker buy: 150,000 Yes at 0.50 for $75,000.00\n- 0x2222…2222 · Taker buy: 125,000 Yes at 0.50 for $62,500.00\n\n**Wallet opens**\n- 0x1111…1111 · Open: 0 to 12,500 Yes",
      "footer": {
        "text": "digest"
      },
      "type": "rich",
      "title": "Digest: 4 alerts"
    }
  ],
  "allowed_mentions": {
    "parse": []
  }
}"##;
