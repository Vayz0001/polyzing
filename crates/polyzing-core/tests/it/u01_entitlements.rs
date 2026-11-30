//! U01: limits and check at 0, max-1, max and unlimited.

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::{
    Action, ApiRate, Cap, ConfigEntitlements, DestinationKinds, Entitlements, Growth,
    LimitExceeded, LimitKind, Limits, Retention, check,
};
use polyzing_core::ids::TenantId;
use polyzing_core::usage::{MetricKind, UsageMetric};

fn grow(existing: u32, adding: u32) -> Growth {
    Growth { existing, adding }
}

fn limits_with_rules(rules: Cap) -> Limits {
    Limits {
        rules,
        ..Limits::default()
    }
}

fn exceeded(kind: LimitKind, max: u32) -> Result<(), LimitExceeded> {
    Err(LimitExceeded { kind, max })
}

#[test]
fn check_at_zero_refuses_any_growth() {
    let limits = limits_with_rules(Cap::AtMost(0));
    assert_eq!(check(&limits, Action::AddRules(grow(0, 0))), Ok(()));
    assert_eq!(
        check(&limits, Action::AddRules(grow(0, 1))),
        exceeded(LimitKind::Rules, 0)
    );
}

#[test]
fn check_allows_up_to_the_max_and_refuses_past_it() {
    let limits = limits_with_rules(Cap::AtMost(10));
    assert_eq!(
        check(&limits, Action::AddRules(grow(9, 1))),
        Ok(()),
        "max-1 plus one"
    );
    assert_eq!(check(&limits, Action::AddRules(grow(0, 10))), Ok(()));
    assert_eq!(
        check(&limits, Action::AddRules(grow(10, 1))),
        exceeded(LimitKind::Rules, 10)
    );
    assert_eq!(
        check(&limits, Action::AddRules(grow(8, 3))),
        exceeded(LimitKind::Rules, 10)
    );
    assert_eq!(
        check(&limits, Action::AddRules(grow(10, 0))),
        Ok(()),
        "no growth at max"
    );
}

#[test]
fn check_lets_a_downgraded_tenant_keep_what_it_has() {
    let limits = limits_with_rules(Cap::AtMost(3));
    assert_eq!(check(&limits, Action::AddRules(grow(5, 0))), Ok(()));
    assert_eq!(
        check(&limits, Action::AddRules(grow(5, 1))),
        exceeded(LimitKind::Rules, 3)
    );
}

#[test]
fn check_never_wraps_on_huge_counts() {
    let limits = limits_with_rules(Cap::AtMost(u32::MAX));
    assert_eq!(
        check(&limits, Action::AddRules(grow(u32::MAX - 1, 1))),
        Ok(())
    );
    assert_eq!(
        check(&limits, Action::AddRules(grow(u32::MAX, u32::MAX))),
        exceeded(LimitKind::Rules, u32::MAX)
    );
}

#[test]
fn check_passes_everything_when_unlimited() {
    let limits = limits_with_rules(Cap::Unlimited);
    assert_eq!(
        check(&limits, Action::AddRules(grow(u32::MAX, u32::MAX))),
        Ok(())
    );
    assert_eq!(check(&limits, Action::AddRules(grow(0, 0))), Ok(()));
}

#[test]
fn each_action_checks_its_own_limit() {
    let one = Cap::AtMost(1);
    let limits = Limits {
        rules: one,
        any_rules: one,
        wallets: one,
        markets: one,
        book_tokens: one,
        detectors_per_token: one,
        destinations: one,
        sources: one,
        members: one,
        deliveries_per_day: one,
        ..Limits::default()
    };
    let cases = [
        (Action::AddRules as fn(Growth) -> Action, LimitKind::Rules),
        (Action::AddAnyRules, LimitKind::AnyRules),
        (Action::AddWallets, LimitKind::Wallets),
        (Action::AddMarkets, LimitKind::Markets),
        (Action::AddBookTokens, LimitKind::BookTokens),
        (Action::AddDetectorsToToken, LimitKind::DetectorsPerToken),
        (Action::AddSources, LimitKind::Sources),
        (Action::AddMembers, LimitKind::Members),
        (Action::Deliver, LimitKind::DeliveriesPerDay),
    ];
    for (action, kind) in cases {
        assert_eq!(check(&limits, action(grow(0, 1))), Ok(()), "{kind:?}");
        assert_eq!(
            check(&limits, action(grow(1, 1))),
            exceeded(kind, 1),
            "{kind:?}"
        );
    }
    let webhook = |existing| Action::AddDestination {
        kind: DestinationKind::Webhook,
        existing,
    };
    assert_eq!(check(&limits, webhook(0)), Ok(()));
    assert_eq!(
        check(&limits, webhook(1)),
        exceeded(LimitKind::Destinations, 1)
    );
}

#[test]
fn destination_kinds_outside_the_plan_are_refused() {
    let limits = Limits {
        destination_kinds: DestinationKinds::none().with(DestinationKind::DiscordWebhook),
        ..Limits::default()
    };
    let add = |kind| Action::AddDestination { kind, existing: 0 };
    assert_eq!(check(&limits, add(DestinationKind::DiscordWebhook)), Ok(()));
    for kind in [DestinationKind::Webhook, DestinationKind::DiscordBotChannel] {
        assert_eq!(
            check(&limits, add(kind)),
            exceeded(LimitKind::DestinationKind(kind), 0)
        );
    }
    let all = DestinationKinds::all();
    let none = DestinationKinds::none();
    for kind in [
        DestinationKind::Webhook,
        DestinationKind::DiscordWebhook,
        DestinationKind::DiscordBotChannel,
    ] {
        assert!(all.allows(kind));
        assert!(!none.allows(kind));
        assert_eq!(
            none.with(kind).with(kind),
            none.with(kind),
            "adding twice is adding once"
        );
    }
}

#[test]
fn self_host_defaults_are_unlimited_except_the_documented_caps() {
    let limits = Limits::default();
    assert_eq!(limits.rules, Cap::Unlimited);
    assert_eq!(limits.any_rules, Cap::AtMost(200));
    assert_eq!(limits.wallets, Cap::Unlimited);
    assert_eq!(limits.markets, Cap::Unlimited);
    assert_eq!(limits.book_tokens, Cap::Unlimited);
    assert_eq!(limits.detectors_per_token, Cap::AtMost(16));
    assert_eq!(limits.destinations, Cap::Unlimited);
    assert_eq!(limits.destination_kinds, DestinationKinds::all());
    assert_eq!(limits.sources, Cap::Unlimited);
    assert_eq!(limits.members, Cap::Unlimited);
    assert_eq!(limits.deliveries_per_day, Cap::Unlimited);
    assert_eq!(
        limits.api_rate,
        ApiRate {
            per_second: NonZeroU32::new(50).unwrap(),
            burst: NonZeroU32::new(100).unwrap(),
        }
    );
    let day = Duration::from_secs(86_400);
    assert_eq!(
        limits.retention,
        Retention {
            alerts: day * 90,
            events: day * 30,
            deliveries: day * 30,
            audit_log: day * 365,
        }
    );
}

#[test]
fn config_entitlements_give_every_tenant_the_configured_limits() {
    let limits = limits_with_rules(Cap::AtMost(4));
    let entitlements = ConfigEntitlements::new(limits.clone());
    let tenant: TenantId = "ten_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f".parse().unwrap();
    let other: TenantId = "ten_0190f0e4b9a87c3d8e2f1a2b3c4d5e70".parse().unwrap();
    assert_eq!(entitlements.limits(tenant), limits);
    assert_eq!(entitlements.limits(other), limits);
    assert_eq!(
        ConfigEntitlements::default().limits(tenant),
        Limits::default()
    );
}

#[test]
fn usage_metrics_have_stable_names_and_kinds() {
    let expected = [
        ("events_ingested", MetricKind::Flow),
        ("alerts_created", MetricKind::Flow),
        ("deliveries_ok", MetricKind::Flow),
        ("deliveries_failed", MetricKind::Flow),
        ("webhook_attempts", MetricKind::Flow),
        ("api_requests", MetricKind::Flow),
        ("rules_evaluated", MetricKind::Flow),
        ("wallets_followed_max", MetricKind::Gauge),
        ("book_tokens_max", MetricKind::Gauge),
        ("active_rules_max", MetricKind::Gauge),
    ];
    assert_eq!(UsageMetric::ALL.len(), expected.len());
    for (metric, (name, kind)) in UsageMetric::ALL.into_iter().zip(expected) {
        assert_eq!(metric.as_str(), name);
        assert_eq!(metric.to_string(), name);
        assert_eq!(metric.kind(), kind, "{name}");
        assert_eq!(name.parse::<UsageMetric>(), Ok(metric));
        assert_eq!(serde_json::to_value(metric).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<UsageMetric>(name.into()).unwrap(),
            metric
        );
    }
}

#[test]
fn unknown_usage_metric_names_are_refused() {
    for name in [
        "",
        "EventsIngested",
        "events-ingested",
        "events_ingested ",
        "alerts",
    ] {
        assert!(name.parse::<UsageMetric>().is_err(), "{name:?}");
        assert!(
            serde_json::from_value::<UsageMetric>(name.into()).is_err(),
            "{name:?}"
        );
    }
}
