//! U00b2: pins the variants of the enums frozen with their variants: `MarketLink`,
//! `RouteOutcome`, `UsageMetric`, `RuleStatus` and `ItemOutcome` (BUILD-PLAN 0.1), and the
//! mute and quiet-hours enums frozen for U10 (`MuteSubject`, `MuteTarget`, `Notify`,
//! `DigestCause`, `QuietWindow`, `QuietBehaviour`).
//!
//! Adding, removing or renaming a variant stops this file compiling. That is the point: such a
//! change needs owner approval, and then an edit here.

use polyzing_core::event::connector::ItemOutcome;
use polyzing_core::event::envelope::SourceKind;
use polyzing_core::event::kinds::MarketLink;
use polyzing_core::rules::ast::{MuteSubject, MuteTarget, RuleStatus};
use polyzing_core::rules::policy::{DigestCause, Notify, RouteOutcome};
use polyzing_core::schedule::{QuietBehaviour, QuietWindow};
use polyzing_core::usage::UsageMetric;

fn market_link(link: &MarketLink) -> &'static str {
    match link {
        MarketLink::Known(_) => "known",
        MarketLink::Combo { condition_id: _ } => "combo",
        MarketLink::Unknown => "unknown",
    }
}

fn item_outcome(outcome: &ItemOutcome) -> &'static str {
    match outcome {
        ItemOutcome::Created(_) => "created",
        ItemOutcome::Duplicate(_) => "duplicate",
        ItemOutcome::Conflict(_) => "conflict",
    }
}

fn route_outcome(outcome: &RouteOutcome) -> &'static str {
    match outcome {
        RouteOutcome::Filtered => "filtered",
        RouteOutcome::Skipped => "skipped",
        RouteOutcome::Held(_) => "held",
        RouteOutcome::Muted(_) => "muted",
        RouteOutcome::QuietSkipped => "quiet_skipped",
        RouteOutcome::Digested {
            digest: _,
            cause: _,
        } => "digested",
        RouteOutcome::Pending(_) => "pending",
    }
}

fn notify(notify: Notify) -> &'static str {
    match notify {
        Notify::Push => "push",
        Notify::Silent => "silent",
    }
}

fn digest_cause(cause: DigestCause) -> &'static str {
    match cause {
        DigestCause::Route => "route",
        DigestCause::Quiet => "quiet",
        DigestCause::Flood => "flood",
        DigestCause::Correction => "correction",
    }
}

fn usage_metric(metric: UsageMetric) -> &'static str {
    match metric {
        UsageMetric::EventsIngested => "events_ingested",
        UsageMetric::AlertsCreated => "alerts_created",
        UsageMetric::DeliveriesOk => "deliveries_ok",
        UsageMetric::DeliveriesFailed => "deliveries_failed",
        UsageMetric::WebhookAttempts => "webhook_attempts",
        UsageMetric::ApiRequests => "api_requests",
        UsageMetric::RulesEvaluated => "rules_evaluated",
        UsageMetric::WalletsFollowedMax => "wallets_followed_max",
        UsageMetric::BookTokensMax => "book_tokens_max",
        UsageMetric::ActiveRulesMax => "active_rules_max",
    }
}

fn rule_status(status: RuleStatus) -> &'static str {
    match status {
        RuleStatus::Active => "active",
        RuleStatus::Paused => "paused",
        RuleStatus::Shadow => "shadow",
        RuleStatus::Suspended => "suspended",
    }
}

fn mute_subject(subject: &MuteSubject) -> &'static str {
    match subject {
        MuteSubject::Wallet(_) => "wallet",
        MuteSubject::Market(_) => "market",
        MuteSubject::Rule(_) => "rule",
        MuteSubject::Tag(_) => "tag",
        MuteSubject::Label(_) => "label",
        MuteSubject::Source(_) => "source",
        MuteSubject::SourceKind(_) => "source_kind",
        MuteSubject::BelowUsd(_) => "below_usd",
    }
}

fn source_kind(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Chain => "chain",
        SourceKind::DataApi => "data_api",
        SourceKind::Gamma => "gamma",
        SourceKind::Clob => "clob",
        SourceKind::Connector => "connector",
        SourceKind::System => "system",
    }
}

fn mute_target(target: &MuteTarget) -> &'static str {
    match target {
        MuteTarget::Human => "human",
        MuteTarget::Destination(_) => "destination",
    }
}

fn quiet_window(window: &QuietWindow) -> &'static str {
    match window {
        QuietWindow::Outside => "outside",
        QuietWindow::Inside {
            ends_at: _,
            behaviour: _,
            bypass_at: _,
        } => "inside",
    }
}

fn quiet_behaviour(behaviour: QuietBehaviour) -> &'static str {
    match behaviour {
        QuietBehaviour::Skip => "skip",
        QuietBehaviour::Digest => "digest",
        QuietBehaviour::Silent => "silent",
    }
}

#[test]
fn variants_with_payloads_are_pinned() {
    // Their payloads are other units' placeholders, so these pins are compiled, not called.
    let _: fn(&ItemOutcome) -> &'static str = item_outcome;
    let _: fn(&MuteSubject) -> &'static str = mute_subject;
    assert_eq!(market_link(&MarketLink::Unknown), "unknown");
    assert_eq!(mute_target(&MuteTarget::Human), "human");
    assert_eq!(quiet_window(&QuietWindow::Outside), "outside");
    for (outcome, name) in [
        (RouteOutcome::Filtered, "filtered"),
        (RouteOutcome::Skipped, "skipped"),
        (RouteOutcome::QuietSkipped, "quiet_skipped"),
        (RouteOutcome::Pending(Notify::Push), "pending"),
        (RouteOutcome::Pending(Notify::Silent), "pending"),
    ] {
        assert_eq!(route_outcome(&outcome), name);
    }
}

#[test]
fn source_kinds_are_pinned_with_their_serde_names() {
    let kinds = [
        SourceKind::Chain,
        SourceKind::DataApi,
        SourceKind::Gamma,
        SourceKind::Clob,
        SourceKind::Connector,
        SourceKind::System,
    ];
    for kind in kinds {
        let name = source_kind(kind);
        assert_eq!(serde_json::to_value(kind).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<SourceKind>(name.into()).unwrap(),
            kind
        );
    }
    assert!(serde_json::from_value::<SourceKind>("DataApi".into()).is_err());
}

#[test]
fn unit_variants_are_pinned() {
    let metrics = [
        UsageMetric::EventsIngested,
        UsageMetric::AlertsCreated,
        UsageMetric::DeliveriesOk,
        UsageMetric::DeliveriesFailed,
        UsageMetric::WebhookAttempts,
        UsageMetric::ApiRequests,
        UsageMetric::RulesEvaluated,
        UsageMetric::WalletsFollowedMax,
        UsageMetric::BookTokensMax,
        UsageMetric::ActiveRulesMax,
    ];
    let names: std::collections::BTreeSet<_> = metrics.into_iter().map(usage_metric).collect();
    assert_eq!(names.len(), 10);
    let statuses = [
        RuleStatus::Active,
        RuleStatus::Paused,
        RuleStatus::Shadow,
        RuleStatus::Suspended,
    ];
    assert_eq!(
        statuses.map(rule_status),
        ["active", "paused", "shadow", "suspended"]
    );
    assert_eq!(
        [Notify::Push, Notify::Silent].map(notify),
        ["push", "silent"]
    );
    let causes = [
        DigestCause::Route,
        DigestCause::Quiet,
        DigestCause::Flood,
        DigestCause::Correction,
    ];
    assert_eq!(
        causes.map(digest_cause),
        ["route", "quiet", "flood", "correction"]
    );
    let behaviours = [
        QuietBehaviour::Skip,
        QuietBehaviour::Digest,
        QuietBehaviour::Silent,
    ];
    assert_eq!(
        behaviours.map(quiet_behaviour),
        ["skip", "digest", "silent"]
    );
}
