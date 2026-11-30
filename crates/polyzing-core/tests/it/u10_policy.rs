//! U10: route policy outcomes, mutes and corrections.

#![cfg(test)]

use std::time::Duration;

use polyzing_core::destination::{DestinationClass, DestinationStatus};
use polyzing_core::entitlements::{Cap, LimitKind, Limits};
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::envelope::SourceKind;
use polyzing_core::ids::MuteId;
use polyzing_core::rules::ast::{
    DeliveryMode, Label, Mention, MentionId, MuteBody, MuteSubject, MuteTarget, RouteQuiet,
};
use polyzing_core::rules::compile::CompiledRoute;
use polyzing_core::rules::firing::{FiringState, Gate, GateTimes, Matched, Overlay, Suppression};
use polyzing_core::rules::index::RuleMode;
use polyzing_core::rules::mute::{AlertSubjects, MuteSet};
use polyzing_core::rules::policy::{
    DEFAULT_DIGEST_EVERY, DestinationPolicy, DigestCause, DigestWindow, FiringRow, Notify,
    PolicySnapshot, RouteCtx, RouteDecision, RouteOutcome, RouteTarget, correction_targets,
    fire_targets, route_decision, route_for, route_policy,
};
use polyzing_core::schedule::{QuietBehaviour, QuietWindow};
use polyzing_core::severity::Severity;
use serde_json::json;
use uuid::Uuid;

use crate::u10_eval::{
    DISCORD, DISCORD_2, HOOK, SRC_A, T0, at, connector_event, connector_rule, deliver,
    destinations, dst, fire, known, market, rule_id, set_rule, token, trade, wallet,
};

fn mute_id(n: u128) -> MuteId {
    MuteId::from_uuid(Uuid::from_u128(0x3000 + n))
}

fn mute(n: u128, subject: MuteSubject, target: MuteTarget) -> (MuteId, MuteBody) {
    let body = MuteBody {
        subject,
        target,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    (mute_id(n), body)
}

/// A route to `destination` with every setting at its default for the destination's class.
fn route(destination: &str) -> CompiledRoute {
    let class = if destination == HOOK {
        DestinationClass::Machine
    } else {
        DestinationClass::Human
    };
    CompiledRoute {
        destination: dst(destination),
        class,
        min_severity: Severity::Info,
        delivery: DeliveryMode::Immediate,
        quiet: if class == DestinationClass::Machine {
            RouteQuiet::Ignore
        } else {
            RouteQuiet::Inherit
        },
        silent_below: None,
        notify_clear: true,
        mention: None,
        format: None,
    }
}

fn human() -> DestinationPolicy {
    DestinationPolicy {
        class: DestinationClass::Human,
        status: DestinationStatus::Active,
        digest_every: None,
        quiet: None,
    }
}

fn machine() -> DestinationPolicy {
    DestinationPolicy {
        class: DestinationClass::Machine,
        ..human()
    }
}

fn target(route: &CompiledRoute) -> RouteTarget<'_> {
    RouteTarget {
        destination: route.destination,
        route: Some(route),
        firing: None,
    }
}

/// A firing row at DISCORD that joined `window`, by a route that sends clears.
fn digested_firing(window: DigestWindow) -> FiringRow {
    FiringRow {
        destination: dst(DISCORD),
        digest: Some(window),
        notify_clear: true,
    }
}

/// A firing at `severity` and `T0`, with nothing else in its way.
fn base<'a>(
    target: &'a RouteTarget<'a>,
    destination: &'a DestinationPolicy,
    subjects: &'a AlertSubjects<'a>,
    mutes: &'a MuteSet,
    limits: &'a Limits,
    severity: Severity,
) -> RouteCtx<'a> {
    RouteCtx {
        transition: TransitionKind::Fired,
        target,
        destination: Some(destination),
        severity,
        subjects,
        mutes,
        quiet: QuietWindow::Outside,
        limits,
        delivered_today: 0,
        flood_guarded: false,
        now: T0,
    }
}

const PUSH: RouteOutcome = RouteOutcome::Pending(Notify::Push);
const SILENT: RouteOutcome = RouteOutcome::Pending(Notify::Silent);

/// The cause and window of a digested decision whose outcome names its window.
fn digested(decision: RouteDecision) -> Option<(DigestCause, DigestWindow)> {
    match (decision.outcome, decision.digest) {
        (RouteOutcome::Digested { digest, cause }, Some(window)) if window.id == digest => {
            Some((cause, window))
        }
        _ => None,
    }
}

#[test]
fn a_human_wallet_mute_mutes_discord_keeps_the_webhook_and_spares_critical() {
    let event = trade(
        wallet(1),
        token(1),
        known(market(1), &["politics"]),
        5_000,
        1,
    );
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let mutes = MuteSet::new(vec![mute(
        1,
        MuteSubject::Wallet(wallet(1)),
        MuteTarget::Human,
    )]);
    let limits = Limits::default();
    let (discord, hook) = (route(DISCORD), route(HOOK));
    let (to_discord, to_hook) = (target(&discord), target(&hook));
    let (human, machine) = (human(), machine());
    let at_discord = base(
        &to_discord,
        &human,
        &subjects,
        &mutes,
        &limits,
        Severity::Error,
    );
    let at_hook = base(
        &to_hook,
        &machine,
        &subjects,
        &mutes,
        &limits,
        Severity::Error,
    );
    assert_eq!(route_policy(&at_discord), RouteOutcome::Muted(mute_id(1)));
    assert_eq!(route_policy(&at_hook), PUSH);
    let critical = RouteCtx {
        severity: Severity::Critical,
        ..at_discord
    };
    assert_eq!(route_policy(&critical), PUSH);
    let other = trade(wallet(2), token(1), known(market(1), &[]), 5_000, 2);
    let other = AlertSubjects::of(rule_id(1), &[], &other);
    assert_eq!(
        route_policy(&RouteCtx {
            subjects: &other,
            ..at_discord
        }),
        PUSH
    );
}

#[test]
fn a_fire_whose_only_route_is_muted_passes_the_gate_and_consumes_once() {
    let rule = set_rule(
        7,
        RuleMode::Active,
        connector_rule(json!({
            "frequency": {"mode": "once"},
            "routes": [{"destination": DISCORD}],
        })),
    );
    let snapshot = PolicySnapshot::new(
        vec![(dst(DISCORD), human())],
        MuteSet::new(vec![mute(1, MuteSubject::Rule(rule.id), MuteTarget::Human)]),
    );
    let mut state = FiringState::new();
    let mut overlay = Overlay::new();
    let first = connector_event(json!({"kind": "app.deploy", "title": "a"}), T0);
    overlay.stage(fire(state.gate(
        &overlay,
        &rule,
        &first,
        Matched::True,
        GateTimes::batch(T0),
    )));
    let outcomes: Vec<_> = deliver(&state, &mut overlay, &snapshot, &rule, &first, T0)
        .into_iter()
        .map(|(_, decision, _)| decision.outcome)
        .collect();
    assert_eq!(outcomes, [RouteOutcome::Muted(mute_id(1))]);
    state.apply(overlay);
    let second = connector_event(json!({"kind": "app.deploy", "title": "b"}), at(1));
    let gate = state.gate(
        &Overlay::new(),
        &rule,
        &second,
        Matched::True,
        GateTimes::batch(at(1)),
    );
    assert_eq!(gate, Gate::Suppressed(Suppression::Once));
}

#[test]
fn a_correction_goes_to_its_firings_destinations_after_routes_change() {
    let firing = [
        FiringRow {
            destination: dst(DISCORD),
            digest: None,
            notify_clear: true,
        },
        FiringRow {
            destination: dst(HOOK),
            digest: None,
            notify_clear: true,
        },
    ];
    // The rule now routes to DISCORD_2 and the webhook, in another order, and not to DISCORD.
    let routes = [route(HOOK), route(DISCORD_2)];
    let targets = correction_targets(&routes, &firing, Severity::Info);
    let named: Vec<_> = targets
        .iter()
        .map(|target| {
            (
                target.destination,
                target.route.map(|route| route.destination),
            )
        })
        .collect();
    assert_eq!(named, [(dst(DISCORD), None), (dst(HOOK), Some(dst(HOOK)))]);
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (mutes, limits, human, machine) =
        (MuteSet::default(), Limits::default(), human(), machine());
    for (target, destination) in targets.iter().zip([&human, &machine]) {
        let ctx = RouteCtx {
            transition: TransitionKind::Updated,
            ..base(
                target,
                destination,
                &subjects,
                &mutes,
                &limits,
                Severity::Info,
            )
        };
        assert_eq!(route_policy(&ctx), PUSH);
    }
    // A fire goes to the current routes.
    let fired: Vec<_> = fire_targets(&routes, Severity::Info)
        .iter()
        .map(|target| target.destination)
        .collect();
    assert_eq!(fired, [dst(HOOK), dst(DISCORD_2)]);
}

#[test]
fn a_destination_listed_twice_yields_one_row() {
    let loud = CompiledRoute {
        min_severity: Severity::Critical,
        mention: Some(Mention {
            roles: vec![MentionId::new(1)],
            users: Vec::new(),
            min_severity: None,
        }),
        ..route(DISCORD)
    };
    let routes = [loud.clone(), route(HOOK), route(DISCORD)];
    let info = fire_targets(&routes, Severity::Info);
    assert_eq!(
        info.iter()
            .map(|target| target.destination)
            .collect::<Vec<_>>(),
        [dst(DISCORD), dst(HOOK)]
    );
    // The first route whose min_severity the alert meets wins.
    assert_eq!(info[0].route, Some(&routes[2]));
    let critical = fire_targets(&routes, Severity::Critical);
    assert_eq!(critical.len(), 2);
    assert_eq!(critical[0].route, Some(&loud));
    // Below every route to it, the first route gives the filtered row.
    let only_loud = [loud.clone(), loud.clone()];
    let filtered = fire_targets(&only_loud, Severity::Info);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].route, Some(&only_loud[0]));
    assert!(fire_targets(&[], Severity::Critical).is_empty());
}

#[test]
fn the_first_stop_of_a_7_1_wins() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let mutes = MuteSet::new(vec![mute(
        1,
        MuteSubject::Wallet(wallet(1)),
        MuteTarget::Human,
    )]);
    let no_mutes = MuteSet::default();
    let capped = Limits {
        deliveries_per_day: Cap::AtMost(10),
        ..Limits::default()
    };
    let warn_only = CompiledRoute {
        min_severity: Severity::Warn,
        delivery: DeliveryMode::Digest,
        ..route(DISCORD)
    };
    let digest = CompiledRoute {
        delivery: DeliveryMode::Digest,
        ..route(DISCORD)
    };
    let plain = route(DISCORD);
    let (to_warn, to_digest, to_plain) = (target(&warn_only), target(&digest), target(&plain));
    let disabled = DestinationPolicy {
        status: DestinationStatus::Disabled,
        ..human()
    };
    let suspended = DestinationPolicy {
        status: DestinationStatus::Suspended,
        ..human()
    };
    let active = human();
    let quiet = QuietWindow::Inside {
        ends_at: at(600),
        behaviour: QuietBehaviour::Skip,
        bypass_at: Severity::Critical,
    };
    let all = RouteCtx {
        delivered_today: 10,
        quiet,
        flood_guarded: true,
        ..base(
            &to_warn,
            &disabled,
            &subjects,
            &mutes,
            &capped,
            Severity::Info,
        )
    };
    assert_eq!(route_policy(&all), RouteOutcome::Filtered);
    let all = RouteCtx {
        target: &to_digest,
        ..all
    };
    assert_eq!(route_policy(&all), RouteOutcome::Skipped);
    assert_eq!(
        route_policy(&RouteCtx {
            destination: Some(&suspended),
            ..all
        }),
        RouteOutcome::Skipped
    );
    assert_eq!(
        route_policy(&RouteCtx {
            destination: None,
            ..all
        }),
        RouteOutcome::Skipped
    );
    let all = RouteCtx {
        destination: Some(&active),
        ..all
    };
    assert_eq!(
        route_policy(&all),
        RouteOutcome::Held(LimitKind::DeliveriesPerDay)
    );
    let all = RouteCtx {
        delivered_today: 9,
        ..all
    };
    assert_eq!(route_policy(&all), RouteOutcome::Muted(mute_id(1)));
    let all = RouteCtx {
        mutes: &no_mutes,
        ..all
    };
    assert_eq!(route_policy(&all), RouteOutcome::QuietSkipped);
    let all = RouteCtx {
        quiet: QuietWindow::Outside,
        ..all
    };
    assert!(matches!(
        route_policy(&all),
        RouteOutcome::Digested {
            cause: DigestCause::Route,
            ..
        }
    ));
    let all = RouteCtx {
        target: &to_plain,
        ..all
    };
    assert!(matches!(
        route_policy(&all),
        RouteOutcome::Digested {
            cause: DigestCause::Flood,
            ..
        }
    ));
    assert_eq!(
        route_policy(&RouteCtx {
            flood_guarded: false,
            ..all
        }),
        PUSH
    );
}

#[test]
fn quiet_hours_skip_digest_or_silence_below_bypass_at() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (mutes, limits, human, machine) =
        (MuteSet::default(), Limits::default(), human(), machine());
    let inside = |behaviour| QuietWindow::Inside {
        ends_at: at(7_200),
        behaviour,
        bypass_at: Severity::Error,
    };
    let routes = [
        RouteQuiet::Inherit,
        RouteQuiet::Ignore,
        RouteQuiet::Skip,
        RouteQuiet::Digest,
        RouteQuiet::Silent,
    ]
    .map(|quiet| CompiledRoute {
        quiet,
        ..route(DISCORD)
    });
    let decide = |quiet: RouteQuiet, window: QuietWindow, severity: Severity| {
        let index = [
            RouteQuiet::Inherit,
            RouteQuiet::Ignore,
            RouteQuiet::Skip,
            RouteQuiet::Digest,
            RouteQuiet::Silent,
        ]
        .iter()
        .position(|candidate| *candidate == quiet)
        .unwrap();
        let to = target(&routes[index]);
        route_decision(&RouteCtx {
            quiet: window,
            ..base(&to, &human, &subjects, &mutes, &limits, severity)
        })
    };
    let digest = decide(
        RouteQuiet::Inherit,
        inside(QuietBehaviour::Digest),
        Severity::Warn,
    );
    let (cause, window) = digested(digest).unwrap();
    assert_eq!((cause, window.closes_at), (DigestCause::Quiet, at(7_200)));
    assert_eq!(window, DigestWindow::closing(dst(DISCORD), at(7_200)));
    assert_eq!(
        decide(
            RouteQuiet::Inherit,
            inside(QuietBehaviour::Digest),
            Severity::Error
        )
        .outcome,
        PUSH
    );
    assert_eq!(
        decide(
            RouteQuiet::Inherit,
            inside(QuietBehaviour::Skip),
            Severity::Warn
        )
        .outcome,
        RouteOutcome::QuietSkipped
    );
    assert_eq!(
        decide(
            RouteQuiet::Inherit,
            inside(QuietBehaviour::Silent),
            Severity::Warn
        )
        .outcome,
        SILENT
    );
    assert_eq!(
        decide(
            RouteQuiet::Ignore,
            inside(QuietBehaviour::Skip),
            Severity::Warn
        )
        .outcome,
        PUSH
    );
    assert_eq!(
        decide(
            RouteQuiet::Skip,
            inside(QuietBehaviour::Silent),
            Severity::Warn
        )
        .outcome,
        RouteOutcome::QuietSkipped
    );
    assert_eq!(
        decide(
            RouteQuiet::Silent,
            inside(QuietBehaviour::Skip),
            Severity::Warn
        )
        .outcome,
        SILENT
    );
    assert!(matches!(
        decide(
            RouteQuiet::Digest,
            inside(QuietBehaviour::Skip),
            Severity::Warn
        )
        .outcome,
        RouteOutcome::Digested {
            cause: DigestCause::Quiet,
            ..
        }
    ));
    assert_eq!(
        decide(RouteQuiet::Skip, QuietWindow::Outside, Severity::Warn).outcome,
        PUSH
    );
    // A Machine route that inherits a digest or silent schedule is sent now, with a push; skip
    // still skips.
    let hook = CompiledRoute {
        quiet: RouteQuiet::Inherit,
        ..route(HOOK)
    };
    let to_hook = target(&hook);
    let on_hook = |behaviour| {
        route_policy(&RouteCtx {
            quiet: inside(behaviour),
            ..base(
                &to_hook,
                &machine,
                &subjects,
                &mutes,
                &limits,
                Severity::Warn,
            )
        })
    };
    assert_eq!(on_hook(QuietBehaviour::Digest), PUSH);
    assert_eq!(on_hook(QuietBehaviour::Silent), PUSH);
    assert_eq!(on_hook(QuietBehaviour::Skip), RouteOutcome::QuietSkipped);
}

#[test]
fn machine_destinations_never_digest_or_go_silent() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (mutes, limits, machine) = (MuteSet::default(), Limits::default(), machine());
    // Compile refuses these on Machine routes, but a destination's class can change later.
    let odd = CompiledRoute {
        delivery: DeliveryMode::Digest,
        silent_below: Some(Severity::Critical),
        ..route(DISCORD)
    };
    let window = DigestWindow::aligned(dst(DISCORD), DEFAULT_DIGEST_EVERY, T0);
    let correction = RouteTarget {
        firing: Some(digested_firing(window)),
        ..target(&odd)
    };
    let ctx = RouteCtx {
        flood_guarded: true,
        ..base(
            &correction,
            &machine,
            &subjects,
            &mutes,
            &limits,
            Severity::Info,
        )
    };
    assert_eq!(route_policy(&ctx), PUSH);
    assert_eq!(
        route_policy(&RouteCtx {
            transition: TransitionKind::Retracted,
            ..ctx
        }),
        PUSH
    );
}

#[test]
fn silent_below_never_silences_a_mention() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (mutes, limits, human) = (MuteSet::default(), Limits::default(), human());
    let quiet = CompiledRoute {
        silent_below: Some(Severity::Critical),
        ..route(DISCORD)
    };
    let mention = |min_severity| Mention {
        roles: vec![MentionId::new(42)],
        users: Vec::new(),
        min_severity,
    };
    let pings = CompiledRoute {
        mention: Some(mention(None)),
        ..quiet.clone()
    };
    let pings_critical = CompiledRoute {
        mention: Some(mention(Some(Severity::Critical))),
        ..quiet.clone()
    };
    let decide = |route: &CompiledRoute, severity, window| {
        let to = target(route);
        route_policy(&RouteCtx {
            quiet: window,
            ..base(&to, &human, &subjects, &mutes, &limits, severity)
        })
    };
    let silent_hours = QuietWindow::Inside {
        ends_at: at(60),
        behaviour: QuietBehaviour::Silent,
        bypass_at: Severity::Critical,
    };
    assert_eq!(decide(&quiet, Severity::Info, QuietWindow::Outside), SILENT);
    assert_eq!(
        decide(&quiet, Severity::Critical, QuietWindow::Outside),
        PUSH
    );
    assert_eq!(decide(&pings, Severity::Info, QuietWindow::Outside), PUSH);
    assert_eq!(decide(&pings, Severity::Info, silent_hours), PUSH);
    assert_eq!(
        decide(&pings_critical, Severity::Info, QuietWindow::Outside),
        SILENT
    );
    assert_eq!(
        decide(&route(DISCORD), Severity::Info, silent_hours),
        SILENT
    );
}

#[test]
fn digests_use_aligned_windows_and_corrections_follow_their_firing() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (no_mutes, limits) = (MuteSet::default(), Limits::default());
    let hourly = human();
    let quarterly = DestinationPolicy {
        digest_every: Some(Duration::from_secs(900)),
        ..human()
    };
    let digest = CompiledRoute {
        delivery: DeliveryMode::Digest,
        ..route(DISCORD)
    };
    let plain = route(DISCORD);
    let (to_digest, to_plain) = (target(&digest), target(&plain));
    let closes = |ctx: RouteCtx<'_>| {
        digested(route_decision(&ctx)).map(|(cause, window)| (cause, window.closes_at))
    };
    let route_at = |destination: &DestinationPolicy, seconds| {
        closes(RouteCtx {
            now: at(seconds),
            ..base(
                &to_digest,
                destination,
                &subjects,
                &no_mutes,
                &limits,
                Severity::Info,
            )
        })
    };
    assert_eq!(
        route_at(&hourly, 600),
        Some((DigestCause::Route, at(3_600)))
    );
    assert_eq!(
        route_at(&hourly, 3_600),
        Some((DigestCause::Route, at(7_200)))
    );
    assert_eq!(
        route_at(&quarterly, 600),
        Some((DigestCause::Route, at(900)))
    );
    let flood = closes(RouteCtx {
        now: at(720),
        flood_guarded: true,
        ..base(
            &to_plain,
            &hourly,
            &subjects,
            &no_mutes,
            &limits,
            Severity::Info,
        )
    });
    assert_eq!(flood, Some((DigestCause::Flood, at(1_200))));
    assert_eq!(
        DigestWindow::aligned(dst(DISCORD), DEFAULT_DIGEST_EVERY, at(10)),
        DigestWindow::aligned(dst(DISCORD), DEFAULT_DIGEST_EVERY, at(3_599))
    );
    assert_ne!(
        DigestWindow::aligned(dst(DISCORD), DEFAULT_DIGEST_EVERY, at(10)).id,
        DigestWindow::aligned(dst(DISCORD_2), DEFAULT_DIGEST_EVERY, at(10)).id
    );
    // A correction of a digested firing joins its open window, then the next one after it
    // closes, whatever the route says now; a mute still applies first.
    let firing = DigestWindow::aligned(dst(DISCORD), DEFAULT_DIGEST_EVERY, T0);
    let correction = RouteTarget {
        firing: Some(digested_firing(firing)),
        ..target(&plain)
    };
    let corrected = |seconds, mutes| {
        let ctx = RouteCtx {
            transition: TransitionKind::Updated,
            now: at(seconds),
            ..base(
                &correction,
                &hourly,
                &subjects,
                mutes,
                &limits,
                Severity::Info,
            )
        };
        route_decision(&ctx)
    };
    let open = corrected(1_800, &no_mutes);
    assert_eq!(digested(open), Some((DigestCause::Correction, firing)));
    let after = corrected(3_600, &no_mutes)
        .digest
        .map(|window| window.closes_at);
    assert_eq!(after, Some(at(7_200)));
    assert!(matches!(
        corrected(3_600, &no_mutes).outcome,
        RouteOutcome::Digested {
            cause: DigestCause::Correction,
            ..
        }
    ));
    let mutes = MuteSet::new(vec![mute(
        1,
        MuteSubject::Market(market(1)),
        MuteTarget::Human,
    )]);
    assert_eq!(
        corrected(1_800, &mutes).outcome,
        RouteOutcome::Muted(mute_id(1))
    );
}

#[test]
fn mutes_match_their_subject_and_target_until_they_expire() {
    let labels: Vec<Label> = vec!["ops".parse().unwrap()];
    let event = trade(
        wallet(1),
        token(1),
        known(market(1), &["politics"]),
        5_000,
        1,
    );
    let subjects = AlertSubjects::of(rule_id(1), &labels, &event);
    let app = connector_event(json!({"kind": "app.deploy", "title": "x"}), T0);
    let app_subjects = AlertSubjects::of(rule_id(2), &[], &app);
    let usd = |dollars: i64| polyzing_core::money::Usdc::from_micros(dollars * 1_000_000).unwrap();
    let human_dst = dst(DISCORD);
    let covers = |subject: MuteSubject, subjects: &AlertSubjects<'_>| {
        MuteSet::new(vec![mute(1, subject, MuteTarget::Human)])
            .covering(
                subjects,
                human_dst,
                DestinationClass::Human,
                Severity::Info,
                T0,
            )
            .is_some()
    };
    for (subject, expected) in [
        (MuteSubject::Wallet(wallet(1)), true),
        (MuteSubject::Wallet(wallet(2)), false),
        (MuteSubject::Market(market(1)), true),
        (MuteSubject::Rule(rule_id(1)), true),
        (MuteSubject::Rule(rule_id(2)), false),
        (MuteSubject::Tag("politics".parse().unwrap()), true),
        (MuteSubject::Tag("sports".parse().unwrap()), false),
        (MuteSubject::Label("ops".parse().unwrap()), true),
        (MuteSubject::Label("dev".parse().unwrap()), false),
        (MuteSubject::SourceKind(SourceKind::Chain), true),
        (MuteSubject::SourceKind(SourceKind::Connector), false),
        (MuteSubject::BelowUsd(usd(10_000)), true),
        (MuteSubject::BelowUsd(usd(5_000)), false),
    ] {
        assert_eq!(covers(subject.clone(), &subjects), expected, "{subject:?}");
    }
    assert!(covers(
        MuteSubject::Source(SRC_A.parse().unwrap()),
        &app_subjects
    ));
    assert!(covers(
        MuteSubject::SourceKind(SourceKind::Connector),
        &app_subjects
    ));
    assert!(!covers(MuteSubject::BelowUsd(usd(10_000)), &app_subjects));
    // One destination, until it expires; the lowest id wins when several apply.
    let expiring = MuteBody {
        expires_at: Some(at(60)),
        ..mute(
            5,
            MuteSubject::Market(market(1)),
            MuteTarget::Destination(dst(DISCORD_2)),
        )
        .1
    };
    let set = MuteSet::new(vec![
        (mute_id(5), expiring),
        mute(
            9,
            MuteSubject::Wallet(wallet(1)),
            MuteTarget::Destination(dst(DISCORD_2)),
        ),
    ]);
    let check = |destination: &str, seconds| {
        set.covering(
            &subjects,
            dst(destination),
            DestinationClass::Human,
            Severity::Info,
            at(seconds),
        )
    };
    assert_eq!(check(DISCORD, 0), None);
    assert_eq!(check(DISCORD_2, 0), Some(mute_id(5)));
    assert_eq!(check(DISCORD_2, 60), Some(mute_id(9)));
    // A human mute never covers a Machine destination.
    let human_mute = MuteSet::new(vec![mute(
        1,
        MuteSubject::Wallet(wallet(1)),
        MuteTarget::Human,
    )]);
    assert_eq!(
        human_mute.covering(
            &subjects,
            dst(HOOK),
            DestinationClass::Machine,
            Severity::Info,
            T0
        ),
        None
    );
}

#[test]
fn cleared_transitions_follow_notify_clear() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (mutes, limits, human) = (MuteSet::default(), Limits::default(), human());
    let mute_clear = CompiledRoute {
        notify_clear: false,
        ..route(DISCORD)
    };
    let to = target(&mute_clear);
    let ctx = base(&to, &human, &subjects, &mutes, &limits, Severity::Warn);
    assert_eq!(
        route_policy(&RouteCtx {
            transition: TransitionKind::Cleared,
            ..ctx
        }),
        RouteOutcome::Filtered
    );
    assert_eq!(
        route_policy(&RouteCtx {
            transition: TransitionKind::Updated,
            ..ctx
        }),
        PUSH
    );
    let snapshot = destinations();
    assert_eq!(
        snapshot
            .destination(dst(HOOK))
            .map(|destination| destination.class),
        Some(DestinationClass::Machine)
    );
    let deleted = polyzing_core::ids::DestinationId::from_uuid(Uuid::from_u128(0xdead));
    assert!(snapshot.destination(deleted).is_none());
}

// ---- Review round 1 ----------------------------------------------------------------------

#[test]
fn a_correction_during_quiet_hours_keeps_the_quiet_policy() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (mutes, limits, human) = (MuteSet::default(), Limits::default(), human());
    // The firing was digested in the window closing at T0 + 1 h.
    let firing = DigestWindow::aligned(dst(DISCORD), DEFAULT_DIGEST_EVERY, T0);
    let plain = route(DISCORD);
    let correction = RouteTarget {
        firing: Some(digested_firing(firing)),
        ..target(&plain)
    };
    let quiet = |behaviour, ends_at| QuietWindow::Inside {
        ends_at: at(ends_at),
        behaviour,
        bypass_at: Severity::Critical,
    };
    let decide = |window, severity| {
        route_decision(&RouteCtx {
            transition: TransitionKind::Updated,
            quiet: window,
            now: at(600),
            ..base(&correction, &human, &subjects, &mutes, &limits, severity)
        })
    };
    // Quiet skip skips it, as A 7.1 orders.
    let skipped = decide(quiet(QuietBehaviour::Skip, 7_200), Severity::Info);
    assert_eq!(skipped.outcome, RouteOutcome::QuietSkipped);
    // A quiet digest ending after the firing's window holds it until quiet hours end.
    let held = decide(quiet(QuietBehaviour::Digest, 7_200), Severity::Info);
    let until_quiet_ends = DigestWindow::closing(dst(DISCORD), at(7_200));
    assert_eq!(digested(held), Some((DigestCause::Quiet, until_quiet_ends)));
    // Ending earlier, it stays with its firing, never ahead of it.
    let early = decide(quiet(QuietBehaviour::Digest, 1_800), Severity::Info);
    assert_eq!(digested(early), Some((DigestCause::Correction, firing)));
    // Silent hours and alerts at bypass_at leave it with its firing.
    let silent = decide(quiet(QuietBehaviour::Silent, 7_200), Severity::Info);
    assert_eq!(digested(silent), Some((DigestCause::Correction, firing)));
    let bypass = decide(quiet(QuietBehaviour::Skip, 7_200), Severity::Critical);
    assert_eq!(digested(bypass), Some((DigestCause::Correction, firing)));
}

#[test]
fn a_clear_follows_the_notify_clear_of_the_route_its_firing_used() {
    let event = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let subjects = AlertSubjects::of(rule_id(1), &[], &event);
    let (no_mutes, limits, human) = (MuteSet::default(), Limits::default(), human());
    // The firing went by a route that does not send clears, found on the firing's version.
    let fired_by = [CompiledRoute {
        notify_clear: false,
        ..route(DISCORD)
    }];
    let used = route_for(&fired_by, dst(DISCORD), Severity::Warn).unwrap();
    let firing = [FiringRow {
        destination: dst(DISCORD),
        digest: None,
        notify_clear: used.notify_clear,
    }];
    // The route is then removed from the rule.
    let targets = correction_targets(&[], &firing, Severity::Warn);
    let decide = |target, transition, mutes, destination| {
        route_policy(&RouteCtx {
            transition,
            ..base(
                target,
                destination,
                &subjects,
                mutes,
                &limits,
                Severity::Warn,
            )
        })
    };
    assert_eq!(
        decide(&targets[0], TransitionKind::Cleared, &no_mutes, &human),
        RouteOutcome::Filtered
    );
    assert_eq!(
        decide(&targets[0], TransitionKind::Updated, &no_mutes, &human),
        PUSH
    );
    // A firing whose route sent clears is cleared, though the route now refuses them.
    let refuses_now = [CompiledRoute {
        notify_clear: false,
        ..route(DISCORD)
    }];
    let sent = [FiringRow {
        notify_clear: true,
        ..firing[0]
    }];
    let targets = correction_targets(&refuses_now, &sent, Severity::Warn);
    assert_eq!(
        decide(&targets[0], TransitionKind::Cleared, &no_mutes, &human),
        PUSH
    );
    // The destination's state and mutes are still read now.
    let disabled = DestinationPolicy {
        status: DestinationStatus::Disabled,
        ..human.clone()
    };
    assert_eq!(
        decide(&targets[0], TransitionKind::Cleared, &no_mutes, &disabled),
        RouteOutcome::Skipped
    );
    let mutes = MuteSet::new(vec![mute(
        1,
        MuteSubject::Wallet(wallet(1)),
        MuteTarget::Human,
    )]);
    assert_eq!(
        decide(&targets[0], TransitionKind::Cleared, &mutes, &human),
        RouteOutcome::Muted(mute_id(1))
    );
}
