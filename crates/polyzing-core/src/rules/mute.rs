//! The compiled set of a tenant's active mutes that route policy consults (A §6.1, §7.1).
//!
//! A mute never stops a fire: route policy gives a route it covers `muted` while the alert is
//! below the mute's `spare_at`, so the alert exists, other routes deliver, and SSE and pull
//! keep receiving.

use crate::clock::UtcMillis;
use crate::destination::DestinationClass;
use crate::event::envelope::{Envelope, SourceKind, SourceRef};
use crate::event::kinds::{EventKind, Tag};
use crate::ids::{ConditionId, DestinationId, MuteId, RuleId, SourceId, Wallet};
use crate::money::Usdc;
use crate::rules::ast::{Label, MuteBody, MuteSubject, MuteTarget};
use crate::rules::eval::{condition_of, market_of, wallet_of};
use crate::severity::Severity;

/// What mutes can select in one alert: its rule and the rule's labels, the wallet, market and
/// market tags of its fact, its source, and the notional of a trade (A §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlertSubjects<'a> {
    /// The alert's rule.
    pub rule: RuleId,
    /// The rule's labels.
    pub labels: &'a [Label],
    /// The trading or followed wallet, or a connector event's `subject.wallet`.
    pub wallet: Option<Wallet>,
    /// The market condition, resolved or not, combos included.
    pub market: Option<ConditionId>,
    /// The resolved market's tags; none when the market is unresolved.
    pub tags: &'a [Tag],
    /// The connector source.
    pub source: Option<SourceId>,
    /// The kind of source the fact came from.
    pub source_kind: SourceKind,
    /// A trade's notional; `below_usd` mutes never cover an alert without one.
    pub notional: Option<Usdc>,
}

impl<'a> AlertSubjects<'a> {
    /// The subjects of an alert of rule `rule`, labelled `labels`, on `event`.
    #[must_use]
    pub fn of(rule: RuleId, labels: &'a [Label], event: &'a Envelope) -> Self {
        Self {
            rule,
            labels,
            wallet: wallet_of(event),
            market: condition_of(event),
            tags: market_of(event).map_or(&[], |market| market.tags.as_slice()),
            source: match &event.source {
                SourceRef::Connector(source) => Some(*source),
                _ => None,
            },
            source_kind: event.source.kind(),
            notional: match &event.kind {
                EventKind::TradeLeg(leg) => Some(leg.notional),
                _ => None,
            },
        }
    }
}

/// A tenant's mutes at one config revision, expired ones included: expiry is compared with the
/// batch time on each decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MuteSet {
    /// By id, so the lowest id is reported when several mutes cover a route.
    mutes: Vec<(MuteId, MuteBody)>,
}

impl MuteSet {
    /// The set of `mutes`.
    #[must_use]
    pub fn new(mut mutes: Vec<(MuteId, MuteBody)>) -> Self {
        mutes.sort_unstable_by_key(|(id, _)| *id);
        Self { mutes }
    }

    /// The lowest-id mute that silences an alert of `severity` with `subjects` on the route
    /// to `destination` of class `class` at `now`: its subject matches, its target is that
    /// destination or `human` on a Human destination, it has not expired (it applies while
    /// `now` is before `expires_at`), and the alert is below its `spare_at`.
    #[must_use]
    pub fn covering(
        &self,
        subjects: &AlertSubjects<'_>,
        destination: DestinationId,
        class: DestinationClass,
        severity: Severity,
        now: UtcMillis,
    ) -> Option<MuteId> {
        self.mutes
            .iter()
            .find(|(_, mute)| {
                severity < mute.spare_at
                    && mute.expires_at.is_none_or(|end| now < end)
                    && match mute.target {
                        MuteTarget::Human => class == DestinationClass::Human,
                        MuteTarget::Destination(target) => target == destination,
                    }
                    && selects(&mute.subject, subjects)
            })
            .map(|(id, _)| *id)
    }
}

fn selects(subject: &MuteSubject, subjects: &AlertSubjects<'_>) -> bool {
    match subject {
        MuteSubject::Wallet(wallet) => subjects.wallet == Some(*wallet),
        MuteSubject::Market(market) => subjects.market == Some(*market),
        MuteSubject::Rule(rule) => subjects.rule == *rule,
        MuteSubject::Tag(tag) => subjects.tags.contains(tag),
        MuteSubject::Label(label) => subjects.labels.contains(label),
        MuteSubject::Source(source) => subjects.source == Some(*source),
        MuteSubject::SourceKind(kind) => subjects.source_kind == *kind,
        MuteSubject::BelowUsd(floor) => subjects.notional.is_some_and(|notional| notional < *floor),
    }
}
