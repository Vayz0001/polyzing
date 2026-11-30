//! Alert transitions (A §3.7) and the natural keys of alert, transition and delivery ids.

use std::num::NonZeroU32;

use serde_json::{Map, Value};

use crate::clock::UtcMillis;
use crate::event::fact::FactKey;
use crate::ids::{
    AlertId, DeliveryId, DestinationId, RuleId, RuleVersion, TenantId, TransitionId, fact_id,
};
use crate::severity::Severity;

/// What a transition did to its alert. Transition 1 is always `Fired`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransitionKind {
    /// The alert was created.
    Fired,
    /// A new revision of its fact changed its content, or a retracted fact was seen again.
    Updated,
    /// A detector condition cleared.
    Cleared,
    /// Its fact turned out not to have happened.
    Retracted,
}

impl TransitionKind {
    /// Every kind, in lifecycle order.
    pub const ALL: [Self; 4] = [Self::Fired, Self::Updated, Self::Cleared, Self::Retracted];

    /// The `type` of a `polyzing.alert/v1` payload, such as `alert.fired`.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Fired => "alert.fired",
            Self::Updated => "alert.updated",
            Self::Cleared => "alert.cleared",
            Self::Retracted => "alert.retracted",
        }
    }
}

/// One transition of an alert, with what its `polyzing.alert/v1` payload carries (A §7.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertTransition {
    /// The alert.
    pub alert_id: AlertId,
    /// The transition's id, from [`transition_id`].
    pub id: TransitionId,
    /// The transition's number within its alert; 1 is the firing.
    pub n: NonZeroU32,
    /// What it did.
    pub kind: TransitionKind,
    /// When it was committed.
    pub at: UtcMillis,
    /// The alert's rule.
    pub rule_id: RuleId,
    /// The rule version that decided this transition.
    pub rule_version: RuleVersion,
    /// The alert's severity at this transition.
    pub severity: Severity,
    /// The facts of the trigger kind, by the catalog's snake_case names (A §7.5).
    pub facts: Map<String, Value>,
    /// The earlier transition this one corrects, when that one was never sent (A §7.2).
    pub corrects: Option<TransitionId>,
}

/// The id of the alert of `rule` on `fact` for `tenant` (A §3.7): the same on every replay.
#[must_use]
pub fn alert_id(tenant: TenantId, rule: RuleId, fact: &FactKey) -> AlertId {
    fact_id(&format!("{tenant}|{rule}|{fact}"))
}

/// The id of transition `n` of `alert` (A §3.7).
#[must_use]
pub fn transition_id(alert: AlertId, n: NonZeroU32) -> TransitionId {
    fact_id(&format!("{alert}|{n}"))
}

/// The id of the delivery of `transition` to `destination` (A §3.7); it is the `webhook-id`.
#[must_use]
pub fn delivery_id(transition: TransitionId, destination: DestinationId) -> DeliveryId {
    fact_id(&format!("{transition}|{destination}"))
}
