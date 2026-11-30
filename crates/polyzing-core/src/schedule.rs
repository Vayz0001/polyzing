//! Quiet hours (A §7.7).
//!
//! Stub: U23 fills `QuietSchedule`'s fields and validation and `quiet_window`, with IANA zones
//! from jiff's bundled database. Frozen by U00b2: the names, `quiet_window`'s signature, and
//! the variants of `QuietWindow` and `QuietBehaviour`, which route policy (U10) consumes before
//! U23 fills this file.

use serde::{Deserialize, Serialize};

use crate::clock::UtcMillis;
use crate::severity::Severity;

/// A weekly quiet-hours schedule: IANA zone, days with time ranges (a range belongs to the
/// day it starts on and may wrap past midnight), behaviour and `bypass_at` (A §7.7).
/// Fields: U23.
///
/// `Serialize` and `Deserialize` are part of this type's contract: the schedules store (U12)
/// persists it through serde before U23 fills its fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietSchedule {}

/// What quiet hours do to a delivery below `bypass_at` (A §7.7). Variants frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuietBehaviour {
    /// Not sent: `RouteOutcome::QuietSkipped`.
    Skip,
    /// Held in one digest released when quiet hours end.
    Digest,
    /// Sent now without a push notification.
    Silent,
}

/// Whether quiet hours apply at one moment, and how. Variants frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietWindow {
    /// Outside every quiet range.
    Outside,
    /// Inside a quiet period.
    Inside {
        /// When the period ends (exclusive), which is when a quiet digest closes. Ranges that
        /// touch or overlap form one period.
        ends_at: UtcMillis,
        /// What happens to deliveries below `bypass_at`.
        behaviour: QuietBehaviour,
        /// Deliveries at or above this severity ignore quiet hours (default critical).
        bypass_at: Severity,
    },
}

/// Where `now` falls in `schedule`, in the schedule's IANA zone with DST applied.
///
/// Infallible: the zone and ranges were validated when the schedule was parsed.
#[expect(clippy::todo, reason = "stub: U23")]
pub fn quiet_window(_schedule: &QuietSchedule, _now: UtcMillis) -> QuietWindow {
    todo!()
}
