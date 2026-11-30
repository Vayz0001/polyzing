//! PolyZing core: the domain types and pure logic every other crate shares. No network or
//! disk access.
//!
//! The module tree covers milestones 1 to 3 and is declared up front (BUILD-PLAN 0.1): a unit
//! fills the modules it owns and never adds one here. A module whose doc comment starts its
//! second paragraph with "Stub" is waiting for the unit it names.
//!
//! Frozen by U00b2, changed only with owner approval: every type name declared in these
//! modules, every trait item and function signature, the variants of `MarketLink`,
//! `RouteOutcome`, `UsageMetric`, `RuleStatus` and `ItemOutcome` (BUILD-PLAN 0.1), the
//! mute subject, target and `spare_at`, and the variants of `QuietWindow` and `QuietBehaviour`,
//! which route policy (U10) consumes before quiet hours (U23) are built. Other fields and
//! variants belong to the unit that owns the file. `clock` and `destination` are filled.

pub mod book;
pub mod clock;
pub mod crypto;
pub mod destination;
pub mod detect;
pub mod enrich;
pub mod entitlements;
pub mod event;
pub mod ids;
pub mod money;
pub mod ratelimit;
pub mod render;
pub mod rules;
pub mod schedule;
pub mod seams;
pub mod severity;
pub mod time;
pub mod usage;
