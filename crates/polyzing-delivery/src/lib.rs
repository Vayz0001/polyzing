//! PolyZing delivery: per-destination actors, retries, signed webhooks and digests.
//!
//! Delivery reads only committed rows (A §7.2). Each destination kind brings a [`registry::Sender`]
//! that sends a claimed row and a [`kinds::DestinationKindOps`] that the destinations API uses to
//! create and verify destinations of that kind; components contribute both, keyed by
//! `DestinationKind`, and the app assembles them into [`kinds::KindRegistry`]s.
//!
//! The module tree covers milestones 1 to 3 (BUILD-PLAN 0.1): a module whose doc comment says
//! "Stub" is waiting for the unit it names. Frozen by U00b3, changed only with owner approval:
//! every item declared in [`kinds`] and [`registry`].

pub mod actor;
pub mod digest;
pub mod kinds;
pub mod registry;
pub mod retry;
pub mod webhook;
pub mod webhook_bodies;
