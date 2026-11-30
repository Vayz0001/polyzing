//! Alert transitions (A §3.7).
//!
//! Stub: U05 fills the transition types and their JSON. The variants follow A §3.7.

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
