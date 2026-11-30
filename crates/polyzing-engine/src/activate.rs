//! Activation: compile a tenant's rule set in `spawn_blocking`, install it between batches only if
//! its revision is newer, load rule state of each version's `state_generation` only, and record
//! first activation times (A §6.3 step 3).
//!
//! Stub: U13.
