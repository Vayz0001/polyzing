//! The canonical event model (A §4): envelopes, event kinds, connector events, fact keys, the
//! versioned JSON forms and alert transitions. Parsing happens at the boundary; these are the
//! typed values passed inward.
//!
//! Stub: U05 fills every module here. The type names are frozen by U00b2, and so are the
//! variants of `MarketLink` and `ItemOutcome`.

pub mod alert;
pub mod connector;
pub mod envelope;
pub mod fact;
pub mod json;
pub mod kinds;
