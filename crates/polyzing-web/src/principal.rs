//! The `Principal` extractor: a session or an API key with scopes, the tenant taken from the
//! credential only (A §8.3, §9, §11). CSRF for session principals is checked here or in
//! `crate::csrf`, as U11a decides; API-key requests skip it and never read cookies.
//!
//! Stub: U11a.
