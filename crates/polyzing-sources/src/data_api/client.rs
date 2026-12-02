//! Typed calls for `/v2/trades` (keyset cursor, cache buster, both `taker_only` values),
//! `/v2/tokens`, `/v2/positions` (OPEN, `filter_amount=0`, paged with a per-call cap;
//! `user=&condition=` lookups), `/v2/resolutions` and `/v2/status`, within the page budgets (A
//! §3.4, §3.10).
//!
//! Stub: U29 (milestone 2).
