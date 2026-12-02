//! Market channel frames parsed at the boundary (`book`, `price_change`, `tick_size_change`,
//! `best_bid_ask`, `new_market`, `market_resolved`); PING every 10 s, PONG within 5 s as liveness;
//! close 1013 handled like 1006 (A §3.6, §3.11).
//!
//! Stub: U35 (milestone 2).
