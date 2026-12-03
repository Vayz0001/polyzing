//! U34 (milestone 2): the reconciler and failover: no second alert from lagging feeds, missed maker
//! fills, restarts, outages and page budgets. Split by the coordinator into U34a (the trade feeds
//! and the Data API leg builder), U34b (the reconciler) and U34c (the failover poller).

mod failover;
mod feeds;
mod reconcile;
mod support;
