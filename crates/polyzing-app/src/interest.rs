//! The demand-driven controller: starts and stops source parts from the engine's
//! `EngineHandle::source_interest`, shadow rules included (A §3.12, milestone 2).
//!
//! The engine publishes one instance-wide [`SourceInterest`], the union of every tenant's
//! compiled rules, active and shadow alike, so a shadow rule is demand like an active one, while
//! a paused or deleted rule is none. [`demanded`] turns it into source parts the way the health
//! monitor reads it ([`needed`]), plus the Gamma catalogue while a market picker searched in
//! the last [`SEARCH_DEMAND`]. [`Controller`] runs the parts it starts while they are demanded
//! and `POLYZING_SOURCES` did not switch them off: the catalogue's run and the token-less CLOB
//! lifecycle socket. With no such rule it opens no connection. The `/v2/resolutions` poller
//! runs for the app's life in the lifecycle component (U36) and asks only about the markets
//! resolution rules watch, so it follows demand by itself; the controller reports on it.
//!
//! [`NOT_WIRED`] parts do not run in this build, and health shows them off: the chain parts,
//! positions, the reconciler and failover hang off the chain task (U45b); book shards need
//! per-rule-version detector registrations, which the engine does not share yet.
//!
//! Each turn the controller hands the health monitor a reading for every part it runs, so a
//! needed part is never left `Starting` for want of a report. It ends only with its stop
//! signal, after stopping the catalogue and closing every socket.

use std::collections::{BTreeMap, BTreeSet};
use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::seams::{SourcePart, StopSignal, StopTrigger, stop_signal};
use polyzing_sources::clob::market_state::MarketState;
use polyzing_sources::clob::shards::ShardStats;
use polyzing_sources::gamma::catalogue::Catalogue;
use polyzing_sources::health::{CHECK_EVERY, Condition, Reading, needed};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long a market picker's search keeps the catalogue running (A §3.12).
pub const SEARCH_DEMAND: Duration = Duration::from_secs(10 * 60);

/// How long the lifecycle socket may be reconnecting before health calls it down: a close or a
/// reset handshake is retried within seconds (A §3.11) and is no outage.
pub const RECONNECT_GRACE: Duration = Duration::from_secs(30);

/// The parts this build does not run (see the module doc).
pub const NOT_WIRED: [SourcePart; 9] = [
    SourcePart::ChainTrades,
    SourcePart::ChainWalletFills,
    SourcePart::ChainWalletTransfers,
    SourcePart::ChainResolutions,
    SourcePart::ChainHeads,
    SourcePart::Positions,
    SourcePart::Reconciler,
    SourcePart::Failover,
    SourcePart::ClobBooks,
];

/// The parts the rules' `interest` needs, and the catalogue while `picker_open`.
#[must_use]
pub fn demanded(interest: &SourceInterest, picker_open: bool) -> BTreeSet<SourcePart> {
    let mut parts = needed(interest);
    if picker_open {
        parts.insert(SourcePart::GammaCatalogue);
    }
    parts
}

/// The parts health shows off: those `POLYZING_SOURCES` switched off and [`NOT_WIRED`].
#[must_use]
pub fn off(switched_off: &BTreeSet<SourcePart>) -> BTreeSet<SourcePart> {
    switched_off.iter().copied().chain(NOT_WIRED).collect()
}

/// The parts of `demanded` that run: those not `off`.
#[must_use]
pub fn running(
    demanded: &BTreeSet<SourcePart>,
    off: &BTreeSet<SourcePart>,
) -> BTreeSet<SourcePart> {
    demanded.difference(off).copied().collect()
}

/// The catalogue's run while it is demanded.
#[derive(Debug)]
struct Syncing {
    stop: StopTrigger,
    task: JoinHandle<()>,
}

impl Syncing {
    /// Stops the run and waits for it.
    async fn halt(self) {
        self.stop.stop();
        if let Err(error) = self.task.await
            && error.is_panic()
        {
            tracing::error!("the catalogue's run panicked");
        }
    }
}

/// Starts and stops the parts it runs as demand changes; see the module doc.
#[derive(Debug)]
pub struct Controller {
    clock: Arc<dyn Clock>,
    catalogue: Catalogue,
    market_state: MarketState,
    off: BTreeSet<SourcePart>,
    reports: watch::Sender<BTreeMap<SourcePart, Reading>>,
    syncing: Option<Syncing>,
    /// Since when the lifecycle socket, once connected, has been reconnecting.
    reconnecting_since: Option<UtcMillis>,
}

impl Controller {
    /// A controller of `catalogue` and `market_state`'s lifecycle socket, running nothing
    /// `off` (see [`off`]) and reporting on `reports`.
    #[must_use]
    pub const fn new(
        clock: Arc<dyn Clock>,
        catalogue: Catalogue,
        market_state: MarketState,
        off: BTreeSet<SourcePart>,
        reports: watch::Sender<BTreeMap<SourcePart, Reading>>,
    ) -> Self {
        Self {
            clock,
            catalogue,
            market_state,
            off,
            reports,
            syncing: None,
            reconnecting_since: None,
        }
    }

    /// Follows `interest` and the catalogue's searches until `stop`, then stops what runs.
    pub async fn run(
        mut self,
        mut interest: watch::Receiver<Arc<SourceInterest>>,
        stop: StopSignal,
    ) {
        let mut searches = self.catalogue.searches();
        let mut checks = self.clock.interval(CHECK_EVERY);
        let (mut interest_open, mut searches_open) = (true, true);
        let stopped = stop.stopped();
        tokio::pin!(stopped);
        loop {
            let now = self.clock.now();
            let picker_until = searches
                .borrow_and_update()
                .map(|at| at.saturating_add(SEARCH_DEMAND))
                .filter(|until| *until > now);
            let demanded = demanded(&interest.borrow_and_update(), picker_until.is_some());
            let running = running(&demanded, &self.off);
            self.apply(&running).await;
            self.report(&running, self.clock.now());
            let expiry = picker_until.map(|until| self.clock.sleep_until(until));
            tokio::select! {
                () = &mut stopped => break,
                changed = interest.changed(), if interest_open => interest_open = changed.is_ok(),
                changed = searches.changed(), if searches_open => searches_open = changed.is_ok(),
                () = async {
                    match expiry {
                        Some(expiry) => expiry.await,
                        None => pending().await,
                    }
                } => {}
                _ = checks.tick() => {}
            }
        }
        if let Some(syncing) = self.syncing.take() {
            syncing.halt().await;
        }
        self.market_state.shutdown().await;
    }

    /// Starts what `running` holds and stops the rest.
    async fn apply(&mut self, running: &BTreeSet<SourcePart>) {
        let catalogue = running.contains(&SourcePart::GammaCatalogue);
        if catalogue && self.syncing.is_none() {
            let (stop, signal) = stop_signal();
            let runner = self.catalogue.clone();
            let task = tokio::spawn(async move { runner.run(signal).await });
            self.syncing = Some(Syncing { stop, task });
        } else if !catalogue && let Some(syncing) = self.syncing.take() {
            syncing.halt().await;
        }
        let lifecycle = running.contains(&SourcePart::ClobLifecycle);
        self.market_state.set_lifecycle(lifecycle);
        if !lifecycle {
            self.reconnecting_since = None;
        }
    }

    /// Hands the health monitor a reading for every part in `running`.
    fn report(&mut self, running: &BTreeSet<SourcePart>, now: UtcMillis) {
        let mut readings = BTreeMap::new();
        if let Some(syncing) = &self.syncing {
            let reading = if syncing.task.is_finished() {
                noted(Condition::Down, "the catalogue stopped: the engine is gone")
            } else {
                Reading::from(Condition::Healthy)
            };
            readings.insert(SourcePart::GammaCatalogue, reading);
        }
        if running.contains(&SourcePart::ClobLifecycle) {
            let stats = self.market_state.stats();
            let reading = lifecycle_reading(stats, &mut self.reconnecting_since, now);
            readings.insert(SourcePart::ClobLifecycle, reading);
        }
        if running.contains(&SourcePart::Resolutions) {
            // The poller retries every failed poll at its next tick and exports no state.
            readings.insert(SourcePart::Resolutions, Reading::from(Condition::Healthy));
        }
        self.reports.send_if_modified(|current| {
            let changed = *current != readings;
            if changed {
                *current = readings;
            }
            changed
        });
    }
}

/// The lifecycle socket's reading from its counters at `now`: connected, connecting for the
/// first time, or reconnecting since `reconnecting_since`, which is down after
/// [`RECONNECT_GRACE`].
fn lifecycle_reading(
    stats: ShardStats,
    reconnecting_since: &mut Option<UtcMillis>,
    now: UtcMillis,
) -> Reading {
    if stats.connects > stats.disconnects {
        *reconnecting_since = None;
        return Reading::from(Condition::Healthy);
    }
    if stats.connects == 0 {
        return noted(Condition::Starting, "connecting");
    }
    let since = *reconnecting_since.get_or_insert(now);
    let for_long = now.saturating_duration_since(since);
    if for_long < RECONNECT_GRACE {
        noted(Condition::Starting, "reconnecting")
    } else {
        noted(
            Condition::Down,
            &format!("reconnecting for {} s", for_long.as_secs()),
        )
    }
}

fn noted(condition: Condition, note: &str) -> Reading {
    Reading {
        note: Some(note.to_owned()),
        ..Reading::from(condition)
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::rules::interest::SourcePart as Need;

    use super::*;

    fn interest(parts: &[Need]) -> SourceInterest {
        SourceInterest {
            parts: parts.iter().copied().collect(),
            ..SourceInterest::default()
        }
    }

    fn set(parts: &[SourcePart]) -> BTreeSet<SourcePart> {
        parts.iter().copied().collect()
    }

    #[test]
    fn no_rule_runs_nothing_and_a_picker_runs_only_the_catalogue() {
        let off = off(&BTreeSet::new());
        assert!(running(&demanded(&SourceInterest::default(), false), &off).is_empty());
        assert_eq!(
            running(&demanded(&SourceInterest::default(), true), &off),
            set(&[SourcePart::GammaCatalogue])
        );
    }

    #[test]
    fn only_wired_parts_run_and_the_rest_show_off() {
        let off = off(&BTreeSet::new());
        let every = interest(&[
            Need::TakerTrades,
            Need::WalletActivity,
            Need::Resolutions,
            Need::BookShards,
            Need::Lifecycle,
            Need::Catalogue,
        ]);
        assert_eq!(
            running(&demanded(&every, false), &off),
            set(&[
                SourcePart::Resolutions,
                SourcePart::GammaCatalogue,
                SourcePart::ClobLifecycle,
            ])
        );
        for part in NOT_WIRED {
            assert!(off.contains(&part), "{part}");
        }
        // A wallet rule alone needs nothing this build runs.
        let wallets = interest(&[Need::WalletActivity]);
        assert!(running(&demanded(&wallets, false), &off).is_empty());
    }

    #[test]
    fn switched_off_parts_never_run_whatever_the_demand() {
        let off = off(&set(&[SourcePart::GammaCatalogue]));
        let new_markets = interest(&[Need::Lifecycle, Need::Catalogue]);
        assert_eq!(
            running(&demanded(&new_markets, true), &off),
            set(&[SourcePart::ClobLifecycle])
        );
    }

    #[test]
    fn a_dropped_lifecycle_socket_is_down_only_after_the_grace() {
        let at = |seconds: i64| UtcMillis::from_millis(1_000_000 + seconds * 1_000);
        let mut since = None;
        let stats = |connects, disconnects| ShardStats {
            connects,
            disconnects,
            ..ShardStats::default()
        };
        let condition = |reading: Reading| reading.condition;
        assert_eq!(
            condition(lifecycle_reading(stats(0, 0), &mut since, at(0))),
            Condition::Starting
        );
        assert_eq!(
            condition(lifecycle_reading(stats(1, 0), &mut since, at(1))),
            Condition::Healthy
        );
        assert_eq!(
            condition(lifecycle_reading(stats(1, 1), &mut since, at(2))),
            Condition::Starting
        );
        assert_eq!(
            condition(lifecycle_reading(stats(1, 1), &mut since, at(31))),
            Condition::Starting
        );
        let down = lifecycle_reading(stats(1, 1), &mut since, at(32));
        assert_eq!(down.condition, Condition::Down);
        assert_eq!(down.note.as_deref(), Some("reconnecting for 30 s"));
        // Reconnected: the next drop gets the whole grace again.
        assert_eq!(
            condition(lifecycle_reading(stats(2, 1), &mut since, at(33))),
            Condition::Healthy
        );
        assert_eq!(
            condition(lifecycle_reading(stats(2, 2), &mut since, at(60))),
            Condition::Starting
        );
    }
}
