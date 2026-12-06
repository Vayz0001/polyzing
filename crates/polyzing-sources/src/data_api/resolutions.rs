//! The `/v2/resolutions` poller every 30 s for watched markets, emitting only stage changes kept in
//! `source_cursors`; each stage's cursor is sent as `FactsItem::Cursor` after its fact (A §3.4).
//!
//! Watched markets are those resolution rules name ([`SourceInterest::markets`]), asked at most
//! 20 per call, the calls in parallel within the Data API budget. A status that is no stage yet
//! (`initialized`, `posed`) emits nothing; a status the API documents nowhere is counted and
//! ignored. Lifecycle ([`crate::lifecycle`]) decides which stages are changes.
//!
//! For health, a poller given a [`Polls`] watch ([`ResolutionsPoller::with_polls`]) reports how
//! the polls of its latest run went, the way the catalogue reports its rounds.
//!
//! [`SourceInterest::markets`]: polyzing_core::rules::interest::SourceInterest::markets

use std::collections::BTreeSet;
use std::pin::pin;
use std::time::Duration;

use futures_util::future;
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::envelope::{Finality, SourceRef};
use polyzing_core::event::kinds::MarketStageKind;
use polyzing_core::ids::ConditionId;
use polyzing_core::seams::StopSignal;
use tokio::sync::watch;

use super::client::{ConditionBatch, DataApiClient};
use super::types::{DecimalText, ResolutionRow, ResolutionStatus};
use crate::lifecycle::{Lifecycle, LifecycleError, Observed, winner};

/// How often watched markets are asked.
pub const POLL_EVERY: Duration = Duration::from_secs(30);

/// The resolutions poller; clones share the client, lifecycle and [`Polls`] watch.
#[derive(Clone, Debug)]
pub struct ResolutionsPoller {
    api: DataApiClient,
    lifecycle: Lifecycle,
    polls: Option<watch::Sender<Polls>>,
}

/// How the polls of the poller's latest run went, for health
/// ([`ResolutionsPoller::with_polls`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Polls {
    /// Which run of [`ResolutionsPoller::run`] these are of, counting from 1; 0 before any run.
    /// A run starts afresh: no successful poll and no failure.
    pub run: u64,
    /// The run's polls that have ended, successful or failed: a reader that kept the count it
    /// saw can tell the polls that ended after it, even within the same millisecond.
    pub ended: u64,
    /// When the run's latest poll ended without an error. A poll with no watched market to ask
    /// counts: nothing it serves is missing.
    pub last_success: Option<UtcMillis>,
    /// The run's polls that failed in a row since then.
    pub failed_in_a_row: u32,
}

impl ResolutionsPoller {
    /// A poller asking `api` about the markets `lifecycle` watches, and handing it what it
    /// reads.
    #[must_use]
    pub const fn new(api: DataApiClient, lifecycle: Lifecycle) -> Self {
        Self {
            api,
            lifecycle,
            polls: None,
        }
    }

    /// The poller reporting how the polls of each run go on `polls`.
    #[must_use]
    pub fn with_polls(mut self, polls: watch::Sender<Polls>) -> Self {
        self.polls = Some(polls);
        self
    }

    /// Polls now and every [`POLL_EVERY`] until `stop` or until the engine stops. A failed poll
    /// is logged and tried again at the next tick.
    pub async fn run(&self, stop: StopSignal) {
        let work = pin!(self.work());
        future::select(pin!(stop.stopped()), work).await;
    }

    async fn work(&self) {
        let mut ticks = self.lifecycle.clock().interval(POLL_EVERY);
        self.report(|polls| {
            *polls = Polls {
                run: polls.run.saturating_add(1),
                ..Polls::default()
            };
        });
        loop {
            match self.poll().await {
                Ok(()) => {
                    let now = self.lifecycle.clock().now();
                    self.report(|polls| {
                        polls.ended = polls.ended.saturating_add(1);
                        polls.last_success = Some(now);
                        polls.failed_in_a_row = 0;
                    });
                }
                Err(LifecycleError::Stopped(_)) => return,
                Err(error) => {
                    self.report(|polls| {
                        polls.ended = polls.ended.saturating_add(1);
                        polls.failed_in_a_row = polls.failed_in_a_row.saturating_add(1);
                    });
                    metrics::counter!("resolutions_poll_errors_total").increment(1);
                    tracing::warn!(%error, "a resolutions poll failed; trying again at the next tick");
                }
            }
            ticks.tick().await;
        }
    }

    /// Applies `change` to the reported [`Polls`], when they are reported.
    fn report(&self, change: impl FnOnce(&mut Polls)) {
        if let Some(polls) = &self.polls {
            polls.send_modify(change);
        }
    }

    /// One poll: every watched market, at most 20 per call, and the stage changes emitted.
    /// Calls that answered are handled even when another failed.
    ///
    /// # Errors
    ///
    /// The first failed call's error, the store's, or [`LifecycleError::Stopped`].
    pub async fn poll(&self) -> Result<(), LifecycleError> {
        let watched = self.lifecycle.watched();
        // Each chunk holds 1 to 20 distinct conditions, which a batch always takes.
        let batches: Vec<ConditionBatch> = watched
            .chunks(ConditionBatch::MAX)
            .filter_map(|chunk| ConditionBatch::new(chunk.iter().copied()).ok())
            .collect();
        if batches.is_empty() {
            return Ok(());
        }
        let reads = future::join_all(batches.iter().map(|batch| self.api.resolutions(batch))).await;
        let asked: BTreeSet<ConditionId> = watched.into_iter().collect();
        let now = self.lifecycle.clock().now();
        let mut observed = Vec::new();
        let mut failed = None;
        for read in reads {
            match read {
                Ok(rows) => observed.extend(
                    rows.parsed
                        .iter()
                        .filter(|row| asked.contains(&row.condition))
                        .filter_map(|row| self.observed(row, now)),
                ),
                Err(error) => {
                    failed.get_or_insert(error);
                }
            }
        }
        self.lifecycle
            .observe(observed, &SourceRef::DataApi, Finality::NotApplicable)
            .await?;
        failed.map_or(Ok(()), |error| Err(error.into()))
    }

    /// The stage `row` reports, read at `now`, with the outcome slot it names; `None` for no
    /// stage, and an unknown status is counted. It happened when the row says: when it
    /// resolved, else when the row last changed. A row with neither is stamped `now`, the
    /// earliest time this process knew of the stage.
    fn observed(&self, row: &ResolutionRow, now: UtcMillis) -> Option<Observed> {
        let (stage, slot) = match &row.status {
            ResolutionStatus::Initialized | ResolutionStatus::Posed => return None,
            ResolutionStatus::Proposed => (
                MarketStageKind::ResolutionProposed,
                row.proposed_price
                    .as_ref()
                    .and_then(|price| binary_slot(price.as_str())),
            ),
            ResolutionStatus::Disputed => (
                MarketStageKind::ResolutionDisputed,
                row.proposed_price
                    .as_ref()
                    .and_then(|price| binary_slot(price.as_str())),
            ),
            ResolutionStatus::Resolved => (
                MarketStageKind::Resolved,
                payout_winner(&row.payouts).or_else(|| {
                    row.price
                        .as_ref()
                        .and_then(|price| binary_slot(price.as_str()))
                }),
            ),
            ResolutionStatus::Unrecognized(status) => {
                self.lifecycle.unknown_status(status);
                return None;
            }
        };
        let resolved_at = (stage == MarketStageKind::Resolved)
            .then_some(row.resolved_at)
            .flatten();
        Some(Observed {
            condition: row.condition,
            stage,
            slot,
            occurred_at: resolved_at.or(row.updated_at).unwrap_or(now),
        })
    }
}

/// Whether `text` is zero; `None` when it is no plain decimal.
fn is_zero(text: &str) -> Option<bool> {
    let plain = text.bytes().any(|byte| byte.is_ascii_digit())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && text.bytes().filter(|byte| *byte == b'.').count() <= 1;
    plain.then(|| text.bytes().all(|byte| byte == b'0' || byte == b'.'))
}

/// The one paying outcome slot of `payouts`, if exactly one pays.
fn payout_winner(payouts: &[DecimalText]) -> Option<usize> {
    let zeros: Option<Vec<bool>> = payouts
        .iter()
        .map(|payout| is_zero(payout.as_str()))
        .collect();
    winner(zeros?.into_iter().map(|zero| !zero))
}

/// The outcome slot a binary market's oracle price names: 1 is the first outcome, 0 the
/// second; anything else (0.5 splits the market) names none.
fn binary_slot(text: &str) -> Option<usize> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !fraction.bytes().all(|byte| byte == b'0') {
        return None;
    }
    match whole.trim_start_matches('0') {
        "" => Some(1),
        "1" => Some(0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binary_price_names_its_outcome_slot() {
        for (price, slot) in [
            ("1", Some(0)),
            ("1.0", Some(0)),
            ("01.000", Some(0)),
            ("0", Some(1)),
            ("0.000000", Some(1)),
            ("0.5", None),
            ("1.01", None),
            ("2", None),
            ("", None),
            (".0", None),
            ("-1", None),
            ("1e0", None),
            ("1.", Some(0)),
        ] {
            assert_eq!(binary_slot(price), slot, "{price:?}");
        }
    }

    #[test]
    fn zero_is_read_from_plain_decimals_only() {
        for (text, zero) in [
            ("0", Some(true)),
            ("0.000", Some(true)),
            ("1", Some(false)),
            ("0.5", Some(false)),
            ("", None),
            (".", None),
            ("1.0.0", None),
            ("-0", None),
            ("abc", None),
        ] {
            assert_eq!(is_zero(text), zero, "{text:?}");
        }
    }
}
