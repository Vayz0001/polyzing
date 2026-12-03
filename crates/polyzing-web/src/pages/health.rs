//! The health page (A §9): every Polymarket source part, idle and switched-off ones included,
//! with its state, since when, lag, latest note and numbers (CU days to quota and the CU
//! governor, `engine_backpressure`, finality lag, S1 silence, `sweep_found_unseen_total`, the
//! reconciler's counts), the combo audit exclusion, and storage: the writer queue, database size
//! and the latest backup.
//!
//! The numbers arrive by their Prometheus names (`polyzing_sources::health` names them; this
//! crate never depends on sources); a name this page has no label for is shown as it is.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use polyzing_core::seams::{Measurement, PartHealth, PartState, SourceHealth, SourcePart};

use super::inbox::time_text;
use super::login::page;
use super::rules::{PageReply, Stop};
use crate::ctx::{AppCtx, StorageStatus, WebStore, WriterState};
use crate::principal::Principal;

/// This module's route: `GET /health`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/health", get(show::<S>))
}

/// A number of a part, labelled.
struct NumberRow {
    label: &'static str,
    name: &'static str,
    value: String,
}

/// One source part as the page shows it.
struct PartRow {
    name: &'static str,
    about: &'static str,
    state: &'static str,
    since: String,
    lag: Option<String>,
    note: Option<String>,
    numbers: Vec<NumberRow>,
    /// The positions part: combos are left out of its audit.
    audits: bool,
}

#[derive(Template)]
#[template(path = "health.html")]
struct HealthPage {
    sources: Option<Vec<PartRow>>,
    ready: bool,
    writer: &'static str,
    database: String,
    last_backup: Option<String>,
}

const fn about(part: SourcePart) -> &'static str {
    match part {
        SourcePart::ChainTrades => "S1: every taker trade on the three exchanges",
        SourcePart::ChainWalletFills => "S2: fills of followed wallets",
        SourcePart::ChainWalletTransfers => "S3: transfers of followed wallets, the position truth",
        SourcePart::ChainResolutions => "S4: condition resolutions",
        SourcePart::ChainHeads => "S5: new heads, which every chain part needs",
        SourcePart::Positions => "seeding and the hourly audit of followed positions",
        SourcePart::Reconciler => "the 15 s Data API reconciler",
        SourcePart::Failover => "the Data API failover while every chain provider is stale",
        SourcePart::Resolutions => "the /v2/resolutions poller for watched markets",
        SourcePart::GammaCatalogue => "the Gamma market catalogue",
        SourcePart::ClobBooks => "CLOB book shards for market and detector rules",
        SourcePart::ClobLifecycle => "the CLOB lifecycle socket for new markets",
    }
}

const fn state_text(state: PartState) -> &'static str {
    match state {
        PartState::Off => "off (POLYZING_SOURCES)",
        PartState::Idle => "idle: no rule needs it",
        PartState::Starting => "starting",
        PartState::Healthy => "healthy",
        PartState::Degraded => "degraded",
        PartState::Stale => "stale",
        PartState::Down => "down",
    }
}

/// `duration` for people: tenths of a second under a minute, then minutes, then hours.
fn duration_text(duration: Duration) -> String {
    let seconds = duration.as_secs();
    match seconds {
        0..60 => format!("{seconds}.{} s", duration.subsec_millis() / 100),
        60..3600 => format!("{} min {} s", seconds / 60, seconds % 60),
        _ => format!("{} h {} min", seconds / 3600, seconds % 3600 / 60),
    }
}

fn yes_no(value: u64) -> String {
    if value == 0 { "no" } else { "yes" }.to_owned()
}

fn number(measurement: &Measurement) -> NumberRow {
    let value = measurement.value;
    let (label, value) = match measurement.name {
        "finality_lag_blocks" => ("Finality lag, blocks", value.to_string()),
        "sweep_found_unseen_total" => (
            "Sweeps that found logs the subscriptions missed",
            value.to_string(),
        ),
        "engine_backpressure" => ("Waiting on a full facts lane", yes_no(value)),
        "cu_days_left" if value == u64::from(u32::MAX) => {
            ("CU days to quota", "no units spent lately".to_owned())
        }
        "cu_days_left" => ("CU days to quota", value.to_string()),
        "trades_moved_off" if value == 0 => ("CU governor", "not limiting S1".to_owned()),
        "trades_moved_off" => (
            "CU governor",
            "moved S1 off the standby: trades come at the Data API cadence".to_owned(),
        ),
        "trades_silent_seconds" => ("S1 silent for", format!("{value} s")),
        "oldest_open_group_seconds" => ("Oldest open wallet block group", format!("{value} s")),
        "stalled_wallets" => ("Wallets stalled at finality", value.to_string()),
        "reconcile_failed_reads_total" => ("Failed Data API reads", value.to_string()),
        "reconcile_api_only_total" => ("Rows not on chain", value.to_string()),
        "reconcile_chain_only_total" => ("Chain legs the API never showed", value.to_string()),
        "reconcile_mismatch_total" => ("Size mismatches", value.to_string()),
        _ => ("", value.to_string()),
    };
    NumberRow {
        label,
        name: measurement.name,
        value,
    }
}

fn part_row(health: &PartHealth) -> PartRow {
    PartRow {
        name: health.part.as_str(),
        about: about(health.part),
        state: state_text(health.state),
        since: time_text(health.since),
        lag: health.lag.map(duration_text),
        note: health.last_error.clone(),
        numbers: health.measurements.iter().map(number).collect(),
        audits: health.part == SourcePart::Positions,
    }
}

const fn writer_text(state: WriterState) -> &'static str {
    match state {
        WriterState::Accepting => "accepting",
        WriterState::Degraded => "degraded: its queue is over 80% full",
        WriterState::Full => "full: sources wait and ingest answers 503",
        WriterState::Stopped => "stopped",
    }
}

/// `bytes` in decimal megabytes with one decimal, or in kilobytes below one megabyte.
fn size_text(bytes: u64) -> String {
    if bytes < 1_000_000 {
        format!("{} kB", bytes / 1_000)
    } else {
        let tenths = bytes.saturating_add(50_000) / 100_000;
        format!("{}.{} MB", tenths / 10, tenths % 10)
    }
}

fn health_page(sources: &SourceHealth, storage: &StorageStatus) -> HealthPage {
    HealthPage {
        sources: match sources {
            SourceHealth::NotConfigured => None,
            SourceHealth::Running(parts) => Some(parts.iter().map(part_row).collect()),
        },
        ready: sources.ready(),
        writer: writer_text(storage.writer),
        database: storage
            .database_bytes
            .map_or_else(|| "unknown".to_owned(), size_text),
        last_backup: storage.last_backup.map(time_text),
    }
}

/// `GET /health`: for people, so only a session sees it.
async fn show<S: WebStore>(State(ctx): State<AppCtx<S>>, principal: Principal) -> PageReply {
    principal
        .owner()
        .map_err(|problem| Stop::from(problem.into_response()))?;
    let view = health_page(&ctx.health.source_health(), &ctx.storage.status());
    Ok(page(StatusCode::OK, &view))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_in_tenths_minutes_and_hours() {
        assert_eq!(duration_text(Duration::ZERO), "0.0 s");
        assert_eq!(duration_text(Duration::from_millis(1_250)), "1.2 s");
        assert_eq!(duration_text(Duration::from_millis(59_999)), "59.9 s");
        assert_eq!(duration_text(Duration::from_secs(60)), "1 min 0 s");
        assert_eq!(duration_text(Duration::from_secs(3_599)), "59 min 59 s");
        assert_eq!(duration_text(Duration::from_secs(7_260)), "2 h 1 min");
        assert_eq!(
            duration_text(Duration::MAX),
            format!("{} h 0 min", u64::MAX / 3600)
        );
    }

    #[test]
    fn sizes_read_in_kilobytes_then_megabytes() {
        assert_eq!(size_text(0), "0 kB");
        assert_eq!(size_text(999_999), "999 kB");
        assert_eq!(size_text(1_000_000), "1.0 MB");
        assert_eq!(size_text(12_345_678), "12.3 MB");
        assert_eq!(size_text(12_350_000), "12.4 MB");
        assert!(size_text(u64::MAX).ends_with(" MB"));
    }

    #[test]
    fn an_unknown_number_keeps_its_name_and_a_spent_quota_says_so() {
        let unknown = number(&Measurement {
            name: "something_new_total",
            value: 4,
        });
        assert_eq!((unknown.label, unknown.value.as_str()), ("", "4"));
        let unspent = number(&Measurement {
            name: "cu_days_left",
            value: u64::from(u32::MAX),
        });
        assert_eq!(unspent.value, "no units spent lately");
    }

    #[test]
    fn every_part_has_its_own_description() {
        let mut seen: Vec<&str> = SourcePart::ALL.iter().map(|part| about(*part)).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), SourcePart::ALL.len());
    }
}
