//! The wallet page (A §5, §9, milestone 2): where seeding a followed wallet's positions stands,
//! the block its chain filters cover from, when and how its last audit ended, and its positions
//! as the position tracker holds them in memory, pending changes included. Each position is Known
//! or Unknown with its reason; a combo is marked as left out of the v1 audit. Market text comes
//! from Gamma and is escaped like all text.
//!
//! Text that is no wallet address, and a wallet none of the tenant's lists follows, are 404, so
//! the page never tells what other tenants follow.
//!
//! Frozen by U00b3: the signature of `routes` and the paths it registers.

use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use polyzing_core::event::kinds::MarketLink;
use polyzing_core::ids::Wallet;
use polyzing_core::render::format::{shares, usd};
use polyzing_core::seams::{
    AuditOutcome, PositionState, Seeding, UnknownReason, WalletPosition, WalletStatus,
    WalletStatusError,
};

use super::inbox::time_text;
use super::login::page;
use super::rules::{PageReply, Stop};
use crate::ctx::{AppCtx, WebStore};
use crate::principal::Principal;
use crate::problem::about_blank;

/// This module's route: `GET /wallets/{wallet}`.
pub fn routes<S: WebStore>() -> Router<AppCtx<S>> {
    Router::new().route("/wallets/{wallet}", get(show::<S>))
}

/// An id too long for a table cell, such as a token id of up to 78 digits: shown cut to its ends,
/// and whole in the cell's title.
struct LongId {
    full: String,
    short: String,
}

impl LongId {
    /// Characters kept from the start.
    const HEAD: usize = 8;
    /// Characters kept from the end.
    const TAIL: usize = 6;

    fn new(full: String) -> Self {
        let chars = full.chars().count();
        let short = if chars <= Self::HEAD + Self::TAIL + 1 {
            full.clone()
        } else {
            let head: String = full.chars().take(Self::HEAD).collect();
            let tail: String = full
                .chars()
                .skip(chars.saturating_sub(Self::TAIL))
                .collect();
            format!("{head}…{tail}")
        };
        Self { full, short }
    }
}

/// The market of a position as the page shows it.
enum MarketCell {
    /// Its question and outcome, as Gamma writes them.
    Known {
        question: String,
        outcome: Option<String>,
    },
    /// A PositionManager combo, known by its condition only.
    Combo { condition: LongId },
    /// Not looked up yet.
    Unknown,
}

/// One position as the page shows it.
struct PositionRow {
    market: MarketCell,
    token: LongId,
    size: String,
    cost: String,
    /// `known`, or `unknown: ` and the reason's name.
    state: String,
    /// Why an Unknown position is.
    why: Option<&'static str>,
}

/// What the tracker said about the wallet.
struct StatusView {
    seeding: String,
    covered_from: Option<u64>,
    last_audit: Option<String>,
    positions: Vec<PositionRow>,
    unknown: usize,
}

/// What the page shows.
enum View {
    /// No sources component runs in this process.
    NotConfigured,
    /// The tracker or the store failed.
    Unavailable,
    Status(StatusView),
}

#[derive(Template)]
#[template(path = "wallets.html")]
struct WalletPage {
    wallet: String,
    view: View,
}

fn seeding_text(seeding: Seeding) -> String {
    match seeding {
        Seeding::Queued => "queued: waiting for its turn under the seeding budget".to_owned(),
        Seeding::Running { since } => format!("seeding since {}", time_text(since)),
        Seeding::Done { at, block } => {
            format!("seeded at block {} ({})", block.get(), time_text(at))
        }
        Seeding::Failed { at } => format!(
            "seeding failed at {}; it is retried, and its positions stay Unknown until then",
            time_text(at)
        ),
    }
}

const fn reason_text(reason: UnknownReason) -> &'static str {
    match reason {
        UnknownReason::ChainDown => {
            "both chain providers were stale and the Data API failover carried its trades"
        }
        UnknownReason::LateLog => "a transfer arrived after its block range was finalized",
        UnknownReason::AuditMismatch => "two hourly audits in a row disagreed with /v2/positions",
        UnknownReason::FinalityStalled => {
            "finality stalled past 400 blocks and its pending changes were dropped"
        }
        UnknownReason::BaselineFailed => "the balance check of its baseline failed",
        UnknownReason::Gap => "its coverage has a gap the backfill could not close",
    }
}

const fn outcome_text(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Complete => "complete, every OPEN page read and parsed",
        AuditOutcome::Incomplete => {
            "incomplete, some OPEN pages or rows were not read; the next audit waits twice as long"
        }
        AuditOutcome::Failed => "failed, its read did not come back, so nothing was compared",
    }
}

fn market_cell(market: &MarketLink) -> MarketCell {
    match market {
        MarketLink::Known(market) => MarketCell::Known {
            question: market.question.clone(),
            outcome: market.outcome.clone(),
        },
        MarketLink::Combo { condition_id } => MarketCell::Combo {
            condition: LongId::new(condition_id.to_string()),
        },
        MarketLink::Unknown => MarketCell::Unknown,
    }
}

fn position_row(position: &WalletPosition) -> PositionRow {
    let (state, why) = match position.state {
        PositionState::Known => ("known".to_owned(), None),
        PositionState::Unknown(reason) => (
            format!("unknown: {}", reason.as_str()),
            Some(reason_text(reason)),
        ),
    };
    PositionRow {
        market: market_cell(&position.market),
        token: LongId::new(position.token.to_string()),
        size: shares(position.size.as_micros()),
        cost: usd(position.cost_basis.as_micros()),
        state,
        why,
    }
}

fn status_view(status: &WalletStatus) -> StatusView {
    StatusView {
        seeding: seeding_text(status.seeding),
        covered_from: status.covered_from.map(|block| block.get()),
        last_audit: status.last_audit.map(|at| match status.last_audit_outcome {
            Some(outcome) => format!("{}: {}", time_text(at), outcome_text(outcome)),
            None => time_text(at),
        }),
        positions: status.positions.iter().map(position_row).collect(),
        unknown: status
            .positions
            .iter()
            .filter(|position| matches!(position.state, PositionState::Unknown(_)))
            .count(),
    }
}

fn not_found() -> Stop {
    Stop::from(about_blank(StatusCode::NOT_FOUND, None))
}

/// `GET /wallets/{wallet}`: for people, so only a session sees it.
async fn show<S: WebStore>(
    State(ctx): State<AppCtx<S>>,
    principal: Principal,
    Path(wallet): Path<String>,
) -> PageReply {
    principal
        .owner()
        .map_err(|problem| Stop::from(problem.into_response()))?;
    let wallet: Wallet = wallet.parse().map_err(|_| not_found())?;
    let answer = ctx
        .wallet_status
        .wallet_status(principal.tenant(), wallet)
        .await;
    let (status, view) = match answer {
        Ok(status) => (StatusCode::OK, View::Status(status_view(&status))),
        Err(WalletStatusError::NotFollowed) => return Err(not_found()),
        Err(WalletStatusError::NotConfigured) => (StatusCode::OK, View::NotConfigured),
        Err(WalletStatusError::Unavailable) => (StatusCode::SERVICE_UNAVAILABLE, View::Unavailable),
    };
    let template = WalletPage {
        wallet: wallet.to_string(),
        view,
    };
    Ok(page(status, &template))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_id_keeps_its_ends_and_a_short_one_stays_whole() {
        let cut = LongId::new("0x".to_owned() + &"ab".repeat(32));
        assert_eq!(cut.short, "0xababab…ababab");
        assert_eq!(cut.full.len(), 66);
        for whole in ["", "7", "123456789012345"] {
            assert_eq!(LongId::new(whole.to_owned()).short, whole);
        }
        assert_eq!(
            LongId::new("1234567890123456".to_owned()).short,
            "12345678…123456"
        );
    }

    #[test]
    fn every_unknown_reason_has_its_own_explanation() {
        let mut seen: Vec<&str> = UnknownReason::ALL.iter().map(|r| reason_text(*r)).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), UnknownReason::ALL.len());
    }
}
