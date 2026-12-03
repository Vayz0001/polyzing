//! The hourly OPEN audit per wallet (A §3.4, §5): at most 10 pages, a row compared only once its
//! `last_event_at` is at or before `block_time(chain_cursor) - 5 s` and its position has no
//! pending transfer, sizes equal within dust, a chain-non-zero token missing from OPEN looked up
//! by its market, combos excluded; two consecutive mismatches make the position
//! `Unknown(audit_mismatch)` until it is re-baselined. A missing token is a mismatch only when
//! the OPEN walk and its market's lookup both read every page and parsed every row; one whose
//! market is not known (a CTF token not listed since a restart) is inconclusive.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{BlockNumber, ConditionId, ProtocolVersion, TokenId, Wallet};

use crate::chain::decode::PositionModule;
use crate::data_api::client::{ApiError, DataApiClient};
use crate::data_api::types::PositionRow;
use crate::positions::seed::{protocol_of, read_in_markets, read_open};

/// How often a wallet is audited; one whose OPEN rows run past [`AUDIT_PAGES`] waits twice as
/// long.
pub const AUDIT_EVERY: Duration = Duration::from_secs(3_600);

/// The most OPEN pages an audit reads.
pub const AUDIT_PAGES: NonZeroU32 = NonZeroU32::MIN.saturating_add(9);

/// A row is compared only if its last change is at least this long before the chain cursor's
/// block time.
pub const SETTLED_BEFORE_CURSOR: Duration = Duration::from_secs(5);

/// The largest size difference that is no mismatch, in micro-shares (0.01 shares): the Data API
/// sends sizes as JSON floats.
pub const DUST_MICROS: i64 = 10_000;

/// Consecutive mismatches that make a position `Unknown(audit_mismatch)`.
pub const MISMATCHES: u8 = 2;

/// A position as the tracker held it when its audit started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// Its size, in micro-shares.
    pub size: i64,
    /// Its row's `applied_through`.
    pub applied_through: BlockNumber,
    /// Its row's `baseline_block`.
    pub baseline_block: BlockNumber,
}

/// What one audit read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditRead {
    /// The OPEN rows, then the rows the market lookups found.
    pub rows: Vec<PositionRow>,
    /// Whether the OPEN walk read every page and parsed every row.
    pub complete: bool,
    /// The non-zero tokens OPEN left out whose markets were searched to the end, after a
    /// complete walk: only their absence is a mismatch.
    pub searched: BTreeSet<TokenId>,
}

/// Whether the Data API agrees with the tracker about one token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The token.
    pub token: TokenId,
    /// Its ledger: the tracker's, or from the row of a token the tracker does not hold.
    pub protocol: ProtocolVersion,
    /// Whether the sizes agree within dust.
    pub agrees: bool,
}

/// Whether `token` on `protocol`'s ledger is a combo, which the audit leaves out.
#[must_use]
pub fn is_combo(protocol: ProtocolVersion, token: &TokenId) -> bool {
    PositionModule::of(protocol, token) == Some(PositionModule::Combinatorial)
}

/// Reads `wallet`'s OPEN rows, then looks up the markets of the non-zero tokens in `nonzero`
/// that OPEN left out, where their markets are known.
///
/// # Errors
///
/// [`ApiError`] when a read failed.
pub async fn read(
    api: &DataApiClient,
    wallet: Wallet,
    nonzero: &[(TokenId, Option<ConditionId>)],
) -> Result<AuditRead, ApiError> {
    let open = read_open(api, wallet, AUDIT_PAGES).await?;
    let listed: BTreeSet<TokenId> = open.rows.iter().map(|row| row.token).collect();
    let mut conditions: Vec<ConditionId> = nonzero
        .iter()
        .filter(|(token, _)| !listed.contains(token))
        .filter_map(|(_, condition)| *condition)
        .collect();
    conditions.sort_unstable();
    conditions.dedup();
    let mut rows = open.rows;
    let mut searched = BTreeSet::new();
    if open.complete && !conditions.is_empty() {
        let found = read_in_markets(api, wallet, &conditions, AUDIT_PAGES).await?;
        rows.extend(found.rows);
        searched = nonzero
            .iter()
            .filter(|(token, condition)| {
                !listed.contains(token)
                    && condition.is_some_and(|condition| found.searched.contains(&condition))
            })
            .map(|(token, _)| *token)
            .collect();
    }
    Ok(AuditRead {
        rows,
        complete: open.complete,
        searched,
    })
}

/// The verdicts of an audit: `held` is what the tracker held of each comparable position (known,
/// with nothing pending, no combo), `tracked` every token it tracks, and `settled_by` the
/// newest `last_event_at` a row may have to be compared.
#[must_use]
pub fn judge(
    held: &BTreeMap<TokenId, (ProtocolVersion, Held)>,
    tracked: &BTreeSet<TokenId>,
    read: &AuditRead,
    settled_by: UtcMillis,
) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    let mut listed = BTreeSet::new();
    for row in &read.rows {
        if !listed.insert(row.token) {
            continue;
        }
        let settled = row.last_event_at.is_some_and(|at| at <= settled_by);
        let protocol = protocol_of(row);
        if !settled || is_combo(protocol, &row.token) {
            continue;
        }
        let api = row.size.value.as_micros();
        let verdict = match held.get(&row.token) {
            Some((protocol, held)) => Some((*protocol, held.size)),
            None if tracked.contains(&row.token) => None,
            None => Some((protocol, 0)),
        };
        if let Some((protocol, size)) = verdict {
            verdicts.push(Verdict {
                token: row.token,
                protocol,
                agrees: api.abs_diff(size) <= DUST_MICROS.unsigned_abs(),
            });
        }
    }
    if read.complete {
        // A token missing from OPEN whose market was not searched to the end, or is not known,
        // is inconclusive: no verdict.
        for (token, (protocol, held)) in held {
            if held.size > DUST_MICROS && !listed.contains(token) && read.searched.contains(token) {
                verdicts.push(Verdict {
                    token: *token,
                    protocol: *protocol,
                    agrees: false,
                });
            }
        }
    }
    verdicts
}
