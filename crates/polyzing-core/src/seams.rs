//! Seams between components that must not depend on each other (BUILD-PLAN U00b3).
//!
//! polyzing-web never depends on polyzing-sources or polyzing-discord, and sources and delivery
//! never depend on polyzing-engine. The traits where they meet live here, in the crate every one
//! of them depends on, and polyzing-app wires the implementations together:
//! - Engine intake, implemented by polyzing-engine's `EngineHandle` (U13): [`IngestSink`]
//!   (connector ingest on the control lane), [`EngineControl`] (activation, rule tests and flood
//!   acknowledgement), [`FactSink`] (the facts lane) and [`EdgeSink`] (the edges lane).
//! - Web parts, which a component hands to the web through `polyzing-app`'s `WebParts`:
//!   [`HealthView`] (U37), [`MarketSearch`] (U37 over U30's catalogue), [`DiscordSetup`]
//!   (U17b) and [`WalletStatusView`] (U33 and U37 through U45). [`PublicReplay`] is the web's
//!   read of stored public rows for dry runs (U48). A process without the component that
//!   provides one uses [`NotConfigured`], which says so explicitly instead of answering with an
//!   empty result.
//! - Tenant privacy: every tenant-scoped seam answers from that tenant's own lists, follows and
//!   alerts (public replay reads only the rows the tenant's alerts recorded), and none exposes
//!   the instance-wide interest, so a tenant never learns what others follow (A §6.8, §13).
//! - Shutdown: [`stop_signal`] makes a [`StopTrigger`] and the [`StopSignal`]s that watch it.
//! - Durable progress: [`FactsItem::Finality`] carries a [`FinalityCommit`] (the chain cursor as
//!   a [`ChainBlock`] and the range's [`FinalizedPosition`]s) from the chain task (U31, U33), and
//!   [`FactsItem::Cursor`] a [`SourceCursor`] advance from any source, through the engine into
//!   the commit of the facts sent before them, or a later one (A §3.3, §6.7).
//!
//! Frozen by U00b3, changed only with owner approval: every item here. U2C, with owner approval,
//! boxed [`FactsItem::Fact`]'s envelope and added [`FactsItem::Finality`] and
//! [`FactsItem::Cursor`] with their payload types, and filled the fields of [`WalletStatus`] and
//! [`PublicReplayPage`] for milestone 2; those are frozen the same way. U19b, with owner approval,
//! added the button allowlist to [`DiscordSetup`]: [`ButtonAllow`], [`MAX_BUTTON_ALLOWS`],
//! [`DiscordUserId`] and [`DiscordSetupError::AllowlistFull`].

use std::fmt;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::Duration;

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use twilight_model::id::Id;
use twilight_model::id::marker::{ChannelMarker, GuildMarker, RoleMarker, UserMarker};
use url::Url;

use crate::clock::UtcMillis;
use crate::enrich::EnrichHook;
use crate::event::connector::{ConnectorEvent, ItemOutcome};
use crate::event::envelope::Envelope;
use crate::event::fact::FactKey;
use crate::event::kinds::{MarketLink, MarketStageKind, SignalEdge, Tag};
use crate::ids::{
    AlertId, BlockHash, BlockNumber, ConditionId, ConfigRevision, EventId, ProtocolVersion, RuleId,
    SourceId, TenantId, TokenId, TransitionId, Wallet,
};
use crate::money::{Shares, Usdc};
use crate::rules::catalog::TriggerKind;

/// One of the engine's three intake lanes, drained control first, then edges, then facts (A §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Connector ingest, rule tests, activations and acknowledgements: capacity 1,024, each
    /// request with a reply.
    Control,
    /// Detector edges from market-state: capacity 256, offered without waiting (A §3.6).
    Edges,
    /// Enriched public facts and system events: capacity 4,096; senders wait while it is full.
    Facts,
}

/// Why the engine did not take a request. Nothing of the request was stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum EngineUnavailable {
    /// The lane, or the writer queue behind it, is full. Ingest answers 503 with `Retry-After`
    /// (A §8.2); other callers retry later.
    #[error("the engine's {0:?} lane is full")]
    Saturated(Lane),
    /// The engine has stopped: the process is shutting down, or a fatal commit error ended it.
    #[error("the engine has stopped")]
    Stopped,
    /// Storage failed transiently, without the I/O, full-disk or corruption error that stops the
    /// process: nothing of the request was stored, and a retry can succeed. Ingest answers 503.
    #[error("storage failed transiently; nothing was stored; retry")]
    Failed,
}

/// The engine has stopped: the process is shutting down, or a fatal commit error ended it.
/// What a sender that waits for room gets instead of [`EngineUnavailable::Saturated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the engine has stopped")]
pub struct EngineStopped;

/// One accepted connector event with the id it was given at acceptance (A §3.7: UUIDv7, fact key
/// `evt:<event_id>`). The handler assigns the id before parsing, because an event without a
/// `dedup_key` is keyed by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestEvent {
    /// The event's id.
    pub id: EventId,
    /// The validated, enriched event.
    pub event: ConnectorEvent,
}

/// A batch of connector events from one source of one tenant, validated and enriched: what one
/// `POST /v1/events` or one test event submits (A §8.2).
///
/// Holds 1 to [`IngestBatch::MAX_EVENTS`] events, so the engine never sees an empty or
/// oversized batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestBatch {
    tenant: TenantId,
    source: SourceId,
    received_at: UtcMillis,
    events: Vec<IngestEvent>,
}

/// A batch with no events or more than [`IngestBatch::MAX_EVENTS`]; carries the count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("an ingest batch holds 1 to 100 events, not {0}")]
pub struct BatchSizeError(pub usize);

impl IngestBatch {
    /// The most events one request may carry (A §8.4).
    pub const MAX_EVENTS: usize = 100;

    /// The events of `source`, owned by `tenant`, received at `received_at`, in request order.
    ///
    /// # Errors
    ///
    /// [`BatchSizeError`] when `events` is empty or longer than [`Self::MAX_EVENTS`].
    pub fn new(
        tenant: TenantId,
        source: SourceId,
        received_at: UtcMillis,
        events: Vec<IngestEvent>,
    ) -> Result<Self, BatchSizeError> {
        check_batch_size(events.len())?;
        Ok(Self {
            tenant,
            source,
            received_at,
            events,
        })
    }

    /// The tenant that owns the source.
    #[must_use]
    pub const fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// The source the events came from, taken from the API key (A §8.2).
    #[must_use]
    pub const fn source(&self) -> SourceId {
        self.source
    }

    /// When the request arrived on the handler's clock: the default `occurred_at` its events
    /// were parsed with (A §4).
    #[must_use]
    pub const fn received_at(&self) -> UtcMillis {
        self.received_at
    }

    /// The events, in request order.
    #[must_use]
    pub fn events(&self) -> &[IngestEvent] {
        &self.events
    }

    /// The events, in request order, by value.
    #[must_use]
    pub fn into_events(self) -> Vec<IngestEvent> {
        self.events
    }
}

/// `Ok` for 1 to [`IngestBatch::MAX_EVENTS`] events.
fn check_batch_size(len: usize) -> Result<(), BatchSizeError> {
    if (1..=IngestBatch::MAX_EVENTS).contains(&len) {
        Ok(())
    } else {
        Err(BatchSizeError(len))
    }
}

/// What the engine did with each event of an [`IngestBatch`], after COMMIT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitOutcome {
    /// One outcome per event, in request order.
    pub items: Vec<ItemOutcome>,
}

/// Connector ingest: the seam between the ingest handler (U14) and the engine (U13).
pub trait IngestSink: Send + Sync {
    /// Submits `batch` on the control lane and resolves once its events are committed, so a
    /// reply never acknowledges an event a crash could lose (A §6.7, §8.2).
    ///
    /// Duplicates and conflicts are decided by the engine against the batch and the committed
    /// rows; the handler makes no check of its own. A full control lane or writer queue answers
    /// [`EngineUnavailable::Saturated`] at once instead of waiting, and a transient storage
    /// failure [`EngineUnavailable::Failed`]; both store nothing and ingest answers 503.
    fn submit(&self, batch: IngestBatch)
    -> BoxFuture<'_, Result<SubmitOutcome, EngineUnavailable>>;
}

/// The result of an activation request (A §6.3 step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    /// The saved revision, or a newer one, is active; carries the active revision.
    Active(ConfigRevision),
    /// Two seconds passed first. The save stands and activates later. Carries the revision
    /// active now, or `None` while the tenant has no active rule set.
    Pending {
        /// The revision active when the wait ended.
        active: Option<ConfigRevision>,
    },
}

/// The result of a rule test (`POST /v1/rules/{id}/test`, A §6.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleTest {
    /// A synthetic alert, labelled as a test, was committed and goes through the rule's real
    /// routes. Carries its id.
    Fired(AlertId),
    /// The tenant has no rule with this id.
    UnknownRule,
}

/// Requests the web and delivery make of the engine, each answered on the control lane.
pub trait EngineControl: Send + Sync {
    /// Asks the engine to compile and install the tenant's rules now that `saved` is stored.
    ///
    /// Resolves with [`Activation::Active`] once `saved` or a newer revision is active, or with
    /// [`Activation::Pending`] after 2 s on the engine's clock (A §6.3: a save returns after
    /// activation, or after 2 s with `saved_revision` and `active_revision`). Every save that
    /// bumps a config revision calls it: rule, list, destination, mute, schedule and tenant
    /// settings saves (web), and a destination an actor disables (delivery).
    fn activate(
        &self,
        tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>>;

    /// Fires a synthetic test alert of `rule` from its trigger's catalog example facts through
    /// the rule's real routes, and resolves after COMMIT.
    fn test_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>>;

    /// Tells the engine that the tenant acknowledged the `system.flood` alert `alert`, after
    /// `AlertStore::acknowledge` recorded it. The engine rebuilds the tenant's flood holds from
    /// `AlertStore::flood_trips_since` and resolves once the rebuilt holds are in effect, so a
    /// destination held after its third trip in 24 h leaves digest mode (A §6.5).
    fn acknowledge_flood(
        &self,
        tenant: TenantId,
        alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>>;
}

/// One item of the facts lane. Items commit in the order they were sent (A §2, §6.7): a
/// [`FactsItem::Finality`] or [`FactsItem::Cursor`] commits in the same transaction as every
/// fact sent before it, or a later one, never an earlier one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactsItem {
    /// An enriched fact: a public fact from a Polymarket source, or a system event raised by
    /// delivery or a source. Its markets are resolved, or `Unknown`, before it is sent, so the
    /// engine never waits on the network. Boxed: an envelope is several times larger than the
    /// other items.
    Fact(Box<Envelope>),
    /// The chain's finality step, sent after the facts of the swept range and never past the
    /// lowest block the chain task still holds, so the cursor never passes a fact that is not
    /// durable (A §3.3, §6.7).
    Finality(FinalityCommit),
    /// A source cursor advance, sent after the facts it covers, so a crash never leaves a
    /// watermark past facts that were not committed. `reconciled_through`, the Gamma
    /// watermarks and the resolution stages advance only this way; `covered_from` is set
    /// directly, before its backfill starts.
    Cursor(SourceCursor),
}

/// A Polygon block as the chain task knows it: number, hash and timestamp. The chain cursor, a
/// head and a finalized block are each one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainBlock {
    /// The block number.
    pub number: BlockNumber,
    /// The block hash.
    pub hash: BlockHash,
    /// The block's timestamp (one-second resolution on Polygon).
    pub time: UtcMillis,
}

/// One finality step of the chain task (A §3.3, §5, §6.7): `chain_cursor` advances to
/// `through_block`, and the positions finalized by the swept range are written, both in one
/// commit. Positions change only here, so a replay never applies a transfer twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityCommit {
    /// The last finalized block swept for every running filter: the new `chain_cursor`. Never
    /// past the lowest block the chain task still holds. The stored cursor never moves back: a
    /// step at or below it leaves the cursor where it is.
    pub through_block: ChainBlock,
    /// The finalized rows that changed in the range, at most one per wallet and token; an empty
    /// list only advances the cursor. Each row is written by the forward-only rule of
    /// [`FinalizedPosition`], whatever `through_block` is.
    pub positions: Vec<FinalizedPosition>,
}

/// The finalized position of one wallet in one token (A §5): what the `positions` table holds,
/// written only by [`FinalityCommit`]. The pending suffix past `applied_through` lives in the
/// chain task's memory and is recomputed from the chain at start.
///
/// A wallet-token's row only moves forward, by `applied_through`: a written row whose
/// `applied_through` is older than the stored row's is ignored, so a late or replayed step never
/// undoes a newer one; a newer one replaces it. One with the same `applied_through` also
/// replaces it, last write wins: that is a re-baseline at the same block (the size checked
/// again, `Unknown` back to `Known`).
///
/// The store cannot tell a same-block re-baseline from a replay of the row it superseded
/// (`Unknown` at B, re-baselined to `Known` at B, then the first row again brings `Unknown`
/// back), so the producer rules replays out: the position tracker (U33) is the only writer of a
/// wallet-token's rows; within a run it emits same-block rows in the order it decided them; and
/// after a restart it emits nothing at or below the stored chain cursor again.
///
/// There is no `last_event_at`: the hourly audit (U33) compares each `/v2/positions` row's own
/// `last_event_at` with `block_time(chain_cursor) - 5 s`, the global chain cursor (A §5), never
/// with a row's `applied_through`, which a quiet position never advances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedPosition {
    /// The wallet.
    pub wallet: Wallet,
    /// The outcome token.
    pub token: TokenId,
    /// The ledger the token lives on: CTF for `CtfV1`, the PositionManager for `PmV2`, which
    /// `balanceOfBatch` checks are made against.
    pub protocol: ProtocolVersion,
    /// Shares held after every transfer through `applied_through`; zero is a known-closed
    /// position. For an `Unknown` position, the last size the tracker computed.
    pub size: Shares,
    /// What the shares held cost, from the notional of the fills that changed them.
    pub cost_basis: Usdc,
    /// The block the baseline was read at: a `balanceOfBatch` at a finalized block, or a recent
    /// `balanceOf` less the logged transfers since (A §5).
    pub baseline_block: BlockNumber,
    /// The last block whose transfers are applied. A row below its wallet's `covered_from - 1`
    /// is re-baselined, never resumed (A §3.3).
    pub applied_through: BlockNumber,
    /// Whether the size is known.
    pub state: PositionState,
}

/// Whether a position's size is known (A §5). Trade alerts fire either way; open and close
/// alerts need `Known`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PositionState {
    /// From a checked baseline and every transfer since.
    Known,
    /// Not known until the wallet-token is re-baselined, for this reason.
    Unknown(UnknownReason),
}

/// Why a position is `Unknown` (A §3.3, §3.8, §5). Re-baselining the wallet-token is the only
/// way back to `Known`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnknownReason {
    /// Both chain providers are stale and the Data API failover runs (A §3.8).
    ChainDown,
    /// A position-affecting log arrived below `chain_cursor`, after its range was finalized.
    LateLog,
    /// Two consecutive hourly audits disagreed with `/v2/positions`.
    AuditMismatch,
    /// Finality stalled past 400 blocks while heads advanced, and the wallet's pending state was
    /// dropped.
    FinalityStalled,
    /// The baseline check (`balanceOfBatch` or `balanceOf`) failed.
    BaselineFailed,
    /// The wallet's coverage has a gap the backfill could not close.
    Gap,
}

impl UnknownReason {
    /// Every reason.
    pub const ALL: [Self; 6] = [
        Self::ChainDown,
        Self::LateLog,
        Self::AuditMismatch,
        Self::FinalityStalled,
        Self::BaselineFailed,
        Self::Gap,
    ];

    /// The reason's name, as stores, the API and the wallet page write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChainDown => "chain_down",
            Self::LateLog => "late_log",
            Self::AuditMismatch => "audit_mismatch",
            Self::FinalityStalled => "finality_stalled",
            Self::BaselineFailed => "baseline_failed",
            Self::Gap => "gap",
        }
    }
}

/// One persisted source cursor (A §10.2 `source_cursors`): which cursor ([`CursorKey`]) and
/// its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceCursor {
    /// `covered_from` of a chain filter: its logs are covered from this block on. A runtime
    /// filter persists it before its backfill starts, and a filter is swept and backfilled from
    /// `max(chain_cursor + 1, covered_from)` (A §3.3).
    CoveredFrom {
        /// The filter.
        filter: ChainFilter,
        /// The first covered block.
        from: BlockNumber,
    },
    /// `reconciled_through` of a Data API trade feed: every eligible row up to this time was
    /// compared with the chain. It advances only over fully read pages (A §3.8).
    ReconciledThrough {
        /// The feed.
        feed: TradeFeed,
        /// The newest compared row time.
        through: UtcMillis,
    },
    /// `reconciled_through` of one followed wallet's `/v2/trades?user=` feed, while each followed
    /// wallet is reconciled on its own (U56): as [`SourceCursor::ReconciledThrough`], for the
    /// rows of that wallet alone.
    WalletReconciledThrough {
        /// The followed wallet.
        wallet: Wallet,
        /// The feed.
        feed: TradeFeed,
        /// The newest compared row time.
        through: UtcMillis,
    },
    /// The newest Gamma server timestamp an incremental read reached for one ordering; the next
    /// read goes back to it minus 30 s, never to local time (A §3.5).
    GammaWatermark {
        /// The ordering.
        order: GammaOrder,
        /// The newest server timestamp read.
        newest: UtcMillis,
    },
    /// The last resolution stage emitted for a watched condition, so only changes are emitted
    /// (A §3.4).
    ResolutionStage {
        /// The market's condition.
        condition: ConditionId,
        /// The stage emitted last.
        stage: MarketStageKind,
        /// Its revision (a second proposal after a dispute is revision 1).
        revision: u16,
    },
}

impl SourceCursor {
    /// Which cursor this is.
    #[must_use]
    pub const fn key(&self) -> CursorKey {
        match *self {
            Self::CoveredFrom { filter, .. } => CursorKey::CoveredFrom(filter),
            Self::ReconciledThrough { feed, .. } => CursorKey::ReconciledThrough(feed),
            Self::WalletReconciledThrough { wallet, feed, .. } => {
                CursorKey::WalletReconciledThrough(wallet, feed)
            }
            Self::GammaWatermark { order, .. } => CursorKey::GammaWatermark(order),
            Self::ResolutionStage { condition, .. } => CursorKey::ResolutionStage(condition),
        }
    }
}

/// Which source cursor: a [`SourceCursor`] without its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CursorKey {
    /// A chain filter's `covered_from`.
    CoveredFrom(ChainFilter),
    /// A trade feed's `reconciled_through`.
    ReconciledThrough(TradeFeed),
    /// One followed wallet's trade feed's `reconciled_through`.
    WalletReconciledThrough(Wallet, TradeFeed),
    /// A Gamma ordering's watermark.
    GammaWatermark(GammaOrder),
    /// A watched condition's last emitted resolution stage.
    ResolutionStage(ConditionId),
}

/// A chain log filter whose coverage is tracked (A §3.3). Followed wallets are tracked one by
/// one, whatever chunk of 100 their subscription is in, so adding a wallet never moves another's
/// coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFilter {
    /// S1: taker `OrderFilled` logs of the three exchanges.
    Trades,
    /// S4: condition resolution events.
    Resolutions,
    /// S2 and S3 of one followed wallet: its fills as maker and its ERC-1155 transfers.
    Wallet(Wallet),
}

/// A Data API `/v2/trades` feed (A §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TradeFeed {
    /// `taker_only=true`: one row per taker leg.
    Taker,
    /// `taker_only=false`: maker and taker rows, read for followed wallets.
    Full,
}

/// A Gamma incremental read's ordering (A §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GammaOrder {
    /// `order=updatedAt`: changed markets.
    UpdatedAt,
    /// `order=createdAt`: new markets.
    CreatedAt,
    /// `closed=true&order=closedTime`: closures.
    ClosedTime,
}

/// The facts lane, for sources and for components that raise system events.
pub trait FactSink: Send + Sync {
    /// Puts `item` on the facts lane, waiting while it is full; a slow engine or writer slows the
    /// sender down and never drops an item (A §2, §3.9). Resolves once the lane holds the item,
    /// before it commits.
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>>;
}

/// An edge the edges lane did not take; it comes back so the sender can keep it.
#[derive(Debug)]
pub enum EdgeRefused {
    /// The lane is full. The shard keeps the latest edge per `(rule_version, group)`, counts the
    /// rest and offers the kept ones once [`EdgeSink::ready`] completes (A §3.6).
    Full(SignalEdge),
    /// The engine has stopped.
    Stopped(SignalEdge),
}

/// The edges lane, for the market-state shards (U35).
pub trait EdgeSink: Send + Sync {
    /// Offers `edge` to the edges lane without waiting: a shard's read loop never awaits the
    /// engine (A §3.6).
    ///
    /// # Errors
    ///
    /// [`EdgeRefused`] with the edge when the lane is full or the engine has stopped.
    fn try_send(&self, edge: SignalEdge) -> Result<(), EdgeRefused>;

    /// Completes once the edges lane has room, or with [`EngineStopped`]. Only a hint: another
    /// shard can take the room first, so the caller offers again with [`EdgeSink::try_send`].
    fn ready(&self) -> BoxFuture<'_, Result<(), EngineStopped>>;
}

/// A part of the Polymarket sources that runs only while compiled rules need it (A §3.12).
///
/// The serde and text names are the `POLYZING_SOURCES` names, which can only switch parts off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourcePart {
    /// S1: taker `OrderFilled` logs of the three exchanges, for `trade` rules on markets, tags
    /// or `any` (A §3.3).
    ChainTrades,
    /// S2: `OrderFilled` logs with a followed wallet as maker.
    ChainWalletFills,
    /// S3: `TransferSingle` and `TransferBatch` of followed wallets, the position truth.
    ChainWalletTransfers,
    /// S4: condition resolution events.
    ChainResolutions,
    /// S5: new heads, which every chain part needs.
    ChainHeads,
    /// Seeding and the hourly OPEN audit of followed wallets' positions (A §5).
    Positions,
    /// The 15 s Data API reconciler (A §3.8).
    Reconciler,
    /// The Data API failover poller, running only while both chain providers are stale.
    Failover,
    /// The `/v2/resolutions` poller for watched markets (A §3.4).
    Resolutions,
    /// The Gamma market catalogue (A §3.5).
    GammaCatalogue,
    /// The CLOB book shards for market and detector rules (A §3.6).
    ClobBooks,
    /// The token-less CLOB lifecycle socket for new-market hints.
    ClobLifecycle,
}

impl SourcePart {
    /// Every part, in the order health reports list them.
    pub const ALL: [Self; 12] = [
        Self::ChainTrades,
        Self::ChainWalletFills,
        Self::ChainWalletTransfers,
        Self::ChainResolutions,
        Self::ChainHeads,
        Self::Positions,
        Self::Reconciler,
        Self::Failover,
        Self::Resolutions,
        Self::GammaCatalogue,
        Self::ClobBooks,
        Self::ClobLifecycle,
    ];

    /// The part's name, as `POLYZING_SOURCES`, logs and the health page write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChainTrades => "chain_trades",
            Self::ChainWalletFills => "chain_wallet_fills",
            Self::ChainWalletTransfers => "chain_wallet_transfers",
            Self::ChainResolutions => "chain_resolutions",
            Self::ChainHeads => "chain_heads",
            Self::Positions => "positions",
            Self::Reconciler => "reconciler",
            Self::Failover => "failover",
            Self::Resolutions => "resolutions",
            Self::GammaCatalogue => "gamma_catalogue",
            Self::ClobBooks => "clob_books",
            Self::ClobLifecycle => "clob_lifecycle",
        }
    }
}

impl fmt::Display for SourcePart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A source part name that is not one of [`SourcePart::ALL`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("unknown source part {0:?}")]
pub struct UnknownSourcePart(pub String);

impl FromStr for SourcePart {
    type Err = UnknownSourcePart;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|part| part.as_str() == name)
            .ok_or_else(|| UnknownSourcePart(name.to_owned()))
    }
}

/// How a source part is doing (A §3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PartState {
    /// Switched off by `POLYZING_SOURCES`.
    Off,
    /// No compiled rule needs it, so it opens no connection ("idle: no rule needs it").
    Idle,
    /// Needed and connecting, seeding or backfilling.
    Starting,
    /// Needed and fresh.
    Healthy,
    /// Serving, but behind or on a fallback: a lagging finality sweep, a full writer queue, a
    /// standby provider carrying the subscriptions.
    Degraded,
    /// Needed, and its data stopped arriving: `system.feed_stale` was raised.
    Stale,
    /// Needed and failing to connect.
    Down,
}

impl PartState {
    /// Whether this state lets `/readyz` pass: a part that is off, idle, healthy or degraded
    /// serves every rule that needs it, possibly late (A §12).
    #[must_use]
    pub const fn is_ready(self) -> bool {
        match self {
            Self::Off | Self::Idle | Self::Healthy | Self::Degraded => true,
            Self::Starting | Self::Stale | Self::Down => false,
        }
    }
}

/// One named number on the health page: a lag in blocks, projected CU days to quota, a counter
/// such as `sweep_found_unseen_total` (A §3.9, §9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measurement {
    /// The metric's name, as Prometheus exposes it.
    pub name: &'static str,
    /// Its current value.
    pub value: u64,
}

/// The health of one source part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartHealth {
    /// Which part.
    pub part: SourcePart,
    /// Its state.
    pub state: PartState,
    /// When it entered that state.
    pub since: UtcMillis,
    /// How far behind its newest data is, when it has a notion of lag.
    pub lag: Option<Duration>,
    /// Its latest error, for display; never a secret or a followed wallet.
    pub last_error: Option<String>,
    /// Its numbers for the health page.
    pub measurements: Vec<Measurement>,
}

/// The health of the Polymarket sources in this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceHealth {
    /// No sources component runs in this process: milestone 1, or a role without ingest.
    NotConfigured,
    /// Every part, in [`SourcePart::ALL`] order.
    Running(Vec<PartHealth>),
}

impl SourceHealth {
    /// Whether every part a rule needs is serving, for `/readyz` (A §12). With no sources
    /// there is nothing to wait for.
    #[must_use]
    pub fn ready(&self) -> bool {
        match self {
            Self::NotConfigured => true,
            Self::Running(parts) => parts.iter().all(|part| part.state.is_ready()),
        }
    }
}

/// Source health for `/readyz` and the health page (U11b, U37).
pub trait HealthView: Send + Sync {
    /// The current health of every source part, read from memory without waiting.
    fn source_health(&self) -> SourceHealth;
}

/// Text to search the market catalogue for: 1 to 100 characters after trimming.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MarketQuery(String);

/// Search text that is empty or longer than 100 characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("a market search is 1 to 100 characters")]
pub struct InvalidMarketQuery;

impl MarketQuery {
    /// The longest search, in characters.
    pub const MAX_CHARS: usize = 100;

    /// `text` with surrounding whitespace removed.
    ///
    /// # Errors
    ///
    /// [`InvalidMarketQuery`] when nothing is left or more than [`Self::MAX_CHARS`] is.
    pub fn new(text: &str) -> Result<Self, InvalidMarketQuery> {
        let trimmed = text.trim();
        let chars = trimmed.chars().count();
        if (1..=Self::MAX_CHARS).contains(&chars) {
            Ok(Self(trimmed.to_owned()))
        } else {
            Err(InvalidMarketQuery)
        }
    }

    /// The search text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A Polymarket market slug, as in `polymarket.com/event/<slug>`: 1 to 200 characters of
/// lowercase ASCII letters, digits and hyphens.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MarketSlug(String);

/// Text that is not a market slug.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("a market slug is 1 to 200 lowercase letters, digits and hyphens")]
pub struct InvalidMarketSlug;

impl MarketSlug {
    /// The longest slug, in characters.
    pub const MAX_CHARS: usize = 200;

    /// `text` as a slug.
    ///
    /// # Errors
    ///
    /// [`InvalidMarketSlug`] when `text` is empty, too long or has another character.
    pub fn new(text: &str) -> Result<Self, InvalidMarketSlug> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if (1..=Self::MAX_CHARS).contains(&text.len()) && text.chars().all(allowed) {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidMarketSlug)
        }
    }

    /// The slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One outcome of a market found by a search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeHit {
    /// The outcome's label, such as "Yes".
    pub label: String,
    /// The outcome's token.
    pub token: TokenId,
}

/// A market found in the catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketHit {
    /// The market's condition.
    pub condition_id: ConditionId,
    /// Its question, as Gamma writes it. Untrusted text: pages escape it.
    pub question: String,
    /// Its slug, when Gamma gives one; some markets have an empty slug, which is no slug.
    pub slug: Option<MarketSlug>,
    /// Its outcomes with their tokens.
    pub outcomes: Vec<OutcomeHit>,
    /// Its tags.
    pub tags: Vec<Tag>,
    /// Whether it has closed.
    pub closed: bool,
    /// Its end date, when Gamma gives one.
    pub end_date: Option<UtcMillis>,
}

/// Why a market search gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum MarketSearchError {
    /// No sources component runs in this process, so there is no catalogue.
    #[error("market search is not configured in this process")]
    NotConfigured,
    /// The catalogue is still syncing or Gamma failed; trying again later can succeed.
    #[error("the market catalogue is unavailable")]
    Unavailable,
}

/// Market search over the Gamma catalogue, for list editing and market pickers (U37, A §9).
///
/// Opening a picker is demand: the catalogue syncs while someone searches it (A §3.12).
pub trait MarketSearch: Send + Sync {
    /// Markets whose question or slug matches `query`, best match first, at most `limit`.
    fn search<'a>(
        &'a self,
        query: &'a MarketQuery,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, Result<Vec<MarketHit>, MarketSearchError>>;

    /// The market with this slug, from a pasted market URL, or `None` when there is none.
    fn by_slug<'a>(
        &'a self,
        slug: &'a MarketSlug,
    ) -> BoxFuture<'a, Result<Option<MarketHit>, MarketSearchError>>;
}

/// A Discord guild (server) id.
pub type DiscordGuildId = Id<GuildMarker>;

/// A Discord channel id.
pub type DiscordChannelId = Id<ChannelMarker>;

/// A Discord role id.
pub type DiscordRoleId = Id<RoleMarker>;

/// A Discord user id.
pub type DiscordUserId = Id<UserMarker>;

/// The most roles and users, together, one guild's button allowlist holds.
pub const MAX_BUTTON_ALLOWS: usize = 100;

/// A role or user a guild's button allowlist names: besides the members with Manage Server, they
/// may press PolyZing's message buttons in that guild (A §7.4). Roles order before users.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ButtonAllow {
    /// Every member holding this role.
    Role(DiscordRoleId),
    /// This user.
    User(DiscordUserId),
}

/// Whether the Discord bot can be used, and how to add it to a guild (A §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BotStatus {
    /// No bot token is configured (`POLYZING_DISCORD_TOKEN_FILE`), or no Discord bot component
    /// runs in this process. The bot page shows the setup steps and suggests a webhook
    /// destination first.
    NotConfigured,
    /// The bot is configured.
    Ready {
        /// The invite URL that adds the bot with View Channel, Send Messages and Embed Links.
        invite_url: Url,
    },
}

/// A guild the bot is in and the tenant owns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscordGuild {
    /// Its id.
    pub id: DiscordGuildId,
    /// Its name. Untrusted text: pages escape it.
    pub name: String,
}

/// A text channel the bot can post in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscordChannel {
    /// Its id.
    pub id: DiscordChannelId,
    /// Its name. Untrusted text: pages escape it.
    pub name: String,
}

/// A mentionable role of a guild.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscordRole {
    /// Its id.
    pub id: DiscordRoleId,
    /// Its name. Untrusted text: pages escape it.
    pub name: String,
}

/// Why a Discord setup listing gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DiscordSetupError {
    /// The bot is not configured in this process.
    #[error("the Discord bot is not configured")]
    NotConfigured,
    /// The guild is not installed for this tenant; another tenant's guild answers the same, so
    /// a listing never reveals who owns it (A §13).
    #[error("the guild is not installed for this tenant")]
    NotInstalled,
    /// Discord or the store failed; trying again later can succeed.
    #[error("Discord is unavailable")]
    Unavailable,
    /// The guild's button allowlist holds [`MAX_BUTTON_ALLOWS`] roles and users already.
    #[error("the guild's button allowlist is full")]
    AllowlistFull,
}

/// The Discord bot's setup helpers for the bot page and the destination pickers (U17b, A §7.4).
///
/// Every listing is filtered by the tenant's `discord_installations`; on self-host, listing
/// guilds first claims every guild the bot is in for the tenant.
pub trait DiscordSetup: Send + Sync {
    /// Whether the bot can be used, and its invite URL.
    fn status(&self) -> BotStatus;

    /// The guilds the bot is in that the tenant owns.
    fn guilds(
        &self,
        tenant: TenantId,
    ) -> BoxFuture<'_, Result<Vec<DiscordGuild>, DiscordSetupError>>;

    /// The text channels of `guild` the bot can post in.
    fn channels(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordChannel>, DiscordSetupError>>;

    /// The mentionable roles of `guild`, for a route's mention list.
    fn mentionable_roles(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordRole>, DiscordSetupError>>;

    /// The roles and users of `guild`'s button allowlist, roles first, each ascending.
    fn button_allowlist(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<ButtonAllow>, DiscordSetupError>>;

    /// Adds `allow` to `guild`'s button allowlist; adding it again changes nothing, and a list
    /// holding [`MAX_BUTTON_ALLOWS`] already answers [`DiscordSetupError::AllowlistFull`].
    fn allow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<(), DiscordSetupError>>;

    /// Removes `allow` from `guild`'s button allowlist; `false` when it was not on it.
    fn disallow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<bool, DiscordSetupError>>;
}

/// A followed wallet's seeding status and the `Unknown` reasons of its positions, for the wallet
/// page (A §5, §9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletStatus {
    /// The wallet.
    pub wallet: Wallet,
    /// Where seeding its positions stands.
    pub seeding: Seeding,
    /// The block its chain filters cover from (`covered_from`), once its subscription started.
    pub covered_from: Option<BlockNumber>,
    /// Its positions, zero-size ones included while their rows are kept.
    pub positions: Vec<WalletPosition>,
    /// When its last hourly audit against `/v2/positions` finished.
    pub last_audit: Option<UtcMillis>,
    /// How that audit ended; `None` until one has.
    pub last_audit_outcome: Option<AuditOutcome>,
}

/// How an hourly audit against `/v2/positions` ended (A §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditOutcome {
    /// It read every OPEN page and parsed every row.
    Complete,
    /// It read only some pages or rows and compared those; the next audit waits twice as long.
    Incomplete,
    /// Its read failed, so nothing was compared.
    Failed,
}

impl AuditOutcome {
    /// Its name: `complete`, `incomplete` or `failed`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Failed => "failed",
        }
    }
}

/// Where seeding a followed wallet's positions stands (A §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Seeding {
    /// Followed, waiting for its turn under the seeding budget.
    Queued,
    /// Reading `/v2/positions` and checking balances since `since`.
    Running {
        /// When it started.
        since: UtcMillis,
    },
    /// Baselined at finalized block `block`.
    Done {
        /// When it finished.
        at: UtcMillis,
        /// The block the baseline was checked at.
        block: BlockNumber,
    },
    /// The last attempt failed at `at`; it is retried, and its positions stay `Unknown`.
    Failed {
        /// When it failed.
        at: UtcMillis,
    },
}

/// One position of a followed wallet, for the wallet page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPosition {
    /// The outcome token.
    pub token: TokenId,
    /// Its market; a combo is excluded from the v1 audit, which the page says.
    pub market: MarketLink,
    /// Shares held, pending (not yet finalized) transfers included.
    pub size: Shares,
    /// What the shares held cost.
    pub cost_basis: Usdc,
    /// Whether the size is known, and why not.
    pub state: PositionState,
}

/// Why a wallet status gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum WalletStatusError {
    /// No sources component runs in this process.
    #[error("wallet status is not configured in this process")]
    NotConfigured,
    /// None of the tenant's lists follows the wallet. A wallet only other tenants follow answers
    /// the same, so the answer never reveals what they follow.
    #[error("the wallet is not followed")]
    NotFollowed,
    /// The store or the position tracker failed; trying again later can succeed.
    #[error("wallet status is unavailable")]
    Unavailable,
}

/// The status of a wallet the tenant follows, for the wallet page (U37 over U33's tracker,
/// provided by the sources component, U45).
pub trait WalletStatusView: Send + Sync {
    /// The status of `wallet` as `tenant` follows it.
    fn wallet_status(
        &self,
        tenant: TenantId,
        wallet: Wallet,
    ) -> BoxFuture<'_, Result<WalletStatus, WalletStatusError>>;
}

/// One page of stored public rows that the tenant's own alerts recorded, in the order the engine
/// decided them for the tenant, with the coverage that tells "no stored data" from "no match" (A §6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicReplayPage {
    /// The rows as the envelopes the engine evaluated, in the order it decided them for the
    /// tenant: by the first of the tenant's transitions that names each row.
    pub events: Vec<Envelope>,
    /// Whether rows of the window were left out because the page reached its limit.
    pub truncated: bool,
    /// How completely the stored rows cover the window, per kind of public fact.
    pub coverage: ReplayCoverage,
}

/// How completely stored public rows cover a dry run's window, per public trigger kind, so a dry
/// run says "no stored data, try shadow" instead of reporting 0 matches (A §6.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReplayCoverage {
    /// Trade legs, for `trade` rules.
    pub trade: Coverage,
    /// Position changes, for `position.changed` rules.
    pub position_changed: Coverage,
    /// Price-move edges, for `book.price_move` rules. Books are never stored, so this is
    /// `None` unless edges that fired were kept.
    pub book_price_move: Coverage,
    /// Depth-change edges, for `book.depth_change` rules, likewise.
    pub book_depth_change: Coverage,
    /// New markets, for `market.created` rules.
    pub market_created: Coverage,
    /// Lifecycle and resolution stages, for `market.resolution` rules.
    pub market_resolution: Coverage,
}

impl ReplayCoverage {
    /// The coverage for rules of `kind`, or `None` for the connector and system kinds, which
    /// have no public rows.
    #[must_use]
    pub const fn of(&self, kind: TriggerKind) -> Option<Coverage> {
        match kind {
            TriggerKind::Trade => Some(self.trade),
            TriggerKind::PositionChanged => Some(self.position_changed),
            TriggerKind::BookPriceMove => Some(self.book_price_move),
            TriggerKind::BookDepthChange => Some(self.book_depth_change),
            TriggerKind::MarketCreated => Some(self.market_created),
            TriggerKind::MarketResolution => Some(self.market_resolution),
            TriggerKind::Connector | TriggerKind::System => None,
        }
    }
}

/// How completely stored rows cover a window for one kind of public fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Coverage {
    /// No row of the kind is stored for the window.
    None,
    /// Some rows are stored, but not every one a rule could match: only those the tenant's
    /// alerts recorded, or the window starts before the wallets' coverage.
    Partial,
    /// Every row of the kind a rule could match is stored and readable for the whole window.
    /// A replay that reads only the rows the tenant's alerts recorded never answers it.
    Full,
}

impl Coverage {
    /// The API name: `none`, `partial` or `full`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Partial => "partial",
            Self::Full => "full",
        }
    }
}

/// Why a public replay gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum PublicReplayError {
    /// No public rows are stored in this process: no Polymarket sources.
    #[error("public replay is not configured in this process")]
    NotConfigured,
    /// The read failed or ran past its time limit; trying again later can succeed.
    #[error("public replay is unavailable")]
    Unavailable,
}

/// Stored public rows for dry runs (`POST /v1/rules/dry-run`) and explain (U48); the shadow
/// panel never reads them, since a shadow match names only its fact. A tenant reads only the rows its own alerts recorded: one of its alert transitions
/// names that exact row. Current list membership cannot prove the tenant was interested when a
/// row was stored, so a tenant never sees rows stored only because another tenant follows them
/// (A §6.8).
pub trait PublicReplay: Send + Sync {
    /// The public rows that occurred in `[from, to)` and that the tenant's alerts recorded, in the
    /// order the engine decided them for the tenant (by the first of its transitions that names
    /// each row, never when another tenant's alert first stored it), at most `limit`.
    fn public_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> BoxFuture<'_, Result<PublicReplayPage, PublicReplayError>>;

    /// The public row `id` as the engine evaluated it, when the tenant may read it, else
    /// `None`: explain reads a public event through it (U48). Without an implementation it
    /// answers `NotConfigured`.
    fn public_event(
        &self,
        _tenant: TenantId,
        _id: EventId,
    ) -> BoxFuture<'_, Result<Option<Envelope>, PublicReplayError>> {
        Box::pin(ready(Err(PublicReplayError::NotConfigured)))
    }

    /// The fact of the public row `id` and the transitions of `rule` that name that row, when
    /// the tenant may read it, whatever its fact type, else `None`: explain returns the decision
    /// recorded on exactly that row with it, never one recorded on another content of the fact
    /// (U48). Without an implementation it answers `NotConfigured`.
    fn public_record(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
        _id: EventId,
    ) -> BoxFuture<'_, Result<Option<PublicRecord>, PublicReplayError>> {
        Box::pin(ready(Err(PublicReplayError::NotConfigured)))
    }
}

/// What one rule recorded on one public row, as [`PublicReplay::public_record`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicRecord {
    /// The row's fact.
    pub fact_key: FactKey,
    /// The transitions of the rule's alert on that fact that name this row, in order; empty
    /// when the rule recorded none on it.
    pub transitions: Vec<TransitionId>,
}

/// The web part used when no component of this process provides one: every answer says "not
/// configured", and connector events keep their markets `Unknown` because no token resolver runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NotConfigured;

impl HealthView for NotConfigured {
    fn source_health(&self) -> SourceHealth {
        SourceHealth::NotConfigured
    }
}

impl MarketSearch for NotConfigured {
    fn search<'a>(
        &'a self,
        _query: &'a MarketQuery,
        _limit: NonZeroU32,
    ) -> BoxFuture<'a, Result<Vec<MarketHit>, MarketSearchError>> {
        Box::pin(ready(Err(MarketSearchError::NotConfigured)))
    }

    fn by_slug<'a>(
        &'a self,
        _slug: &'a MarketSlug,
    ) -> BoxFuture<'a, Result<Option<MarketHit>, MarketSearchError>> {
        Box::pin(ready(Err(MarketSearchError::NotConfigured)))
    }
}

impl DiscordSetup for NotConfigured {
    fn status(&self) -> BotStatus {
        BotStatus::NotConfigured
    }

    fn guilds(
        &self,
        _tenant: TenantId,
    ) -> BoxFuture<'_, Result<Vec<DiscordGuild>, DiscordSetupError>> {
        Box::pin(ready(Err(DiscordSetupError::NotConfigured)))
    }

    fn channels(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordChannel>, DiscordSetupError>> {
        Box::pin(ready(Err(DiscordSetupError::NotConfigured)))
    }

    fn mentionable_roles(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordRole>, DiscordSetupError>> {
        Box::pin(ready(Err(DiscordSetupError::NotConfigured)))
    }

    fn button_allowlist(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<ButtonAllow>, DiscordSetupError>> {
        Box::pin(ready(Err(DiscordSetupError::NotConfigured)))
    }

    fn allow_buttons(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
        _allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<(), DiscordSetupError>> {
        Box::pin(ready(Err(DiscordSetupError::NotConfigured)))
    }

    fn disallow_buttons(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
        _allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<bool, DiscordSetupError>> {
        Box::pin(ready(Err(DiscordSetupError::NotConfigured)))
    }
}

impl WalletStatusView for NotConfigured {
    fn wallet_status(
        &self,
        _tenant: TenantId,
        _wallet: Wallet,
    ) -> BoxFuture<'_, Result<WalletStatus, WalletStatusError>> {
        Box::pin(ready(Err(WalletStatusError::NotConfigured)))
    }
}

impl PublicReplay for NotConfigured {
    fn public_between(
        &self,
        _tenant: TenantId,
        _from: UtcMillis,
        _to: UtcMillis,
        _limit: NonZeroU32,
    ) -> BoxFuture<'_, Result<PublicReplayPage, PublicReplayError>> {
        Box::pin(ready(Err(PublicReplayError::NotConfigured)))
    }
}

impl EnrichHook for NotConfigured {
    /// Leaves every event as it is: without a token resolver a market subject stays
    /// `MarketLink::Unknown`, which rules evaluate as `Unknown` (A §3.3).
    fn enrich<'a>(&'a self, _events: &'a mut [ConnectorEvent]) -> BoxFuture<'a, ()> {
        Box::pin(ready(()))
    }
}

/// Makes a stop trigger and the first signal that watches it.
#[must_use]
pub fn stop_signal() -> (StopTrigger, StopSignal) {
    let (sender, receiver) = watch::channel(false);
    (StopTrigger(sender), StopSignal(receiver))
}

/// Asks everything watching its [`StopSignal`]s to stop. Dropping it asks the same, since
/// nothing could ask any more.
#[derive(Debug)]
pub struct StopTrigger(watch::Sender<bool>);

impl StopTrigger {
    /// Asks every watcher to stop. Asking again changes nothing.
    pub fn stop(&self) {
        self.0.send_replace(true);
    }
}

/// Tells a task when to stop: the app's shutdown (`Deps::shutdown`) or one component's turn in
/// the shutdown order. Cheap to clone.
#[derive(Clone, Debug)]
pub struct StopSignal(watch::Receiver<bool>);

impl StopSignal {
    /// Whether a stop was asked for, or the trigger was dropped.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        *self.0.borrow() || self.0.has_changed().is_err()
    }

    /// Completes once a stop is asked for, or the trigger is dropped. Owns what it needs, so it
    /// can move into a task or sit in a `select!` loop; dropping it cancels nothing.
    pub fn stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut receiver = self.0.clone();
        async move {
            // An error means the trigger was dropped, and then nothing can ask any more: stop.
            let _ = receiver.wait_for(|&stopped| stopped).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;

    use super::*;
    use crate::event::connector::ConnectorEventIn;

    fn tenant() -> TenantId {
        TenantId::new(UtcMillis::from_millis(1_700_000_000_000))
    }

    const RECEIVED: UtcMillis = UtcMillis::from_millis(1_700_000_000_000);

    fn events(count: usize) -> Vec<IngestEvent> {
        (0..count)
            .map(|_| {
                let id = EventId::new(RECEIVED);
                let body = serde_json::json!({"kind": "app.deploy", "title": "Deployed"});
                let event = serde_json::from_value::<ConnectorEventIn>(body)
                    .unwrap()
                    .parse(id, RECEIVED)
                    .unwrap();
                IngestEvent { id, event }
            })
            .collect()
    }

    #[test]
    fn a_batch_holds_one_to_one_hundred_events() {
        let (tenant, source) = (tenant(), SourceId::new(RECEIVED));
        for count in [0, IngestBatch::MAX_EVENTS + 1] {
            assert_eq!(
                IngestBatch::new(tenant, source, RECEIVED, events(count)),
                Err(BatchSizeError(count))
            );
        }
        for count in [1, IngestBatch::MAX_EVENTS] {
            let sent = events(count);
            let batch = IngestBatch::new(tenant, source, RECEIVED, sent.clone()).unwrap();
            assert_eq!(batch.tenant(), tenant);
            assert_eq!(batch.source(), source);
            assert_eq!(batch.received_at(), RECEIVED);
            assert_eq!(batch.events(), sent.as_slice());
            assert_eq!(batch.into_events(), sent);
        }
        assert_eq!(
            check_batch_size(usize::MAX),
            Err(BatchSizeError(usize::MAX))
        );
    }

    #[test]
    fn source_part_names_round_trip_and_are_distinct() {
        let names: std::collections::BTreeSet<_> = SourcePart::ALL
            .into_iter()
            .map(SourcePart::as_str)
            .collect();
        assert_eq!(names.len(), SourcePart::ALL.len());
        for part in SourcePart::ALL {
            assert_eq!(part.as_str().parse::<SourcePart>(), Ok(part));
            assert_eq!(part.to_string(), part.as_str());
            assert_eq!(serde_json::to_value(part).unwrap(), part.as_str());
            assert_eq!(
                serde_json::from_value::<SourcePart>(part.as_str().into()).unwrap(),
                part
            );
        }
        for bad in ["", "ChainTrades", "chain-trades", "chain_trades ", "s1"] {
            assert_eq!(
                bad.parse::<SourcePart>(),
                Err(UnknownSourcePart(bad.to_owned()))
            );
        }
    }

    #[test]
    fn readiness_waits_for_starting_stale_and_down_parts() {
        let ready = [
            PartState::Off,
            PartState::Idle,
            PartState::Healthy,
            PartState::Degraded,
        ];
        let waiting = [PartState::Starting, PartState::Stale, PartState::Down];
        assert!(ready.iter().all(|state| state.is_ready()));
        assert!(waiting.iter().all(|state| !state.is_ready()));

        let part = |state| PartHealth {
            part: SourcePart::ChainHeads,
            state,
            since: UtcMillis::UNIX_EPOCH,
            lag: None,
            last_error: None,
            measurements: Vec::new(),
        };
        assert!(SourceHealth::NotConfigured.ready());
        assert!(SourceHealth::Running(Vec::new()).ready());
        assert!(
            SourceHealth::Running(vec![part(PartState::Idle), part(PartState::Healthy)]).ready()
        );
        assert!(
            !SourceHealth::Running(vec![part(PartState::Healthy), part(PartState::Stale)]).ready()
        );
    }

    #[test]
    fn market_queries_are_trimmed_and_bounded() {
        assert_eq!(
            MarketQuery::new("  election  ").unwrap().as_str(),
            "election"
        );
        assert_eq!(MarketQuery::new(""), Err(InvalidMarketQuery));
        assert_eq!(MarketQuery::new("   "), Err(InvalidMarketQuery));
        let longest = "é".repeat(MarketQuery::MAX_CHARS);
        assert_eq!(MarketQuery::new(&longest).unwrap().as_str(), longest);
        let too_long = "a".repeat(MarketQuery::MAX_CHARS + 1);
        assert_eq!(MarketQuery::new(&too_long), Err(InvalidMarketQuery));
    }

    #[test]
    fn market_slugs_are_lowercase_letters_digits_and_hyphens() {
        let slug = "will-btc-hit-100k-in-2026";
        assert_eq!(MarketSlug::new(slug).unwrap().as_str(), slug);
        let longest = "a".repeat(MarketSlug::MAX_CHARS);
        assert!(MarketSlug::new(&longest).is_ok());
        for bad in [
            "",
            "Will-BTC",
            "a b",
            "a/b",
            "a_b",
            "é",
            &"a".repeat(MarketSlug::MAX_CHARS + 1),
        ] {
            assert_eq!(MarketSlug::new(bad), Err(InvalidMarketSlug), "{bad}");
        }
    }

    #[test]
    fn not_configured_parts_say_so() {
        let parts = NotConfigured;
        assert_eq!(parts.source_health(), SourceHealth::NotConfigured);
        let query = MarketQuery::new("btc").unwrap();
        let limit = NonZeroU32::MIN;
        assert_eq!(
            parts.search(&query, limit).now_or_never(),
            Some(Err(MarketSearchError::NotConfigured))
        );
        let slug = MarketSlug::new("btc").unwrap();
        assert_eq!(
            parts.by_slug(&slug).now_or_never(),
            Some(Err(MarketSearchError::NotConfigured))
        );
        assert_eq!(parts.status(), BotStatus::NotConfigured);
        let guild = DiscordGuildId::new(1);
        assert_eq!(
            parts.guilds(tenant()).now_or_never(),
            Some(Err(DiscordSetupError::NotConfigured))
        );
        assert_eq!(
            parts.channels(tenant(), guild).now_or_never(),
            Some(Err(DiscordSetupError::NotConfigured))
        );
        assert_eq!(
            parts.mentionable_roles(tenant(), guild).now_or_never(),
            Some(Err(DiscordSetupError::NotConfigured))
        );
        let allow = ButtonAllow::Role(DiscordRoleId::new(2));
        assert_eq!(
            parts.button_allowlist(tenant(), guild).now_or_never(),
            Some(Err(DiscordSetupError::NotConfigured))
        );
        assert_eq!(
            parts.allow_buttons(tenant(), guild, allow).now_or_never(),
            Some(Err(DiscordSetupError::NotConfigured))
        );
        assert_eq!(
            parts
                .disallow_buttons(tenant(), guild, allow)
                .now_or_never(),
            Some(Err(DiscordSetupError::NotConfigured))
        );
        assert_eq!(parts.enrich(&mut []).now_or_never(), Some(()));
        let wallet: Wallet = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        assert_eq!(
            parts.wallet_status(tenant(), wallet).now_or_never(),
            Some(Err(WalletStatusError::NotConfigured))
        );
        assert_eq!(
            parts
                .public_between(tenant(), RECEIVED, RECEIVED, limit)
                .now_or_never(),
            Some(Err(PublicReplayError::NotConfigured))
        );
    }

    #[test]
    fn unknown_reasons_and_coverages_have_distinct_snake_case_names() {
        let reasons: std::collections::BTreeSet<_> = UnknownReason::ALL
            .into_iter()
            .map(UnknownReason::as_str)
            .collect();
        assert_eq!(reasons.len(), UnknownReason::ALL.len());
        assert_eq!(UnknownReason::ChainDown.as_str(), "chain_down");
        assert_eq!(UnknownReason::LateLog.as_str(), "late_log");
        assert_eq!(UnknownReason::AuditMismatch.as_str(), "audit_mismatch");
        assert_eq!(UnknownReason::FinalityStalled.as_str(), "finality_stalled");
        let coverages = [Coverage::None, Coverage::Partial, Coverage::Full].map(Coverage::as_str);
        assert_eq!(coverages, ["none", "partial", "full"]);
        for name in reasons.into_iter().chain(coverages) {
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name}"
            );
        }
    }

    #[test]
    fn each_cursor_has_the_key_of_its_kind_and_subject() {
        let wallet: Wallet = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let condition: ConditionId =
            "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .parse()
                .unwrap();
        let at = UtcMillis::from_millis(1_764_504_000_000);
        let cursors = [
            SourceCursor::CoveredFrom {
                filter: ChainFilter::Trades,
                from: BlockNumber::new(5),
            },
            SourceCursor::CoveredFrom {
                filter: ChainFilter::Resolutions,
                from: BlockNumber::new(5),
            },
            SourceCursor::CoveredFrom {
                filter: ChainFilter::Wallet(wallet),
                from: BlockNumber::new(9),
            },
            SourceCursor::ReconciledThrough {
                feed: TradeFeed::Taker,
                through: at,
            },
            SourceCursor::ReconciledThrough {
                feed: TradeFeed::Full,
                through: at,
            },
            SourceCursor::WalletReconciledThrough {
                wallet,
                feed: TradeFeed::Taker,
                through: at,
            },
            SourceCursor::WalletReconciledThrough {
                wallet,
                feed: TradeFeed::Full,
                through: at,
            },
            SourceCursor::GammaWatermark {
                order: GammaOrder::UpdatedAt,
                newest: at,
            },
            SourceCursor::GammaWatermark {
                order: GammaOrder::CreatedAt,
                newest: at,
            },
            SourceCursor::GammaWatermark {
                order: GammaOrder::ClosedTime,
                newest: at,
            },
            SourceCursor::ResolutionStage {
                condition,
                stage: MarketStageKind::ResolutionDisputed,
                revision: 1,
            },
        ];
        let keys: Vec<CursorKey> = cursors.iter().map(SourceCursor::key).collect();
        assert_eq!(
            keys,
            [
                CursorKey::CoveredFrom(ChainFilter::Trades),
                CursorKey::CoveredFrom(ChainFilter::Resolutions),
                CursorKey::CoveredFrom(ChainFilter::Wallet(wallet)),
                CursorKey::ReconciledThrough(TradeFeed::Taker),
                CursorKey::ReconciledThrough(TradeFeed::Full),
                CursorKey::WalletReconciledThrough(wallet, TradeFeed::Taker),
                CursorKey::WalletReconciledThrough(wallet, TradeFeed::Full),
                CursorKey::GammaWatermark(GammaOrder::UpdatedAt),
                CursorKey::GammaWatermark(GammaOrder::CreatedAt),
                CursorKey::GammaWatermark(GammaOrder::ClosedTime),
                CursorKey::ResolutionStage(condition),
            ]
        );
        // Every cursor names its own row, so a set of them never overwrites itself.
        assert_eq!(
            keys.iter().collect::<std::collections::BTreeSet<_>>().len(),
            keys.len()
        );
        // A new value keeps the key: setting it replaces the row.
        let later = SourceCursor::CoveredFrom {
            filter: ChainFilter::Wallet(wallet),
            from: BlockNumber::new(90),
        };
        assert_eq!(later.key(), keys[2]);
    }

    #[test]
    fn replay_coverage_answers_each_public_trigger_kind_on_its_own() {
        let coverage = ReplayCoverage {
            trade: Coverage::Full,
            position_changed: Coverage::Partial,
            book_price_move: Coverage::None,
            book_depth_change: Coverage::Partial,
            market_created: Coverage::Full,
            market_resolution: Coverage::None,
        };
        let answers: Vec<_> = TriggerKind::ALL
            .into_iter()
            .map(|kind| (kind, coverage.of(kind)))
            .collect();
        assert_eq!(
            answers,
            [
                (TriggerKind::Trade, Some(Coverage::Full)),
                (TriggerKind::PositionChanged, Some(Coverage::Partial)),
                (TriggerKind::BookPriceMove, Some(Coverage::None)),
                (TriggerKind::BookDepthChange, Some(Coverage::Partial)),
                (TriggerKind::MarketCreated, Some(Coverage::Full)),
                (TriggerKind::MarketResolution, Some(Coverage::None)),
                (TriggerKind::Connector, None),
                (TriggerKind::System, None),
            ]
        );
    }

    #[test]
    fn a_stop_reaches_every_signal() {
        let (trigger, signal) = stop_signal();
        let clone = signal.clone();
        assert!(!signal.is_stopped());
        assert_eq!(signal.stopped().now_or_never(), None);
        let waiting = clone.stopped();
        trigger.stop();
        trigger.stop();
        assert!(signal.is_stopped());
        assert!(clone.is_stopped());
        assert_eq!(waiting.now_or_never(), Some(()));
        assert_eq!(signal.stopped().now_or_never(), Some(()));
    }

    #[test]
    fn dropping_the_trigger_stops_too() {
        let (trigger, signal) = stop_signal();
        let waiting = signal.stopped();
        drop(trigger);
        assert!(signal.is_stopped());
        assert_eq!(waiting.now_or_never(), Some(()));
    }
}
