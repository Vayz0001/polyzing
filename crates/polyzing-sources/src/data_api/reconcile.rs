//! The 15 s reconciler (A §3.8): both trade feeds matched by `(tx, wallet, token, side)` against
//! the legs in `seen_facts`, up to the chain cursor's block time less 2 s, so a leg the chain
//! missed is found and a provisional leg that was wrong is retracted.
//!
//! - **Per wallet (U56).** While at most [`PER_WALLET_MAX`] wallets are followed, each is read on
//!   its own: `/v2/trades?user=`, full shape and `taker_only=true`, from a second below its own
//!   `reconciled_through` (`CursorKey::WalletReconciledThrough`). The user shape also serves a
//!   multi-wallet account's siblings, so only rows whose `proxyWallet` is the followed wallet are
//!   kept. Everything below holds per wallet: its walks, held rows, receipts-only turns, first-start
//!   coverage and marks, except that a held row holds every wallet's marks below it and its
//!   rereads take every wallet's walk back to it, as with the global walk: a row of its
//!   transaction that another wallet's feeds publish late is still read. A wallet with no held
//!   row of its own that read at this cursor already waits while every held row waits on its
//!   receipt, as the global walk does. Past [`PER_WALLET_MAX`] the global feeds are walked as
//!   before, with the global `ReconciledThrough` marks. Across the switch either way, the new
//!   marks start at the lowest mark of those they replace, and a run's first read carries both
//!   kinds of stored marks (an upgrade has global ones only), so no row they had not read and
//!   judged is passed. An unfollowed wallet's held rows, judgements and unmatched chain legs go at
//!   once, also when no wallet is left.
//! - **Compared.** Followed wallets' full-feed rows against their legs of either role, since the
//!   feeds carry no role (A §3.4); the taker feed only tells their role. S1 is not reconciled:
//!   chain logs are primary for it (A §3.2), so nothing here walks the taker feed for it, and
//!   only the failover poller reads it from the API. With no followed wallet the reconciler reads
//!   nothing. A row's time is its block's timestamp, so it is compared with the cursor's block time: rows
//!   newer than `block_time(cursor) - 2 s` wait for the cursor; a feed already reconciled
//!   through that time is not read until the cursor moves.
//! - **Equal.** Counts `reconcile_confirmed_total` and writes nothing: `confirmed_by_api` has
//!   no store field. A followed wallet's leg whose stored shares differ from its rows' also
//!   counts `reconcile_mismatch_total` and keeps the chain's values.
//! - **API only.** The chain task reads the receipt, standby first, from a provider final
//!   through the cursor; one in a block above the cursor is no evidence yet and is asked again.
//!   Found: it sends the covered legs as delayed final legs, their role from the logs, and
//!   `reconciled_through` stays below the row until they are in `seen_facts`, at most
//!   [`FOUND_WAIT`]: a leg the engine had not recorded that is still unsent then is lost if a
//!   crash comes before it goes (an accepted residual). Not found: a provisional Data API leg from U34a's builder, counted
//!   `reconcile_api_only_total`. At most [`RECEIPTS_PER_READ`] receipts are asked per turn, across wallets; the rest wait in one queue with the
//!   receipts to ask again, each from when it was last asked or first needed asking.
//! - **Held rows** keep the taker feed's `reconciled_through` below them too, so a later taker walk
//!   can still tell a full-feed row's role. Each keeps its holds through a walk that does not read
//!   it (one that rejects the row, say), since past it no walk would read the row again, until no
//!   rule wants it any more (its wallet unfollowed, say). Such a walk still asks the receipt of
//!   one held for it, from the rows it was held with, in the same queue as the rows it read. A
//!   row whose receipt was
//!   not found, but whose leg the builder cannot make yet (its rows do not tell its role yet, not
//!   all its fills are in, or it has no chain cursor to reference yet), stays held without asking
//!   its receipt again, and the walks read back to it for fresh rows. When its role is still
//!   unknown once they no longer do (see bounded walks), no taker walk tells its role any more:
//!   it is settled without a leg and counted `reconcile_role_unknown_total`. A
//!   restart forgets the rows held this way, so it asks and counts `reconcile_api_only_total`
//!   for them again.
//! - **Receipts only.** While the chain cursor stands and every held row waits on its receipt
//!   (one failed, or was past a read's limit), a turn reads no Data API page: it asks those rows'
//!   receipts again, as long as a rule still wants a row and a walk could still read it. The
//!   walk resumes once the cursor moves or any receipt answers, even while others still fail, so
//!   a chain outage leaves the Data API's budget to the failover poller. A row such a turn finds
//!   not on chain gets its leg from the walks that resume, which read it again for fresh rows
//!   while they still read held rows (see bounded walks), since the taker feed may have shown its
//!   role meanwhile; past that, from the rows it was held with.
//! - **Provisional legs** (no block hash, from failover) are retracted `RoleMismatch` when a
//!   chain leg in `seen_facts` or a found, wholly decoded receipt has the key in the other role,
//!   and `NotOnChain` only on a found, wholly decoded receipt without it. A receipt not found
//!   retracts nothing (positive evidence only). A chain leg in `seen_facts` decides alone, but
//!   its receipt is still asked first, so the chain task sends that leg again: the engine may
//!   have seen it and stopped it, by a cooldown say, before the provisional leg alerted, and only
//!   an identical replay of it replaces the retracted alert (U13h). The retraction goes once the
//!   receipt answers, failed or not; one that failed sends nothing again, and the row is settled.
//!   A found receipt that also shows the provisional leg's role retracts nothing: the wallet
//!   filled both ways. That evidence lasts while the row waits for the legs it found, so a later
//!   answer, an unavailable receipt say, retracts nothing either. The chain task sends a found receipt's
//!   covered legs again even when it handed them on late before, and a leg the engine recorded
//!   already, whose replay `seen_facts` cannot show, is sent before the answer comes (U34f): a
//!   read waits for that, also while the leg waits for its block's header, so a crash before it
//!   went asks the receipt again. A log the receipt marks removed shows no role. A receipt that
//!   fails, or whose answer the chain task drops unsent (it went idle or stopped), still retracts
//!   with no replacement. So does a found leg whose replay the chain task holds in doubt, or that
//!   S1's cap judged again or a coverage change filters out before it goes: `covered` says what
//!   a running filter covered when the receipt was read, and the answer comes all the same (an
//!   accepted residual).
//! - **Chain only.** A chain leg below the cursor whose row has not shown [`CHAIN_ONLY_AFTER`]
//!   after it was noted, once `reconciled_through` passed the cursor time it was noted at,
//!   counts `reconcile_chain_only_total`. Legs below the cursor at start are not noted, so a
//!   restart counts none.
//! - **`reconciled_through`** of each feed advances to `min(read - 60 s, block_time(cursor) -
//!   2 s)`, held below every row still owed an answer, and goes out as a `FactsItem::Cursor`
//!   after the facts it covers. The 60 s publication lag lets a row the API publishes late be
//!   read by the next walk, which reads that overlap again; a row judged once is not judged
//!   again. A feed never reconciled starts 60 s before the reconciler first started.
//! - **Bounded walks.** A hold keeps `reconciled_through` back so a restart reads the row again,
//!   but a walk reads back only to what this run already read and judged: a held row it does not
//!   read is judged again from the rows it was held with. So a row waiting on its receipt, for up
//!   to the 2 h a walk reaches, never makes each walk read further back. A held row is read again,
//!   for rows of its transaction published meanwhile or a role the taker feed shows late, only
//!   for [`REREAD_BACK`] after it was first held, whatever it waits on since, then once more on
//!   the next walk, its last look, so a row the taker feed showed while finality stood and no
//!   walk ran is still read. The next [`MIN_REREADS`] walks after it was first held read it
//!   however far back, for a walk catching up after an outage reads minutes at once; after
//!   those, never from more than [`REREAD_BACK`] below what was read: however
//!   late a receipt answers, and however long finality stands, a walk reads back no further.
//!   Past that it is judged from the rows it was held with, which keep everything any read saw
//!   of it: a page that rejects a row later takes nothing back. A row only the full feed showed
//!   that no last look read has its role unknown, and is counted so, rather than taken for a
//!   maker's fill.
//! - **Residual.** A held row's role is what the reads up to its last look showed. The taker
//!   feed may show it only later: past [`REREAD_BACK`] after the row was first held, when
//!   finality stood meanwhile and a receipt answered late, or still later. Its leg then goes in
//!   the role read before, a maker's when the full feed alone showed it. A finality stall with a
//!   failing receipt can only delay a last look, never bring it forward, so it misses no role
//!   published before that look. A row more than [`REREAD_BACK`] below what was read when its
//!   look is due is not read again: one the full feed alone showed is counted `role_unknown`.
//!   A row whose taker row does not parse is not taken for a maker's fill: it waits for a read
//!   that parses it, and is counted `role_unknown` when none comes. A case that needs such a
//!   rejected taker row and another fault at the same time is left as it falls; rejected rows
//!   are counted and logged. The same holds for size: a further fill of a held key that the feed
//!   publishes after the key's last reread is not in its leg, which goes at the size read by
//!   then. Reading back to it would mean walking from the held mark, the unbounded walk this
//!   bound replaces.
//! - **Before the chain covered it.** A feed reconciled for the first time reads rows from the
//!   minute before this run started, when no chain filter covered them yet (the filters start
//!   with the app). Such a row, older than the earliest its wallet's filter can have begun
//!   covering, is settled without a receipt or a count. Each would otherwise be asked as API
//!   only, 20 a read, while they held `reconciled_through`. That earliest time is only ever what a cursor
//!   showed: the cursor's own time once it stood at the stored `covered_from` block, or at least
//!   a second a block past its time while it stood below. A cursor past that block bounds its
//!   time only from above, so it changes nothing, and with no such bound, from a reconciler that
//!   first read the cursor past the block, or no stored block, rows are compared as usual. So is
//!   a row with a provisional leg.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::mem;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use polyzing_core::clock::{Clock, Interval, UtcMillis};
use polyzing_core::event::envelope::{Finality, SourceRef};
use polyzing_core::event::fact::{ChainId, FactKey};
use polyzing_core::event::kinds::{RetractReason, Role};
use polyzing_core::ids::{BlockNumber, Wallet};
use polyzing_core::money::Shares;
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{
    ChainBlock, ChainFilter, CursorKey, EngineStopped, FactSink, FactsItem, SourceCursor,
    StopSignal, TradeFeed,
};
use polyzing_store::chain::{ChainStore, FillState};
use polyzing_store::markets::SourceCursors;
use polyzing_store::seen::{SeenFact, SeenFacts};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::chain::ChainHealth;
use crate::chain::finality::leg_identity;
use crate::chain::pipeline::{ChainTask, ReceiptLeg, ReceiptReply, ReceiptRequest, retraction};
use crate::data_api::client::PageLimit;
use crate::data_api::feeds::{
    Cadence, Covered, LegBuilder, LegError, MAX_WALK_BACK, Reached, Read, RowGroup, RowKey, Seen,
    TradePages, Walk, WalkOutcome, group, walk, walk_wallet,
};

/// How far below the chain cursor's block time a row must be to be compared (A §3.8).
pub const BELOW_CURSOR: Duration = Duration::from_secs(2);

/// How long after its block the API may publish a row: `reconciled_through` stays this far
/// behind the read, so the next walk still reads a row published late. The Data API publishes
/// rows up to about a minute after their block; one published later still can be missed, when
/// a walk has already reconciled past its time, and then its chain leg counts as chain only.
pub const PUBLICATION_LAG: Duration = Duration::from_secs(60);

/// How long a chain leg may go without its row before it counts as chain only (A §3.8).
pub const CHAIN_ONLY_AFTER: Duration = Duration::from_secs(120);

/// How long a row a receipt found holds `reconciled_through` while its legs are not in
/// `seen_facts`: they come from the chain task, another sender on the facts lane.
pub const FOUND_WAIT: Duration = Duration::from_secs(120);

/// The most receipts one turn asks for, across the wallets it reads; the rows past it wait for the
/// next turn.
pub const RECEIPTS_PER_READ: usize = 20;

/// While the followed set holds at most this many wallets, each is reconciled on its own
/// `/v2/trades?user=` reads, both shapes, from a second below its own `reconciled_through`:
/// two small pages a wallet a turn, of its new rows only. The global feeds carry every trade on
/// Polymarket (about 40 a second): several pages of 1,000 rows a turn, measured at about 1.9 GB a
/// day gzipped, whatever the wallet count. Past 40 wallets, the 80 per-wallet pages a turn (53 per
/// 10 s) near the 75-page `/v2/trades` budget per 10 s that the failover poller shares, so the
/// global walk, whose cost does not grow with wallets, is used instead.
pub const PER_WALLET_MAX: usize = 40;

/// How long after a row was first held, and how far below what this run already read, a walk
/// reads it again for fresh rows: rows of its transaction published meanwhile, or the role the
/// taker feed shows late. Past that, one last walk reads it; then, however late its receipt
/// answers and however long finality stands, it is judged from the rows it was held with.
const REREAD_BACK: Duration = Duration::from_secs(180);

/// How many walks read a held row again after it was first held, however far below what this
/// run read: a walk catching up after an outage reads minutes at once, and a row it first held
/// still gets the next walks' fresh rows. Two, so one more page that rejects its rows does not
/// end them.
const MIN_REREADS: u8 = 2;

/// The most stored fills one read compares sizes against.
const FILLS_LIMIT: NonZeroU32 = NonZeroU32::MIN.saturating_add(9_999);

/// What the reconciler runs on.
pub struct ReconcileDeps<S> {
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The trade feeds: the Data API client.
    pub feeds: Arc<dyn TradePages>,
    /// Rows per page.
    pub limit: PageLimit,
    /// The store: `seen_facts`, the chain cursor, fills, and `reconciled_through`.
    pub store: Arc<S>,
    /// The facts lane.
    pub facts: Arc<dyn FactSink>,
    /// What the rules need: the followed wallets. S1 is not reconciled (see the module doc).
    pub interest: watch::Receiver<Arc<SourceInterest>>,
    /// Builds the Data API legs of rows no receipt was found for.
    pub builder: LegBuilder,
}

/// What the reconciler counted since it started; each count is also a metric.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconcileStats {
    /// When its last 15 s turn ended, read or not.
    pub checked_at: Option<UtcMillis>,
    /// Reads of both feeds.
    pub reads: u64,
    /// Reads that failed or found the store failing, and are made again.
    pub failed_reads: u64,
    /// Rows equal to a chain leg (`reconcile_confirmed_total`).
    pub confirmed: u64,
    /// Rows whose followed wallet's leg stored other shares (`reconcile_mismatch_total`).
    pub mismatched: u64,
    /// Receipts asked for (`reconcile_receipts_total`).
    pub receipts: u64,
    /// Rows a receipt found the chain missed (`reconcile_found_total`).
    pub found: u64,
    /// Rows not on chain (`reconcile_api_only_total`).
    pub api_only: u64,
    /// Chain legs no row showed (`reconcile_chain_only_total`).
    pub chain_only: u64,
    /// Provisional legs retracted as `RoleMismatch` (`reconcile_retracted_total{reason}`).
    pub role_mismatches: u64,
    /// Provisional legs retracted as `NotOnChain`.
    pub not_on_chain: u64,
    /// Rows not on chain whose role no walk can tell any more, settled without a leg
    /// (`reconcile_role_unknown_total`).
    pub role_unknown: u64,
}

/// The running reconciler.
#[derive(Debug)]
pub struct Reconciler {
    /// Its counters.
    pub stats: watch::Receiver<ReconcileStats>,
    /// The task, which ends on stop or when the engine stops.
    pub task: JoinHandle<()>,
}

/// Starts the reconciler, asking `chain` for receipts.
pub fn spawn<S>(deps: ReconcileDeps<S>, chain: &ChainTask, stop: StopSignal) -> Reconciler
where
    S: SeenFacts + ChainStore + SourceCursors + 'static,
{
    let (stats_tx, stats) = watch::channel(ReconcileStats::default());
    let started = deps.clock.now();
    // Made here, not in the task: its turns fall on a grid from the moment it was started.
    let interval = Cadence::Reconcile.interval(Arc::clone(&deps.clock));
    let state = State {
        deps,
        health: chain.health.clone(),
        receipts: chain.receipts.clone(),
        stats: stats_tx,
        counts: ReconcileStats::default(),
        started,
        tracks: HashMap::new(),
        loaded: false,
        receipts_left: RECEIPTS_PER_READ,
        turns: 0,
        covered: HashMap::new(),
        judged: HashMap::new(),
        held: HashMap::new(),
        scanned: None,
        unmatched: HashMap::new(),
        judgements: 0,
    };
    Reconciler {
        stats,
        task: tokio::spawn(state.run(interval, stop)),
    }
}

/// What one read covers: every followed wallet through the global feeds, or one wallet through
/// its own `/v2/trades?user=` feeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Scope {
    Global,
    Wallet(Wallet),
}

impl Scope {
    /// Whether a row of `wallet` is this scope's to read and hold.
    fn owns(self, wallet: Wallet) -> bool {
        match self {
            Self::Global => true,
            Self::Wallet(mine) => mine == wallet,
        }
    }

    /// The keys of its feeds' `reconciled_through`.
    const fn keys(self) -> [CursorKey; 2] {
        match self {
            Self::Global => [
                CursorKey::ReconciledThrough(TradeFeed::Taker),
                CursorKey::ReconciledThrough(TradeFeed::Full),
            ],
            Self::Wallet(wallet) => [
                CursorKey::WalletReconciledThrough(wallet, TradeFeed::Taker),
                CursorKey::WalletReconciledThrough(wallet, TradeFeed::Full),
            ],
        }
    }

    /// Its `feed`'s `reconciled_through` at `through`.
    const fn cursor(self, feed: TradeFeed, through: UtcMillis) -> SourceCursor {
        match self {
            Self::Global => SourceCursor::ReconciledThrough { feed, through },
            Self::Wallet(wallet) => SourceCursor::WalletReconciledThrough {
                wallet,
                feed,
                through,
            },
        }
    }

    /// Its `feed`'s `reconciled_through`, if `cursor` is that.
    fn through(self, cursor: &SourceCursor, feed: TradeFeed) -> Option<UtcMillis> {
        match (self, *cursor) {
            (Self::Global, SourceCursor::ReconciledThrough { feed: of, through }) if of == feed => {
                Some(through)
            }
            (
                Self::Wallet(mine),
                SourceCursor::WalletReconciledThrough {
                    wallet,
                    feed: of,
                    through,
                },
            ) if mine == wallet && of == feed => Some(through),
            _ => None,
        }
    }
}

/// One scope as this run reconciles it.
#[derive(Debug)]
struct Track {
    marks: Marks,
    /// Which of its feeds this run reconciles for the first time, with no stored mark.
    first: Feeds,
    /// When this run began reconciling it.
    started: UtcMillis,
    /// How far this run's walks read and judged both its feeds: every row at or before it is
    /// settled, or held with its rows. Walks read back only to it, whatever holds keep
    /// `reconciled_through` below it, so a row that waits does not make them grow.
    read_through: Option<UtcMillis>,
    /// The cursor of its last judgement when it held rows, every one waiting on its receipt, and
    /// no receipt answered.
    receipt_bound: Option<ChainBlock>,
    /// The cursor of its last walk that read and judged both feeds.
    walked: Option<ChainBlock>,
}

/// The track that reads `wallet`'s rows: its own, or the global one.
fn track_of(tracks: &HashMap<Scope, Track>, wallet: Wallet) -> Option<&Track> {
    tracks
        .get(&Scope::Wallet(wallet))
        .or_else(|| tracks.get(&Scope::Global))
}

/// Where `scope`'s `feed` starts on a run's first read, from the `stored` marks of both
/// kinds, `None` with none. The global walk that followed a time of per-wallet reads began at
/// the lowest of their marks, and each wallet's reads that followed it at the global mark, so a
/// wallet was read and judged through the later of its own mark and the global one:
/// - a wallet starts there;
/// - the global walk starts at the lowest of those over the followed wallets with a mark of their
///   own, else at its own mark. A wallet without one was first followed under the global walk,
///   or is new.
fn carried(
    scope: Scope,
    stored: &[SourceCursor],
    followed: &BTreeSet<Wallet>,
    feed: TradeFeed,
) -> Option<UtcMillis> {
    let of = |scope: Scope| stored.iter().find_map(|cursor| scope.through(cursor, feed));
    let global = of(Scope::Global);
    match scope {
        Scope::Wallet(_) => of(scope).max(global),
        Scope::Global => followed
            .iter()
            .filter_map(|wallet| of(Scope::Wallet(*wallet)))
            .map(|own| global.map_or(own, |global| own.max(global)))
            .min()
            .or(global),
    }
}

/// `reconciled_through` of both feeds.
#[derive(Clone, Copy, Debug)]
struct Marks {
    taker: UtcMillis,
    full: UtcMillis,
}

impl Marks {
    fn min(self, other: Self) -> Self {
        Self {
            taker: self.taker.min(other.taker),
            full: self.full.min(other.full),
        }
    }

    const fn of(&self, feed: TradeFeed) -> UtcMillis {
        match feed {
            TradeFeed::Taker => self.taker,
            TradeFeed::Full => self.full,
        }
    }

    const fn lowest(&self) -> UtcMillis {
        if self.taker.as_millis() < self.full.as_millis() {
            self.taker
        } else {
            self.full
        }
    }
}

/// What a judgement knows besides the rows: where the chain filters began covering, and how far
/// back no later walk reads each feed.
struct Known<'a> {
    reach: &'a Reach,
    floors: Marks,
}

/// A flag per feed: which feeds this run reconciles for the first time, with no stored
/// `reconciled_through`, or which feeds carried a row.
#[derive(Clone, Copy, Debug, Default)]
struct Feeds {
    taker: bool,
    full: bool,
}

/// Where the chain filters began covering, for the rows that a feed reconciled for the first time
/// reads from before this run started. The filters start with the app, so such a row may be older
/// than every filter that would have seen its leg: the chain was never to find it, and asking its
/// receipt only costs a call, asked 20 a read while it holds `reconciled_through` back.
#[derive(Debug, Default)]
struct Reach {
    /// When this run started, while a feed reconciled for the first time still reads rows before
    /// it; `None` once none does, and every row counts as covered.
    started: Option<UtcMillis>,
    first: Feeds,
    /// The earliest each followed wallet's filters can have begun covering, of those whose first
    /// block is stored: they see its legs in either role.
    wallets: HashMap<Wallet, UtcMillis>,
}

impl Reach {
    /// Whether a row at `at`, in the feeds `carried` says, may be a leg the chain covered:
    /// `followed` its wallet when followed. A wallet filter whose first block is not stored may
    /// have covered it.
    fn covers(&self, followed: Option<Wallet>, carried: Feeds, at: UtcMillis) -> bool {
        let first = (!carried.taker || self.first.taker) && (!carried.full || self.first.full);
        if !first || self.started.is_none_or(|started| at > started) {
            return true;
        }
        followed.is_none_or(|wallet| self.wallets.get(&wallet).is_none_or(|since| *since <= at))
    }

    /// [`Reach::covers`] for `group` of `rows`.
    fn covers_group(&self, rows: &Rows<'_>, group: &RowGroup) -> bool {
        let wallet = group.key.wallet;
        let carried = Feeds {
            taker: !group.taker.is_empty(),
            full: !group.full.is_empty(),
        };
        let followed = rows.followed.contains(&wallet).then_some(wallet);
        self.covers(followed, carried, group_at(group))
    }
}

/// A row held below `reconciled_through`, kept so a walk that does not read it, one that
/// rejects it say, still holds it.
#[derive(Debug)]
struct Held {
    why: Why,
    /// When it was first held for this reason.
    since: UtcMillis,
    /// When it was first held, whatever the reason since: its rereads count from then.
    first: UtcMillis,
    /// Whether a walk read it again once its rereads ended: its last look.
    looked: bool,
    /// How many walks read it again since it was first held, up to [`MIN_REREADS`].
    reread: u8,
    /// Its rows' time.
    at: UtcMillis,
    /// Whether the full feed carried it.
    full: bool,
    /// The judgement it was first held for this reason in.
    queued: u64,
    /// The judgement its receipt was last asked in, if it was.
    asked: Option<u64>,
    /// The roles its found receipt showed at its key: a provisional leg in one of them is real,
    /// even while its chain leg is not in `seen_facts` yet.
    shown: Vec<Role>,
    /// The roles of the covered legs a rule wants that its found receipt showed: it waits for
    /// every one of them, not just the first to land.
    owed: Vec<Role>,
}

impl Held {
    /// Whether it stays held while no walk reads it: a rule still wants it, and its wait has
    /// not ended. A row held for its receipt waits while a walk could still read it.
    fn kept(&self, wallet: Wallet, rows: &Rows<'_>, now: UtcMillis) -> bool {
        rows.wants(wallet)
            && match self.why {
                Why::Receipt(_) => now.saturating_duration_since(self.at) < MAX_WALK_BACK,
                Why::Found(_) => now.saturating_duration_since(self.since) < FOUND_WAIT,
                Why::Deferred(_) => true,
            }
    }

    fn of(why: Why, group: &RowGroup, since: UtcMillis, queued: u64) -> Self {
        Self {
            why,
            since,
            first: since,
            looked: false,
            reread: 0,
            queued,
            at: group_at(group),
            full: !group.full.is_empty(),
            asked: None,
            shown: Vec::new(),
            owed: Vec::new(),
        }
    }

    /// Whether walks read it again: [`MIN_REREADS`] times after it was first held, however far
    /// below `read`, what this run already read; past those, for [`REREAD_BACK`] after it was
    /// first held, whatever it was held for since, then once more, its last look, and never from
    /// more than [`REREAD_BACK`] below `read`.
    fn rereads(&self, read: UtcMillis, now: UtcMillis) -> bool {
        self.reread < MIN_REREADS
            || (self.at > read.saturating_sub(REREAD_BACK)
                && (now.saturating_duration_since(self.first) < REREAD_BACK || !self.looked))
    }

    /// The rows it was held with, to judge it from when no walk reads it. Past its rereads with
    /// no last look, its absence from the taker feed is no evidence it was a maker's fill: the
    /// taker feed may have shown it while no walk read it.
    fn rows(&self, group: &RowGroup, now: UtcMillis) -> RowGroup {
        let mut rows = group.clone();
        let unlooked = now.saturating_duration_since(self.first) >= REREAD_BACK && !self.looked;
        if unlooked && rows.seen == Seen::FullOnly {
            rows.seen = Seen::FullUnchecked;
        }
        rows
    }

    /// The times it holds each feed's `reconciled_through` below: the taker feed's always, since
    /// only a taker walk over a full-feed row's time can later tell its role, and the full
    /// feed's once that feed carried it.
    fn holds(&self) -> impl Iterator<Item = (TradeFeed, UtcMillis)> {
        let full = self.full.then_some((TradeFeed::Full, self.at));
        std::iter::once((TradeFeed::Taker, self.at)).chain(full)
    }
}

/// Why a row is held, with its rows, to judge it again from once no walk reads it.
#[derive(Debug)]
enum Why {
    /// Its receipt has not answered: one failed, or was past a read's limit. Its rows also ask it
    /// again while the walk is skipped.
    Receipt(RowGroup),
    /// A receipt found it on chain; the legs the chain task sends are not in `seen_facts` yet.
    Found(RowGroup),
    /// Not on chain; its Data API leg waits for a walk to build it: the builder refused it until
    /// its rows tell it, or its receipt answered while the walk was skipped.
    Deferred(RowGroup),
}

impl Why {
    /// The rows it was held with.
    const fn rows(&self) -> &RowGroup {
        match self {
            Self::Receipt(group) | Self::Found(group) | Self::Deferred(group) => group,
        }
    }
}

/// A chain leg below the cursor no row has shown yet.
#[derive(Debug)]
struct Unmatched {
    row: RowKey,
    noted: UtcMillis,
    /// The cursor's time when it was noted, at or after the leg's block time.
    by: UtcMillis,
}

/// The rows of one read to judge, with what the reconciler knows of them.
struct Rows<'a> {
    groups: Vec<RowGroup>,
    /// The groups among them no walk read this turn, kept from an earlier walk while their
    /// receipts are owed: their rows may be stale.
    kept: HashSet<RowKey>,
    followed: &'a BTreeSet<Wallet>,
    /// The scope read: only its held rows are judged and held with these rows.
    scope: Scope,
}

impl Rows<'_> {
    /// Whether a rule still wants a row of `wallet`, and a chain leg of it in either role answers
    /// its rows: the wallet is followed.
    fn wants(&self, wallet: Wallet) -> bool {
        self.followed.contains(&wallet)
    }
}

/// What a row's judgement left to do.
enum Verdict {
    /// It is settled.
    Done,
    /// It needs a receipt.
    Ask,
    /// No receipt was found: its Data API leg is due, or was refused while its rows could not
    /// tell the leg yet.
    Build,
    /// It waits: a receipt failed, or its found legs are not in `seen_facts` yet.
    Held,
}

/// Why a row not on chain made no leg yet.
#[derive(Clone, Copy)]
enum Unbuilt {
    /// The feeds cannot tell its role.
    RoleUnknown,
    /// It waits for every fill, or for a chain cursor to reference.
    Waiting,
}

/// Which counter to bump.
#[derive(Clone, Copy)]
enum Count {
    Read,
    FailedRead,
    Confirmed,
    Mismatched,
    Receipt,
    Found,
    ApiOnly,
    ChainOnly,
    RoleUnknown,
    Retracted(RetractReason),
}

struct State<S> {
    deps: ReconcileDeps<S>,
    health: watch::Receiver<ChainHealth>,
    receipts: mpsc::Sender<ReceiptRequest>,
    stats: watch::Sender<ReconcileStats>,
    counts: ReconcileStats,
    /// When it started.
    started: UtcMillis,
    /// Each scope this run reconciles: every followed wallet through the global feeds, or each
    /// through its own (see [`PER_WALLET_MAX`]).
    tracks: HashMap<Scope, Track>,
    /// Whether a scope's marks were read yet: the first scopes start from when it started.
    loaded: bool,
    /// Receipts this turn may still ask, across its scopes.
    receipts_left: usize,
    /// Turns so far: the scopes take turns going first, so one wallet's failing receipts never
    /// take every turn's receipts from the rest.
    turns: usize,
    /// The first block of each running filter the reach was read for, with the earliest its
    /// time can be, from every cursor it was read at.
    covered: HashMap<ChainFilter, (BlockNumber, UtcMillis)>,
    /// Keys judged, by row time, until `reconciled_through` passes them.
    judged: HashMap<RowKey, UtcMillis>,
    /// The rows held below `reconciled_through`, and why. One a walk does not read stays until
    /// it is settled, no rule wants it any more, or its wait ends.
    held: HashMap<RowKey, Held>,
    /// The highest block whose chain legs were noted.
    scanned: Option<BlockNumber>,
    unmatched: HashMap<FactKey, Unmatched>,
    /// Judgements so far. It orders the receipt queue, since the wall clock can step back.
    judgements: u64,
}

impl<S> State<S>
where
    S: SeenFacts + ChainStore + SourceCursors + 'static,
{
    async fn run(mut self, mut interval: Interval, stop: StopSignal) {
        loop {
            let stopped = stop.stopped();
            let tick = tokio::select! {
                () = stopped => return,
                tick = interval.tick() => tick,
            };
            let stopped = stop.stopped();
            let cycle = tokio::select! {
                () = stopped => return,
                cycle = self.cycle() => cycle,
            };
            self.counts.checked_at = Some(tick);
            self.stats.send_replace(self.counts);
            if cycle.is_err() {
                return;
            }
        }
    }

    fn count(&mut self, what: Count) {
        let counts = &mut self.counts;
        let (field, name) = match what {
            Count::Read => (&mut counts.reads, "reconcile_reads_total"),
            Count::FailedRead => (&mut counts.failed_reads, "reconcile_failed_reads_total"),
            Count::Confirmed => (&mut counts.confirmed, "reconcile_confirmed_total"),
            Count::Mismatched => (&mut counts.mismatched, "reconcile_mismatch_total"),
            Count::Receipt => (&mut counts.receipts, "reconcile_receipts_total"),
            Count::Found => (&mut counts.found, "reconcile_found_total"),
            Count::ApiOnly => (&mut counts.api_only, "reconcile_api_only_total"),
            Count::ChainOnly => (&mut counts.chain_only, "reconcile_chain_only_total"),
            Count::RoleUnknown => (&mut counts.role_unknown, "reconcile_role_unknown_total"),
            Count::Retracted(reason) => {
                let field = if reason == RetractReason::RoleMismatch {
                    &mut counts.role_mismatches
                } else {
                    &mut counts.not_on_chain
                };
                *field = field.saturating_add(1);
                metrics::counter!("reconcile_retracted_total", "reason" => reason.as_str())
                    .increment(1);
                return;
            }
        };
        *field = field.saturating_add(1);
        metrics::counter!(name).increment(1);
    }

    /// One turn: each scope's read and its comparison. An error only when the engine stopped.
    async fn cycle(&mut self) -> Result<(), EngineStopped> {
        let interest = Arc::clone(&*self.deps.interest.borrow());
        let followed: BTreeSet<Wallet> = if interest.parts.contains(&SourcePart::WalletActivity) {
            interest.wallets.keys().copied().collect()
        } else {
            BTreeSet::new()
        };
        // Nothing of a wallet no longer followed stays, even with none left: its held rows would
        // hold the other wallets' marks, and come back stale were it followed again.
        self.held.retain(|key, _| followed.contains(&key.wallet));
        self.judged.retain(|key, _| followed.contains(&key.wallet));
        self.unmatched
            .retain(|_, unmatched| followed.contains(&unmatched.row.wallet));
        self.covered.retain(
            |filter, _| matches!(filter, ChainFilter::Wallet(wallet) if followed.contains(wallet)),
        );
        if followed.is_empty() {
            self.tracks.clear();
            return Ok(());
        }
        let Some(cursor) = self.cursor().await else {
            return Ok(());
        };
        let eligible = cursor.time.saturating_sub(BELOW_CURSOR);
        let scopes: Vec<Scope> = if followed.len() <= PER_WALLET_MAX {
            followed
                .iter()
                .map(|wallet| Scope::Wallet(*wallet))
                .collect()
        } else {
            vec![Scope::Global]
        };
        let now = self.deps.clock.now();
        if !self.load(&scopes, &followed, now).await {
            self.count(Count::FailedRead);
            return Ok(());
        }
        self.scan(cursor, &followed, now).await;
        self.receipts_left = RECEIPTS_PER_READ;
        let first = self.turns % scopes.len();
        self.turns = self.turns.wrapping_add(1);
        for scope in scopes.iter().skip(first).chain(scopes.iter().take(first)) {
            self.reconcile(*scope, &followed, cursor, eligible, now)
                .await?;
        }
        self.settle_chain_only(now);
        let tracks = &self.tracks;
        self.judged.retain(|key, at| {
            track_of(tracks, key.wallet).is_some_and(|track| *at > track.marks.lowest())
        });
        Ok(())
    }

    /// One scope's read and its comparison. An error only when the engine stopped.
    async fn reconcile(
        &mut self,
        scope: Scope,
        followed: &BTreeSet<Wallet>,
        cursor: ChainBlock,
        eligible: UtcMillis,
        now: UtcMillis,
    ) -> Result<(), EngineStopped> {
        let Some(track) = self.tracks.get(&scope) else {
            return Ok(());
        };
        let (marks, receipt_bound) = (track.marks, track.receipt_bound);
        // A feed reconciled through the eligible time has nothing to compare until the cursor
        // moves. One held below it is walked again, but only back to what this run read.
        let due = |feed: TradeFeed| marks.of(feed) < eligible;
        if !due(TradeFeed::Taker) && !due(TradeFeed::Full) {
            return Ok(());
        }
        // A wallet that read at this cursor already, held below only by other wallets' rows each
        // waiting on its receipt, waits with them as the global walk did: its walk resumes once
        // the cursor moves or an answer comes.
        let walked = self.tracks.get(&scope).and_then(|track| track.walked);
        if matches!(scope, Scope::Wallet(_))
            && walked == Some(cursor)
            && self.bound_by_others(scope, cursor)
        {
            return Ok(());
        }
        let floors = self.floors(scope, marks, now);
        let Some(reach) = self.reach(scope, cursor, floors, followed).await else {
            self.count(Count::FailedRead);
            return Ok(());
        };
        let known = Known {
            reach: &reach,
            floors,
        };
        if receipt_bound == Some(cursor) {
            return self.ask_again(scope, followed, &known, cursor, now).await;
        }
        let full = self
            .walk(scope, TradeFeed::Full, floors.full, due(TradeFeed::Full))
            .await;
        let taker = self
            .walk(scope, TradeFeed::Taker, floors.taker, due(TradeFeed::Taker))
            .await;
        let both = Read { full, taker };
        self.count(Count::Read);
        let (Some(taker), Some(full)) = (both.taker.covered(), both.full.covered()) else {
            self.count(Count::FailedRead);
            return Ok(());
        };
        let mut rows = Rows {
            groups: group(&both, followed)
                .into_iter()
                .filter(|group| {
                    group_at(group) <= eligible
                        && followed.contains(&group.key.wallet)
                        && scope.owns(group.key.wallet)
                        && !self.judged.contains_key(&group.key)
                })
                .collect(),
            kept: HashSet::new(),
            followed,
            scope,
        };
        // A held row read again keeps what earlier reads saw of it: a page that rejected a row
        // since is no evidence against it.
        for group in &mut rows.groups {
            if let Some(held) = self.held.get(&group.key) {
                merge(group, held.why.rows());
            }
        }
        // A row held for its receipt that this walk did not read, one a page rejected say, takes
        // its turn in the receipt queue from the rows it was held with:
        // while the cursor moves, no receipts-only turn would ask it.
        let waiting = self.waiting(&rows, floors, now);
        rows.kept = waiting.iter().map(|group| group.key).collect();
        rows.groups.extend(waiting);
        let Some(holds) = self.judge(&rows, &known, cursor, now).await? else {
            self.count(Count::FailedRead);
            return Ok(());
        };
        let reads = [
            (TradeFeed::Taker, taker.through, due(TradeFeed::Taker)),
            (TradeFeed::Full, full.through, due(TradeFeed::Full)),
        ];
        let mut next = marks;
        let mut read_through: Option<UtcMillis> = None;
        for (feed, read_at, walked) in reads {
            let hold = holds
                .iter()
                .filter(|(held, _)| *held == feed)
                .map(|(_, at)| at.saturating_sub(Duration::from_millis(1)))
                .min();
            let unheld = read_at.saturating_sub(PUBLICATION_LAG).min(eligible);
            let read = if walked { unheld } else { floors.of(feed) };
            read_through = Some(read_through.map_or(read, |through| through.min(read)));
            let through = unheld.min(hold.unwrap_or(eligible));
            if through > marks.of(feed) {
                self.deps
                    .facts
                    .send(FactsItem::Cursor(scope.cursor(feed, through)))
                    .await?;
                match feed {
                    TradeFeed::Taker => next.taker = through,
                    TradeFeed::Full => next.full = through,
                }
            }
        }
        if let Some(track) = self.tracks.get_mut(&scope) {
            track.marks = next;
            track.read_through = track.read_through.max(read_through);
            track.walked = Some(cursor);
        }
        if due(TradeFeed::Taker) {
            for held in self
                .held
                .iter_mut()
                .filter(|(key, held)| scope.owns(key.wallet) && held.at > floors.taker)
                .map(|(_, held)| held)
            {
                if held.first < now {
                    held.reread = held.reread.saturating_add(1);
                }
                if now.saturating_duration_since(held.first) >= REREAD_BACK {
                    held.looked = true;
                }
            }
        }
        Ok(())
    }

    /// Whether rows are held, none of them `scope`'s, and each one's own scope asks only receipts
    /// at `cursor`.
    fn bound_by_others(&self, scope: Scope, cursor: ChainBlock) -> bool {
        !self.held.is_empty()
            && self.held.keys().all(|key| {
                !scope.owns(key.wallet)
                    && track_of(&self.tracks, key.wallet)
                        .is_some_and(|track| track.receipt_bound == Some(cursor))
            })
    }

    /// While the cursor stands and every held row waits on its receipt, asks those receipts again
    /// without reading the feeds. A walk would read again the rows it read last time; the rows
    /// published since are read by the walk that resumes once the cursor moves or a receipt
    /// answers, since `reconciled_through` does not move without one. So a chain outage leaves
    /// the Data API's budget to the failover poller.
    async fn ask_again(
        &mut self,
        scope: Scope,
        followed: &BTreeSet<Wallet>,
        known: &Known<'_>,
        cursor: ChainBlock,
        now: UtcMillis,
    ) -> Result<(), EngineStopped> {
        let mut rows = Rows {
            groups: Vec::new(),
            kept: HashSet::new(),
            followed,
            scope,
        };
        rows.groups = self.waiting(&rows, known.floors, now);
        rows.kept = rows.groups.iter().map(|group| group.key).collect();
        let judged = self.judge(&rows, known, cursor, now).await?;
        if judged.is_none() {
            self.count(Count::FailedRead);
        }
        Ok(())
    }

    /// The held rows of `rows`' scope that its walks would still hold and `rows` lack, oldest
    /// first: those held
    /// for their receipts, and the others at or before the walks' `floors`, which no walk reads
    /// again. One no rule wants, or older than a walk reaches, is dropped by the judgement
    /// instead of asked again.
    fn waiting(&self, rows: &Rows<'_>, floors: Marks, now: UtcMillis) -> Vec<RowGroup> {
        let read: HashSet<RowKey> = rows.groups.iter().map(|group| group.key).collect();
        let unread = |held: &Held| held.at <= floors.lowest();
        let mut groups: Vec<RowGroup> = self
            .held
            .iter()
            .filter(|(key, held)| {
                rows.scope.owns(key.wallet)
                    && !read.contains(key)
                    && held.kept(key.wallet, rows, now)
            })
            .filter_map(|(_, held)| match &held.why {
                Why::Receipt(group) => Some(held.rows(group, now)),
                Why::Found(group) | Why::Deferred(group) => {
                    unread(held).then(|| held.rows(group, now))
                }
            })
            .collect();
        groups.sort_by_key(group_at);
        groups
    }

    /// Where each of `scope`'s feeds' walk reads back to: its `reconciled_through`, or how far
    /// this run read it already when that is later, but below each held row, of any wallet, that
    /// [`Held::rereads`]: rows of its transaction the API publishes meanwhile, or the role the
    /// taker feed shows late, then come with it.
    fn floors(&self, scope: Scope, marks: Marks, now: UtcMillis) -> Marks {
        let read_through = self.tracks.get(&scope).and_then(|track| track.read_through);
        let read = read_through.map(|read| {
            self.held
                .iter()
                .filter(|(_, held)| held.rereads(read, now))
                .map(|(_, held)| held.at.saturating_sub(Duration::from_millis(1)))
                .fold(read, UtcMillis::min)
        });
        let floor = |mark: UtcMillis| read.map_or(mark, |read| read.max(mark));
        Marks {
            taker: floor(marks.taker),
            full: floor(marks.full),
        }
    }

    /// Where the chain filters of `scope`'s wallets began covering, read from the store while a
    /// feed it reconciles for the first time still reads rows from before this run began
    /// reconciling it. `None` while the store fails.
    async fn reach(
        &mut self,
        scope: Scope,
        cursor: ChainBlock,
        floors: Marks,
        followed: &BTreeSet<Wallet>,
    ) -> Option<Reach> {
        let Some(track) = self.tracks.get(&scope) else {
            return Some(Reach::default());
        };
        let (first, started) = (track.first, track.started);
        let filters: Vec<ChainFilter> = followed
            .iter()
            .filter(|wallet| scope.owns(**wallet))
            .map(|wallet| ChainFilter::Wallet(*wallet))
            .collect();
        let before = |reads: bool, floor: UtcMillis| reads && floor < started;
        if !before(first.taker, floors.taker) && !before(first.full, floors.full) {
            for filter in &filters {
                self.covered.remove(filter);
            }
            return Some(Reach::default());
        }
        let keys: Vec<CursorKey> = filters
            .iter()
            .copied()
            .map(CursorKey::CoveredFrom)
            .collect();
        let stored = match self.deps.store.source_cursors(&keys).await {
            Ok(stored) => stored,
            Err(error) => {
                warn!(%error, "chain coverage could not be read; the read waits");
                return None;
            }
        };
        let mut reach = Reach {
            started: Some(started),
            first,
            ..Reach::default()
        };
        let mut covered = HashMap::with_capacity(stored.len());
        for stored in stored {
            let SourceCursor::CoveredFrom { filter, from } = stored else {
                continue;
            };
            // What an earlier cursor showed stays: one past the block shows nothing of it.
            let seen = self
                .covered
                .get(&filter)
                .filter(|(block, _)| *block == from)
                .map(|(_, at)| *at);
            let since = covered_since(cursor, from);
            let Some(at) = seen.max(since) else {
                continue;
            };
            covered.insert(filter, (from, at));
            if let ChainFilter::Wallet(wallet) = filter {
                reach.wallets.insert(wallet, at);
            }
        }
        for filter in &filters {
            self.covered.remove(filter);
        }
        self.covered.extend(covered);
        Some(reach)
    }

    /// `scope`'s `feed` read newest first back to `mark` when `due`: the global feed, or one
    /// wallet's; else a walk that read nothing and covers nothing, so no row is inferred absent
    /// from it.
    async fn walk(&self, scope: Scope, feed: TradeFeed, mark: UtcMillis, due: bool) -> Walk {
        if due {
            let (feeds, clock, limit) = (&*self.deps.feeds, &*self.deps.clock, self.deps.limit);
            return match scope {
                Scope::Global => walk(feeds, clock, feed, limit, Some(mark)).await,
                Scope::Wallet(wallet) => {
                    walk_wallet(feeds, clock, wallet, feed, limit, Some(mark)).await
                }
            };
        }
        Walk {
            feed,
            rows: Vec::new(),
            pages: 0,
            rejected: 0,
            truncated_at: None,
            blind: Vec::new(),
            merged: 0,
            outcome: WalkOutcome::Covered(Covered {
                after: mark,
                through: mark,
                reached: Reached::Watermark,
            }),
        }
    }

    /// The chain cursor: as the chain task last published it, else as stored.
    async fn cursor(&self) -> Option<ChainBlock> {
        let published = self.health.borrow().cursor;
        if published.is_some() {
            return published;
        }
        match self.deps.store.chain_cursor().await {
            Ok(cursor) => cursor,
            Err(error) => {
                warn!(%error, "the chain cursor could not be read; the reconciler waits");
                None
            }
        }
    }

    /// Reads the marks of the `scopes` this run has not reconciled yet, and forgets the others: a
    /// wallet unfollowed, or the switch across [`PER_WALLET_MAX`]. A new scope starts no later
    /// than a row the scopes before it have not read and judged, and below every held row:
    /// - across the switch, at the lowest mark of this run's scopes it replaces;
    /// - a wallet followed meanwhile, at the lowest mark of this run's other wallets, as the global
    ///   walk would have read it, or at its stored mark when that is later: rows from before it was
    ///   followed again are not wanted;
    /// - on a run's first read, or the first after none was followed, from the stored marks of
    ///   both kinds ([`carried`]). A feed with none starts [`PUBLICATION_LAG`] before this run
    ///   began reconciling it.
    ///
    /// False while the store fails.
    async fn load(
        &mut self,
        scopes: &[Scope],
        followed: &BTreeSet<Wallet>,
        now: UtcMillis,
    ) -> bool {
        let missing: Vec<Scope> = scopes
            .iter()
            .filter(|scope| !self.tracks.contains_key(scope))
            .copied()
            .collect();
        if let Some(kind) = missing.first().copied() {
            let global = kind == Scope::Global;
            // This run's scopes of the other kind, which the new ones replace, or of the same.
            let marks_of = |replaces: bool| {
                self.tracks
                    .iter()
                    .filter(|(scope, _)| ((**scope == Scope::Global) != global) == replaces)
                    .map(|(_, track)| track.marks)
                    .reduce(Marks::min)
            };
            let (replaced, joined) = (marks_of(true), marks_of(false));
            let mut keys: Vec<CursorKey> = missing.iter().flat_map(|scope| scope.keys()).collect();
            if replaced.is_none() && joined.is_none() {
                if global {
                    keys.extend(
                        followed
                            .iter()
                            .flat_map(|wallet| Scope::Wallet(*wallet).keys()),
                    );
                } else {
                    keys.extend(Scope::Global.keys());
                }
            }
            let stored = match self.deps.store.source_cursors(&keys).await {
                Ok(stored) => stored,
                Err(error) => {
                    warn!(%error, "reconciled_through could not be read; it is read again");
                    return false;
                }
            };
            let started = if self.loaded { now } else { self.started };
            self.loaded = true;
            let fresh = started.saturating_sub(PUBLICATION_LAG);
            let below = |feed: TradeFeed| {
                self.held
                    .values()
                    .flat_map(Held::holds)
                    .filter(|(of, _)| *of == feed)
                    .map(|(_, at)| at.saturating_sub(Duration::from_millis(1)))
                    .min()
            };
            let held = (below(TradeFeed::Taker), below(TradeFeed::Full));
            for scope in missing {
                let own =
                    |feed: TradeFeed| stored.iter().find_map(|cursor| scope.through(cursor, feed));
                let start = |feed: TradeFeed| {
                    let at = match (replaced, joined) {
                        (Some(replaced), _) => replaced.of(feed),
                        (None, Some(joined)) => {
                            own(feed).map_or(joined.of(feed), |own| own.max(joined.of(feed)))
                        }
                        (None, None) => carried(scope, &stored, followed, feed).unwrap_or(fresh),
                    };
                    let held = match feed {
                        TradeFeed::Taker => held.0,
                        TradeFeed::Full => held.1,
                    };
                    held.map_or(at, |held| at.min(held))
                };
                let track = Track {
                    marks: Marks {
                        taker: start(TradeFeed::Taker),
                        full: start(TradeFeed::Full),
                    },
                    first: Feeds {
                        taker: own(TradeFeed::Taker).is_none(),
                        full: own(TradeFeed::Full).is_none(),
                    },
                    started,
                    read_through: None,
                    receipt_bound: None,
                    walked: None,
                };
                self.tracks.insert(scope, track);
            }
        }
        self.tracks.retain(|scope, _| scopes.contains(scope));
        true
    }

    /// Notes the chain legs below the cursor not noted yet, from the cursor at the first read
    /// on. A store failure leaves them for the next read.
    async fn scan(&mut self, cursor: ChainBlock, followed: &BTreeSet<Wallet>, now: UtcMillis) {
        let Some(scanned) = self.scanned else {
            self.scanned = Some(cursor.number);
            return;
        };
        if cursor.number <= scanned {
            return;
        }
        let from = BlockNumber::new(scanned.get().saturating_add(1));
        let facts = match self.deps.store.in_blocks(from, cursor.number).await {
            Ok(facts) => facts,
            Err(error) => {
                warn!(%error, "chain legs could not be read; they are read again");
                return;
            }
        };
        self.scanned = Some(cursor.number);
        for fact in facts {
            let hashed = fact.state.block.is_some_and(|block| block.hash.is_some());
            let Some((tx, wallet, token, side, _)) = leg_identity(&fact.fact_key) else {
                continue;
            };
            if !followed.contains(&wallet) {
                continue;
            }
            let row = RowKey {
                tx,
                wallet,
                token,
                side,
            };
            if !hashed || fact.retracted || self.judged.contains_key(&row) {
                continue;
            }
            self.unmatched.insert(
                fact.fact_key,
                Unmatched {
                    row,
                    noted: now,
                    by: cursor.time,
                },
            );
        }
    }

    /// Judges the rows; returns the times each feed must stay below, or `None` when the store
    /// failed and nothing was judged.
    async fn judge(
        &mut self,
        rows: &Rows<'_>,
        known: &Known<'_>,
        cursor: ChainBlock,
        now: UtcMillis,
    ) -> Result<Option<Vec<(TradeFeed, UtcMillis)>>, EngineStopped> {
        let floors = known.floors;
        self.judgements = self.judgements.saturating_add(1);
        let keys: Vec<FactKey> = rows
            .groups
            .iter()
            .flat_map(|group| [Role::Taker, Role::Maker].map(|role| leg_key(group, role)))
            .collect();
        let seen: HashMap<FactKey, SeenFact> = match self.deps.store.lookup(&keys, now).await {
            Ok(seen) => seen
                .into_iter()
                .filter(|fact| !fact.retracted)
                .map(|fact| (fact.fact_key.clone(), fact))
                .collect(),
            Err(error) => {
                warn!(%error, "seen facts could not be read; the rows are read again");
                return Ok(None);
            }
        };
        let mut holds: Vec<(TradeFeed, UtcMillis)> = Vec::new();
        // Whether the next turn walks even at this cursor: a receipt answered, or a row is held
        // for something other than its receipt.
        let mut walk_again = false;
        let mut wanting: Vec<&RowGroup> = Vec::new();
        let mut compared: Vec<&RowGroup> = Vec::new();
        let mut unfound: Vec<RowGroup> = Vec::new();
        for group in &rows.groups {
            let verdict = self.compare(rows, group, &seen, known, now).await?;
            match verdict {
                Verdict::Done => {
                    if sizes(rows, group, &seen) {
                        compared.push(group);
                    }
                    self.settled(group);
                }
                Verdict::Build => unfound.push(group.clone()),
                Verdict::Ask => wanting.push(group),
                Verdict::Held => {
                    walk_again = true;
                    holds.extend(self.hold(Why::Found(group.clone()), group, now));
                }
            }
        }
        // A read asks at most RECEIPTS_PER_READ receipts, first asks and retries in one queue: a
        // row waits from the judgement its receipt was last asked in, or else the one it first
        // needed one in, and one not asked yet goes first at the same judgement. So neither
        // receipts that keep failing nor rows read later take every read's turn from the rest.
        let judgement = self.judgements;
        wanting.sort_by_key(|group| {
            self.held
                .get(&group.key)
                .map_or((judgement, false), |held| match held.asked {
                    Some(asked) => (asked, true),
                    None => (held.queued, false),
                })
        });
        let later = wanting.split_off(wanting.len().min(self.receipts_left));
        let asks = wanting;
        self.receipts_left = self.receipts_left.saturating_sub(asks.len());
        for group in later {
            holds.extend(self.hold(Why::Receipt(group.clone()), group, now));
        }
        let answers = self.receipts(&asks).await;
        for (group, answer) in asks.into_iter().zip(answers) {
            walk_again |= !matches!(answer, ReceiptReply::Failed);
            let shown: Vec<Role> = [Role::Taker, Role::Maker]
                .into_iter()
                .filter(|role| shows(&answer, group, *role))
                .collect();
            let owed: Vec<Role> = [Role::Taker, Role::Maker]
                .into_iter()
                .filter(|role| rows.wants(group.key.wallet) && brings(&answer, group, *role))
                .collect();
            match self.answered(rows, group, &seen, answer, now).await? {
                Some(Verdict::Done) => {
                    if sizes(rows, group, &seen) {
                        compared.push(group);
                    }
                    self.settled(group);
                }
                // Its kept rows may be stale: the taker feed may have shown its role since. The
                // walks this answer resumes read it again for fresh rows while floors() still
                // reads held rows, and build its leg from them, asking no receipt; past that,
                // from these rows, as fresh as the last walk that read it.
                Some(Verdict::Build) if rows.kept.contains(&group.key) => {
                    holds.extend(self.hold(Why::Deferred(group.clone()), group, now));
                }
                Some(Verdict::Build) => unfound.push(group.clone()),
                Some(Verdict::Held) => {
                    walk_again = true;
                    holds.extend(self.hold(Why::Found(group.clone()), group, now));
                    if let Some(held) = self.held.get_mut(&group.key) {
                        for role in shown {
                            if !held.shown.contains(&role) {
                                held.shown.push(role);
                            }
                        }
                        for role in owed {
                            if !held.owed.contains(&role) {
                                held.owed.push(role);
                            }
                        }
                    }
                }
                Some(Verdict::Ask) | None => {
                    holds.extend(self.hold(Why::Receipt(group.clone()), group, now));
                    if let Some(held) = self.held.get_mut(&group.key) {
                        held.asked = Some(judgement);
                    }
                }
            }
        }
        self.compare_sizes(&compared).await;
        let unbuilt = self.emit_unfound(&unfound, cursor, now).await?;
        for group in &unfound {
            let why = unbuilt
                .iter()
                .find(|(key, _)| *key == group.key)
                .map(|(_, why)| *why);
            match why {
                // No later walk of the taker feed reads back to its time, past REREAD_BACK: the
                // role stays unknown, and holding it would hold reconciled_through until the
                // walk cap, or for as long as finality stands.
                Some(Unbuilt::RoleUnknown) if floors.taker >= group_at(group) => {
                    warn!(
                        tx = %group.key.tx,
                        wallet = %group.key.wallet,
                        "an API-only row's role can no longer be told; it makes no leg"
                    );
                    self.count(Count::RoleUnknown);
                    self.settled(group);
                }
                Some(_) => {
                    holds.extend(self.hold(Why::Deferred(group.clone()), group, now));
                    walk_again = true;
                }
                None => self.settled(group),
            }
        }
        // A held row these rows lack, from a walk that rejected it say, still holds
        // reconciled_through: past it, no walk would read the row again. One no rule wants any
        // more, its wallet unfollowed say, lets go at once. Every row these rows have was held
        // again or settled above.
        let judged_now: HashSet<RowKey> = rows.groups.iter().map(|group| group.key).collect();
        // A found row whose wait ends unread is settled as one read then would be, so it is not
        // asked or counted again if it shows up while the marks are still below it.
        let waited: Vec<(RowKey, UtcMillis)> = self
            .held
            .iter()
            .filter(|(key, held)| {
                rows.scope.owns(key.wallet)
                    && !judged_now.contains(key)
                    && matches!(held.why, Why::Found(_))
                    && now.saturating_duration_since(held.since) >= FOUND_WAIT
            })
            .map(|(key, held)| (*key, held.at))
            .collect();
        for (key, at) in waited {
            self.settle(key, at);
        }
        self.held.retain(|key, held| {
            !rows.scope.owns(key.wallet)
                || judged_now.contains(key)
                || held.kept(key.wallet, rows, now)
        });
        // Every held row holds each scope's marks below it, as it held the global ones: a row of
        // its transaction that another wallet's feeds publish late is still read.
        for (key, held) in &self.held {
            if judged_now.contains(key) {
                continue;
            }
            holds.extend(held.holds());
            if rows.scope.owns(key.wallet) {
                walk_again |= !matches!(held.why, Why::Receipt(_));
            }
        }
        let asking = self
            .held
            .iter()
            .any(|(key, held)| rows.scope.owns(key.wallet) && matches!(held.why, Why::Receipt(_)));
        if let Some(track) = self.tracks.get_mut(&rows.scope) {
            track.receipt_bound = (!walk_again && asking).then_some(cursor);
        }
        Ok(Some(holds))
    }

    /// Holds `group` for `why`, and returns the times it holds each feed below. A feed that
    /// carried it while it was held stays held, so a walk that rejects its row in one feed and
    /// reads it in the other does not let the first pass it. Its wait counts from when it was
    /// first held for this reason.
    fn hold(&mut self, why: Why, group: &RowGroup, now: UtcMillis) -> Vec<(TradeFeed, UtcMillis)> {
        let mut held = Held::of(why, group, now, self.judgements);
        if let Some(before) = self.held.get(&group.key) {
            held.full |= before.full;
            held.asked = before.asked;
            held.shown.clone_from(&before.shown);
            held.owed.clone_from(&before.owed);
            held.first = before.first;
            held.looked = before.looked;
            held.reread = before.reread;
            if mem::discriminant(&before.why) == mem::discriminant(&held.why) {
                held.since = before.since;
                held.queued = before.queued;
            }
        }
        let holds = held.holds().collect();
        self.held.insert(group.key, held);
        holds
    }

    /// The role of `group`'s provisional leg when `seen` has a chain leg of it in the other role,
    /// unless a found receipt showed the provisional role at its key too.
    fn mismatch(&self, group: &RowGroup, seen: &HashMap<FactKey, SeenFact>) -> Option<Role> {
        mismatched(group, seen).filter(|role| {
            !self
                .held
                .get(&group.key)
                .is_some_and(|held| held.shown.contains(role))
        })
    }

    /// The hold of `key` while it waits for the legs a receipt found.
    fn found(&self, key: &RowKey) -> Option<&Held> {
        self.held
            .get(key)
            .filter(|held| matches!(held.why, Why::Found(_)))
    }

    /// Compares one group with the chain legs `seen_facts` holds of its key.
    async fn compare(
        &mut self,
        rows: &Rows<'_>,
        group: &RowGroup,
        seen: &HashMap<FactKey, SeenFact>,
        known: &Known<'_>,
        now: UtcMillis,
    ) -> Result<Verdict, EngineStopped> {
        let provisional = |role: Role| {
            seen.get(&leg_key(group, role))
                .is_some_and(|fact| !hashed(Some(fact)))
        };
        // Retracted once the receipt answers (`answered`), which sends the chain leg again.
        if self.mismatch(group, seen).is_some() {
            return Ok(Verdict::Ask);
        }
        // A found row waits for every leg its receipt found, so reconciled_through does not pass
        // one still on its way while another is in `seen_facts`.
        if let Some(found) = self.found(&group.key)
            && found
                .owed
                .iter()
                .any(|role| !hashed(seen.get(&leg_key(group, *role))))
        {
            if now.saturating_duration_since(found.since) < FOUND_WAIT {
                return Ok(Verdict::Held);
            }
            return Ok(Verdict::Done);
        }
        if confirmed(rows, group, seen) {
            if self.found(&group.key).is_none() {
                self.count(Count::Confirmed);
            }
            return Ok(Verdict::Done);
        }
        if let Some(found) = self.found(&group.key) {
            if now.saturating_duration_since(found.since) < FOUND_WAIT {
                return Ok(Verdict::Held);
            }
            return Ok(Verdict::Done);
        }
        if self
            .held
            .get(&group.key)
            .is_some_and(|held| matches!(held.why, Why::Deferred(_)))
        {
            return Ok(Verdict::Build);
        }
        let provisional_any = provisional(Role::Taker) || provisional(Role::Maker);
        if !provisional_any && !known.reach.covers_group(rows, group) {
            return Ok(Verdict::Done);
        }
        Ok(Verdict::Ask)
    }

    /// Asks the chain task for the receipts of `groups`, all at once.
    async fn receipts(&mut self, groups: &[&RowGroup]) -> Vec<ReceiptReply> {
        let mut pending = Vec::with_capacity(groups.len());
        for group in groups {
            self.count(Count::Receipt);
            let (reply, answer) = oneshot::channel();
            let asked = ReceiptRequest {
                tx: group.key.tx,
                reply,
            };
            let sent = self.receipts.send(asked).await.is_ok();
            pending.push(async move {
                if sent {
                    answer.await.unwrap_or(ReceiptReply::Failed)
                } else {
                    ReceiptReply::Failed
                }
            });
        }
        join_all(pending).await
    }

    /// Acts on a receipt for `group`: `Some(Build)` when it was not found and a Data API leg is
    /// due, `None` when it says nothing yet.
    async fn answered(
        &mut self,
        rows: &Rows<'_>,
        group: &RowGroup,
        seen: &HashMap<FactKey, SeenFact>,
        answer: ReceiptReply,
        now: UtcMillis,
    ) -> Result<Option<Verdict>, EngineStopped> {
        // The chain leg in `seen_facts` decides unless a receipt, this one or an earlier found
        // one, shows the provisional leg's role too: the wallet filled both ways at the key. A
        // found answer comes once the chain task sent the chain leg again, as the module doc says.
        if let Some(role) = self.mismatch(group, seen)
            && !shows(&answer, group, role)
        {
            self.retract(leg_key(group, role), RetractReason::RoleMismatch, now)
                .await?;
            if confirmed(rows, group, seen) && self.found(&group.key).is_none() {
                self.count(Count::Confirmed);
            }
            return Ok(Some(Verdict::Done));
        }
        let provisional: Vec<Role> = [Role::Taker, Role::Maker]
            .into_iter()
            .filter(|role| {
                seen.get(&leg_key(group, *role))
                    .is_some_and(|fact| !hashed(Some(fact)))
            })
            .collect();
        match answer {
            ReceiptReply::Failed => Ok(None),
            ReceiptReply::NotFound => {
                self.count(Count::ApiOnly);
                if provisional.is_empty() {
                    Ok(Some(Verdict::Build))
                } else {
                    Ok(Some(Verdict::Done))
                }
            }
            ReceiptReply::Found { legs, whole } => {
                let mine: Vec<&ReceiptLeg> = legs
                    .iter()
                    .filter(|leg| leg_row(&leg.key) == Some(group.key))
                    .collect();
                for role in provisional.iter().copied() {
                    if let Some(reason) = receipt_retraction(role, &mine, whole) {
                        self.retract(leg_key(group, role), reason, now).await?;
                    }
                }
                // Held even after a retraction: the leg that replaces it is not in `seen_facts`
                // yet, and a crash before it is would lose it below `reconciled_through`.
                if rows.wants(group.key.wallet) && mine.iter().any(|leg| leg.covered) {
                    self.count(Count::Found);
                    return Ok(Some(Verdict::Held));
                }
                if provisional.is_empty() && mine.is_empty() && whole {
                    self.count(Count::ApiOnly);
                }
                Ok(Some(Verdict::Done))
            }
        }
    }

    /// Sends the Data API legs of rows no receipt was found for. Returns the rows whose leg waits,
    /// and why.
    async fn emit_unfound(
        &mut self,
        groups: &[RowGroup],
        cursor: ChainBlock,
        now: UtcMillis,
    ) -> Result<Vec<(RowKey, Unbuilt)>, EngineStopped> {
        if groups.is_empty() {
            return Ok(Vec::new());
        }
        let built = match self.deps.builder.build(groups, Some(cursor), now).await {
            Ok(built) => built,
            Err(error) => {
                warn!(%error, "API-only rows make no legs yet; they wait");
                return Ok(groups
                    .iter()
                    .map(|group| (group.key, Unbuilt::Waiting))
                    .collect());
            }
        };
        let mut unbuilt = Vec::new();
        for refused in &built.refused {
            match refused.reason {
                LegError::RoleUnknown => unbuilt.push((refused.key, Unbuilt::RoleUnknown)),
                // Never comes here: a walk with a failed page fails the whole read before any
                // row is judged.
                LegError::Incomplete => unbuilt.push((refused.key, Unbuilt::Waiting)),
                LegError::Fill(_) | LegError::Overflow => {
                    warn!(reason = ?refused.reason, "an API-only row makes no leg");
                }
            }
        }
        for leg in built.legs {
            leg.rounded.count();
            self.deps
                .facts
                .send(FactsItem::Fact(Box::new(leg.envelope)))
                .await?;
        }
        Ok(unbuilt)
    }

    /// Counts the confirmed followed wallets' legs whose stored shares differ from their rows'.
    async fn compare_sizes(&mut self, confirmed: &[&RowGroup]) {
        let wallets: Vec<Wallet> = confirmed
            .iter()
            .filter(|group| !group.full.is_empty())
            .map(|group| group.key.wallet)
            .collect::<BTreeSet<Wallet>>()
            .into_iter()
            .collect();
        let times = confirmed.iter().map(|group| group_at(group));
        let (Some(from), Some(to)) = (times.clone().min(), times.max()) else {
            return;
        };
        if wallets.is_empty() {
            return;
        }
        let stored = match self
            .deps
            .store
            .fills_between(
                &wallets,
                from,
                to.saturating_add(Duration::from_millis(1)),
                FILLS_LIMIT,
            )
            .await
        {
            Ok(stored) => stored,
            Err(error) => {
                warn!(%error, "stored fills could not be read; sizes are not compared");
                return;
            }
        };
        for group in confirmed.iter().filter(|group| !group.full.is_empty()) {
            let rows: Option<Shares> = group
                .full
                .iter()
                .try_fold(Shares::ZERO, |sum, row| sum.checked_add(row.size.value));
            let differs = stored.iter().any(|fill| {
                fill.state == FillState::Current
                    && RowKey {
                        tx: fill.tx,
                        wallet: fill.wallet,
                        token: fill.token,
                        side: fill.side,
                    } == group.key
                    && Some(fill.shares) != rows
            });
            if differs {
                self.count(Count::Mismatched);
            }
        }
    }

    async fn retract(
        &mut self,
        of: FactKey,
        reason: RetractReason,
        now: UtcMillis,
    ) -> Result<(), EngineStopped> {
        self.count(Count::Retracted(reason));
        let envelope = retraction(now, SourceRef::DataApi, of, reason, Finality::Final);
        self.deps
            .facts
            .send(FactsItem::Fact(Box::new(envelope)))
            .await
    }

    fn settled(&mut self, group: &RowGroup) {
        self.settle(group.key, group_at(group));
    }

    /// Forgets `key`'s hold and its chain legs' wait for a row, and keeps it from being judged
    /// again until `reconciled_through` passes `at`.
    fn settle(&mut self, key: RowKey, at: UtcMillis) {
        self.held.remove(&key);
        self.judged.insert(key, at);
        self.unmatched.retain(|_, unmatched| unmatched.row != key);
    }

    /// Counts the chain legs no row showed in time, once `reconciled_through` passed them.
    /// What a stalled read leaves past the 2 h a walk reaches is forgotten uncounted, as is a
    /// found row the feeds stopped serving.
    fn settle_chain_only(&mut self, now: UtcMillis) {
        self.unmatched
            .retain(|_, unmatched| now.saturating_duration_since(unmatched.noted) < MAX_WALK_BACK);
        self.held.retain(|_, held| {
            matches!(held.why, Why::Receipt(_))
                || now.saturating_duration_since(held.since) < MAX_WALK_BACK
        });
        let tracks = &self.tracks;
        let due: Vec<FactKey> = self
            .unmatched
            .iter()
            .filter(|(_, unmatched)| {
                now.saturating_duration_since(unmatched.noted) >= CHAIN_ONLY_AFTER
                    && track_of(tracks, unmatched.row.wallet)
                        .is_some_and(|track| track.marks.full >= unmatched.by)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in due {
            self.unmatched.remove(&key);
            self.count(Count::ChainOnly);
        }
    }
}

/// Adds to `fresh` the rows `kept`, an earlier read of its key, saw and it lacks: rows a page
/// rejected since. Only rows seen count: an earlier read's absence from the taker feed tells
/// nothing of a taker row a page rejects now.
fn merge(fresh: &mut RowGroup, kept: &RowGroup) {
    if fresh.taker.is_empty() && !kept.taker.is_empty() {
        fresh.taker.clone_from(&kept.taker);
        fresh.taker_fills = kept.taker_fills;
    }
    if fresh.full.is_empty() && !kept.full.is_empty() {
        fresh.full.clone_from(&kept.full);
        fresh.full_fills = kept.full_fills;
    }
    fresh.seen = match (fresh.taker.is_empty(), fresh.full.is_empty()) {
        (false, true) => Seen::Taker,
        (false, false) => Seen::TakerAndFull,
        (true, _) => fresh.seen,
    };
}

/// The time of a group's rows: one transaction's rows share its block's time.
fn group_at(group: &RowGroup) -> UtcMillis {
    group
        .taker
        .iter()
        .chain(&group.full)
        .map(|row| row.at)
        .max()
        .unwrap_or(UtcMillis::from_millis(0))
}

/// Why a provisional leg in `role` is retracted, given its row's legs `mine` in a receipt
/// found on chain, `whole` when every log of a decoded event fitted the event. A receipt with a
/// log that did not fit is no evidence: that log may be the leg.
fn receipt_retraction(role: Role, mine: &[&ReceiptLeg], whole: bool) -> Option<RetractReason> {
    if !whole || mine.iter().any(|leg| leg.role == role) {
        None
    } else if mine.is_empty() {
        Some(RetractReason::NotOnChain)
    } else {
        Some(RetractReason::RoleMismatch)
    }
}

/// The role of `group`'s provisional leg when `seen` has a chain leg of it in the other role.
fn mismatched(group: &RowGroup, seen: &HashMap<FactKey, SeenFact>) -> Option<Role> {
    [Role::Taker, Role::Maker].into_iter().find(|role| {
        let mine = seen.get(&leg_key(group, *role));
        mine.is_some() && !hashed(mine) && hashed(seen.get(&leg_key(group, other(*role))))
    })
}

/// Whether `answer` is a found receipt with a covered leg of `group` in `role`: one the chain
/// task sends.
fn brings(answer: &ReceiptReply, group: &RowGroup, role: Role) -> bool {
    matches!(answer, ReceiptReply::Found { legs, .. } if legs
        .iter()
        .any(|leg| leg.covered && leg.role == role && leg_row(&leg.key) == Some(group.key)))
}

/// Whether `answer` is a found receipt with a leg of `group` in `role`.
fn shows(answer: &ReceiptReply, group: &RowGroup, role: Role) -> bool {
    matches!(answer, ReceiptReply::Found { legs, .. } if legs
        .iter()
        .any(|leg| leg.role == role && leg_row(&leg.key) == Some(group.key)))
}

/// Whether `group`'s rows are compared with its chain legs' stored shares: a chain leg answers
/// them, and a walk read them this turn. Kept rows may be stale, their wallet unfollowed since
/// say: their key and chain legs still decide a retraction, but not a size.
fn sizes(rows: &Rows<'_>, group: &RowGroup, seen: &HashMap<FactKey, SeenFact>) -> bool {
    !rows.kept.contains(&group.key) && confirmed(rows, group, seen)
}

/// Whether `seen` has a chain leg of `group` in a role that answers its rows.
fn confirmed(rows: &Rows<'_>, group: &RowGroup, seen: &HashMap<FactKey, SeenFact>) -> bool {
    [Role::Taker, Role::Maker]
        .into_iter()
        .any(|role| rows.wants(group.key.wallet) && hashed(seen.get(&leg_key(group, role))))
}

fn leg_key(group: &RowGroup, role: Role) -> FactKey {
    let RowKey {
        tx,
        wallet,
        token,
        side,
    } = group.key;
    FactKey::trade_leg(ChainId::POLYGON, tx, wallet, token, side, role)
}

fn leg_row(key: &FactKey) -> Option<RowKey> {
    leg_identity(key).map(|(tx, wallet, token, side, _)| RowKey {
        tx,
        wallet,
        token,
        side,
    })
}

const fn other(role: Role) -> Role {
    match role {
        Role::Taker => Role::Maker,
        Role::Maker => Role::Taker,
    }
}

/// Whether `fact` is a chain leg: one with a block hash.
fn hashed(fact: Option<&SeenFact>) -> bool {
    fact.and_then(|fact| fact.state.block)
        .is_some_and(|block| block.hash.is_some())
}

/// The earliest `from` can have been made, as `cursor` shows it: the cursor's own time at
/// `from`, and past it at least a second a block, a block's timestamp being at least a second past
/// its parent's. `None` when the cursor is past `from`: a later block's time bounds an earlier
/// one's only from above.
fn covered_since(cursor: ChainBlock, from: BlockNumber) -> Option<UtcMillis> {
    let (at, first) = (cursor.number.get(), from.get());
    (first >= at).then(|| {
        cursor
            .time
            .saturating_add(Duration::from_secs(first.saturating_sub(at)))
    })
}

#[cfg(test)]
mod tests {
    use polyzing_core::ids::{TokenId, TxHash};
    use polyzing_core::money::Side;

    use super::*;

    fn leg(role: Role) -> ReceiptLeg {
        ReceiptLeg {
            key: FactKey::trade_leg(
                ChainId::POLYGON,
                TxHash::from_bytes([1; 32]),
                Wallet::from_bytes([7; 20]),
                TokenId::from_be_bytes([2; 32]),
                Side::Buy,
                role,
            ),
            role,
            covered: true,
        }
    }

    #[test]
    fn judge_role_mismatch_needs_a_wholly_decoded_receipt() {
        let taker = leg(Role::Taker);
        let mine = [&taker];
        assert_eq!(
            receipt_retraction(Role::Maker, &mine, true),
            Some(RetractReason::RoleMismatch)
        );
        assert_eq!(
            receipt_retraction(Role::Maker, &mine, false),
            None,
            "a log that did not fit may be the maker's fill"
        );
        assert_eq!(receipt_retraction(Role::Taker, &mine, true), None);
        assert_eq!(receipt_retraction(Role::Taker, &mine, false), None);
        assert_eq!(
            receipt_retraction(Role::Maker, &[], true),
            Some(RetractReason::NotOnChain)
        );
        assert_eq!(receipt_retraction(Role::Maker, &[], false), None);
    }

    const FOLLOWED: Wallet = Wallet::from_bytes([7; 20]);
    const COVERED: UtcMillis = UtcMillis::from_millis(50_000);
    const FULL: Feeds = Feeds {
        taker: false,
        full: true,
    };

    /// A run started at 100 s, the followed wallet covered from 50 s, `first` its first feeds.
    fn reach(first: Feeds) -> Reach {
        Reach {
            started: Some(UtcMillis::from_millis(100_000)),
            first,
            wallets: HashMap::from([(FOLLOWED, COVERED)]),
        }
    }

    const BOTH_FIRST: Feeds = Feeds {
        taker: true,
        full: true,
    };

    #[test]
    fn a_row_at_the_earliest_covered_time_may_be_covered() {
        let reach = reach(BOTH_FIRST);
        assert!(reach.covers(Some(FOLLOWED), FULL, COVERED));
        let before = COVERED.saturating_sub(Duration::from_millis(1));
        assert!(!reach.covers(Some(FOLLOWED), FULL, before));
    }

    #[test]
    fn only_a_feed_reconciled_for_the_first_time_settles_rows_before_coverage() {
        let before = COVERED.saturating_sub(Duration::from_secs(1));
        let stored = reach(Feeds {
            taker: true,
            full: false,
        });
        assert!(stored.covers(Some(FOLLOWED), FULL, before));
        assert!(!reach(BOTH_FIRST).covers(Some(FOLLOWED), FULL, before));
    }

    #[test]
    fn a_filter_whose_first_block_is_not_stored_may_have_covered_any_row() {
        let reach = reach(BOTH_FIRST);
        let early = UtcMillis::from_millis(1_000);
        let other = Wallet::from_bytes([8; 20]);
        assert!(reach.covers(Some(other), FULL, early), "its start unknown");
    }

    #[test]
    fn coverage_starts_no_earlier_than_the_cursor_shows() {
        let cursor = ChainBlock {
            number: BlockNumber::new(1_000),
            hash: polyzing_core::ids::BlockHash::from_bytes([0; 32]),
            time: UtcMillis::from_millis(600_000),
        };
        assert_eq!(
            covered_since(cursor, BlockNumber::new(1_003)),
            Some(UtcMillis::from_millis(603_000)),
            "a second a block past the cursor"
        );
        assert_eq!(
            covered_since(cursor, BlockNumber::new(996)),
            None,
            "a block below the cursor may be of any earlier time"
        );
        assert_eq!(
            covered_since(cursor, BlockNumber::new(1_000)),
            Some(cursor.time)
        );
    }
}
