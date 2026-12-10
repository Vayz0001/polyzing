//! What the U34 reconciler and failover tests share: the fake engine that commits seen facts the
//! way the engine dedups them, the trade feeds in memory, and a chain task over U31's rig.
#![cfg(test)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, RetractReason, Role};
use polyzing_core::ids::{ConditionId, TokenId, TxHash, Wallet};
use polyzing_core::money::{Price, Rounded, Shares};
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::seams::{
    ChainBlock, EngineStopped, FactSink, FactsItem, SourceCursor, StopTrigger, TradeFeed,
    stop_signal,
};
use polyzing_net::ws::WsConnector;
use polyzing_sources::chain::ProviderName;
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::finality::leg_identity;
use polyzing_sources::chain::pipeline::{self, ChainDeps, ChainTask, WalletLedger};
use polyzing_sources::chain::provider::{Provider, ProviderConfig, ProviderRole};
use polyzing_sources::data_api::MarketResolver;
use polyzing_sources::data_api::client::{ApiError, TradesQuery};
use polyzing_sources::data_api::feeds::TradePages;
use polyzing_sources::data_api::types::{
    DataCursor, Lenient, Page, RejectedRow, RowError, Rows, TradeRow,
};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::seen::{SeenBlock, SeenChange, SeenFactWrite, SeenFacts, SeenState};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::fake_rpc::FakeRpc;
use tokio::sync::watch;
use url::Url;

use crate::u31_pipeline::{Model, PATIENCE, Rig, Spec};

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn quantity(value: u64) -> String {
    format!("{value:#x}")
}

/// Block `n`'s time in the model.
pub(super) fn block_time(n: u64) -> UtcMillis {
    UtcMillis::from_millis(i64::try_from(Model::time(n)).unwrap() * 1_000)
}

/// The API row of `spec`, a fill of `shares` micro-shares mined in block `n`.
pub(super) fn row_of(spec: &Spec, n: u64, shares: i64) -> TradeRow {
    let (tx, wallet, token, side, _) = leg_identity(&spec.leg()).unwrap();
    TradeRow {
        wallet,
        side,
        token,
        condition: ConditionId::from_bytes([7; 32]),
        size: Lenient {
            value: Shares::from_micros(shares).unwrap(),
            rounded: Rounded::No,
        },
        price: Lenient {
            value: Price::from_micros(500_000).unwrap(),
            rounded: Rounded::No,
        },
        at: block_time(n),
        tx,
        outcome: None,
        outcome_index: None,
        slug: None,
        title: None,
    }
}

/// The leg key `key` in the other role.
pub(super) fn other_role(key: &FactKey) -> Option<FactKey> {
    let (tx, wallet, token, side, role) = leg_identity(key)?;
    let other = match role {
        Role::Taker => Role::Maker,
        Role::Maker => Role::Taker,
    };
    Some(FactKey::trade_leg(
        polyzing_core::event::fact::ChainId::POLYGON,
        tx,
        wallet,
        token,
        side,
        other,
    ))
}

/// `spec`'s leg key in `role`.
pub(super) fn leg_in(spec: &Spec, role: Role) -> FactKey {
    let (tx, wallet, token, side, _) = leg_identity(&spec.leg()).unwrap();
    FactKey::trade_leg(
        polyzing_core::event::fact::ChainId::POLYGON,
        tx,
        wallet,
        token,
        side,
        role,
    )
}

pub(super) struct NoMarkets;

impl MarketResolver for NoMarkets {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        Box::pin(async move { vec![MarketLink::Unknown; tokens.len()] })
    }
}

/// What the fake engine took, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Took {
    Leg {
        key: FactKey,
        source: SourceRef,
        finality: Finality,
        delayed: bool,
    },
    Retraction {
        of: FactKey,
        reason: RetractReason,
        source: SourceRef,
    },
    Cursor(SourceCursor),
    Other,
}

#[derive(Debug, Default)]
pub(super) struct Book {
    pub(super) alerts: BTreeMap<FactKey, u32>,
    pub(super) took: Vec<Took>,
    pub(super) cursor: Option<ChainBlock>,
    /// Every trade leg taken, in order.
    pub(super) legs: Vec<Envelope>,
    /// The keys a provisional leg alerted on.
    pub(super) provisional: BTreeSet<FactKey>,
}

/// A fact sink that commits like the engine: seen facts, finality steps and source cursors.
pub(super) struct Lane {
    store: Arc<SqliteStore>,
    clock: Arc<dyn Clock>,
    pub(super) book: Mutex<Book>,
    /// While set, facts are taken but not committed yet, as by an engine that lags: every leg
    /// taken alerts.
    pub(super) lagging: Mutex<bool>,
    /// Keys whose first sighting a rule's gate stops, as a cooldown would: seen, no alert.
    pub(super) suppressed: Mutex<BTreeSet<FactKey>>,
}

impl Lane {
    pub(super) fn new(store: Arc<SqliteStore>, clock: Arc<dyn Clock>) -> Self {
        Self {
            store,
            clock,
            book: Mutex::default(),
            lagging: Mutex::new(false),
            suppressed: Mutex::default(),
        }
    }

    pub(super) async fn take(&self, item: FactsItem) -> Result<(), EngineStopped> {
        let now = self.clock.now();
        match item {
            FactsItem::Fact(envelope) => self.fact(*envelope, now).await,
            FactsItem::Finality(commit) => {
                self.commit(BatchItem::FinalityCommit {
                    through_block: commit.through_block,
                    positions: Arc::from(Vec::new()),
                })
                .await;
                lock(&self.book).cursor = Some(commit.through_block);
            }
            FactsItem::Cursor(cursor) => {
                self.commit(BatchItem::SourceCursor(cursor)).await;
                lock(&self.book).took.push(Took::Cursor(cursor));
            }
        }
        Ok(())
    }

    async fn fact(&self, envelope: Envelope, now: UtcMillis) {
        if let EventKind::Retraction { of, reason } = &envelope.kind {
            lock(&self.book).took.push(Took::Retraction {
                of: of.clone(),
                reason: *reason,
                source: envelope.source.clone(),
            });
            let seen = self
                .store
                .lookup(std::slice::from_ref(of), now)
                .await
                .unwrap();
            if seen.iter().any(|fact| !fact.retracted) {
                self.seen(of, SeenChange::Retract, now).await;
            }
            return;
        }
        let key = envelope.fact_key.clone();
        if *lock(&self.lagging) {
            let mut book = lock(&self.book);
            *book.alerts.entry(key.clone()).or_default() += 1;
            book.took.push(Took::Leg {
                key,
                source: envelope.source.clone(),
                finality: envelope.finality,
                delayed: envelope.delayed,
            });
            book.legs.push(envelope);
            return;
        }
        let payload = event_v1(&envelope).unwrap();
        let hash = ContentHash::of_json(&payload["payload"]);
        let block = match &envelope.kind {
            EventKind::TradeLeg(leg) => Some(SeenBlock {
                number: leg.block,
                hash: leg.block_hash,
            }),
            _ => None,
        };
        let state = SeenState {
            revision: envelope.revision,
            content_hash: hash,
            block,
        };
        let seen = self
            .store
            .lookup(std::slice::from_ref(&key), now)
            .await
            .unwrap();
        let (change, alert) = match seen.first() {
            None => (
                Some(SeenChange::First(state)),
                !lock(&self.suppressed).contains(&key),
            ),
            Some(fact) if fact.retracted => (Some(SeenChange::Update(state)), true),
            Some(fact) if envelope.revision < fact.state.revision => (None, false),
            Some(fact) if fact.state.content_hash == hash => (None, self.replaces(&envelope)),
            Some(_) => (Some(SeenChange::Update(state)), false),
        };
        if let Some(change) = change {
            self.seen(&key, change, now).await;
        }
        let mut book = lock(&self.book);
        if alert {
            *book.alerts.entry(key.clone()).or_default() += 1;
            if envelope.finality == Finality::Provisional {
                book.provisional.insert(key.clone());
            }
        }
        let took = match &envelope.kind {
            EventKind::TradeLeg(_) => Took::Leg {
                key,
                source: envelope.source.clone(),
                finality: envelope.finality,
                delayed: envelope.delayed,
            },
            _ => Took::Other,
        };
        book.took.push(took);
        if matches!(envelope.kind, EventKind::TradeLeg(_)) {
            book.legs.push(envelope);
        }
    }

    /// Whether an identical replay of `envelope` fires as the engine's replacement (U13h): a
    /// chain leg without an alert, whose other-role key a provisional leg alerted on.
    fn replaces(&self, envelope: &Envelope) -> bool {
        let EventKind::TradeLeg(leg) = &envelope.kind else {
            return false;
        };
        let book = lock(&self.book);
        leg.block_hash.is_some()
            && !book.alerts.contains_key(&envelope.fact_key)
            && other_role(&envelope.fact_key).is_some_and(|other| book.provisional.contains(&other))
    }

    pub(super) async fn seen(&self, key: &FactKey, change: SeenChange, now: UtcMillis) {
        self.commit(BatchItem::SeenFact(SeenFactWrite {
            fact_key: key.clone(),
            at: now,
            change,
        }))
        .await;
    }

    async fn commit(&self, item: BatchItem) {
        self.store
            .commit_batch(Batch {
                items: vec![item],
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
    }

    pub(super) fn alerts(&self, key: &FactKey) -> u32 {
        lock(&self.book).alerts.get(key).copied().unwrap_or(0)
    }

    pub(super) fn took(&self) -> Vec<Took> {
        lock(&self.book).took.clone()
    }

    pub(super) fn retractions(&self, key: &FactKey) -> Vec<RetractReason> {
        self.took()
            .into_iter()
            .filter_map(|took| match took {
                Took::Retraction { of, reason, .. } if of == *key => Some(reason),
                _ => None,
            })
            .collect()
    }

    /// Where the leg `key` was first taken and the first `reconciled_through` of `feed` at or
    /// past `at`, in the order the lane took them.
    pub(super) fn order(
        &self,
        key: &FactKey,
        feed: TradeFeed,
        at: UtcMillis,
    ) -> (Option<usize>, Option<usize>) {
        let took = self.took();
        let leg = took
            .iter()
            .position(|took| matches!(took, Took::Leg { key: taken, .. } if taken == key));
        // The global mark, or any wallet's own while each followed wallet is reconciled on its
        // own (U56): a held row holds every wallet's marks below it, as it held the global ones.
        let cursor = took.iter().position(|took| match took {
            Took::Cursor(
                SourceCursor::ReconciledThrough { feed: of, through }
                | SourceCursor::WalletReconciledThrough {
                    feed: of, through, ..
                },
            ) => *of == feed && *through >= at,
            _ => false,
        });
        (leg, cursor)
    }
}

impl Lane {
    /// The keys of the Data API legs taken, in order.
    pub(super) fn api_legs(&self) -> Vec<FactKey> {
        lock(&self.book)
            .legs
            .iter()
            .filter(|leg| leg.source == SourceRef::DataApi)
            .map(|leg| leg.fact_key.clone())
            .collect()
    }

    /// Whether the chain sent a leg of `key`.
    pub(super) fn chain_leg(&self, key: &FactKey) -> bool {
        lock(&self.book)
            .legs
            .iter()
            .any(|leg| leg.fact_key == *key && matches!(leg.source, SourceRef::Chain { .. }))
    }
}

impl FactSink for Lane {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(self.take(item))
    }
}

/// A page's query: its feed, `user=` and `start=`.
pub(super) type Asked = (TradeFeed, Option<Wallet>, Option<UtcMillis>);

/// Both trade feeds in memory, each served whole on one page, newest first.
#[derive(Default)]
pub(super) struct Feeds {
    rows: Mutex<Vec<(TradeFeed, TradeRow)>>,
    /// Pages served.
    pages: Mutex<u64>,
    /// Each page's query.
    queries: Mutex<Vec<Asked>>,
    /// While set, this feed's newest row does not parse, so the walk is blind to every row.
    pub(super) unparsed: Mutex<Option<TradeFeed>>,
    /// While set, every page of this feed fails.
    pub(super) failing: Mutex<Option<TradeFeed>>,
    /// While set, every page of this wallet's own reads (`user=`) fails.
    pub(super) failing_user: Mutex<Option<Wallet>>,
    /// While set, this feed serves the rows of this transaction as rows that do not parse.
    pub(super) rejecting: Mutex<Option<(TradeFeed, TxHash)>>,
}

impl Feeds {
    pub(super) fn add(&self, feed: TradeFeed, row: TradeRow) {
        lock(&self.rows).push((feed, row));
    }

    /// `row` in both feeds: a taker's fill.
    pub(super) fn taker(&self, row: &TradeRow) {
        self.add(TradeFeed::Taker, row.clone());
        self.add(TradeFeed::Full, row.clone());
    }

    /// The API stops serving `tx`'s rows.
    pub(super) fn remove(&self, tx: TxHash) {
        lock(&self.rows).retain(|(_, row)| row.tx != tx);
    }

    pub(super) fn pages(&self) -> u64 {
        *lock(&self.pages)
    }

    /// The queries of the pages served, in order.
    pub(super) fn queries(&self) -> Vec<Asked> {
        lock(&self.queries).clone()
    }
}

impl TradePages for Feeds {
    fn trades<'a>(
        &'a self,
        query: &'a TradesQuery,
        _cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(async move {
            *lock(&self.pages) += 1;
            lock(&self.queries).push((query.feed, query.user, query.start));
            if *lock(&self.failing) == Some(query.feed)
                || (query.user.is_some() && *lock(&self.failing_user) == query.user)
            {
                return Err(ApiError::Status {
                    status: 500,
                    code: None,
                });
            }
            let mut served: Vec<TradeRow> = lock(&self.rows)
                .iter()
                .filter(|(feed, _)| *feed == query.feed)
                .map(|(_, row)| row.clone())
                .collect();
            served.sort_by_key(|row| Reverse(row.at));
            let rejecting = *lock(&self.rejecting);
            let mut rows = Rows::new();
            for (index, row) in served.into_iter().enumerate() {
                if rejecting == Some((query.feed, row.tx)) {
                    rows.rejected.push(RejectedRow {
                        index,
                        error: RowError::Shape("not a row".to_owned()),
                    });
                } else {
                    rows.parsed.push(row);
                }
            }
            if *lock(&self.unparsed) == Some(query.feed) {
                rows.rejected.push(RejectedRow {
                    index: 0,
                    error: RowError::Shape("not a row".to_owned()),
                });
            }
            Ok(Page { rows, next: None })
        })
    }
}

pub(super) fn config(name: &str, role: ProviderRole, fake: &FakeRpc) -> ProviderConfig {
    ProviderConfig::new(
        ProviderName::new(name).unwrap(),
        role,
        Url::parse(&fake.ws_url()).unwrap(),
        Url::parse(&fake.http_url()).unwrap(),
    )
    .unwrap()
    .with_requests_per_second(NonZeroU32::new(100_000).unwrap())
}

/// Whether `check` came to hold on `watch` within `wait`. The guard `wait_for` returns is
/// dropped here: the sender blocks while a reader holds one.
pub(super) async fn waited<T>(
    watch: &watch::Receiver<T>,
    wait: Duration,
    check: impl FnMut(&T) -> bool,
) -> bool {
    let mut watch = watch.clone();
    matches!(
        tokio::time::timeout(wait, watch.wait_for(check)).await,
        Ok(Ok(_))
    )
}

/// Starts a chain task over the rig's fakes and store, failing where the rig's faults say,
/// sending to `lane` and keeping wallets in `ledger`, and waits for its first checks.
pub(super) async fn start_chain(
    rig: &Rig,
    lane: &Arc<Lane>,
    interest: watch::Receiver<Arc<SourceInterest>>,
    ledger: Box<dyn WalletLedger>,
) -> (ChainTask, StopTrigger) {
    let shared: Arc<dyn Clock> = Arc::new(rig.clock.clone());
    let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
    let providers = [
        config("hot", ProviderRole::Hot, &rig.hot),
        config("standby", ProviderRole::Standby, &rig.standby),
    ]
    .map(|config| {
        Arc::new(Provider::new(config, Arc::clone(&shared), Arc::clone(&sockets)).unwrap())
    })
    .to_vec();
    let (stop, signal) = stop_signal();
    let task = pipeline::spawn(
        ChainDeps {
            clock: shared,
            providers,
            registry: ContractRegistry::polygon(),
            resolver: Arc::new(NoMarkets),
            facts: Arc::clone(lane) as Arc<dyn FactSink>,
            store: rig.chain_store(),
            interest,
            ledger,
            resolutions: None,
            feed_capacity: NonZeroUsize::new(4_096).unwrap(),
        },
        signal,
    );
    let started = waited(&task.stats, PATIENCE, |stats| stats.checked_at.is_some()).await;
    assert!(started, "the chain task never started");
    (task, stop)
}
