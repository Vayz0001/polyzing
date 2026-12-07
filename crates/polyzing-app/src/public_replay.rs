//! The store-backed [`PublicReplay`] (A §6.8, U48): the public rows a tenant may read, read by
//! `SqliteStore` on the web's read connections, which stop a read after 2 s, and read back as
//! envelopes by `polyzing_web::api::rules_dry_run::public_envelope`.
//!
//! A tenant reads a public row only when one of its own alert transitions names that exact row
//! (see `polyzing_store_sqlite::public_replay`): current list membership cannot prove it was
//! interested when the row was stored. So coverage is never `full`. Trade rules have
//! `partial` coverage when such a leg occurred in the window, market-created rules when such a
//! listing did, both decided over the whole window, not the returned page; every other public
//! kind is `none`, so the dry run suggests a shadow rule.

use std::num::NonZeroU32;

use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::envelope::Envelope;
use polyzing_core::ids::{EventId, RuleId, TenantId};
use polyzing_core::seams::{
    Coverage, PublicRecord, PublicReplay, PublicReplayError, PublicReplayPage, ReplayCoverage,
};
use polyzing_store::error::StoreError;
use polyzing_store::events::StoredPublicEvent;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_web::api::rules_dry_run::public_envelope;

/// Public rows for dry runs and explain, from the store.
#[derive(Clone, Debug)]
pub struct StoredPublicReplay {
    store: SqliteStore,
}

impl StoredPublicReplay {
    /// Reads through `store`.
    #[must_use]
    pub const fn new(store: SqliteStore) -> Self {
        Self { store }
    }
}

impl PublicReplay for StoredPublicReplay {
    fn public_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> BoxFuture<'_, Result<PublicReplayPage, PublicReplayError>> {
        Box::pin(async move {
            let found = self
                .store
                .public_replay_rows(tenant, from, to, limit)
                .await
                .map_err(unavailable)?;
            let stored = |kind: &str| {
                if found.kinds.iter().any(|stored| stored == kind) {
                    Coverage::Partial
                } else {
                    Coverage::None
                }
            };
            Ok(PublicReplayPage {
                coverage: ReplayCoverage {
                    trade: stored("trade_leg"),
                    position_changed: Coverage::None,
                    book_price_move: Coverage::None,
                    book_depth_change: Coverage::None,
                    market_created: stored("market_listed"),
                    market_resolution: Coverage::None,
                },
                truncated: found.truncated,
                events: envelopes(&found.rows),
            })
        })
    }

    fn public_event(
        &self,
        tenant: TenantId,
        id: EventId,
    ) -> BoxFuture<'_, Result<Option<Envelope>, PublicReplayError>> {
        Box::pin(async move {
            let row = self
                .store
                .public_event_recorded(tenant, id)
                .await
                .map_err(unavailable)?;
            Ok(row.as_ref().and_then(readable))
        })
    }

    fn public_record(
        &self,
        tenant: TenantId,
        rule: RuleId,
        id: EventId,
    ) -> BoxFuture<'_, Result<Option<PublicRecord>, PublicReplayError>> {
        Box::pin(async move {
            self.store
                .public_record(tenant, rule, id)
                .await
                .map_err(unavailable)
        })
    }
}

fn unavailable(error: StoreError) -> PublicReplayError {
    tracing::warn!(%error, "stored public rows could not be read");
    PublicReplayError::Unavailable
}

/// The envelopes of `rows`, in their order, without the rows that do not read back.
fn envelopes(rows: &[StoredPublicEvent]) -> Vec<Envelope> {
    rows.iter().filter_map(readable).collect()
}

/// The envelope of `row`; a row that does not read back is left out and logged, since a
/// stored payload `event_v1` did not write is a bug.
fn readable(row: &StoredPublicEvent) -> Option<Envelope> {
    public_envelope(row)
        .inspect_err(|why| {
            tracing::warn!(event = %row.id, %why, "a stored public row could not be read back");
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::time::Duration;

    use polyzing_core::clock::UtcMillis;
    use polyzing_core::entitlements::Limits;
    use polyzing_core::event::alert::{AlertTransition, TransitionKind, alert_id, transition_id};
    use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
    use polyzing_core::event::fact::{ChainId, ContentHash, FactKey};
    use polyzing_core::event::json::event_v1;
    use polyzing_core::event::kinds::{EventKind, MarketLink, MarketRef, Role, TradeLeg};
    use polyzing_core::ids::{
        BlockNumber, ConditionId, EventId, ProtocolVersion, RuleId, RuleVersion, TenantId, TokenId,
        TxHash, Wallet,
    };
    use polyzing_core::money::{Price, Shares, Side, Usdc};
    use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember};
    use polyzing_core::seams::{Coverage, PublicRecord, PublicReplay};
    use polyzing_core::severity::{Scope, Severity};
    use polyzing_store::alerts::{AlertOrigin, NewAlert};
    use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
    use polyzing_store::events::{EventOrigin, NewEvent};
    use polyzing_store::rules::ListStore;
    use polyzing_store::tenancy::{TenantSlug, TenantStore};
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;
    use serde_json::Map;

    use super::StoredPublicReplay;

    const NOW: UtcMillis = UtcMillis::from_millis(1_767_614_400_000);
    const DAY: Duration = Duration::from_secs(86_400);
    const LIMIT: NonZeroU32 = NonZeroU32::MIN.saturating_add(99);

    fn minutes_ago(minutes: u64) -> UtcMillis {
        NOW.saturating_sub(Duration::from_secs(minutes * 60))
    }

    fn wallet(n: u8) -> Wallet {
        Wallet::from_bytes([n; 20])
    }

    /// A taker buy of `usd` USDC by wallet `n` in transaction `n`, `at`.
    fn leg(n: u8, usd: i64, at: UtcMillis) -> Envelope {
        let mut token = [0; 32];
        token[31] = n;
        let leg = TradeLeg {
            protocol: ProtocolVersion::PmV2,
            exchange: Wallet::from_bytes([0xe0; 20]),
            tx: TxHash::from_bytes([n; 32]),
            block: BlockNumber::new(u64::from(n)),
            block_hash: None,
            wallet: wallet(n),
            role: Role::Taker,
            side: Side::Buy,
            token: TokenId::from_be_bytes(token),
            shares: Shares::from_micros(2 * usd * 1_000_000).unwrap(),
            notional: Usdc::from_micros(usd * 1_000_000).unwrap(),
            price: Price::from_micros(500_000).unwrap(),
            fills: 1,
            market: MarketLink::Unknown,
        };
        envelope(
            leg.fact_key(ChainId::POLYGON),
            at,
            Finality::Pending,
            SourceRef::Chain {
                provider: "test".to_owned(),
            },
            EventKind::TradeLeg(leg),
        )
    }

    /// A market listed `at`, condition `n`.
    fn listing(n: u8, at: UtcMillis) -> Envelope {
        let market = MarketRef {
            condition_id: ConditionId::from_bytes([n; 32]),
            question: "Will it rain?".to_owned(),
            outcome: None,
            tags: vec!["weather".parse().unwrap()],
            end_date: Some(NOW.saturating_add(DAY)),
            protocol: ProtocolVersion::PmV2,
        };
        envelope(
            format!("mkt:{n}").parse().unwrap(),
            at,
            Finality::NotApplicable,
            SourceRef::Gamma,
            EventKind::MarketListed(market),
        )
    }

    fn envelope(
        fact_key: FactKey,
        at: UtcMillis,
        finality: Finality,
        source: SourceRef,
        kind: EventKind,
    ) -> Envelope {
        Envelope {
            schema: SchemaVersion::V1,
            id: EventId::new(at),
            fact_key,
            revision: 0,
            scope: Scope::Public,
            source,
            occurred_at: at,
            observed_at: at,
            finality,
            delayed: false,
            kind,
        }
    }

    /// `event`'s public row, as the engine stores it.
    fn row(event: &Envelope) -> BatchItem {
        let payload = event_v1(event).unwrap();
        BatchItem::Event(NewEvent {
            id: event.id,
            origin: EventOrigin::Public,
            fact_key: event.fact_key.clone(),
            revision: event.revision,
            kind: event.kind.type_name().to_owned(),
            occurred_at: event.occurred_at,
            observed_at: event.observed_at,
            content_hash: ContentHash::of_json(&payload["payload"]),
            payload,
        })
    }

    /// An alert of `tenant`, by a rule of its own, whose fired transition names `event`'s row.
    fn alert(tenant: TenantId, event: &Envelope) -> BatchItem {
        alert_by(tenant, RuleId::new(NOW), event)
    }

    /// The alert of `rule` of `tenant` whose fired transition names `event`'s row.
    fn alert_by(tenant: TenantId, rule: RuleId, event: &Envelope) -> BatchItem {
        let id = alert_id(tenant, rule, &event.fact_key);
        BatchItem::Alert(NewAlert {
            tenant,
            fact_key: event.fact_key.clone(),
            fact_revision: event.revision,
            content_hash: ContentHash::of_json(&event_v1(event).unwrap()["payload"]),
            finality: event.finality,
            origin: AlertOrigin::Rule,
            fired: AlertTransition {
                alert_id: id,
                id: transition_id(id, NonZeroU32::MIN),
                n: NonZeroU32::MIN,
                kind: TransitionKind::Fired,
                at: event.observed_at,
                rule_id: rule,
                rule_version: RuleVersion::FIRST,
                severity: Severity::Info,
                facts: Map::new(),
                corrects: None,
            },
            event: Some(event.id),
            deliveries: Vec::new(),
        })
    }

    async fn commit(store: &SqliteStore, items: Vec<BatchItem>) {
        store
            .commit_batch(Batch {
                items,
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
    }

    async fn follow(store: &SqliteStore, tenant: TenantId, followed: Wallet) {
        let body = ListBody {
            name: "Whales".parse().unwrap(),
            kind: ListKind::Wallets,
        };
        let (list, _) = store.create_list(tenant, &body, NOW).await.unwrap();
        let member = ListMember {
            item: ListItem::Wallet(followed),
            label: None,
        };
        store
            .add_members(tenant, list, &[member], &Limits::default(), NOW)
            .await
            .unwrap();
    }

    struct World {
        _dir: TempDir,
        store: SqliteStore,
        replay: StoredPublicReplay,
        a: TenantId,
        b: TenantId,
        c: TenantId,
    }

    async fn world() -> World {
        let dir = TempDir::new().unwrap();
        let store = SqliteStore::open(
            &dir.path().join("polyzing.db"),
            Arc::new(ManualClock::new(NOW)),
        )
        .await
        .unwrap();
        let a = store.ensure_default_tenant(NOW).await.unwrap();
        let mut others = Vec::new();
        for slug in ["b", "c"] {
            let tenant = TenantSlug::new(slug).unwrap();
            others.push(store.create_tenant(&tenant, NOW).await.unwrap());
        }
        World {
            _dir: dir,
            replay: StoredPublicReplay::new(store.clone()),
            store,
            a,
            b: others[0],
            c: others[1],
        }
    }

    fn ids(events: &[Envelope]) -> Vec<EventId> {
        events.iter().map(|event| event.id).collect()
    }

    #[tokio::test]
    async fn a_tenant_reads_only_the_rows_its_own_alerts_name() {
        let w = world().await;
        let (mine, theirs, listed) = (
            leg(1, 900, minutes_ago(30)),
            leg(2, 900, minutes_ago(20)),
            listing(9, minutes_ago(5)),
        );
        // A follows wallet 1, which never grants a read on its own.
        follow(&w.store, w.a, wallet(1)).await;
        let items = vec![
            row(&mine),
            row(&theirs),
            row(&listed),
            alert(w.a, &mine),
            alert(w.a, &listed),
            alert(w.b, &theirs),
        ];
        commit(&w.store, items).await;
        let from = NOW.saturating_sub(DAY);

        let a = w
            .replay
            .public_between(w.a, from, NOW, LIMIT)
            .await
            .unwrap();
        // Read back as the envelopes the engine evaluated.
        assert_eq!(a.events, vec![mine.clone(), listed.clone()]);
        assert!(!a.truncated);
        assert_eq!(a.coverage.trade, Coverage::Partial);
        assert_eq!(a.coverage.market_created, Coverage::Partial);
        for other in [
            a.coverage.position_changed,
            a.coverage.market_resolution,
            a.coverage.book_price_move,
            a.coverage.book_depth_change,
        ] {
            assert_eq!(other, Coverage::None);
        }

        let b = w
            .replay
            .public_between(w.b, from, NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(ids(&b.events), vec![theirs.id]);
        assert_eq!(b.coverage.market_created, Coverage::None);

        let c = w
            .replay
            .public_between(w.c, from, NOW, LIMIT)
            .await
            .unwrap();
        assert!(c.events.is_empty());
        assert_eq!(c.coverage.trade, Coverage::None);
        assert_eq!(c.coverage.market_created, Coverage::None);

        assert_eq!(
            w.replay.public_event(w.a, mine.id).await.unwrap(),
            Some(mine.clone())
        );
        assert_eq!(w.replay.public_event(w.a, theirs.id).await.unwrap(), None);
        assert_eq!(w.replay.public_event(w.c, mine.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn listing_a_wallet_after_its_leg_was_stored_reveals_nothing() {
        let w = world().await;
        let followed = leg(2, 900, minutes_ago(30));
        // Only B follows wallet 2 and was alerted when the leg was stored.
        follow(&w.store, w.b, wallet(2)).await;
        commit(&w.store, vec![row(&followed), alert(w.b, &followed)]).await;
        follow(&w.store, w.a, wallet(2)).await;
        let page = w
            .replay
            .public_between(w.a, NOW.saturating_sub(DAY), NOW, LIMIT)
            .await
            .unwrap();
        assert!(page.events.is_empty());
        assert_eq!(page.coverage.trade, Coverage::None);
        assert_eq!(w.replay.public_event(w.a, followed.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn two_contents_of_one_fact_are_told_apart_by_their_row() {
        let w = world().await;
        let first = leg(1, 900, minutes_ago(30));
        // The same fact and revision with another content: stored under its own row.
        let mut second = leg(1, 950, minutes_ago(20));
        second.fact_key = first.fact_key.clone();
        commit(
            &w.store,
            vec![
                row(&first),
                row(&second),
                alert(w.a, &first),
                alert(w.b, &second),
            ],
        )
        .await;
        let from = NOW.saturating_sub(DAY);
        let a = w
            .replay
            .public_between(w.a, from, NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(ids(&a.events), vec![first.id]);
        let b = w
            .replay
            .public_between(w.b, from, NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(ids(&b.events), vec![second.id]);
        assert_eq!(w.replay.public_event(w.a, second.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_rules_record_names_only_the_rows_its_own_transitions_name() {
        let w = world().await;
        let (rule_a, rule_b) = (RuleId::new(NOW), RuleId::new(NOW));
        let first = leg(1, 900, minutes_ago(30));
        let mut second = leg(1, 950, minutes_ago(20));
        second.fact_key = first.fact_key.clone();
        // A market stage, whose fact type does not replay.
        let mut stage = listing(9, minutes_ago(10));
        stage.fact_key = "mkt:9:closed:0".parse().unwrap();
        let BatchItem::Event(mut lifecycle) = row(&stage) else {
            unreachable!("row makes an event item")
        };
        lifecycle.kind = "market_lifecycle".to_owned();
        commit(
            &w.store,
            vec![
                row(&first),
                row(&second),
                BatchItem::Event(lifecycle),
                alert_by(w.a, rule_a, &first),
                alert_by(w.a, rule_b, &second),
                alert_by(w.a, rule_a, &stage),
            ],
        )
        .await;
        let fired = |rule: RuleId, event: &Envelope| {
            vec![transition_id(
                alert_id(w.a, rule, &event.fact_key),
                NonZeroU32::MIN,
            )]
        };
        let record = |fact_key: &FactKey, transitions: Vec<_>| {
            Some(PublicRecord {
                fact_key: fact_key.clone(),
                transitions,
            })
        };

        let read = async |tenant, rule, event: &Envelope| {
            w.replay
                .public_record(tenant, rule, event.id)
                .await
                .unwrap()
        };
        assert_eq!(
            read(w.a, rule_a, &first).await,
            record(&first.fact_key, fired(rule_a, &first))
        );
        // Rule B's alert on the fact names the other content.
        assert_eq!(
            read(w.a, rule_b, &first).await,
            record(&first.fact_key, Vec::new())
        );
        assert_eq!(
            read(w.a, rule_b, &second).await,
            record(&second.fact_key, fired(rule_b, &second))
        );
        // A recorded decision needs no replay, so a stage reads too, though it never replays.
        assert_eq!(
            read(w.a, rule_a, &stage).await,
            record(&stage.fact_key, fired(rule_a, &stage))
        );
        assert_eq!(w.replay.public_event(w.a, stage.id).await.unwrap(), None);
        // Other tenants read nothing of the tenant's rows.
        for tenant in [w.b, w.c] {
            assert_eq!(read(tenant, rule_a, &first).await, None);
            assert_eq!(read(tenant, rule_a, &stage).await, None);
        }
    }

    #[tokio::test]
    async fn rows_come_in_the_order_they_were_committed() {
        let w = world().await;
        let seen = |mut event: Envelope, observed: UtcMillis| {
            event.observed_at = observed;
            event
        };
        // Its block is the oldest, but it was observed and committed last.
        let late = seen(leg(1, 900, minutes_ago(30)), minutes_ago(5));
        let early = seen(leg(2, 900, minutes_ago(20)), minutes_ago(15));
        // Observed together and committed in this order, the first with the larger id.
        let mut ids_at = [EventId::new(minutes_ago(10)), EventId::new(minutes_ago(10))];
        ids_at.sort_unstable();
        let mut tie_first = seen(leg(3, 900, minutes_ago(12)), minutes_ago(10));
        tie_first.id = ids_at[1];
        let mut tie_second = seen(leg(4, 900, minutes_ago(11)), minutes_ago(10));
        tie_second.id = ids_at[0];
        let order = [&early, &tie_first, &tie_second, &late];
        commit(&w.store, vec![row(&early), alert(w.a, &early)]).await;
        commit(
            &w.store,
            vec![
                row(&tie_first),
                row(&tie_second),
                alert(w.a, &tie_first),
                alert(w.a, &tie_second),
            ],
        )
        .await;
        commit(&w.store, vec![row(&late), alert(w.a, &late)]).await;
        let expected: Vec<EventId> = order.iter().map(|event| event.id).collect();

        let page = w
            .replay
            .public_between(w.a, NOW.saturating_sub(DAY), NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(ids(&page.events), expected);
    }

    #[tokio::test]
    async fn a_row_observed_earlier_but_committed_later_comes_later() {
        let w = world().await;
        let seen = |mut event: Envelope, observed: UtcMillis| {
            event.observed_at = observed;
            event
        };
        // The engine took the later observation first: a source can stamp an event and hand it
        // over after another one observed after it.
        let observed_later = seen(leg(1, 900, minutes_ago(30)), minutes_ago(5));
        let observed_earlier = seen(leg(2, 900, minutes_ago(30)), minutes_ago(10));
        for event in [&observed_later, &observed_earlier] {
            commit(&w.store, vec![row(event), alert(w.a, event)]).await;
        }
        let page = w
            .replay
            .public_between(w.a, NOW.saturating_sub(DAY), NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(
            ids(&page.events),
            vec![observed_later.id, observed_earlier.id]
        );
    }

    #[tokio::test]
    async fn a_row_another_tenant_stored_first_comes_when_this_tenant_recorded_it() {
        let w = world().await;
        let x = leg(1, 900, minutes_ago(30));
        let y = leg(2, 900, minutes_ago(20));
        // B alone records X, then A records Y, then A records X: the engine names X's stored row
        // again, whose rowid still dates from B's alert.
        commit(&w.store, vec![row(&x), alert(w.b, &x)]).await;
        commit(&w.store, vec![row(&y), alert(w.a, &y)]).await;
        commit(&w.store, vec![row(&x), alert(w.a, &x)]).await;
        let from = NOW.saturating_sub(DAY);

        let page = w
            .replay
            .public_between(w.a, from, NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(ids(&page.events), vec![y.id, x.id]);
        // The limit applies in that order too.
        let page = w
            .replay
            .public_between(w.a, from, NOW, NonZeroU32::MIN)
            .await
            .unwrap();
        assert_eq!(ids(&page.events), vec![y.id]);
        assert!(page.truncated);
        let page = w
            .replay
            .public_between(w.b, from, NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(ids(&page.events), vec![x.id]);
    }

    #[tokio::test]
    async fn a_row_this_tenant_names_again_keeps_its_first_place() {
        let w = world().await;
        let x = leg(1, 900, minutes_ago(30));
        let y = leg(2, 900, minutes_ago(20));
        // A names X, then Y, then X again by another rule's alert: X stays where A first met it.
        commit(&w.store, vec![row(&x), alert(w.a, &x)]).await;
        commit(&w.store, vec![row(&y), alert(w.a, &y)]).await;
        commit(&w.store, vec![row(&x), alert(w.a, &x)]).await;
        let page = w
            .replay
            .public_between(w.a, NOW.saturating_sub(DAY), NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(ids(&page.events), vec![x.id, y.id]);
    }

    #[tokio::test]
    async fn coverage_comes_from_the_whole_window_and_the_limit_reads_one_more() {
        let w = world().await;
        let legs: Vec<Envelope> = (1..=3)
            .map(|n| leg(n, 900, minutes_ago(40 - u64::from(n))))
            .collect();
        let listed = listing(9, minutes_ago(5));
        let old = listing(8, NOW.saturating_sub(DAY * 3));
        let mut items: Vec<BatchItem> = legs.iter().chain([&listed, &old]).map(row).collect();
        items.extend(
            legs.iter()
                .chain([&listed, &old])
                .map(|event| alert(w.a, event)),
        );
        commit(&w.store, items).await;
        let from = NOW.saturating_sub(DAY);

        // A full page of trades leaves the listing out, and its coverage still counts it.
        let two = NonZeroU32::MIN.saturating_add(1);
        let page = w.replay.public_between(w.a, from, NOW, two).await.unwrap();
        assert_eq!(ids(&page.events), ids(&legs[..2]));
        assert!(page.truncated);
        assert_eq!(page.coverage.trade, Coverage::Partial);
        assert_eq!(page.coverage.market_created, Coverage::Partial);

        // Exactly the limit is not truncated.
        let four = NonZeroU32::MIN.saturating_add(3);
        let page = w.replay.public_between(w.a, from, NOW, four).await.unwrap();
        assert_eq!(page.events.len(), 4);
        assert!(!page.truncated);

        // The window is half open on occurred_at.
        let at = legs[0].occurred_at;
        let page = w.replay.public_between(w.a, at, NOW, LIMIT).await.unwrap();
        assert_eq!(page.events.first().map(|event| event.id), Some(legs[0].id));
        let page = w.replay.public_between(w.a, from, at, LIMIT).await.unwrap();
        assert!(page.events.is_empty());

        // An empty window covers nothing, whatever the tenant recorded before it.
        let empty = w
            .replay
            .public_between(w.a, NOW.saturating_sub(Duration::from_secs(60)), NOW, LIMIT)
            .await
            .unwrap();
        assert!(empty.events.is_empty());
        assert_eq!(empty.coverage.trade, Coverage::None);
        assert_eq!(empty.coverage.market_created, Coverage::None);
    }

    #[tokio::test]
    async fn fact_types_whose_payload_is_partial_are_not_read() {
        let w = world().await;
        let listed = listing(9, minutes_ago(5));
        let mut stage = listed.clone();
        stage.id = EventId::new(minutes_ago(1));
        stage.fact_key = "mkt:9:closed:0".parse().unwrap();
        let BatchItem::Event(mut lifecycle) = row(&stage) else {
            unreachable!("row makes an event item")
        };
        lifecycle.kind = "market_lifecycle".to_owned();
        commit(
            &w.store,
            vec![BatchItem::Event(lifecycle), alert(w.a, &stage)],
        )
        .await;
        let page = w
            .replay
            .public_between(w.a, NOW.saturating_sub(DAY), NOW, LIMIT)
            .await
            .unwrap();
        assert!(page.events.is_empty());
        assert_eq!(page.coverage.market_resolution, Coverage::None);
        assert_eq!(page.coverage.market_created, Coverage::None);
        assert_eq!(w.replay.public_event(w.a, stage.id).await.unwrap(), None);
    }
}
