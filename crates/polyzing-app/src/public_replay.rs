//! The store-backed [`PublicReplay`] (A §6.8, U48): a dry run's public rows, read through the
//! tenant's own interest by `SqliteStore::public_replay_rows` on the web's read connections,
//! which stop a read after 2 s, and read back as envelopes by
//! `polyzing_web::api::rules_dry_run::public_envelope`.
//!
//! Coverage is never `full`: rows are stored for followed wallets and for facts an alert
//! references, and nothing records whether every one a rule could match was stored for the
//! window. Trade rules have `partial` coverage once the tenant follows a wallet or one of its
//! alerts references a stored leg; market-created rules have it once such a listing is stored.
//! Every other public kind is `none`, so the dry run suggests a shadow rule.

use std::num::NonZeroU32;

use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::event::envelope::Envelope;
use polyzing_core::event::kinds::EventKind;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{
    Coverage, PublicReplay, PublicReplayError, PublicReplayPage, ReplayCoverage,
};
use polyzing_store_sqlite::public_replay::PublicReplayRows;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_web::api::rules_dry_run::public_envelope;

/// Public rows for dry runs, from the store.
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
                .map_err(|error| {
                    tracing::warn!(%error, "a dry run's public rows could not be read");
                    PublicReplayError::Unavailable
                })?;
            Ok(page(found))
        })
    }
}

/// The page of `found`: its rows as envelopes, and the coverage they give each kind.
fn page(found: PublicReplayRows) -> PublicReplayPage {
    let mut events = Vec::with_capacity(found.rows.len());
    for row in &found.rows {
        match public_envelope(row) {
            Ok(event) => events.push(event),
            // The row is left out and logged: a stored payload event_v1 did not write is a bug.
            Err(why) => {
                tracing::warn!(event = %row.id, %why, "a stored public row could not be read back");
            }
        }
    }
    let any = |kind: fn(&Envelope) -> bool| events.iter().any(kind);
    let trade = found.follows_wallets || any(|event| matches!(event.kind, EventKind::TradeLeg(_)));
    let listed = any(|event| matches!(event.kind, EventKind::MarketListed(_)));
    let seen = |stored: bool| {
        if stored {
            Coverage::Partial
        } else {
            Coverage::None
        }
    };
    PublicReplayPage {
        coverage: ReplayCoverage {
            trade: seen(trade),
            position_changed: Coverage::None,
            book_price_move: Coverage::None,
            book_depth_change: Coverage::None,
            market_created: seen(listed),
            market_resolution: Coverage::None,
        },
        truncated: found.truncated,
        events,
    }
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
    use polyzing_core::seams::{Coverage, PublicReplay};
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

    fn minutes_ago(minutes: u64) -> UtcMillis {
        NOW.saturating_sub(Duration::from_secs(minutes * 60))
    }

    fn wallet(n: u8) -> Wallet {
        Wallet::from_bytes([n; 20])
    }

    /// A taker buy of 900 USDC by wallet `n`, transaction `n`, `at`.
    fn leg(n: u8, at: UtcMillis) -> Envelope {
        leg_in(n, n, at)
    }

    /// A taker buy of 900 USDC by wallet `n` in transaction `tx`, `at`.
    fn leg_in(n: u8, tx: u8, at: UtcMillis) -> Envelope {
        let mut token = [0; 32];
        token[31] = n;
        let leg = TradeLeg {
            protocol: ProtocolVersion::PmV2,
            exchange: Wallet::from_bytes([0xe0; 20]),
            tx: TxHash::from_bytes([tx; 32]),
            block: BlockNumber::new(u64::from(n)),
            block_hash: None,
            wallet: wallet(n),
            role: Role::Taker,
            side: Side::Buy,
            token: TokenId::from_be_bytes(token),
            shares: Shares::from_micros(1_800_000_000).unwrap(),
            notional: Usdc::from_micros(900_000_000).unwrap(),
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
    fn row(event: &Envelope) -> NewEvent {
        let payload = event_v1(event).unwrap();
        NewEvent {
            id: event.id,
            origin: EventOrigin::Public,
            fact_key: event.fact_key.clone(),
            revision: event.revision,
            kind: event.kind.type_name().to_owned(),
            occurred_at: event.occurred_at,
            observed_at: event.observed_at,
            content_hash: ContentHash::of_json(&payload["payload"]),
            payload,
        }
    }

    /// An alert of `tenant` on `event`'s fact.
    fn alert(tenant: TenantId, event: &Envelope) -> NewAlert {
        let rule = RuleId::new(NOW);
        let id = alert_id(tenant, rule, &event.fact_key);
        NewAlert {
            tenant,
            fact_key: event.fact_key.clone(),
            fact_revision: 0,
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
        }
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
        a: TenantId,
        b: TenantId,
        c: TenantId,
        /// A's followed wallet's leg, B's, and a leg of a wallet nobody follows that B's alert
        /// references.
        legs: [Envelope; 3],
        /// A listing A's alert references.
        listed: Envelope,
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
        let b = store
            .create_tenant(&TenantSlug::new("b").unwrap(), NOW)
            .await
            .unwrap();
        let c = store
            .create_tenant(&TenantSlug::new("c").unwrap(), NOW)
            .await
            .unwrap();
        follow(&store, a, wallet(1)).await;
        follow(&store, b, wallet(2)).await;
        let legs = [
            leg(1, minutes_ago(30)),
            leg(2, minutes_ago(20)),
            leg(3, minutes_ago(10)),
        ];
        let listed = listing(9, minutes_ago(5));
        // A's followed wallet also traded long before the window.
        let old = leg_in(1, 0x81, NOW.saturating_sub(DAY * 3));
        let mut items: Vec<BatchItem> = legs
            .iter()
            .chain([&listed, &old])
            .map(|event| BatchItem::Event(row(event)))
            .collect();
        items.push(BatchItem::Alert(alert(b, &legs[2])));
        items.push(BatchItem::Alert(alert(a, &listed)));
        store
            .commit_batch(Batch {
                items,
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
        World {
            _dir: dir,
            store,
            a,
            b,
            c,
            legs,
            listed,
        }
    }

    fn ids(events: &[Envelope]) -> Vec<EventId> {
        events.iter().map(|event| event.id).collect()
    }

    const LIMIT: NonZeroU32 = NonZeroU32::MIN.saturating_add(99);

    #[tokio::test]
    async fn each_tenant_sees_only_rows_its_own_follows_and_alerts_select() {
        let w = world().await;
        let replay = StoredPublicReplay::new(w.store.clone());
        let from = NOW.saturating_sub(DAY);

        let a = replay.public_between(w.a, from, NOW, LIMIT).await.unwrap();
        assert_eq!(ids(&a.events), vec![w.legs[0].id, w.listed.id]);
        // Read back as the envelopes the engine evaluated.
        assert_eq!(a.events, vec![w.legs[0].clone(), w.listed.clone()]);
        assert!(!a.truncated);
        assert_eq!(a.coverage.trade, Coverage::Partial);
        assert_eq!(a.coverage.market_created, Coverage::Partial);
        assert_eq!(a.coverage.position_changed, Coverage::None);
        assert_eq!(a.coverage.market_resolution, Coverage::None);
        assert_eq!(a.coverage.book_price_move, Coverage::None);
        assert_eq!(a.coverage.book_depth_change, Coverage::None);

        let b = replay.public_between(w.b, from, NOW, LIMIT).await.unwrap();
        assert_eq!(ids(&b.events), vec![w.legs[1].id, w.legs[2].id]);
        assert_eq!(b.coverage.trade, Coverage::Partial);
        assert_eq!(b.coverage.market_created, Coverage::None);

        // No follows and no alerts: nothing, and no coverage to claim.
        let c = replay.public_between(w.c, from, NOW, LIMIT).await.unwrap();
        assert!(c.events.is_empty());
        assert_eq!(c.coverage.trade, Coverage::None);
        assert_eq!(c.coverage.market_created, Coverage::None);
    }

    #[tokio::test]
    async fn the_window_is_half_open_and_the_limit_truncates_oldest_first() {
        let w = world().await;
        let replay = StoredPublicReplay::new(w.store.clone());
        let at = w.legs[0].occurred_at;
        let from_it = replay.public_between(w.a, at, NOW, LIMIT).await.unwrap();
        assert_eq!(ids(&from_it.events), vec![w.legs[0].id, w.listed.id]);
        let up_to_it = replay
            .public_between(w.a, NOW.saturating_sub(DAY), at, LIMIT)
            .await
            .unwrap();
        assert!(up_to_it.events.is_empty());
        // Following a wallet is coverage even when it did not trade in the window.
        assert_eq!(up_to_it.coverage.trade, Coverage::Partial);
        let week = replay
            .public_between(w.a, NOW.saturating_sub(DAY * 7), NOW, LIMIT)
            .await
            .unwrap();
        assert_eq!(week.events.len(), 3);
        let one = replay
            .public_between(w.a, NOW.saturating_sub(DAY), NOW, NonZeroU32::MIN)
            .await
            .unwrap();
        assert_eq!(ids(&one.events), vec![w.legs[0].id]);
        assert!(one.truncated);
    }

    #[tokio::test]
    async fn fact_types_whose_payload_is_partial_are_not_replayed() {
        let w = world().await;
        let mut lifecycle = row(&w.listed);
        lifecycle.id = EventId::new(minutes_ago(1));
        lifecycle.fact_key = "mkt:9:closed:0".parse().unwrap();
        lifecycle.kind = "market_lifecycle".to_owned();
        w.store
            .commit_batch(Batch {
                items: vec![
                    BatchItem::Event(lifecycle.clone()),
                    BatchItem::Alert(alert(w.a, &{
                        let mut stage = w.listed.clone();
                        stage.id = lifecycle.id;
                        stage.fact_key = lifecycle.fact_key.clone();
                        stage
                    })),
                ],
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
        let replay = StoredPublicReplay::new(w.store.clone());
        let a = replay
            .public_between(w.a, NOW.saturating_sub(DAY), NOW, LIMIT)
            .await
            .unwrap();
        assert!(!ids(&a.events).contains(&lifecycle.id));
        assert_eq!(a.coverage.market_resolution, Coverage::None);
    }
}
