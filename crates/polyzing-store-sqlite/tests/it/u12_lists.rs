//! U12: lists and members.

use polyzing_core::entitlements::{Cap, LimitExceeded, LimitKind, Limits};
use polyzing_core::ids::ListId;
use polyzing_core::rules::ast::{ListBody, ListItem, ListKind, ListMember, RuleBody, RuleStatus};
use polyzing_store::error::StoreError;
use polyzing_store::rules::{ListStore, RuleStore};
use polyzing_store::tenancy::TenantStore;
use serde_json::json;

use crate::u12_rules::{NOW, TOKEN, WALLET, at, body, open, query_i64};

const WALLET_2: &str = "0x2222222222222222222222222222222222222222";
const WALLET_3: &str = "0x3333333333333333333333333333333333333333";
const MARKET: &str = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

#[cfg(test)]
fn list(kind: ListKind) -> ListBody {
    ListBody {
        name: "Followed".parse().unwrap(),
        kind,
    }
}

#[cfg(test)]
fn member(item: ListItem, label: Option<&str>) -> ListMember {
    ListMember {
        item,
        label: label.map(|label| label.parse().unwrap()),
    }
}

#[cfg(test)]
fn wallet(text: &str) -> ListItem {
    ListItem::Wallet(text.parse().unwrap())
}

#[tokio::test]
async fn members_of_every_kind_round_trip_in_the_order_first_added() {
    let (_backend, store, tenant) = open().await;
    let limits = Limits::default();
    let cases = [
        (ListKind::Wallets, vec![wallet(WALLET_2), wallet(WALLET)]),
        (
            ListKind::Markets,
            vec![ListItem::Market(MARKET.parse().unwrap())],
        ),
        (
            ListKind::Tokens,
            vec![
                ListItem::Token(TOKEN.parse().unwrap()),
                ListItem::Token("7".parse().unwrap()),
            ],
        ),
        (
            ListKind::Tags,
            vec![
                ListItem::Tag("politics".parse().unwrap()),
                ListItem::Tag("Élection 2028".parse().unwrap()),
            ],
        ),
    ];
    for (kind, items) in cases {
        let (id, _) = store.create_list(tenant, &list(kind), NOW).await.unwrap();
        let members: Vec<ListMember> = items
            .into_iter()
            .enumerate()
            .map(|(n, item)| member(item, (n == 0).then_some("first")))
            .collect();
        store
            .add_members(tenant, id, &members, &limits, at(1))
            .await
            .unwrap();
        let read = store.list(tenant, id).await.unwrap().unwrap();
        assert_eq!((read.body, read.members), (list(kind), members), "{kind}");
    }
    assert_eq!(store.lists(tenant).await.unwrap().len(), 4);
}

#[tokio::test]
async fn a_member_of_another_kind_is_refused_and_nothing_is_added() {
    let (_backend, store, tenant) = open().await;
    let (id, _) = store
        .create_list(tenant, &list(ListKind::Wallets), NOW)
        .await
        .unwrap();
    let before = store.config_revision(tenant).await.unwrap();
    let mixed = [
        member(wallet(WALLET), None),
        member(ListItem::Market(MARKET.parse().unwrap()), None),
    ];
    assert!(matches!(
        store
            .add_members(tenant, id, &mixed, &Limits::default(), at(1))
            .await,
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        store.list(tenant, id).await.unwrap().unwrap().members,
        Vec::new()
    );
    assert_eq!(store.config_revision(tenant).await.unwrap(), before);
}

#[tokio::test]
async fn followed_wallet_and_market_limits_count_distinct_members_across_lists() {
    let (_backend, store, tenant) = open().await;
    let two = Limits {
        wallets: Cap::AtMost(2),
        markets: Cap::AtMost(0),
        ..Limits::default()
    };
    let (first, _) = store
        .create_list(tenant, &list(ListKind::Wallets), NOW)
        .await
        .unwrap();
    let (second, _) = store
        .create_list(tenant, &list(ListKind::Wallets), NOW)
        .await
        .unwrap();
    let both = [member(wallet(WALLET), None), member(wallet(WALLET_2), None)];
    store
        .add_members(tenant, first, &both, &two, at(1))
        .await
        .unwrap();
    store
        .add_members(
            tenant,
            second,
            &[member(wallet(WALLET), Some("again"))],
            &two,
            at(2),
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .add_members(
                tenant,
                second,
                &[member(wallet(WALLET_3), None)],
                &two,
                at(3)
            )
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::Wallets,
            max: 2
        }))
    ));
    let (markets, _) = store
        .create_list(tenant, &list(ListKind::Markets), NOW)
        .await
        .unwrap();
    let market = [member(ListItem::Market(MARKET.parse().unwrap()), None)];
    assert!(matches!(
        store
            .add_members(tenant, markets, &market, &two, at(4))
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::Markets,
            max: 0
        }))
    ));
    let tokens = [member(ListItem::Token(TOKEN.parse().unwrap()), None)];
    let (book, _) = store
        .create_list(tenant, &list(ListKind::Tokens), NOW)
        .await
        .unwrap();
    store
        .add_members(tenant, book, &tokens, &two, at(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_member_given_twice_is_kept_once_with_the_last_label() {
    let (_backend, store, tenant) = open().await;
    let (id, _) = store
        .create_list(tenant, &list(ListKind::Wallets), NOW)
        .await
        .unwrap();
    let twice = [
        member(wallet(WALLET), Some("one")),
        member(wallet(WALLET_2), None),
        member(wallet(WALLET), Some("two")),
    ];
    store
        .add_members(tenant, id, &twice, &Limits::default(), at(1))
        .await
        .unwrap();
    let absent = [
        member(wallet(WALLET_3), None),
        member(wallet(WALLET_2), None),
    ];
    store
        .remove_members(tenant, id, &absent, at(2))
        .await
        .unwrap();
    let read = store.list(tenant, id).await.unwrap().unwrap();
    assert_eq!(read.members, vec![member(wallet(WALLET), Some("two"))]);
}

#[tokio::test]
async fn an_unused_list_is_deleted_with_its_members_and_renames_keep_them() {
    let (_backend, store, tenant) = open().await;
    let (id, _) = store
        .create_list(tenant, &list(ListKind::Wallets), NOW)
        .await
        .unwrap();
    store
        .add_members(
            tenant,
            id,
            &[member(wallet(WALLET), None)],
            &Limits::default(),
            at(1),
        )
        .await
        .unwrap();
    let renamed = ListBody {
        name: "Whales".parse().unwrap(),
        kind: ListKind::Wallets,
    };
    store
        .update_list(tenant, id, &renamed, at(2))
        .await
        .unwrap();
    let read = store.list(tenant, id).await.unwrap().unwrap();
    assert_eq!((read.body, read.members.len()), (renamed, 1));
    store.delete_list(tenant, id, at(3)).await.unwrap();
    assert_eq!(store.list(tenant, id).await.unwrap(), None);
    assert_eq!(
        query_i64(&store, "SELECT count(*) FROM list_members").await,
        0
    );
    assert!(matches!(
        store.delete_list(tenant, id, at(4)).await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.remove_members(tenant, id, &[], at(4)).await,
        Err(StoreError::NotFound)
    ));
}

/// A price-move detector on the tokens of `list` over `window`.
fn detector_on(list: ListId, window: &str) -> RuleBody {
    body(json!({"schema": "polyzing.rule/v1", "name": "move",
        "trigger": {"kind": "book.price_move", "tokens": {"list": list}, "price": "best_ask",
            "direction": "up", "delta": "0.05", "window": window},
        "routes": []}))
}

#[cfg(test)]
fn tokens(range: std::ops::RangeInclusive<u32>) -> Vec<ListMember> {
    range
        .map(|n| member(ListItem::Token(n.to_string().parse().unwrap()), None))
        .collect()
}

#[tokio::test]
async fn tokens_added_to_a_list_a_detector_selects_count_against_book_tokens() {
    let (_backend, store, tenant) = open().await;
    let one = Limits {
        detectors_per_token: Cap::AtMost(1),
        book_tokens: Cap::AtMost(1),
        ..Limits::default()
    };
    let (id, _) = store
        .create_list(tenant, &list(ListKind::Tokens), NOW)
        .await
        .unwrap();
    store
        .create_rule(
            tenant,
            &detector_on(id, "1m"),
            RuleStatus::Paused,
            &one,
            NOW,
        )
        .await
        .unwrap();
    let before = store.config_revision(tenant).await.unwrap();
    assert!(matches!(
        store
            .add_members(tenant, id, &tokens(1..=50), &one, at(1))
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::BookTokens,
            max: 1
        }))
    ));
    assert_eq!(
        store.list(tenant, id).await.unwrap().unwrap().members,
        Vec::new()
    );
    assert_eq!(store.config_revision(tenant).await.unwrap(), before);
    store
        .add_members(tenant, id, &tokens(1..=1), &one, at(2))
        .await
        .unwrap();
    assert!(matches!(
        store
            .add_members(tenant, id, &tokens(2..=2), &one, at(3))
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::BookTokens,
            max: 1
        }))
    ));
}

#[tokio::test]
async fn two_detector_keys_on_one_list_count_against_detectors_per_token() {
    let (_backend, store, tenant) = open().await;
    let one = Limits {
        detectors_per_token: Cap::AtMost(1),
        ..Limits::default()
    };
    let (id, _) = store
        .create_list(tenant, &list(ListKind::Tokens), NOW)
        .await
        .unwrap();
    for window in ["1m", "5m"] {
        store
            .create_rule(
                tenant,
                &detector_on(id, window),
                RuleStatus::Active,
                &one,
                NOW,
            )
            .await
            .unwrap();
    }
    assert!(matches!(
        store
            .add_members(tenant, id, &tokens(7..=7), &one, at(1))
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::DetectorsPerToken,
            max: 1
        }))
    ));
    let (other, _) = store
        .create_list(tenant, &list(ListKind::Tokens), NOW)
        .await
        .unwrap();
    store
        .add_members(tenant, other, &tokens(7..=9), &one, at(2))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_member_already_watched_is_free_even_over_the_plan() {
    let (_backend, store, tenant) = open().await;
    let (id, _) = store
        .create_list(tenant, &list(ListKind::Tokens), NOW)
        .await
        .unwrap();
    let unlimited = Limits::default();
    store
        .create_rule(
            tenant,
            &detector_on(id, "1m"),
            RuleStatus::Active,
            &unlimited,
            NOW,
        )
        .await
        .unwrap();
    store
        .add_members(tenant, id, &tokens(1..=3), &unlimited, at(1))
        .await
        .unwrap();
    let downgraded = Limits {
        book_tokens: Cap::AtMost(1),
        ..Limits::default()
    };
    let relabelled = [member(ListItem::Token("2".parse().unwrap()), Some("two"))];
    store
        .add_members(tenant, id, &relabelled, &downgraded, at(2))
        .await
        .unwrap();
    assert!(matches!(
        store
            .add_members(tenant, id, &tokens(4..=4), &downgraded, at(3))
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::BookTokens,
            max: 1
        }))
    ));
}

#[tokio::test]
async fn a_deleted_detector_rule_frees_its_book_token() {
    let (_backend, store, tenant) = open().await;
    let one = Limits {
        book_tokens: Cap::AtMost(1),
        detectors_per_token: Cap::AtMost(1),
        ..Limits::default()
    };
    let (first, _) = store
        .create_list(tenant, &list(ListKind::Tokens), NOW)
        .await
        .unwrap();
    store
        .add_members(tenant, first, &tokens(1..=1), &one, NOW)
        .await
        .unwrap();
    let deleted = store
        .create_rule(
            tenant,
            &detector_on(first, "1m"),
            RuleStatus::Active,
            &one,
            NOW,
        )
        .await
        .unwrap();
    store
        .delete_rule(tenant, deleted.rule, at(1))
        .await
        .unwrap();
    let (second, _) = store
        .create_list(tenant, &list(ListKind::Tokens), at(2))
        .await
        .unwrap();
    store
        .add_members(tenant, second, &tokens(2..=2), &one, at(2))
        .await
        .unwrap();
    store
        .create_rule(
            tenant,
            &detector_on(second, "1m"),
            RuleStatus::Active,
            &one,
            at(3),
        )
        .await
        .unwrap();
}
