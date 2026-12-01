//! U12: mutes and their expiry.

use polyzing_core::entitlements::Limits;
use polyzing_core::event::envelope::SourceKind;
use polyzing_core::ids::{DestinationId, RuleId, SourceId};
use polyzing_core::money::Usdc;
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::severity::Severity;
use polyzing_store::auth::AuditActor;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{DestinationStore, MuteStore};

use crate::u12_destinations::destination;
use crate::u12_rules::{NOW, WALLET, at, open, other_tenant};

fn mute(subject: MuteSubject, expires_at: Option<polyzing_core::clock::UtcMillis>) -> MuteBody {
    MuteBody {
        subject,
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at,
    }
}

#[tokio::test]
async fn every_mute_subject_and_target_round_trips() {
    let (_backend, store, tenant) = open().await;
    let (hook, _) = store
        .create_destination(
            tenant,
            &destination(
                polyzing_core::destination::DestinationKind::Webhook,
                "https://a.test",
            ),
            &Limits::default(),
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    let subjects = [
        MuteSubject::Wallet(WALLET.parse().unwrap()),
        MuteSubject::Market(
            "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .parse()
                .unwrap(),
        ),
        MuteSubject::Rule(RuleId::new(NOW)),
        MuteSubject::Tag("sports".parse().unwrap()),
        MuteSubject::Label("noisy".parse().unwrap()),
        MuteSubject::Source(SourceId::new(NOW)),
        MuteSubject::SourceKind(SourceKind::Connector),
        MuteSubject::BelowUsd(Usdc::from_micros(1_000_000_000).unwrap()),
    ];
    let mut created = Vec::new();
    for (n, subject) in subjects.into_iter().enumerate() {
        let mut body = mute(subject, None);
        if n % 2 == 1 {
            body.target = MuteTarget::Destination(hook);
            body.spare_at = Severity::Warn;
        }
        let (id, _) = store
            .create_mute(tenant, &body, at(i64::try_from(n).unwrap()))
            .await
            .unwrap();
        created.push((id, body));
    }
    let read: Vec<_> = store
        .mutes(tenant, NOW)
        .await
        .unwrap()
        .into_iter()
        .map(|mute| (mute.id, mute.body))
        .collect();
    assert_eq!(read, created);
}

#[tokio::test]
async fn a_mute_applies_until_its_expiry_and_not_at_it() {
    let (_backend, store, tenant) = open().await;
    let snooze = mute(MuteSubject::Rule(RuleId::new(NOW)), Some(at(60)));
    let (id, _) = store.create_mute(tenant, &snooze, NOW).await.unwrap();
    let store = &store;
    let listed = async |now| store.mutes(tenant, now).await.unwrap().len();
    assert_eq!(listed(at(59)).await, 1);
    assert_eq!(listed(at(60)).await, 0);
    assert_eq!(listed(at(61)).await, 0);
    store.delete_mute(tenant, id, at(1)).await.unwrap();
    assert_eq!(listed(NOW).await, 0);
}

#[tokio::test]
async fn a_mute_on_a_missing_or_foreign_destination_is_not_found() {
    let (_backend, store, tenant) = open().await;
    let other = other_tenant(&store).await;
    let (theirs, _) = store
        .create_destination(
            other,
            &destination(
                polyzing_core::destination::DestinationKind::Webhook,
                "https://b.test",
            ),
            &Limits::default(),
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    for target in [theirs, DestinationId::new(NOW)] {
        let mut body = mute(MuteSubject::Wallet(WALLET.parse().unwrap()), None);
        body.target = MuteTarget::Destination(target);
        assert!(matches!(
            store.create_mute(tenant, &body, NOW).await,
            Err(StoreError::NotFound)
        ));
    }
    assert_eq!(store.mutes(tenant, NOW).await.unwrap(), Vec::new());
    let (id, _) = store
        .create_mute(
            other,
            &mute(MuteSubject::Wallet(WALLET.parse().unwrap()), None),
            NOW,
        )
        .await
        .unwrap();
    assert!(matches!(
        store.delete_mute(tenant, id, NOW).await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(store.mutes(other, NOW).await.unwrap().len(), 1);
}
