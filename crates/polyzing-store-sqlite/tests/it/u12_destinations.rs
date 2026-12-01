//! U12: destinations, sealed config and config_generation.

use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::entitlements::{Cap, DestinationKinds, LimitExceeded, LimitKind, Limits};
use polyzing_core::ids::DestinationId;
use polyzing_core::rules::ast::{FormatStyle, MuteBody, MuteSubject, MuteTarget, RouteFormat};
use polyzing_core::severity::Severity;
use polyzing_store::auth::AuditActor;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{
    AllowedMentions, DestinationPatch, DestinationStatusChange, DestinationStore, MuteStore,
    NewDestination, SealedConfig, TenantSettingsPatch, TenantSettingsStore,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use rusqlite::types::ValueRef;

use crate::u12_rules::{NOW, at, open, other_tenant, query_i64};

const SECRET: &str = "s3cr3t-token-value";
const TARGET: &str = "https://hooks.test/path?key=s3cr3t-token-value";

#[cfg(test)]
pub(crate) fn destination(kind: DestinationKind, target: &str) -> NewDestination {
    NewDestination {
        id: DestinationId::new(NOW),
        kind,
        class: kind.default_class(),
        name: "Main".parse().unwrap(),
        auto_route: false,
        config: SealedConfig {
            sealed: b"opaque ciphertext".to_vec(),
            target: target.to_owned(),
        },
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    }
}

/// Every value of every destinations row, as text; blobs lossily.
#[cfg(test)]
async fn raw_rows(store: &SqliteStore) -> Vec<String> {
    store
        .writer()
        .run(WriteLane::Control, |tx, _| {
            let read = || -> rusqlite::Result<Vec<String>> {
                let mut rows = tx.prepare("SELECT * FROM destinations")?;
                let columns = rows.column_count();
                let mut values = Vec::new();
                let mut found = rows.query([])?;
                while let Some(row) = found.next()? {
                    for idx in 0..columns {
                        values.push(match row.get_ref(idx)? {
                            ValueRef::Text(text) | ValueRef::Blob(text) => {
                                String::from_utf8_lossy(text).into_owned()
                            }
                            other => format!("{other:?}"),
                        });
                    }
                }
                Ok(values)
            };
            read().map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn a_destination_row_holds_neither_its_secret_nor_its_target() {
    let (_backend, store, tenant) = open().await;
    store
        .create_destination(
            tenant,
            &destination(DestinationKind::Webhook, TARGET),
            &Limits::default(),
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    let values = raw_rows(&store).await;
    assert!(values.iter().any(|value| value == "opaque ciphertext"));
    for value in &values {
        assert!(!value.contains(SECRET), "secret in {value:?}");
        assert!(!value.contains("hooks.test"), "target in {value:?}");
    }
}

#[tokio::test]
async fn config_generation_follows_target_changes_and_patches_clear_fields() {
    let (_backend, store, tenant) = open().await;
    let mut new = destination(DestinationKind::DiscordWebhook, "discord/1");
    new.digest_every = Some(Duration::from_secs(300));
    new.digest_max_items = NonZeroU32::new(10);
    new.default_format = Some(RouteFormat {
        style: Some(FormatStyle::Compact),
        fields: None,
        include_event: None,
    });
    let (id, _) = store
        .create_destination(tenant, &new, &Limits::default(), AuditActor::System, NOW)
        .await
        .unwrap();
    let read = store.destination(tenant, id).await.unwrap().unwrap();
    assert_eq!(
        (
            read.digest_every,
            read.digest_max_items,
            read.default_format.clone()
        ),
        (
            new.digest_every,
            new.digest_max_items,
            new.default_format.clone()
        )
    );
    let target = |target: &str| DestinationPatch {
        config: Some(SealedConfig {
            sealed: format!("sealed {target}").into_bytes(),
            target: target.to_owned(),
        }),
        ..DestinationPatch::default()
    };
    let mut generations = Vec::new();
    for to in ["discord/2", "discord/2", "discord/1"] {
        store
            .update_destination(tenant, id, &target(to), AuditActor::System, at(1))
            .await
            .unwrap();
        generations.push(
            store
                .destination(tenant, id)
                .await
                .unwrap()
                .unwrap()
                .config_generation,
        );
    }
    assert_eq!(generations, vec![2, 2, 3]);
    let clear = DestinationPatch {
        class: Some(DestinationClass::Machine),
        auto_route: Some(true),
        digest_every: Some(None),
        digest_max_items: Some(None),
        default_format: Some(None),
        ..DestinationPatch::default()
    };
    store
        .update_destination(tenant, id, &clear, AuditActor::System, at(2))
        .await
        .unwrap();
    let read = store.destination(tenant, id).await.unwrap().unwrap();
    assert_eq!(
        (read.class, read.auto_route),
        (DestinationClass::Machine, true)
    );
    assert_eq!(
        (
            read.digest_every,
            read.digest_max_items,
            read.default_format
        ),
        (None, None, None)
    );
    assert_eq!((read.name.as_str(), read.config_generation), ("Main", 3));
}

#[tokio::test]
async fn destination_limits_refuse_past_the_plan() {
    let (_backend, store, tenant) = open().await;
    let one = Limits {
        destinations: Cap::AtMost(1),
        ..Limits::default()
    };
    let hook = destination(DestinationKind::Webhook, "https://a.test");
    store
        .create_destination(tenant, &hook, &one, AuditActor::System, NOW)
        .await
        .unwrap();
    let another = destination(DestinationKind::Webhook, "https://b.test");
    assert!(matches!(
        store
            .create_destination(tenant, &another, &one, AuditActor::System, NOW)
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::Destinations,
            max: 1
        }))
    ));
    // A reused id is refused as such, whatever the plan allows.
    assert!(matches!(
        store
            .create_destination(tenant, &hook, &one, AuditActor::System, NOW)
            .await,
        Err(StoreError::Conflict)
    ));
    let discord_only = Limits {
        destination_kinds: DestinationKinds::none().with(DestinationKind::DiscordWebhook),
        ..Limits::default()
    };
    assert!(matches!(
        store
            .create_destination(tenant, &another, &discord_only, AuditActor::System, NOW)
            .await,
        Err(StoreError::Limit(LimitExceeded {
            kind: LimitKind::DestinationKind(DestinationKind::Webhook),
            max: 0
        }))
    ));
    assert_eq!(store.destinations(tenant).await.unwrap().len(), 1);
}

#[tokio::test]
async fn active_destinations_leave_out_suspended_tenants_and_inactive_destinations() {
    let (_backend, store, tenant) = open().await;
    let other = other_tenant(&store).await;
    let limits = Limits::default();
    let hook = destination(DestinationKind::Webhook, "https://a.test");
    let (ours, _) = store
        .create_destination(tenant, &hook, &limits, AuditActor::System, NOW)
        .await
        .unwrap();
    let (paused, _) = store
        .create_destination(
            tenant,
            &destination(DestinationKind::Webhook, "https://a.test"),
            &limits,
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    store
        .create_destination(
            other,
            &destination(DestinationKind::Webhook, "https://a.test"),
            &limits,
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    let pause = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: Some("paused by its owner".parse().unwrap()),
    };
    store
        .set_destination_status(tenant, paused, &pause, AuditActor::System, at(1))
        .await
        .unwrap();
    let read = store.destination(tenant, paused).await.unwrap().unwrap();
    assert_eq!(
        (read.status, read.status_reason),
        (pause.status, pause.reason)
    );
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.execute(
                "UPDATE tenants SET status = 'suspended' WHERE slug = 'other'",
                [],
            )
            .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap();
    let active: Vec<(_, DestinationId)> = store
        .active_destinations()
        .await
        .unwrap()
        .into_iter()
        .map(|destination| (destination.tenant, destination.id))
        .collect();
    assert_eq!(active, vec![(tenant, ours)]);
}

#[tokio::test]
async fn deleting_a_destination_clears_the_ops_setting_and_deletes_its_mutes() {
    let (_backend, store, tenant) = open().await;
    let hook = destination(DestinationKind::Webhook, "https://a.test");
    let (id, _) = store
        .create_destination(tenant, &hook, &Limits::default(), AuditActor::System, NOW)
        .await
        .unwrap();
    let ops = TenantSettingsPatch {
        ops_destination: Some(Some(id)),
        ..TenantSettingsPatch::default()
    };
    store
        .update_tenant_settings(tenant, &ops, NOW)
        .await
        .unwrap();
    let mute = |target| MuteBody {
        subject: MuteSubject::SourceKind(polyzing_core::event::envelope::SourceKind::Chain),
        target,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    store
        .create_mute(tenant, &mute(MuteTarget::Destination(id)), NOW)
        .await
        .unwrap();
    store
        .create_mute(tenant, &mute(MuteTarget::Human), NOW)
        .await
        .unwrap();
    store
        .delete_destination(tenant, id, AuditActor::System, at(1))
        .await
        .unwrap();
    assert_eq!(store.destination(tenant, id).await.unwrap(), None);
    assert_eq!(
        store.tenant_settings(tenant).await.unwrap().ops_destination,
        None
    );
    let left: Vec<_> = store
        .mutes(tenant, NOW)
        .await
        .unwrap()
        .into_iter()
        .map(|mute| mute.body.target)
        .collect();
    assert_eq!(left, vec![MuteTarget::Human]);
    assert!(matches!(
        store
            .delete_destination(tenant, id, AuditActor::System, at(2))
            .await,
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn a_digest_cadence_outside_5_minutes_to_24_hours_is_refused() {
    let (_backend, store, tenant) = open().await;
    for every in [Duration::from_secs(299), Duration::from_secs(86_401)] {
        let mut new = destination(DestinationKind::DiscordWebhook, "discord/1");
        new.digest_every = Some(every);
        assert!(matches!(
            store
                .create_destination(tenant, &new, &Limits::default(), AuditActor::System, NOW)
                .await,
            Err(StoreError::Backend(_))
        ));
    }
    assert_eq!(
        query_i64(&store, "SELECT count(*) FROM destinations").await,
        0
    );
    let revision = store.config_revision(tenant).await.unwrap();
    assert_eq!(revision.get(), 0);
}
