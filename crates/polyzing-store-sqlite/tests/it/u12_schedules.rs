//! U12: schedules and tenant settings.

use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{DestinationId, ScheduleId, TenantId};
use polyzing_core::schedule::{QuietBehaviour, QuietSchedule};
use polyzing_core::severity::Severity;
use polyzing_store::auth::AuditActor;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{
    DestinationStore, NewSchedule, ScheduleStore, TenantSettings, TenantSettingsPatch,
    TenantSettingsStore,
};
use polyzing_store::tenancy::TenantStore;

use crate::u12_destinations::destination;
use crate::u12_rules::{NOW, at, open, other_tenant};

#[cfg(test)]
fn schedule(name: &str) -> NewSchedule {
    NewSchedule {
        name: name.parse().unwrap(),
        schedule: QuietSchedule::new("UTC", Vec::new(), QuietBehaviour::Skip, Severity::Critical)
            .unwrap(),
    }
}

#[tokio::test]
async fn schedules_round_trip_and_unknown_ones_are_not_found() {
    let (_backend, store, tenant) = open().await;
    let (id, _) = store
        .create_schedule(tenant, &schedule("Night"), NOW)
        .await
        .unwrap();
    store
        .update_schedule(tenant, id, &schedule("Nights"), at(1))
        .await
        .unwrap();
    let read = store.schedule(tenant, id).await.unwrap().unwrap();
    assert_eq!(
        (read.id, read.name.as_str(), read.created_at),
        (id, "Nights", NOW)
    );
    assert_eq!(store.schedules(tenant).await.unwrap(), vec![read]);
    let unknown = ScheduleId::new(NOW);
    assert!(matches!(
        store
            .update_schedule(tenant, unknown, &schedule("x"), NOW)
            .await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.delete_schedule(tenant, unknown, NOW).await,
        Err(StoreError::NotFound)
    ));
    store.delete_schedule(tenant, id, at(2)).await.unwrap();
    assert_eq!(store.schedule(tenant, id).await.unwrap(), None);
}

#[tokio::test]
async fn the_default_schedule_cannot_be_deleted_until_cleared() {
    let (_backend, store, tenant) = open().await;
    let (id, _) = store
        .create_schedule(tenant, &schedule("Night"), NOW)
        .await
        .unwrap();
    let set = TenantSettingsPatch {
        default_quiet_schedule: Some(Some(id)),
        ..TenantSettingsPatch::default()
    };
    store
        .update_tenant_settings(tenant, &set, NOW)
        .await
        .unwrap();
    assert!(matches!(
        store.delete_schedule(tenant, id, at(1)).await,
        Err(StoreError::Conflict)
    ));
    let clear = TenantSettingsPatch {
        default_quiet_schedule: Some(None),
        ..TenantSettingsPatch::default()
    };
    store
        .update_tenant_settings(tenant, &clear, at(2))
        .await
        .unwrap();
    store.delete_schedule(tenant, id, at(3)).await.unwrap();
}

#[tokio::test]
async fn settings_change_only_what_the_patch_names_and_refuse_foreign_rows() {
    let (_backend, store, tenant) = open().await;
    let other = other_tenant(&store).await;
    let limits = Limits::default();
    let hook = destination(DestinationKind::Webhook, "https://a.test");
    let (ours, _) = store
        .create_destination(tenant, &hook, &limits, AuditActor::System, NOW)
        .await
        .unwrap();
    let (theirs, _) = store
        .create_destination(
            other,
            &destination(DestinationKind::Webhook, "https://a.test"),
            &limits,
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    let (night, _) = store
        .create_schedule(tenant, &schedule("Night"), NOW)
        .await
        .unwrap();
    let (their_night, _) = store
        .create_schedule(other, &schedule("Night"), NOW)
        .await
        .unwrap();
    let both = TenantSettingsPatch {
        ops_destination: Some(Some(ours)),
        default_quiet_schedule: Some(Some(night)),
    };
    store
        .update_tenant_settings(tenant, &both, NOW)
        .await
        .unwrap();
    let ops_only = TenantSettingsPatch {
        ops_destination: Some(None),
        ..TenantSettingsPatch::default()
    };
    let before = store.config_revision(tenant).await.unwrap();
    let after = store
        .update_tenant_settings(tenant, &ops_only, at(1))
        .await
        .unwrap();
    assert_eq!(after.get(), before.get() + 1);
    let expected = TenantSettings {
        ops_destination: None,
        default_quiet_schedule: Some(night),
    };
    assert_eq!(store.tenant_settings(tenant).await.unwrap(), expected);
    for patch in [
        TenantSettingsPatch {
            ops_destination: Some(Some(theirs)),
            ..TenantSettingsPatch::default()
        },
        TenantSettingsPatch {
            ops_destination: Some(Some(DestinationId::new(NOW))),
            ..TenantSettingsPatch::default()
        },
        TenantSettingsPatch {
            default_quiet_schedule: Some(Some(their_night)),
            ..TenantSettingsPatch::default()
        },
    ] {
        assert!(matches!(
            store.update_tenant_settings(tenant, &patch, at(2)).await,
            Err(StoreError::NotFound)
        ));
    }
    assert_eq!(store.tenant_settings(tenant).await.unwrap(), expected);
    assert_eq!(store.config_revision(tenant).await.unwrap(), after);
    let unknown = TenantId::new(at(3));
    assert!(matches!(
        store.tenant_settings(unknown).await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store
            .update_tenant_settings(unknown, &ops_only, at(3))
            .await,
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn a_destination_takes_only_its_tenants_schedule() {
    let (_backend, store, tenant) = open().await;
    let other = other_tenant(&store).await;
    let (theirs, _) = store
        .create_schedule(other, &schedule("Night"), NOW)
        .await
        .unwrap();
    let mut hook = destination(DestinationKind::DiscordWebhook, "discord/1");
    hook.quiet_schedule = Some(theirs);
    assert!(matches!(
        store
            .create_destination(tenant, &hook, &Limits::default(), AuditActor::System, NOW)
            .await,
        Err(StoreError::NotFound)
    ));
    let (ours, _) = store
        .create_schedule(tenant, &schedule("Night"), NOW)
        .await
        .unwrap();
    hook.quiet_schedule = Some(ours);
    let (id, _) = store
        .create_destination(tenant, &hook, &Limits::default(), AuditActor::System, NOW)
        .await
        .unwrap();
    assert_eq!(
        store
            .destination(tenant, id)
            .await
            .unwrap()
            .unwrap()
            .quiet_schedule,
        Some(ours)
    );
    assert!(matches!(
        store.delete_schedule(tenant, ours, at(1)).await,
        Err(StoreError::Conflict)
    ));
}
