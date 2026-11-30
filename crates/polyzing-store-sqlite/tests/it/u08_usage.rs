//! U08: usage counters on SQLite: flows add up per UTC day, gauges keep the day's largest sample,
//! a range reads the days it overlaps, and each tenant reads only its own rows.

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::usage::UsageMetric;
use polyzing_store::contract::Backend;
use polyzing_store::contract::alerts::T0;
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store::usage::{
    GaugeSample, UsageIncrement, UsageRow, UsageStore, UtcDay, WrongMetricKind,
};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::usage::sample_gauge;
use polyzing_store_sqlite::writer::WriteLane;

use crate::u06a_writer::{JobError, JobResult};
use crate::u06b_tenancy::SqliteBackend;

const DAY: i64 = 86_400_000;

fn day_start(offset: i64) -> UtcMillis {
    UtcMillis::from_millis(UtcDay::of(T0).start().as_millis() + offset * DAY)
}

fn flow(
    tenant: TenantId,
    metric: UsageMetric,
    at: UtcMillis,
    count: u32,
) -> Result<UsageIncrement, WrongMetricKind> {
    UsageIncrement::new(tenant, metric, at, count)
}

async fn sample(store: &SqliteStore, sample: GaugeSample) -> JobResult<()> {
    store
        .writer()
        .run(WriteLane::Facts, move |tx, _| -> JobResult<()> {
            sample_gauge(tx, &sample).map_err(|_| JobError::Refused("sample"))
        })
        .await
}

#[tokio::test]
async fn flows_add_up_per_day_and_gauges_keep_the_largest_sample() {
    let backend = SqliteBackend::default();
    let store = backend.open().await.unwrap();
    let a = store.ensure_default_tenant(T0).await.unwrap();
    let b = store
        .create_tenant(&TenantSlug::new("b").unwrap(), T0)
        .await
        .unwrap();
    let last_ms = UtcMillis::from_millis(day_start(1).as_millis() - 1);
    store
        .add(&[
            flow(a, UsageMetric::ApiRequests, day_start(0), 2).unwrap(),
            flow(a, UsageMetric::ApiRequests, last_ms, 3).unwrap(),
            flow(a, UsageMetric::ApiRequests, day_start(1), 7).unwrap(),
            flow(b, UsageMetric::ApiRequests, day_start(0), 100).unwrap(),
        ])
        .await
        .unwrap();
    store.add(&[]).await.unwrap();
    for value in [4, 9, 6] {
        sample(
            &store,
            GaugeSample::new(a, UsageMetric::WalletsFollowedMax, day_start(0), value).unwrap(),
        )
        .await
        .unwrap();
    }

    let today = UtcDay::of(T0);
    let next = UtcDay::from_number(today.number() + 1);
    let rows = store.usage(a, day_start(0), day_start(2)).await.unwrap();
    let expected = vec![
        UsageRow {
            day: today,
            metric: UsageMetric::ApiRequests,
            value: 5,
        },
        UsageRow {
            day: today,
            metric: UsageMetric::WalletsFollowedMax,
            value: 9,
        },
        UsageRow {
            day: next,
            metric: UsageMetric::ApiRequests,
            value: 7,
        },
    ];
    assert_eq!(rows, expected);

    // [from, to) reads the days it overlaps: ending at midnight leaves the next day out.
    let first_day = store.usage(a, last_ms, day_start(1)).await.unwrap();
    assert_eq!(first_day.len(), 2);
    let second_day = store
        .usage(
            a,
            day_start(1),
            UtcMillis::from_millis(day_start(1).as_millis() + 1),
        )
        .await
        .unwrap();
    assert_eq!(second_day.len(), 1);
    assert!(
        store
            .usage(a, day_start(1), day_start(1))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .usage(a, day_start(1), day_start(0))
            .await
            .unwrap()
            .is_empty()
    );

    let theirs = store.usage(b, day_start(0), day_start(2)).await.unwrap();
    assert_eq!(
        theirs,
        vec![UsageRow {
            day: today,
            metric: UsageMetric::ApiRequests,
            value: 100
        }]
    );
}
