//! Quiet-hours and digest scenarios under `ManualClock` (A §7.7).
//!
//! [`configure`] sets an instance up through its API the way an Owner would: a connector source
//! and key, a signed webhook (Machine) and a Discord webhook (Human), a nightly schedule made the
//! tenant default, and one connector rule routed to both. [`close_due_windows`] closes due digest
//! windows straight on the database of a stopped instance, which is what a crash between a
//! window's close and its send leaves behind.

use std::path::Path;
use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_delivery::digest::{Closing, close_window};
use polyzing_store::error::StoreError;
use polyzing_store::outbox::DeliveryQueue as _;
use polyzing_store_sqlite::store::SqliteStore;
use serde_json::{Value, json};

use crate::app::{Auth, Client, HarnessError, Method, Reply, Session};

/// A schedule named `name` in UTC, quiet from `start` to `end` (`HH:MM`) every day, with
/// `behaviour` (`skip`, `digest` or `silent`) below critical.
#[must_use]
pub fn every_day(name: &str, start: &str, end: &str, behaviour: &str) -> Value {
    let days: Vec<Value> = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        .iter()
        .map(|day| json!({"day": day, "ranges": [{"start": start, "end": end}]}))
        .collect();
    json!({"name": name, "tz": "UTC", "days": days, "behaviour": behaviour})
}

/// What [`configure`] made.
#[derive(Clone, Debug)]
pub struct Configured {
    /// The connector key that posts events.
    pub key: String,
    /// The webhook destination's signing secret.
    pub secret: String,
    /// The schedule's id.
    pub schedule: String,
}

/// Sends `method path` with `body` as the Owner and expects `status`.
///
/// # Errors
///
/// [`HarnessError`] when no answer came or the status differs.
pub async fn expect(
    client: &Client,
    session: &Session,
    (method, path): (Method, &str),
    body: &Value,
    status: u16,
) -> Result<Value, HarnessError> {
    let reply = client
        .send(method, path, Auth::Session(session), Some(body))
        .await?;
    checked(path, &reply, status)
}

fn checked(path: &str, reply: &Reply, status: u16) -> Result<Value, HarnessError> {
    if reply.status == status {
        Ok(reply.json())
    } else {
        Err(HarnessError::Unexpected(format!(
            "{path}: expected {status}, got {}: {}",
            reply.status,
            reply.text()
        )))
    }
}

fn text(value: &Value, field: &str) -> Result<String, HarnessError> {
    value[field]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| HarnessError::Unexpected(format!("no {field} in {value}")))
}

/// Configures the instance (see the module docs): `webhook` is the signed webhook's URL, `discord`
/// the Discord webhook URL, and `schedule` the tenant's default quiet hours.
///
/// # Errors
///
/// [`HarnessError`] when a call fails or answers otherwise than expected.
pub async fn configure(
    client: &Client,
    session: &Session,
    webhook: &str,
    discord: &str,
    schedule: &Value,
) -> Result<Configured, HarnessError> {
    let source = expect(
        client,
        session,
        (Method::POST, "/v1/sources"),
        &json!({"name": "quiet"}),
        201,
    )
    .await?;
    let source = text(&source, "id")?;
    let key = expect(
        client,
        session,
        (Method::POST, "/v1/keys"),
        &json!({"scopes": ["events:write"], "source": source}),
        201,
    )
    .await?;
    let hook = expect(
        client,
        session,
        (Method::POST, "/v1/destinations"),
        &json!({"kind": "webhook", "name": "Receiver", "config": {"url": webhook}}),
        201,
    )
    .await?;
    let chat = expect(
        client,
        session,
        (Method::POST, "/v1/destinations"),
        &json!({"kind": "discord_webhook", "name": "Chat", "config": {"url": discord}}),
        201,
    )
    .await?;
    let created = expect(
        client,
        session,
        (Method::POST, "/v1/schedules"),
        schedule,
        201,
    )
    .await?;
    let schedule = text(&created, "id")?;
    expect(
        client,
        session,
        (Method::PATCH, "/v1/tenant"),
        &json!({"default_quiet_schedule": schedule}),
        200,
    )
    .await?;
    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "Deploys",
        "trigger": {"kind": "connector", "sources": {"ids": [source]}, "event_kinds": ["app.*"]},
        "severity": "from_event",
        "routes": [{"destination": hook["id"]}, {"destination": chat["id"]}],
    });
    expect(client, session, (Method::POST, "/v1/rules"), &rule, 201).await?;
    Ok(Configured {
        key: text(&key, "key")?,
        secret: text(&hook, "secret")?,
        schedule,
    })
}

/// Posts a `warn` `app.deploy` event titled `title` with `key` and expects it created.
///
/// # Errors
///
/// [`HarnessError`] when the post fails or is not created.
pub async fn post_event(client: &Client, key: &str, title: &str) -> Result<Value, HarnessError> {
    let event =
        json!({"kind": "app.deploy", "title": title, "severity": "warn", "dedup_key": title});
    let reply = client
        .send(Method::POST, "/v1/events", Auth::Key(key), Some(&event))
        .await?;
    checked("/v1/events", &reply, 201)
}

/// Opens the stopped instance's database at `database` and closes every digest window due at
/// `clock`'s time, as the closer would, then closes the database without sending anything.
///
/// # Errors
///
/// The store's error.
pub async fn close_due_windows(
    database: &Path,
    clock: Arc<dyn Clock>,
) -> Result<Vec<Closing>, StoreError> {
    let now = clock.now();
    let store = SqliteStore::open(database, clock).await?;
    let mut closed = Vec::new();
    for due in store.due_digests(now).await? {
        closed.push(close_window(&store, &due, now).await?);
    }
    store.close().await?;
    Ok(closed)
}
