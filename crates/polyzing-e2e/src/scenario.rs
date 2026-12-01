//! The milestone 1 acceptance scenarios (U26), shared by the in-process and real-binary tests.
//!
//! [`configure`] sets an instance up through its API the way an Owner would: a connector source
//! and its key, a signed webhook (Machine), a Discord webhook (Human) that lets routes mention
//! [`ROLE`], and [`tiered_rule`] routed to both. [`payment`] builds the events that rule
//! matches, whose `usd` amount picks the severity tier. Reads use an API key with
//! `alerts:read`, which, unlike a session, lasts however far a test moves its clock.
//!
//! The waits poll the instance on the host clock with a limit: deliveries go out in real time even
//! when the app runs on a `ManualClock`.

use std::time::Duration;

use polyzing_core::clock::{Clock as _, SystemClock};
use serde_json::{Value, json};

use crate::app::{Auth, Client, HarnessError, Method, Reply, Session};
use crate::quiet::expect;

/// The Owner's password in every scenario.
pub const PASSWORD: &str = "correct horse battery staple";

/// The Discord role the Discord destination allows, which [`both_routes`] mentions from critical
/// up.
pub const ROLE: &str = "1100000000000000026";

/// The kind of the events [`payment`] builds.
pub const PAYMENT: &str = "app.payment";

/// How often a wait looks again.
const POLL: Duration = Duration::from_millis(50);

/// Delivery statuses an actor has not settled yet.
const BUSY: [&str; 3] = ["pending", "leased", "retrying"];

/// What [`configure`] made.
#[derive(Clone, Debug)]
pub struct Setup {
    /// The connector source's id.
    pub source: String,
    /// The key that posts its events.
    pub key: String,
    /// A key with `alerts:read`.
    pub reader: String,
    /// The signed webhook destination's id.
    pub hook: String,
    /// Its signing secret.
    pub secret: String,
    /// The Discord webhook destination's id.
    pub chat: String,
    /// The tiered rule's id.
    pub rule: String,
}

impl Setup {
    /// Reads as the reader key.
    #[must_use]
    pub fn reading(&self) -> Auth<'_> {
        Auth::Key(&self.reader)
    }
}

/// The URL an Owner pastes for the Discord webhook `id` with `token`.
#[must_use]
pub fn discord_url(id: u64, token: &str) -> String {
    format!("https://discord.com/api/webhooks/{id}/{token}")
}

/// A connector rule named `name` on `source`'s `app.*` events with severity tiers: `critical`
/// from 1,000,000 USD, `error` from 10,000 USD, `warn` otherwise (an event without a `usd`
/// amount matches no tier), routed by `routes`.
#[must_use]
pub fn tiered_rule(name: &str, source: &str, routes: &Value) -> Value {
    let tier = |from: &str, level: &str| json!({"when": {"field": "event.amount.usd", "op": "gte", "value": from}, "level": level});
    json!({
        "schema": "polyzing.rule/v1",
        "name": name,
        "trigger": {"kind": "connector", "sources": {"ids": [source]}, "event_kinds": ["app.*"]},
        "severity": {"default": "warn", "tiers": [tier("1000000", "critical"), tier("10000", "error")]},
        "routes": routes,
    })
}

/// Routes to the webhook `hook` and the Discord webhook `chat`, the Discord one mentioning
/// [`ROLE`] from critical up.
#[must_use]
pub fn both_routes(hook: &str, chat: &str) -> Value {
    json!([
        {"destination": hook},
        {"destination": chat, "mention": {"roles": [ROLE], "min_severity": "critical"}},
    ])
}

/// `POST path` of `body` as the Owner of `session`, expecting 201.
async fn created(
    client: &Client,
    session: &Session,
    path: &str,
    body: Value,
) -> Result<Value, HarnessError> {
    expect(client, session, (Method::POST, path), &body, 201).await
}

fn text(value: &Value, field: &str) -> Result<String, HarnessError> {
    value[field]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| HarnessError::Unexpected(format!("no {field} in {value}")))
}

/// Configures the instance (see the module docs) as the Owner of `session`: `webhook` is the
/// signed webhook's URL and `discord` the Discord webhook's.
///
/// # Errors
///
/// [`HarnessError`] when a call fails or answers otherwise than expected.
pub async fn configure(
    client: &Client,
    session: &Session,
    webhook: &str,
    discord: &str,
) -> Result<Setup, HarnessError> {
    let source = text(
        &created(client, session, "/v1/sources", json!({"name": "payments"})).await?,
        "id",
    )?;
    let key = created(
        client,
        session,
        "/v1/keys",
        json!({"scopes": ["events:write"], "source": source}),
    )
    .await?;
    let reader = created(
        client,
        session,
        "/v1/keys",
        json!({"scopes": ["alerts:read"]}),
    )
    .await?;
    let hook = created(
        client,
        session,
        "/v1/destinations",
        json!({"kind": "webhook", "name": "Receiver", "config": {"url": webhook}}),
    )
    .await?;
    let chat = created(
        client,
        session,
        "/v1/destinations",
        json!({
            "kind": "discord_webhook",
            "name": "Chat",
            "config": {"url": discord},
            "mentions": {"roles": [ROLE]},
        }),
    )
    .await?;
    let (hook_id, chat_id) = (text(&hook, "id")?, text(&chat, "id")?);
    let rule = tiered_rule("Payments", &source, &both_routes(&hook_id, &chat_id));
    let rule = created(client, session, "/v1/rules", rule).await?;
    Ok(Setup {
        source,
        key: text(&key, "key")?,
        reader: text(&reader, "key")?,
        hook: hook_id,
        secret: text(&hook, "secret")?,
        chat: chat_id,
        rule: text(&rule, "id")?,
    })
}

/// An `app.payment` event of `usd` dollars, titled and deduplicated by `key`.
#[must_use]
pub fn payment(key: &str, usd: &str) -> Value {
    json!({"kind": PAYMENT, "title": key, "dedup_key": key, "amounts": {"usd": usd}})
}

/// Posts `body` to `/v1/events` with the ingest key `key`.
///
/// # Errors
///
/// [`HarnessError::Http`] when no answer came.
pub async fn ingest(client: &Client, key: &str, body: &Value) -> Result<Reply, HarnessError> {
    client
        .send(Method::POST, "/v1/events", Auth::Key(key), Some(body))
        .await
}

/// Posts `body` with `key` and expects `status`, returning the JSON answer.
///
/// # Errors
///
/// [`HarnessError`] when no answer came or the status differs.
pub async fn ingested(
    client: &Client,
    key: &str,
    body: &Value,
    status: u16,
) -> Result<Value, HarnessError> {
    answered("/v1/events", &ingest(client, key, body).await?, status)
}

/// `GET path` with `auth`, expecting 200.
///
/// # Errors
///
/// [`HarnessError`] when no answer came or it is not 200.
pub async fn get(client: &Client, path: &str, auth: Auth<'_>) -> Result<Reply, HarnessError> {
    let reply = client.send(Method::GET, path, auth, None).await?;
    answered(path, &reply, 200)?;
    Ok(reply)
}

fn answered(path: &str, reply: &Reply, status: u16) -> Result<Value, HarnessError> {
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

/// Calls `probe` until it finds something, at most `limit` of real time.
///
/// # Errors
///
/// `probe`'s error, or [`HarnessError::Unexpected`] naming `what` and the last thing `probe`
/// saw after `limit`.
pub async fn wait_for<T>(
    limit: Duration,
    what: &str,
    mut probe: impl AsyncFnMut() -> Result<Result<T, String>, HarnessError>,
) -> Result<T, HarnessError> {
    let deadline = SystemClock.now().saturating_add(limit);
    loop {
        let seen = match probe().await? {
            Ok(found) => return Ok(found),
            Err(seen) => seen,
        };
        if SystemClock.now() >= deadline {
            return Err(HarnessError::Unexpected(format!(
                "no {what} within {limit:?}; last saw {seen}"
            )));
        }
        SystemClock
            .sleep_until(SystemClock.now().saturating_add(POLL))
            .await;
    }
}

/// `alert`'s delivery rows, by transition, then destination.
///
/// # Errors
///
/// [`HarnessError`] when the read fails.
pub async fn deliveries(
    client: &Client,
    auth: Auth<'_>,
    alert: &str,
) -> Result<Vec<Value>, HarnessError> {
    let path = format!("/v1/alerts/{alert}/deliveries");
    let rows = get(client, &path, auth).await?.json();
    rows["deliveries"]
        .as_array()
        .cloned()
        .ok_or_else(|| HarnessError::Unexpected(format!("{path}: {rows}")))
}

/// Waits up to `limit` until `alert` has `count` delivery rows and an actor settled each, and
/// returns them.
///
/// # Errors
///
/// [`HarnessError`] when a read fails or the rows do not settle in time.
pub async fn settled(
    client: &Client,
    auth: Auth<'_>,
    alert: &str,
    count: usize,
    limit: Duration,
) -> Result<Vec<Value>, HarnessError> {
    wait_for(limit, "settled deliveries", async || {
        let rows = deliveries(client, auth, alert).await?;
        let busy = rows
            .iter()
            .any(|row| BUSY.iter().any(|status| row["status"] == *status));
        Ok(if rows.len() == count && !busy {
            Ok(rows)
        } else {
            Err(format!("{rows:?}"))
        })
    })
    .await
}

/// The status of `destination`'s row among `rows`, the first when there are several.
#[must_use]
pub fn status_of<'a>(rows: &'a [Value], destination: &str) -> Option<&'a str> {
    rows.iter()
        .find(|row| row["destination_id"] == destination)
        .and_then(|row| row["status"].as_str())
}

/// Every alert transition committed so far, in commit order, read page by page.
///
/// # Errors
///
/// [`HarnessError`] when a read fails.
pub async fn transitions(client: &Client, auth: Auth<'_>) -> Result<Vec<Value>, HarnessError> {
    let mut all = Vec::new();
    let mut path = "/v1/alerts?limit=1000".to_owned();
    loop {
        let page = get(client, &path, auth).await?.json();
        all.extend(page["alerts"].as_array().into_iter().flatten().cloned());
        if page["more"] != true {
            return Ok(all);
        }
        path = format!("/v1/alerts?limit=1000&after={}", text(&page, "next")?);
    }
}

/// Waits up to `limit` for a transition whose facts carry `value` at `fact` and returns the
/// first.
///
/// # Errors
///
/// [`HarnessError`] when a read fails or none comes in time.
pub async fn transition_with(
    client: &Client,
    auth: Auth<'_>,
    (fact, value): (&str, &str),
    limit: Duration,
) -> Result<Value, HarnessError> {
    wait_for(limit, "matching transition", async || {
        let all = transitions(client, auth).await?;
        Ok(all
            .iter()
            .find(|transition| transition["facts"][fact] == value)
            .cloned()
            .ok_or_else(|| format!("{} transitions", all.len())))
    })
    .await
}
