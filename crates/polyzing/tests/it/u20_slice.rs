//! U20: the M1 slice on the real binary: one POST reaches the fake webhook, the fake Discord
//! webhook and an SSE client, and the inbox lists it live; then "Mute 1 h" on its alert page
//! mutes the Discord route of the next alert while the webhook still receives it.
//!
//! Rules and destinations are created through the API with U25a's helpers. The browser side
//! (login form, inbox page, live tail, mute form) speaks plain HTTP/1.1 over a socket, as the
//! e2e `Client` hands out no session cookie and reads no stream.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_core::clock::{Clock as _, SystemClock};
use polyzing_e2e::app::{Auth, Client, Method};
use polyzing_testkit::fake_discord::FakeDiscord;
use polyzing_testkit::fake_webhook::FakeWebhook;
use polyzing_testkit::sse_client::{SseClient, SseFrame};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::u25a_skeleton::{
    DISCORD_TOKEN, DISCORD_WEBHOOK, PASSWORD, START, TestResult, alert_id, binary, call, configure,
    post_event, received, string,
};

/// How long a delivery, frame or page may take.
const WAIT: Duration = Duration::from_secs(30);

/// The session cookie's name.
const SESSION: &str = "__Host-pz_session";

/// The Owner's browser: its session cookie and the CSRF token the inbox page carries.
struct Browser {
    addr: SocketAddr,
    cookie: String,
    csrf: String,
}

/// An answer to one request, read whole: the status, the head and the body as sent (a chunked
/// body keeps its chunk lines, which no assertion here looks at).
struct Answer {
    status: u16,
    head: String,
    body: String,
}

/// The text between the first `start` and the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let len = text.get(from..)?.find(end)?;
    text.get(from..from + len)
}

/// Posts `body` as a form to `path` from the instance's own origin, with `headers`.
async fn post_form(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> TestResult<Answer> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nConnection: close\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let mut stream = timeout(WAIT, TcpStream::connect(addr)).await??;
    timeout(WAIT, stream.write_all(request.as_bytes())).await??;
    let mut answer = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut answer)).await??;
    let answer = String::from_utf8(answer)?;
    let (head, body) = answer.split_once("\r\n\r\n").ok_or("no response head")?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or("no status code")?;
    Ok(Answer {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    })
}

impl Browser {
    /// Logs in through the login form and reads the CSRF token from the inbox.
    async fn login(addr: SocketAddr) -> TestResult<Self> {
        let password = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("password", PASSWORD)
            .finish();
        let answer = post_form(addr, "/login", &[], &password).await?;
        assert_eq!(answer.status, 303, "{}", answer.head);
        let cookie = answer
            .head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, value)| value.trim().split(';').next())
            .find(|pair| pair.starts_with(SESSION))
            .ok_or("login set no session cookie")?
            .to_owned();
        let mut browser = Self {
            addr,
            cookie,
            csrf: String::new(),
        };
        let inbox = browser.page("/").await?;
        browser.csrf = between(&inbox, "hx-headers='{\"X-CSRF-Token\": \"", "\"")
            .ok_or("the inbox has no CSRF token")?
            .to_owned();
        Ok(browser)
    }

    /// The page at `path`.
    async fn page(&self, path: &str) -> TestResult<String> {
        let client = SseClient::connect(self.addr, path, &[("Cookie", &self.cookie)]).await?;
        assert_eq!(client.status(), 200, "{path}");
        Ok(client.body_text().await?)
    }

    /// Opens the stream at `path` as the inbox page's `sse-connect` does.
    async fn stream(&self, path: &str) -> TestResult<SseClient> {
        let client = SseClient::connect(self.addr, path, &[("Cookie", &self.cookie)]).await?;
        assert_eq!(client.status(), 200, "{path}");
        assert_eq!(client.header("content-type"), Some("text/event-stream"));
        Ok(client)
    }

    /// Posts a page form the way htmx does, with the CSRF token in its header.
    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> TestResult<Answer> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        post_form(
            self.addr,
            path,
            &[("Cookie", &self.cookie), ("X-CSRF-Token", &self.csrf)],
            &body,
        )
        .await
    }
}

/// The next frame named `event`, skipping keepalives and other frames.
async fn next_named(stream: &mut SseClient, event: &str) -> TestResult<SseFrame> {
    let deadline = SystemClock.now().saturating_add(WAIT);
    while SystemClock.now() < deadline {
        let frame = timeout(WAIT, stream.next_frame())
            .await??
            .ok_or("the stream ended")?;
        if frame.event.as_deref() == Some(event) {
            return Ok(frame);
        }
    }
    Err(format!("no {event} frame within {WAIT:?}").into())
}

/// A page's link, the HTML entity for `&` undone.
fn link(html: &str, start: &str) -> Option<String> {
    between(html, start, "\"").map(|href| href.replace("&#38;", "&"))
}

/// Waits until `alert`'s deliveries are all settled (neither pending nor being sent) and returns
/// them.
async fn settled(client: &Client, key: &str, alert: &str) -> TestResult<Vec<Value>> {
    let deadline = SystemClock.now().saturating_add(WAIT);
    let path = format!("/v1/alerts/{alert}/deliveries");
    loop {
        let reply = client
            .send(Method::GET, &path, Auth::Key(key), None)
            .await?;
        let rows = reply.json()["deliveries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let busy = |row: &Value| {
            matches!(
                row["status"].as_str(),
                Some("pending" | "leased" | "retrying")
            )
        };
        if !rows.is_empty() && !rows.iter().any(busy) {
            return Ok(rows);
        }
        if SystemClock.now() >= deadline {
            return Err(format!("{alert} did not settle: {}", reply.text()).into());
        }
        SystemClock
            .sleep_until(SystemClock.now().saturating_add(Duration::from_millis(50)))
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_post_reaches_both_webhooks_the_stream_and_the_live_inbox_and_mutes_work() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let fake = FakeWebhook::spawn(Arc::new(SystemClock)).await.unwrap();
    let discord = FakeDiscord::spawn().await.unwrap();
    discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
    let mut serve = binary(&dir, &data)
        .unwrap()
        .env(DISCORD_PROXY, discord.origin())
        .serve("slice")
        .unwrap();
    let addr = serve.listening(START).await.unwrap();
    let token = std::fs::read_to_string(data.join("setup-token")).unwrap();
    let client = Client::new(addr).unwrap();
    client.setup(token.trim_end(), PASSWORD).await.unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let (key, hook_id) = configure(&client, &session, &fake).await.unwrap();
    let reader = call(
        &client,
        Method::POST,
        "/v1/keys",
        Auth::Session(&session),
        json!({"scopes": ["alerts:read"]}),
        201,
    )
    .await
    .unwrap();
    let reader = string(&reader, "key").unwrap();

    // An SSE client of the API, and the Owner's browser on the inbox with its live tail open.
    let bearer = format!("Bearer {reader}");
    let mut api = SseClient::connect(
        addr,
        "/v1/stream?topics=alerts",
        &[("Authorization", &bearer)],
    )
    .await
    .unwrap();
    assert_eq!(api.status(), 200);
    let browser = Browser::login(addr).await.unwrap();
    let inbox = browser.page("/").await.unwrap();
    assert!(inbox.contains("No alerts yet."), "{inbox}");
    let tail = link(&inbox, "sse-connect=\"").unwrap();
    assert!(tail.starts_with("/inbox/stream?after=c1_"), "{tail}");
    let mut live = browser.stream(&tail).await.unwrap();

    // One POST.
    post_event(&client, &key, "deploy-1", 201).await.unwrap();
    let hooks = received(&fake, 1, WAIT).await;
    assert_eq!(hooks.len(), 1, "the webhook received nothing");
    let id = alert_id(&hooks[0]).unwrap();
    let chat = timeout(WAIT, discord.wait_for(1)).await.unwrap();
    assert_eq!(chat.len(), 1);
    assert!(chat[0].json().to_string().contains("deploy-1"));

    let frame = next_named(&mut api, "alert").await.unwrap();
    let payload: Value = serde_json::from_str(frame.data.as_deref().unwrap()).unwrap();
    assert_eq!(payload["alert_id"], id.as_str(), "{payload:#}");
    assert_eq!(payload["type"], "alert.fired");

    let row = next_named(&mut live, "inbox-row").await.unwrap();
    let html = row.data.unwrap();
    assert!(
        html.contains(&format!(
            "<li id=\"alert-{id}\" class=\"alert severity-warn\">"
        )),
        "{html}"
    );
    assert!(html.contains("deploy-1"), "{html}");
    assert!(row.id.unwrap().starts_with("c1_"));
    let inbox = browser.page("/").await.unwrap();
    assert!(
        inbox.contains(&format!("<a href=\"/alerts/{id}\">deploy-1</a>")),
        "{inbox}"
    );
    assert!(!inbox.contains("No alerts yet."));

    // "Mute 1 h" on the alert page: the rule's Human routes, critical spared.
    let page = browser.page(&format!("/alerts/{id}")).await.unwrap();
    assert!(
        page.contains("<button type=\"submit\">Mute 1 h</button>"),
        "{page}"
    );
    let muted = browser
        .post(
            &format!("/alerts/{id}/mute"),
            &[("subject", "rule"), ("duration", "1h"), ("target", "human")],
        )
        .await
        .unwrap();
    assert_eq!(muted.status, 200, "{}", muted.body);
    assert!(
        muted
            .body
            .contains("Muted the rule Deploys on every Human route until"),
        "{}",
        muted.body
    );

    // The next event: the webhook (Machine) still receives, the Discord route is muted.
    post_event(&client, &key, "deploy-2", 201).await.unwrap();
    let hooks = received(&fake, 2, WAIT).await;
    assert_eq!(hooks.len(), 2, "the webhook stopped receiving");
    let second = alert_id(&hooks[1]).unwrap();
    assert_ne!(second, id);
    let rows = settled(&client, &reader, &second).await.unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in &rows {
        let expected = if row["destination_id"] == hook_id.as_str() {
            "sent"
        } else {
            "muted"
        };
        assert_eq!(row["status"], expected, "{rows:?}");
    }
    assert_eq!(discord.received().len(), 1, "Discord got the muted alert");
    let row = next_named(&mut live, "inbox-row").await.unwrap();
    let html = row.data.unwrap();
    assert!(html.contains(&format!("alert-{second}")), "{html}");
    assert!(html.contains("deploy-2"), "{html}");

    // A plain form post, without the token, is refused.
    let plain = post_form(
        addr,
        &format!("/alerts/{id}/mute"),
        &[("Cookie", &browser.cookie)],
        "subject=rule&duration=1h&target=human",
    )
    .await
    .unwrap();
    assert_eq!(plain.status, 403);

    drop((api, live));
    serve.terminate().unwrap();
    let status = serve.exited(Duration::from_secs(15)).await.unwrap();
    assert_eq!(status.code(), Some(0), "{}", serve.output().unwrap());
}
