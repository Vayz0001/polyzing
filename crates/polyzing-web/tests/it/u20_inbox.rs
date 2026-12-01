//! U20: the inbox, its live tail and the alert page, through the real router and layers over the
//! real SQLite store (U18's harness), with a browser session and its CSRF token.

use std::collections::HashSet;
use std::time::Duration;

use axum::body::{Body, BodyDataStream, to_bytes};
use axum::http::header::AUTHORIZATION;
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use polyzing_core::crypto::PasswordHash;
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::delivery_id;
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{AlertId, DestinationId, EventId, RuleId, Seq, SourceId};
use polyzing_core::rules::ast::{MuteSubject, MuteTarget};
use polyzing_core::rules::policy::RouteOutcome;
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertOrigin, NewAlert};
use polyzing_store::auth::{
    ApiScope, AuditActor, NewSource, SourceName, SourceStore as _, UserStore as _,
};
use polyzing_store::batch::{BatchItem, BatchLane};
use polyzing_store::rules::{
    AllowedMentions, DestinationStore as _, MuteStore as _, NewDestination, NewSchedule,
    RuleStore as _, ScheduleStore as _, SealedConfig, TenantSettingsPatch,
    TenantSettingsStore as _,
};
use serde_json::Value;
use tokio::time::timeout;
use tower::ServiceExt as _;

use crate::u18_pull::{Fired, Harness, NOW, TestResult};

const PASSWORD: &str = "correct horse battery staple";
const SITE: &str = "http://localhost:18080";
const HOST_NAME: &str = "localhost:18080";
const SESSION: &str = "__Host-pz_session";

/// Text a connector could send as a title: markup and Discord mentions.
const HOSTILE: &str = "<script>alert(1)</script> <@&123> @everyone";

/// How long a test waits for a frame that should come, in real time.
const PATIENCE: Duration = Duration::from_secs(10);

/// A logged-in browser: its session cookie and the CSRF token its pages carry.
struct Browser {
    cookie: String,
    csrf: String,
}

/// An answer read whole.
struct Page {
    status: StatusCode,
    html: String,
}

/// Creates the Owner and logs in.
async fn login(h: &Harness) -> TestResult<Browser> {
    let hash = PasswordHash::hash(&PASSWORD.to_owned().into())?;
    h.store
        .create_owner(h.tenant, &hash, AuditActor::System, NOW)
        .await?;
    let request = Request::post("/login")
        .header("host", HOST_NAME)
        .header("origin", SITE)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "password={}",
            PASSWORD.replace(' ', "+")
        )))?;
    let response = h.app.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookie = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .find(|pair| pair.starts_with(SESSION))
        .ok_or("no session cookie")?
        .to_owned();
    let mut browser = Browser {
        cookie,
        csrf: String::new(),
    };
    let page = get(h, &browser, "/").await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    browser.csrf = between(&page.html, "hx-headers='{\"X-CSRF-Token\": \"", "\"")
        .ok_or("no CSRF token")?
        .to_owned();
    Ok(browser)
}

/// The text between the first `start` and the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let len = text.get(from..)?.find(end)?;
    text.get(from..from + len)
}

async fn send(h: &Harness, request: Request<Body>) -> TestResult<Page> {
    let response = h.app.clone().oneshot(request).await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), 8 * 1024 * 1024).await?;
    Ok(Page {
        status,
        html: String::from_utf8_lossy(&body).into_owned(),
    })
}

async fn get(h: &Harness, browser: &Browser, path: &str) -> TestResult<Page> {
    let request = Request::get(path)
        .header("host", HOST_NAME)
        .header("cookie", &browser.cookie)
        .body(Body::empty())?;
    send(h, request).await
}

/// A form post as htmx sends it, with the CSRF header when `csrf` is set.
async fn post(
    h: &Harness,
    browser: &Browser,
    path: &str,
    fields: &[(&str, &str)],
    csrf: bool,
) -> TestResult<Page> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let mut request = Request::post(path)
        .header("host", HOST_NAME)
        .header("origin", SITE)
        .header("cookie", &browser.cookie)
        .header("content-type", "application/x-www-form-urlencoded");
    if csrf {
        request = request.header("x-csrf-token", &browser.csrf);
    }
    send(h, request.body(Body::from(body))?).await
}

/// The alert ids of the rows of a page, top to bottom.
fn row_ids(html: &str) -> Vec<String> {
    html.split("<li id=\"alert-")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(ToOwned::to_owned)
        .collect()
}

/// A page's link, HTML entities for `&` undone.
fn link(html: &str, start: &str) -> Option<String> {
    between(html, start, "\"").map(|href| href.replace("&#38;", "&").replace("&amp;", "&"))
}

/// A new alert of the default tenant, as U18's harness makes it, with `title` in its facts.
fn alert_titled(h: &Harness, rule: RuleId, severity: Severity, title: &str) -> (AlertId, NewAlert) {
    let (id, _, mut alert) = h.new_alert(h.tenant, rule, severity, AlertOrigin::Rule);
    alert
        .fired
        .facts
        .insert("title".to_owned(), Value::from(title));
    (id, alert)
}

/// Creates the rule "Deploys" on `source` through the API, as the Owner.
async fn create_rule(h: &Harness, browser: &Browser, source: SourceId) -> TestResult<RuleId> {
    let rule = serde_json::json!({
        "schema": "polyzing.rule/v1",
        "name": "Deploys",
        "trigger": {"kind": "connector", "sources": {"ids": [source.to_string()]}},
        "severity": "from_event",
        "routes": [],
    });
    let request = Request::post("/v1/rules")
        .header("host", HOST_NAME)
        .header("origin", SITE)
        .header("cookie", &browser.cookie)
        .header("x-csrf-token", &browser.csrf)
        .header("content-type", "application/json")
        .body(Body::from(rule.to_string()))?;
    let created = send(h, request).await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.html);
    Ok(serde_json::from_str::<Value>(&created.html)?["id"]
        .as_str()
        .ok_or("no rule id")?
        .parse()?)
}

/// A webhook destination named `name`, its config an opaque stand-in.
fn destination(name: &str) -> TestResult<NewDestination> {
    Ok(NewDestination {
        id: DestinationId::new(NOW),
        kind: DestinationKind::Webhook,
        class: DestinationKind::Webhook.default_class(),
        name: name.parse().map_err(|_| "not a destination name")?,
        auto_route: false,
        config: SealedConfig {
            sealed: b"opaque".to_vec(),
            target: "https://hooks.test/a".to_owned(),
        },
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    })
}

/// A committed alert as U18's `Harness::update` takes it: only its id and rule are read.
fn fired(id: AlertId, rule: RuleId) -> Fired {
    Fired {
        id,
        fact: FactKey::event(EventId::new(NOW)),
        rule,
        seq: Seq::ZERO,
    }
}

async fn commit(h: &Harness, alerts: Vec<NewAlert>) -> TestResult {
    h.commit(
        alerts.into_iter().map(BatchItem::Alert).collect(),
        BatchLane::Facts,
    )
    .await?;
    Ok(())
}

fn assert_escaped(html: &str) {
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(!html.contains("<@&123>"), "{html}");
    assert!(
        html.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
        "{html}"
    );
    assert!(html.contains("&#60;@&#38;123&#62; @everyone"), "{html}");
}

#[tokio::test]
async fn an_empty_inbox_shows_the_checklist_in_order_and_opens_the_live_tail() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let page = get(&h, &browser, "/").await.unwrap();
    assert_eq!(page.status, StatusCode::OK);
    let html = &page.html;
    assert!(html.contains("No alerts yet."), "{html}");
    assert!(row_ids(html).is_empty());
    assert!(!html.contains("system-banner"));
    assert!(!html.contains("Older alerts"));
    // A §9: source with its default rule, a Discord webhook or webhook, ops destination, test;
    // remote management needs a TLS reverse proxy.
    let steps = [
        "Add a source with its default rule",
        "Add a Discord webhook or a webhook",
        "Choose an ops destination",
        "Send a test event",
        "needs a TLS reverse proxy",
    ];
    let positions: Vec<usize> = steps
        .iter()
        .map(|step| html.find(step))
        .collect::<Option<_>>()
        .unwrap_or_default();
    assert_eq!(positions.len(), steps.len(), "a step is missing: {html}");
    assert!(positions.is_sorted(), "{positions:?}");
    assert!(!html.contains("(done)"));
    assert!(
        html.contains(
            "<div hx-ext=\"sse\" sse-connect=\"/inbox/stream?after=c1_0000000000000000\">"
        ),
        "{html}"
    );
    assert!(html.contains("sse-swap=\"inbox-row\" hx-swap=\"afterbegin\""));

    // An API key reads no pages.
    let key = h.key(&[ApiScope::AlertsRead]).await.unwrap();
    for path in ["/", "/inbox/stream"] {
        let request = Request::get(path)
            .header(AUTHORIZATION, format!("Bearer {key}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            send(&h, request).await.unwrap().status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn the_checklist_marks_steps_done_and_hides_once_all_are() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let source = h.source("deploys").await.unwrap();
    let page = get(&h, &browser, "/").await.unwrap();
    assert!(
        !page.html.contains("(done)"),
        "a source without its rule is not done"
    );
    let rule = create_rule(&h, &browser, source).await.unwrap();
    let page = get(&h, &browser, "/").await.unwrap();
    assert_eq!(page.html.matches("(done)").count(), 1, "{}", page.html);
    assert!(
        page.html
            .contains("<s>Add a source with its default rule</s>")
    );

    // A rule's alert is the test step.
    h.fire(rule, BatchLane::Facts).await.unwrap();
    let page = get(&h, &browser, "/").await.unwrap();
    assert!(
        page.html.contains("<s>Send a test event</s>"),
        "{}",
        page.html
    );
    assert!(page.html.contains("Getting started"));
}

#[tokio::test]
async fn one_alert_is_listed_with_its_badges_escaped_and_links_to_its_page() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let rule = RuleId::new(NOW);
    let (id, mut alert) = alert_titled(&h, rule, Severity::Warn, HOSTILE);
    alert.origin = AlertOrigin::Test;
    alert.finality = Finality::Pending;
    // Muted and filtered only: nobody was notified.
    alert
        .deliveries
        .retain(|row| !matches!(row.decision.outcome, RouteOutcome::Pending(_)));
    commit(&h, vec![alert]).await.unwrap();

    let page = get(&h, &browser, "/").await.unwrap();
    assert_eq!(page.status, StatusCode::OK);
    let html = &page.html;
    assert_eq!(row_ids(html), [id.to_string()]);
    assert!(!html.contains("inbox-empty"), "{html}");
    assert!(
        html.contains(&format!("<a href=\"/alerts/{id}\">")),
        "{html}"
    );
    assert!(html.contains("<span class=\"severity\">warn</span>"));
    for badge in ["all routes muted or skipped", "pending finality", "test"] {
        assert!(
            html.contains(&format!("<span class=\"badge\">{badge}</span>")),
            "{badge}: {html}"
        );
    }
    assert!(!html.contains(">corrected<"));
    assert!(!html.contains(">delayed<"));
    assert_escaped(html);

    // The alert page: facts, transitions, deliveries with reasons, mutes.
    let detail = get(&h, &browser, &format!("/alerts/{id}")).await.unwrap();
    assert_eq!(detail.status, StatusCode::OK);
    let html = &detail.html;
    assert_escaped(html);
    assert!(html.contains("<dt>title</dt>"), "{html}");
    assert!(html.contains("alert.fired"));
    assert!(html.contains("muted<br><small>by mute mut_"), "{html}");
    assert!(
        html.contains("filtered<br><small>below the route&#39;s minimum severity"),
        "{html}"
    );
    assert!(html.contains("<button type=\"submit\">Mute 1 h</button>"));
    assert!(html.contains("Critical alerts still get through"));
    assert!(html.contains(&format!("hx-post=\"/alerts/{id}/mute\"")));
    // Only the rule is offered: the facts name no source, wallet or market.
    assert_eq!(html.matches("<option value=\"rule\">").count(), 1);
    assert!(!html.contains("<option value=\"wallet\">"));

    // A correction adds a badge and a transition.
    h.update(&fired(id, rule), 2, BatchLane::Facts)
        .await
        .unwrap();
    let page = get(&h, &browser, "/").await.unwrap();
    assert!(
        page.html.contains("<span class=\"badge\">corrected</span>"),
        "{}",
        page.html
    );
    assert!(page.html.contains("alert.updated"));
    let detail = get(&h, &browser, &format!("/alerts/{id}")).await.unwrap();
    assert!(detail.html.contains("alert.updated"));

    // Another tenant's alert and an id that does not parse are not found.
    let other = h
        .fire_of(
            h.other,
            rule,
            Severity::Warn,
            AlertOrigin::Rule,
            BatchLane::Facts,
        )
        .await
        .unwrap();
    for path in [format!("/alerts/{}", other.id), "/alerts/nope".to_owned()] {
        assert_eq!(
            get(&h, &browser, &path).await.unwrap().status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert_eq!(
        row_ids(&get(&h, &browser, "/").await.unwrap().html),
        [id.to_string()]
    );
}

#[tokio::test]
async fn a_thousand_alerts_page_by_50_newest_first() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let rule = RuleId::new(NOW);
    let mut ids = Vec::new();
    let mut alerts = Vec::new();
    for index in 0..1_000 {
        let (id, alert) = alert_titled(&h, rule, Severity::Info, &format!("alert {index}"));
        ids.push(id.to_string());
        alerts.push(alert);
    }
    commit(&h, alerts).await.unwrap();
    ids.reverse();

    let mut seen = Vec::new();
    let mut path = "/".to_owned();
    let mut pages = 0;
    loop {
        let page = get(&h, &browser, &path).await.unwrap();
        assert_eq!(page.status, StatusCode::OK, "{path}");
        pages += 1;
        let rows = row_ids(&page.html);
        assert!(rows.len() <= 50, "{path}: {}", rows.len());
        // Only the first page is live.
        assert_eq!(page.html.contains("sse-connect"), pages == 1, "{path}");
        seen.extend(rows);
        match link(&page.html, "<a href=\"/?before=") {
            Some(before) => path = format!("/?before={before}"),
            None => break,
        }
        assert!(pages < 30, "paging does not end");
    }
    assert_eq!(pages, 20);
    assert_eq!(seen.len(), 1_000);
    assert_eq!(seen.iter().collect::<HashSet<_>>().len(), 1_000);
    assert_eq!(seen, ids, "newest first, none skipped or repeated");
    // The live tail of the first page starts after the newest row.
    let first = get(&h, &browser, "/").await.unwrap();
    let stream = link(&first.html, "sse-connect=\"").unwrap();
    assert!(stream.starts_with("/inbox/stream?after=c1_"), "{stream}");

    let bad = get(&h, &browser, "/?before=-1").await.unwrap();
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.html);
}

#[tokio::test]
async fn filters_select_by_severity_rule_and_test_and_keep_paging_and_streaming() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let (rule_a, rule_b) = (RuleId::new(NOW), RuleId::new(NOW));
    let (warn, warn_alert) = alert_titled(&h, rule_a, Severity::Warn, "warn of A");
    let (critical, critical_alert) = alert_titled(&h, rule_b, Severity::Critical, "critical of B");
    let (test, mut test_alert) = alert_titled(&h, rule_a, Severity::Error, "test of A");
    test_alert.origin = AlertOrigin::Test;
    commit(&h, vec![warn_alert, critical_alert, test_alert])
        .await
        .unwrap();
    let ids = |page: &Page| row_ids(&page.html);
    let [warn, critical, test] = [warn, critical, test].map(|id| id.to_string());
    let [warn, critical, test] = [warn.as_str(), critical.as_str(), test.as_str()];

    let all = get(&h, &browser, "/").await.unwrap();
    assert_eq!(ids(&all), [test, critical, warn]);
    let page = get(&h, &browser, "/?min_severity=error").await.unwrap();
    assert_eq!(ids(&page), [test, critical]);
    assert!(
        page.html.contains("<option value=\"error\" selected>"),
        "{}",
        page.html
    );
    assert!(page.html.contains("Clear filters"));
    let stream = link(&page.html, "sse-connect=\"").unwrap();
    assert!(
        stream.starts_with("/inbox/stream?min_severity=error&after=c1_"),
        "{stream}"
    );
    let page = get(&h, &browser, &format!("/?rule={rule_a}"))
        .await
        .unwrap();
    assert_eq!(ids(&page), [test, warn]);
    let page = get(&h, &browser, "/?test=hide").await.unwrap();
    assert_eq!(ids(&page), [critical, warn]);
    let page = get(&h, &browser, "/?test=only").await.unwrap();
    assert_eq!(ids(&page), [test]);
    let page = get(&h, &browser, &format!("/?rule={rule_b}&test=only"))
        .await
        .unwrap();
    assert!(ids(&page).is_empty());
    assert!(page.html.contains("No alerts match."));

    for bad in [
        "/?min_severity=loud",
        "/?test=maybe",
        "/?rule=nope",
        "/?colour=red",
        "/?test=all&test=all",
    ] {
        let page = get(&h, &browser, bad).await.unwrap();
        assert_eq!(
            page.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            page.html
        );
    }
}

// --- The live tail ----------------------------------------------------------------------------

/// A live tail's body, read frame by frame.
struct Frames {
    body: BodyDataStream,
    buffer: Vec<u8>,
}

impl Frames {
    /// The next frame that is not a comment. While none has come, the clock moves on in steps
    /// of 100 ms, so the stream's coalesced wakes fire.
    async fn next(&mut self, h: &Harness) -> TestResult<String> {
        for _ in 0..100 {
            while let Some(at) = self.buffer.windows(2).position(|pair| pair == b"\n\n") {
                let frame: Vec<u8> = self.buffer.drain(..at + 2).take(at).collect();
                let frame = String::from_utf8(frame)?;
                if !frame.starts_with(':') {
                    return Ok(frame);
                }
            }
            match timeout(Duration::from_millis(50), self.body.next()).await {
                Ok(Some(chunk)) => self.buffer.extend_from_slice(&chunk?),
                Ok(None) => return Err("the stream ended".into()),
                Err(_) => h.clock.advance(Duration::from_millis(100)),
            }
        }
        Err("no frame came".into())
    }
}

/// The value of the field `name` in a frame, and its data lines joined.
fn field<'a>(frame: &'a str, name: &str) -> Option<&'a str> {
    frame
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
}

fn data(frame: &str) -> String {
    frame
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn open(
    h: &Harness,
    browser: &Browser,
    path: &str,
    last_event_id: Option<&str>,
) -> TestResult<Frames> {
    let mut request = Request::get(path)
        .header("host", HOST_NAME)
        .header("cookie", &browser.cookie);
    if let Some(id) = last_event_id {
        request = request.header("last-event-id", id);
    }
    let response = timeout(
        PATIENCE,
        h.app.clone().oneshot(request.body(Body::empty())?),
    )
    .await??;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    assert_eq!(response.headers()["cache-control"], "no-store");
    Ok(Frames {
        body: response.into_body().into_data_stream(),
        buffer: Vec::new(),
    })
}

#[tokio::test]
async fn the_live_tail_sends_each_new_alert_as_an_inbox_row_fragment() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let rule = RuleId::new(NOW);
    let (before, alert) = alert_titled(&h, rule, Severity::Warn, "listed already");
    commit(&h, vec![alert]).await.unwrap();
    let page = get(&h, &browser, "/").await.unwrap();
    let stream = link(&page.html, "sse-connect=\"").unwrap();
    let mut frames = open(&h, &browser, &stream, None).await.unwrap();

    let (id, alert) = alert_titled(&h, rule, Severity::Warn, HOSTILE);
    commit(&h, vec![alert]).await.unwrap();
    let frame = frames.next(&h).await.unwrap();
    assert_eq!(field(&frame, "event"), Some("inbox-row"), "{frame}");
    let cursor = field(&frame, "id").unwrap().to_owned();
    assert!(cursor.starts_with("c1_"), "{frame}");
    let html = data(&frame);
    assert!(
        html.starts_with(&format!(
            "<li id=\"alert-{id}\" hx-swap-oob=\"delete\"></li><p id=\"inbox-empty\" hx-swap-oob=\"delete\"></p><li id=\"alert-{id}\" class=\"alert severity-warn\">"
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!("<a href=\"/alerts/{id}\">")),
        "{html}"
    );
    assert!(html.trim_end().ends_with("</li>"), "{html}");
    assert_escaped(&html);
    assert!(
        !html.contains(&before.to_string()),
        "the listed alert is not sent again"
    );

    // An update of a listed alert moves its row.
    h.update(&fired(before, rule), 2, BatchLane::Control)
        .await
        .unwrap();
    let frame = frames.next(&h).await.unwrap();
    let html = data(&frame);
    assert!(
        html.starts_with(&format!(
            "<li id=\"alert-{before}\" hx-swap-oob=\"delete\">"
        )),
        "{html}"
    );
    assert!(
        html.contains("<span class=\"badge\">corrected</span>"),
        "{html}"
    );

    // Resuming after the first frame repeats nothing before it.
    drop(frames);
    let mut resumed = open(&h, &browser, "/inbox/stream", Some(&cursor))
        .await
        .unwrap();
    let frame = resumed.next(&h).await.unwrap();
    assert!(
        data(&frame).starts_with(&format!("<li id=\"alert-{before}\"")),
        "{frame}"
    );

    // A cursor that is not ours is refused.
    let request = Request::get("/inbox/stream")
        .header("cookie", &browser.cookie)
        .header("last-event-id", "c1_nope")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&h, request).await.unwrap().status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn the_live_tail_keeps_the_filters_of_its_page() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let rule = RuleId::new(NOW);
    let page = get(&h, &browser, "/?test=hide&min_severity=warn")
        .await
        .unwrap();
    let stream = link(&page.html, "sse-connect=\"").unwrap();
    let mut frames = open(&h, &browser, &stream, None).await.unwrap();
    let (_, mut test_alert) = alert_titled(&h, rule, Severity::Critical, "a test");
    test_alert.origin = AlertOrigin::Test;
    let (_, quiet) = alert_titled(&h, rule, Severity::Info, "too low");
    let (wanted, real) = alert_titled(&h, rule, Severity::Warn, "real");
    commit(&h, vec![test_alert, quiet, real]).await.unwrap();
    let frame = frames.next(&h).await.unwrap();
    assert!(
        data(&frame).contains(&format!("<li id=\"alert-{wanted}\" class")),
        "{frame}"
    );
}

// --- Mutes and the banner ----------------------------------------------------------------------

#[tokio::test]
async fn a_mute_from_the_alert_page_needs_the_csrf_token_and_spares_critical() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    // A stored rule: the page checks what a mute names, as /v1/mutes does.
    let source = h.source("deploys").await.unwrap();
    let rule = create_rule(&h, &browser, source).await.unwrap();
    let chat = h
        .store
        .create_destination(
            h.tenant,
            &destination("Chat").unwrap(),
            &Limits::default(),
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap()
        .0;
    // Routed to Chat and to a destination deleted since.
    let (id, _, mut alert) = h.new_alert(h.tenant, rule, Severity::Warn, AlertOrigin::Rule);
    let first = alert.deliveries.first_mut().unwrap();
    first.destination = chat;
    first.id = delivery_id(first.transition, chat);
    let gone = alert.deliveries[1].destination.to_string();
    commit(&h, vec![alert]).await.unwrap();
    let path = format!("/alerts/{id}/mute");
    let one_hour = [("subject", "rule"), ("duration", "1h"), ("target", "human")];

    // A plain form post carries no token.
    let refused = post(&h, &browser, &path, &one_hour, false).await.unwrap();
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.html);
    assert!(h.store.mutes(h.tenant, NOW).await.unwrap().is_empty());

    let page = post(&h, &browser, &path, &one_hour, true).await.unwrap();
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    assert!(
        page.html
            .contains("<p role=\"alert\">Saved, but the engine did not take the change"),
        "{}",
        page.html
    );
    let mutes = h.store.mutes(h.tenant, NOW).await.unwrap();
    assert_eq!(mutes.len(), 1);
    assert_eq!(mutes[0].body.subject, MuteSubject::Rule(rule));
    assert_eq!(mutes[0].body.target, MuteTarget::Human);
    assert_eq!(mutes[0].body.spare_at, Severity::Critical);
    assert_eq!(
        mutes[0].body.expires_at,
        Some(NOW.saturating_add(Duration::from_secs(3600)))
    );

    // One destination the alert was routed to, forever; a deleted one is not offered.
    let detail = get(&h, &browser, &format!("/alerts/{id}")).await.unwrap();
    assert!(
        detail
            .html
            .contains(&format!("<option value=\"{chat}\">only Chat</option>")),
        "{}",
        detail.html
    );
    assert!(!detail.html.contains(&format!("<option value=\"{gone}\"")));
    let chat_text = chat.to_string();
    let page = post(
        &h,
        &browser,
        &path,
        &[
            ("subject", "rule"),
            ("duration", "forever"),
            ("target", &chat_text),
        ],
        true,
    )
    .await
    .unwrap();
    assert_eq!(page.status, StatusCode::OK);
    // U18's harness has no engine, so the page says the mute is saved but not active yet.
    assert!(
        page.html.contains("Saved, but the engine did not take"),
        "{}",
        page.html
    );
    let mutes = h.store.mutes(h.tenant, NOW).await.unwrap();
    assert_eq!(mutes.len(), 2);
    let made = mutes
        .iter()
        .find(|mute| mute.body.target != MuteTarget::Human)
        .unwrap();
    assert_eq!(made.body.target, MuteTarget::Destination(chat));
    assert_eq!(made.body.expires_at, None);

    // What the alert does not name is refused with a notice, and nothing is saved.
    let stranger = DestinationId::new(NOW).to_string();
    for (fields, message) in [
        (
            [
                ("subject", "rule"),
                ("duration", "1h"),
                ("target", gone.as_str()),
            ],
            "That source or destination does not exist",
        ),
        (
            [
                ("subject", "rule"),
                ("duration", "1h"),
                ("target", stranger.as_str()),
            ],
            "a destination this alert was routed to",
        ),
        (
            [
                ("subject", "wallet"),
                ("duration", "1h"),
                ("target", "human"),
            ],
            "This alert does not name that",
        ),
        (
            [("subject", "rule"), ("duration", "2h"), ("target", "human")],
            "Choose how long to mute",
        ),
    ] {
        let page = post(&h, &browser, &path, &fields, true).await.unwrap();
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.html.contains("<p role=\"alert\">"), "{}", page.html);
        assert!(page.html.contains(message), "{message}: {}", page.html);
    }
    assert_eq!(h.store.mutes(h.tenant, NOW).await.unwrap().len(), 2);

    // An unknown field, or an alert that is not the tenant's.
    let extra = post(
        &h,
        &browser,
        &path,
        &[
            ("subject", "rule"),
            ("duration", "1h"),
            ("target", "human"),
            ("spare_at", "info"),
        ],
        true,
    )
    .await
    .unwrap();
    assert_eq!(extra.status, StatusCode::BAD_REQUEST);
    let other = h
        .fire_of(
            h.other,
            rule,
            Severity::Warn,
            AlertOrigin::Rule,
            BatchLane::Facts,
        )
        .await
        .unwrap();
    let page = post(
        &h,
        &browser,
        &format!("/alerts/{}/mute", other.id),
        &one_hour,
        true,
    )
    .await
    .unwrap();
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert_eq!(h.store.mutes(h.other, NOW).await.unwrap().len(), 0);
}

#[tokio::test]
async fn alert_page_mutes_spare_the_bypass_at_of_the_tenants_default_schedule() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let source = h.source("deploys").await.unwrap();
    let rule = create_rule(&h, &browser, source).await.unwrap();
    let (id, _, alert) = h.new_alert(h.tenant, rule, Severity::Warn, AlertOrigin::Rule);
    commit(&h, vec![alert]).await.unwrap();
    let schedule = serde_json::json!({
        "tz": "UTC",
        "days": [{"day": "mon", "ranges": [{"start": "22:00", "end": "07:00"}]}],
        "behaviour": "silent",
        "bypass_at": "error",
    });
    let new = NewSchedule {
        name: "Nights".parse().unwrap(),
        schedule: serde_json::from_value(schedule).unwrap(),
    };
    let (schedule, _) = h.store.create_schedule(h.tenant, &new, NOW).await.unwrap();
    let patch = TenantSettingsPatch {
        default_quiet_schedule: Some(Some(schedule)),
        ..TenantSettingsPatch::default()
    };
    h.store
        .update_tenant_settings(h.tenant, &patch, NOW)
        .await
        .unwrap();

    let detail = get(&h, &browser, &format!("/alerts/{id}")).await.unwrap();
    assert_eq!(detail.status, StatusCode::OK);
    assert!(
        detail
            .html
            .contains("<p>Error and critical alerts still get through a mute.</p>"),
        "{}",
        detail.html
    );
    assert!(!detail.html.contains("Critical alerts still get through"));
    let one_hour = [("subject", "rule"), ("duration", "1h"), ("target", "human")];
    let path = format!("/alerts/{id}/mute");
    let page = post(&h, &browser, &path, &one_hour, true).await.unwrap();
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    let mutes = h.store.mutes(h.tenant, NOW).await.unwrap();
    assert_eq!(mutes.len(), 1);
    assert_eq!(mutes[0].body.subject, MuteSubject::Rule(rule));
    assert_eq!(mutes[0].body.spare_at, Severity::Error);
}

#[tokio::test]
async fn system_alerts_stay_in_the_banner_until_acknowledged() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let system = h.store.ensure_system_rule(h.tenant, NOW).await.unwrap();
    let alarm = h
        .fire_of(
            h.tenant,
            system,
            Severity::Warn,
            AlertOrigin::Rule,
            BatchLane::Control,
        )
        .await
        .unwrap();
    let page = get(&h, &browser, "/").await.unwrap();
    let banner = between(&page.html, "<section class=\"system-banner\"", "</section>").unwrap();
    assert!(
        banner.contains(&format!("hx-post=\"/v1/alerts/{}/ack\"", alarm.id)),
        "{banner}"
    );
    assert!(banner.contains("hx-trigger=\"htmx:afterRequest from:find button\""));
    // The system rule is no filter choice.
    assert!(!page.html.contains(&format!("<option value=\"{system}\"")));

    let request = Request::post(format!("/v1/alerts/{}/ack", alarm.id))
        .header("host", HOST_NAME)
        .header("origin", SITE)
        .header("cookie", &browser.cookie)
        .header("x-csrf-token", &browser.csrf)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&h, request).await.unwrap().status,
        StatusCode::NO_CONTENT
    );
    let page = get(&h, &browser, "/").await.unwrap();
    assert!(!page.html.contains("system-banner"), "{}", page.html);
    // It is still in the list.
    assert_eq!(row_ids(&page.html), [alarm.id.to_string()]);
}

#[tokio::test]
async fn the_live_tail_leaves_out_another_tenants_transitions() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let rule = RuleId::new(NOW);
    let mut frames = open(&h, &browser, "/inbox/stream", None).await.unwrap();
    // The other tenant's alert commits first, so a leak would be the first frame.
    let (theirs, _, other) = h.new_alert(h.other, rule, Severity::Critical, AlertOrigin::Rule);
    commit(&h, vec![other]).await.unwrap();
    let (ours, alert) = alert_titled(&h, rule, Severity::Info, "ours");
    commit(&h, vec![alert]).await.unwrap();
    let frame = frames.next(&h).await.unwrap();
    assert!(
        data(&frame).contains(&format!("<li id=\"alert-{ours}\" class")),
        "{frame}"
    );
    assert!(!frame.contains(&theirs.to_string()), "{frame}");
    // Nor does the page list it.
    let page = get(&h, &browser, "/").await.unwrap();
    assert_eq!(row_ids(&page.html), [ours.to_string()]);
}

/// A rule alert of the default tenant whose facts name `source` and a wallet.
fn alert_naming(h: &Harness, origin: AlertOrigin, source: SourceId) -> (AlertId, NewAlert) {
    let (id, _, mut alert) = h.new_alert(h.tenant, RuleId::new(NOW), Severity::Warn, origin);
    let facts = &mut alert.fired.facts;
    facts.insert("source".to_owned(), Value::from(source.to_string()));
    facts.insert(
        "wallet".to_owned(),
        Value::from("0x1111111111111111111111111111111111111111"),
    );
    (id, alert)
}

#[tokio::test]
async fn mutes_name_only_what_the_tenant_owns_and_test_alerts_only_their_rule() {
    let h = Harness::new().await.unwrap();
    let browser = login(&h).await.unwrap();
    let own = h.source("deploys").await.unwrap();
    let foreign = h
        .store
        .create_source(
            h.other,
            &NewSource {
                name: SourceName::new("theirs").unwrap(),
            },
            &Limits::default(),
            AuditActor::System,
            NOW,
        )
        .await
        .unwrap();
    // A rule test carries the catalog's example facts: made-up ids.
    let (test, test_alert) = alert_naming(&h, AlertOrigin::Test, SourceId::new(NOW));
    let (foreign_alert, foreign_facts) = alert_naming(&h, AlertOrigin::Rule, foreign);
    let (example_alert, example_facts) = alert_naming(&h, AlertOrigin::Rule, SourceId::new(NOW));
    let (own_alert, own_facts) = alert_naming(&h, AlertOrigin::Rule, own);
    commit(
        &h,
        vec![test_alert, foreign_facts, example_facts, own_facts],
    )
    .await
    .unwrap();

    // A test alert offers only its rule, and a forged post for anything else is refused.
    let page = get(&h, &browser, &format!("/alerts/{test}")).await.unwrap();
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.html.contains("<option value=\"rule\">"),
        "{}",
        page.html
    );
    for subject in ["source", "wallet", "market"] {
        assert!(
            !page.html.contains(&format!("<option value=\"{subject}\">")),
            "{subject}: {}",
            page.html
        );
        let fields = [
            ("subject", subject),
            ("duration", "1h"),
            ("target", "human"),
        ];
        let refused = post(&h, &browser, &format!("/alerts/{test}/mute"), &fields, true)
            .await
            .unwrap();
        assert_eq!(refused.status, StatusCode::OK);
        assert!(
            refused
                .html
                .contains("<p role=\"alert\">This alert does not name that"),
            "{subject}: {}",
            refused.html
        );
    }
    assert!(h.store.mutes(h.tenant, NOW).await.unwrap().is_empty());

    // A source that is another tenant's, or no one's, is refused as /v1/mutes refuses it.
    let source = [
        ("subject", "source"),
        ("duration", "1h"),
        ("target", "human"),
    ];
    for alert in [foreign_alert, example_alert] {
        let refused = post(
            &h,
            &browser,
            &format!("/alerts/{alert}/mute"),
            &source,
            true,
        )
        .await
        .unwrap();
        assert_eq!(refused.status, StatusCode::OK);
        assert!(
            refused.html.contains("<p role=\"alert\">That source"),
            "{}",
            refused.html
        );
    }
    assert!(h.store.mutes(h.tenant, NOW).await.unwrap().is_empty());
    assert!(h.store.mutes(h.other, NOW).await.unwrap().is_empty());

    // The tenant's own source is muted.
    let made = post(
        &h,
        &browser,
        &format!("/alerts/{own_alert}/mute"),
        &source,
        true,
    )
    .await
    .unwrap();
    assert_eq!(made.status, StatusCode::OK, "{}", made.html);
    let mutes = h.store.mutes(h.tenant, NOW).await.unwrap();
    assert_eq!(mutes.len(), 1, "{}", made.html);
    assert_eq!(mutes[0].body.subject, MuteSubject::Source(own));
}
