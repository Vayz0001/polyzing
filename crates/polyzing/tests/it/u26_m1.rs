//! U26: milestone 1 acceptance on the real binary: kill -9 mid-delivery and restart resend every
//! held alert with its `webhook-id` and lose nothing; no milestone 1 operation of
//! `docs/openapi.yaml` answers 501; and no stub is left for a milestone 1 unit. The scenarios that
//! need no restart run in-process (`polyzing-e2e`'s `u26_m1`).

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_core::clock::SystemClock;
use polyzing_e2e::app::{Auth, Client, operations};
use polyzing_e2e::scenario::{
    PASSWORD, Setup, configure, discord_url, get, ingested, payment, settled, status_of,
    transitions,
};
use polyzing_testkit::fake_discord::FakeDiscord;
use polyzing_testkit::fake_webhook::{FakeWebhook, Received, Verdict};
use polyzing_testkit::tempdir::TempDir;
use serde_json::Value;
use tokio::time::timeout;

use crate::u25a_skeleton::{START, binary};

/// The longest a delivery or resend may take; well inside the 60 s lease (A `7.2).
const WAIT: Duration = Duration::from_secs(30);

/// How long the test watches for a delivery that must not come.
const QUIET: Duration = Duration::from_secs(2);

const DISCORD_WEBHOOK: u64 = 1_200_000_000_000_000_126;
const DISCORD_TOKEN: &str = "m1-restart-token_0123456789";

/// The units of milestones 2 and 3 (BUILD-PLAN `2, `3), the only ones a stub may still name.
const LATER_UNITS: [&str; 25] = [
    "U17b", "U19", "U19a", "U24", "U24b", "U27", "U28", "U29", "U30", "U31", "U32", "U33", "U34",
    "U35", "U36", "U37", "U38", "U39", "U41", "U42", "U43", "U44", "U45", "U48", "U49",
];

/// What a stub's `#[expect]` reason starts with: the pattern ./check greps for, built so this
/// file is not a stub site itself.
const STUB_REASON: &str = concat!("reason = \"", "stub:");

/// The title of the alert a webhook request carries.
fn title(request: &Received) -> String {
    serde_json::from_slice::<Value>(&request.body).unwrap()["facts"]["title"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Waits for the fake webhook to have `count` requests.
async fn received(fake: &FakeWebhook, count: usize) -> Vec<Received> {
    let got = timeout(WAIT, fake.wait_for(count))
        .await
        .unwrap_or_else(|_| fake.received());
    assert_eq!(got.len(), count, "the webhook got {} requests", got.len());
    got
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_9_mid_delivery_then_restart_resends_each_held_alert_with_its_webhook_id() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let fake = FakeWebhook::spawn(Arc::new(SystemClock)).await.unwrap();
    let discord = FakeDiscord::spawn().await.unwrap();
    discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
    let binary = binary(&dir, &data)
        .unwrap()
        .env(DISCORD_PROXY, discord.origin());
    let mut first = binary.serve("first").unwrap();
    let addr = first.listening(START).await.unwrap();
    let token = std::fs::read_to_string(data.join("setup-token")).unwrap();
    let client = Client::new(addr).unwrap();
    client.setup(token.trim_end(), PASSWORD).await.unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let setup: Setup = configure(
        &client,
        &session,
        &fake.url("/hook"),
        &discord_url(DISCORD_WEBHOOK, DISCORD_TOKEN),
    )
    .await
    .unwrap();
    fake.trust(&setup.secret).unwrap();

    // Three alerts the receiver holds its answers to, the Discord ones answered and recorded.
    fake.hold();
    let titles = ["pay-1", "pay-2", "pay-3"];
    for title in titles {
        ingested(&client, &setup.key, &payment(title, "250"), 201)
            .await
            .unwrap();
    }
    let held = received(&fake, titles.len()).await;
    let ids: BTreeMap<String, String> = held
        .iter()
        .map(|request| (title(request), request.id.clone().unwrap()))
        .collect();
    assert_eq!(ids.len(), titles.len(), "{ids:?}");
    let alerts = transitions(&client, setup.reading()).await.unwrap();
    assert_eq!(alerts.len(), titles.len(), "{alerts:?}");
    for alert in &alerts {
        let alert = alert["alert_id"].as_str().unwrap();
        let path = format!("/v1/alerts/{alert}/deliveries");
        let sent = polyzing_e2e::scenario::wait_for(WAIT, "the Discord row sent", async || {
            let rows = get(&client, &path, setup.reading()).await?.json();
            let rows = rows["deliveries"].as_array().cloned().unwrap_or_default();
            Ok(if status_of(&rows, &setup.chat) == Some("sent") {
                Ok(())
            } else {
                Err(format!("{rows:?}"))
            })
        })
        .await;
        sent.unwrap();
    }
    assert_eq!(discord.received().len(), titles.len());
    assert!(!first.kill().unwrap().success());
    fake.release();

    let mut second = binary.serve("second").unwrap();
    let addr = second.listening(START).await.unwrap();
    let all = received(&fake, 2 * titles.len()).await;
    for resend in &all[titles.len()..] {
        assert_eq!(resend.verdict, Verdict::Verified);
        assert_eq!(
            resend.id.as_ref(),
            ids.get(&title(resend)),
            "the resend of {} keeps its webhook-id",
            title(resend)
        );
    }
    assert!(
        timeout(QUIET, fake.wait_for(2 * titles.len() + 1))
            .await
            .is_err(),
        "something was sent a third time"
    );
    assert_eq!(
        discord.received().len(),
        titles.len(),
        "Discord got a sent row again"
    );

    // Nothing lost or doubled: the same three alerts, listed in the inbox, each row sent.
    let client = Client::new(addr).unwrap();
    let after = transitions(&client, setup.reading()).await.unwrap();
    assert_eq!(after, alerts);
    let session = client.login(PASSWORD).await.unwrap();
    let inbox = get(&client, "/", Auth::Session(&session))
        .await
        .unwrap()
        .text();
    for alert in &after {
        let alert = alert["alert_id"].as_str().unwrap();
        assert!(
            inbox.contains(&format!("href=\"/alerts/{alert}\"")),
            "{inbox}"
        );
        let rows = settled(&client, setup.reading(), alert, 2, WAIT)
            .await
            .unwrap();
        assert!(rows.iter().all(|row| row["status"] == "sent"), "{rows:?}");
        let hook = rows
            .iter()
            .find(|row| row["destination_id"] == setup.hook.as_str())
            .unwrap();
        assert_eq!(
            hook["attempts"], 2,
            "sent before the kill and after: {rows:?}"
        );
    }

    second.terminate().unwrap();
    let status = second.exited(Duration::from_secs(15)).await.unwrap();
    assert_eq!(status.code(), Some(0), "{}", second.output().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_milestone_1_operation_answers_501_on_the_real_binary() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let mut serve = binary(&dir, &data).unwrap().serve("openapi").unwrap();
    let addr = serve.listening(START).await.unwrap();
    let client = Client::new(addr).unwrap();
    let documented = operations().unwrap();
    assert!(documented.iter().any(|operation| operation.milestone == 1));
    let mut unbuilt = Vec::new();
    for operation in documented
        .iter()
        .filter(|operation| operation.milestone == 1)
    {
        let path = operation.path.replace('{', "x1").replace('}', "");
        let reply = client
            .send(operation.method.clone(), &path, Auth::Anonymous, None)
            .await
            .unwrap();
        if reply.status == 501 {
            unbuilt.push(format!(
                "{} {} ({})",
                operation.method, operation.path, operation.unit
            ));
        }
    }
    assert_eq!(
        unbuilt,
        Vec::<String>::new(),
        "milestone 1 operations still answer 501"
    );
    serve.terminate().unwrap();
    let status = serve.exited(Duration::from_secs(15)).await.unwrap();
    assert_eq!(status.code(), Some(0), "{}", serve.output().unwrap());
}

/// Every file under `dir`, as ./check's `grep -r` reads them.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else {
            found.push(path);
        }
    }
}

/// The unit each stub site under `crates` names, with its place.
fn stub_sites(crates: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    sources(crates, &mut files);
    let mut sites = Vec::new();
    for file in files {
        let text = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned();
        for (line, content) in text.lines().enumerate() {
            if let Some((_, rest)) = content.split_once(STUB_REASON) {
                let unit = rest
                    .trim_start()
                    .split('"')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                sites.push((unit, format!("{}:{}", file.display(), line + 1)));
            }
        }
    }
    sites
}

#[test]
fn no_stub_is_left_for_a_milestone_1_unit() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let sites = stub_sites(crates);
    let early: Vec<&(String, String)> = sites
        .iter()
        .filter(|(unit, _)| !LATER_UNITS.contains(&unit.as_str()))
        .collect();
    assert_eq!(
        early,
        Vec::<&(String, String)>::new(),
        "stubs of milestone 1 units"
    );
}

#[test]
fn a_stub_site_is_found_with_its_unit() {
    let dir = TempDir::new().unwrap();
    let nested = dir.path().join("a").join("src");
    std::fs::create_dir_all(&nested).unwrap();
    // ./check's pattern has no space after the colon, and it greps every file.
    let spaced = format!("#[expect(clippy::todo, {STUB_REASON} U13\")]\nfn f() {{}}\n");
    let tight = format!("fn g() {{}}\n#[expect(clippy::todo, {STUB_REASON}U14\")]\n");
    std::fs::write(nested.join("lib.rs"), &spaced).unwrap();
    std::fs::write(nested.join("notes.txt"), &tight).unwrap();
    std::fs::write(nested.join("other.rs"), "fn g() {}\n").unwrap();
    let mut sites = stub_sites(dir.path());
    sites.sort();
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert_eq!(sites[0].0, "U13");
    assert!(sites[0].1.ends_with("lib.rs:1"), "{sites:?}");
    assert_eq!(sites[1].0, "U14");
    assert!(sites[1].1.ends_with("notes.txt:2"), "{sites:?}");
    assert!(!LATER_UNITS.contains(&"U13"));
}
