//! U24b: tenant export and deletion on SQLite (A §10.7). The export holds exactly its allowlist
//! and a scan of every field finds no hash, session, token, key material or sealed blob; deleting
//! one of two tenants following one wallet keeps the other's data whole and prunes the public
//! facts no alert references any more, and its queued deliveries are never sent afterwards.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use polyzing_core::event::alert::TransitionKind;
use polyzing_core::ids::{DestinationId, RuleId, SourceId, TenantId};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::AlertOrigin;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::contract::Backend;
use polyzing_store::contract::alerts::{
    PUSH, T0, at, deliveries, fact, new_alert, nth, transition,
};
use polyzing_store::contract::events::connector;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::export::{
    EXPORT_FORMAT, EraseError, ExportSection, TenantDataStore, erase_tenant,
};
use polyzing_store::outbox::{ClaimToken, DeliveryQueue, LeaseOutcome};
use polyzing_store::retention::PRUNE_BATCH;
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::u06b_tenancy::SqliteBackend;

/// What a helper failed on, outside the assertions.
type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The wallet both tenants follow.
const WALLET: &str = "0x00000000000000000000000000000000000000aa";

/// A store with the default tenant and tenants `a` and `b`.
async fn tenants() -> TestResult<(SqliteBackend, SqliteStore, TenantId, TenantId)> {
    let backend = SqliteBackend::default();
    let store = backend.open().await?;
    store.ensure_default_tenant(T0).await?;
    let a = store.create_tenant(&TenantSlug::new("a")?, T0).await?;
    let b = store.create_tenant(&TenantSlug::new("b")?, T0).await?;
    Ok((backend, store, a, b))
}

/// The tenant's id as an SQL blob literal.
fn key(tenant: TenantId) -> String {
    format!("X'{}'", tenant.as_uuid().simple())
}

/// Id `n` of tenant number `t`, as an SQL blob literal.
fn id(t: u8, n: u8) -> String {
    format!("X'{t:02x}{n:030x}'")
}

/// Id `n` of tenant number `t` as the export writes it.
fn uuid_text(t: u8, n: u8) -> String {
    Uuid::from_u128((u128::from(t) << 120) | u128::from(n)).to_string()
}

/// `len` bytes of `byte`, as an SQL blob literal.
fn blob(byte: u8, len: usize) -> String {
    format!("X'{}'", format!("{byte:02x}").repeat(len))
}

/// The stored secrets of tenant number `t`, each one byte repeated: session token hash, CSRF
/// token, API-key HMAC, API key id, sealed destination config, destination target hash,
/// delivery claim token, content hashes.
fn secret_bytes(t: u8) -> [u8; 8] {
    [0xa0, 0xb0, 0xc0, 0x70, 0xd0, 0xe0, 0x90, 0x80].map(|base| base + t)
}

/// The Owner's argon2id PHC string of tenant number `t`.
fn password_hash(t: u8) -> String {
    format!("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ{t}$aGFzaGVkcGFzc3dvcmQ{t}")
}

async fn exec(store: &SqliteStore, sql: String) -> StoreResult<()> {
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.execute_batch(&sql)
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
}

async fn count(store: &SqliteStore, sql: String) -> StoreResult<i64> {
    store
        .reads()
        .with(move |tx| tx.query_row(&sql, [], |row| row.get(0)))
        .await
}

/// The public fact both tenants' alerts reflect: a fill of the wallet they follow.
fn shared_fill() -> String {
    format!(
        "INSERT INTO public_events (fact_key, revision, id, kind, occurred_at, observed_at,
             payload_json, content_hash)
         VALUES ('fill:shared', 0, {}, 'trade', {ts}, {ts}, '{{\"maker\":\"{WALLET}\"}}',
             zeroblob(32));",
        id(0, 1),
        ts = T0.as_millis()
    )
}

/// Global rows no tenant owns: a market and a seen fact.
fn global_rows() -> String {
    format!(
        "INSERT INTO markets (condition_id, question, outcomes_json, tags_json, protocol, closed,
             updated_at, synced_at)
         VALUES (zeroblob(32), 'Will it rain?', '[]', '[]', 'ctf_v1', 0, {ts}, {ts});
         INSERT INTO seen_facts (fact_key, revision, content_hash, retracted, seen_at)
         VALUES ('fill:shared', 0, zeroblob(32), 0, {ts});",
        ts = T0.as_millis()
    )
}

/// Every kind of row tenant number `t` owns: credentials, sessions and keys; a destination
/// with a sealed config; a wallet list following [`WALLET`] and a rule selecting it; alerts on
/// the shared fill and on a fill of its own, a leased delivery, a connector and a system event,
/// usage and the bookkeeping rows.
fn seed(tenant: TenantId, t: u8) -> String {
    let [session, csrf, hmac, key_id, sealed, target, claim, hash] = secret_bytes(t);
    let ts = T0.as_millis();
    let tk = key(tenant);
    let [
        user,
        source,
        schedule,
        destination,
        list,
        rule,
        mute,
        own_fill,
    ] = [1, 2, 3, 4, 5, 6, 7, 8].map(|n| id(t, n));
    let [
        shared_alert,
        own_alert,
        shared_fired,
        own_fired,
        delivery,
        event,
        system,
    ] = [11, 12, 13, 14, 15, 16, 17].map(|n| id(t, n));
    let seq = i64::from(t) * 10;
    let hash = blob(hash, 32);
    let password = password_hash(t);
    format!(
        "INSERT INTO users (id, tenant_id, created_at) VALUES ({user}, {tk}, {ts});
         INSERT INTO user_identities (tenant_id, user_id, provider, credential, created_at,
             updated_at)
         VALUES ({tk}, {user}, 'local_password', '{password}', {ts}, {ts});
         INSERT INTO memberships (tenant_id, user_id, role, created_at)
         VALUES ({tk}, {user}, 'owner', {ts});
         INSERT INTO discord_installations (guild_id, tenant_id, installed_at)
         VALUES ({t}, {tk}, {ts});
         INSERT INTO discord_button_allows (tenant_id, guild_id, kind, discord_id, added_at)
         VALUES ({tk}, {t}, 'role', 5, {ts});
         INSERT INTO sessions (token_hash, tenant_id, user_id, csrf_token, created_at,
             idle_timeout_ms, idle_expires_at, absolute_expires_at)
         VALUES ({session}, {tk}, {user}, {csrf}, {ts}, 1000, {ts}, {ts});
         INSERT INTO sources (id, tenant_id, name, status, created_at, updated_at)
         VALUES ({source}, {tk}, 'app', 'active', {ts}, {ts});
         INSERT INTO api_keys (key_id, tenant_id, hmac, scopes, source_id, created_at)
         VALUES ({key_id}, {tk}, {hmac}, 'events:write', {source}, {ts});
         INSERT INTO audit_log (tenant_id, at, actor_kind, action)
         VALUES ({tk}, {ts}, 'system', 'setup');
         INSERT INTO schedules (tenant_id, id, name, schedule_json, created_at, updated_at)
         VALUES ({tk}, {schedule}, 'nights', '{{\"zone\":\"UTC\"}}', {ts}, {ts});
         INSERT INTO destinations (tenant_id, id, kind, class, name, auto_route, config_enc,
             target_hash, config_generation, status, mentions_json, quiet_schedule_id,
             created_at, updated_at)
         VALUES ({tk}, {destination}, 'webhook', 'machine', 'hook', 1, {sealed}, {target}, 7,
             'active', '[]', {schedule}, {ts}, {ts});
         UPDATE tenants SET ops_destination_id = {destination},
             default_quiet_schedule_id = {schedule} WHERE id = {tk};
         INSERT INTO lists (tenant_id, id, name, kind, created_at, updated_at)
         VALUES ({tk}, {list}, 'whales', 'wallets', {ts}, {ts});
         INSERT INTO list_members (tenant_id, list_id, item, label, position)
         VALUES ({tk}, {list}, '{WALLET}', 'whale', 0);
         INSERT INTO rules (tenant_id, id, status, built_in, current_version, created_at,
             updated_at)
         VALUES ({tk}, {rule}, 'active', 0, 1, {ts}, {ts});
         INSERT INTO rule_versions (tenant_id, rule_id, version, state_generation, body_json,
             trigger_kind, any_subject, saved_at, activated_at)
         VALUES ({tk}, {rule}, 1, 1, '{{\"name\":\"follow\"}}', 'trade', 0, {ts}, {ts});
         INSERT INTO rule_lists (tenant_id, rule_id, list_id) VALUES ({tk}, {rule}, {list});
         INSERT INTO rule_state (tenant_id, rule_id, state_generation, group_key, fires,
             last_fired_at, open_alert)
         VALUES ({tk}, {rule}, 1, '', 1, {ts}, 0);
         INSERT INTO rule_counters (tenant_id, rule_id, day, matches, fires, suppressions)
         VALUES ({tk}, {rule}, 20416, 1, 1, 0);
         INSERT INTO suppressions (tenant_id, rule_id, rule_version, fact_key, reason, at)
         VALUES ({tk}, {rule}, 1, 'fill:shared', 'cooldown', {ts});
         INSERT INTO mutes (tenant_id, id, subject_json, target_destination_id, spare_at,
             created_at)
         VALUES ({tk}, {mute}, '{{\"wallet\":\"{WALLET}\"}}', {destination}, 'critical', {ts});
         INSERT INTO public_events (fact_key, revision, id, kind, occurred_at, observed_at,
             payload_json, content_hash)
         VALUES ('fill:only-{t}', 0, {own_fill}, 'trade', {ts}, {ts}, '{{}}', {hash});
         INSERT INTO alerts (tenant_id, id, rule_id, rule_version, fact_key, fact_revision,
             content_hash, finality, severity, state, origin, created_at, last_n, last_seq)
         VALUES ({tk}, {shared_alert}, {rule}, 1, 'fill:shared', 0, {hash}, 'final', 'warn',
                 'open', 'rule', {ts}, 1, {seq}),
             ({tk}, {own_alert}, {rule}, 1, 'fill:only-{t}', 0, {hash}, 'final', 'warn',
                 'cleared', 'rule', {ts}, 1, {seq} + 1);
         INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at, rule_version,
             severity, facts_json, event_id)
         VALUES ({tk}, {shared_fired}, {shared_alert}, 1, 'fired', {seq}, {ts}, 1, 'warn',
                 '{{\"wallet\":\"{WALLET}\"}}', {shared}),
             ({tk}, {own_fired}, {own_alert}, 1, 'fired', {seq} + 1, {ts}, 1, 'warn', '{{}}',
                 {own_fill});
         INSERT INTO deliveries (tenant_id, id, destination_id, destination_kind,
             destination_generation, transition_id, alert_id, transition_n, seq, priority,
             status, render_spec, created_at, lease_until, claim_token)
         VALUES ({tk}, {delivery}, {destination}, 'webhook', 7, {shared_fired}, {shared_alert},
             1, {seq}, 1, 'leased', '{{}}', {ts}, {ts} + 60000, {claim});
         INSERT INTO events (tenant_id, id, seq, source_id, dedup_key, fact_key, kind, severity,
             occurred_at, observed_at, payload_json, content_hash)
         VALUES ({tk}, {event}, {seq} + 2, {source}, 'deploy-1', 'evt:{t}-1', 'app.deploy',
                 'info', {ts}, {ts}, '{{\"msg\":\"shipped\"}}', {hash}),
             ({tk}, {system}, {seq} + 3, NULL, NULL, 'evt:{t}-2', 'system.destination_disabled',
                 'warn', {ts}, {ts}, '{{}}', {hash});
         INSERT INTO usage_daily (tenant_id, day, metric, value)
         VALUES ({tk}, 20416, 'alerts_created', 2);
         INSERT INTO retention_marks (tenant_id, topic, pruned_through_seq)
         VALUES ({tk}, 'events', 0);
         INSERT INTO flood_assignments (delivery_id, tenant_id, destination_id, at)
         VALUES ({delivery}, {tk}, {destination}, {ts});
         INSERT INTO delivery_failure_streaks (tenant_id, destination_id, generation, failures)
         VALUES ({tk}, {destination}, 7, 0);
         INSERT INTO digests (tenant_id, id, destination_id, closes_at)
         VALUES ({tk}, {digest}, {destination}, {ts} + 3600000);
         INSERT INTO deleted_destinations (tenant_id, destination_id, deleted_at)
         VALUES ({tk}, {gone}, {ts});
         INSERT INTO system_notices (tenant_id, event_id, destination_id, destination_kind, kind,
             due_at, error)
         VALUES ({tk}, {notice}, {gone}, 'webhook', 'destination_disabled', {ts}, 'gone');",
        session = blob(session, 32),
        csrf = blob(csrf, 32),
        hmac = blob(hmac, 32),
        key_id = blob(key_id, 10),
        sealed = blob(sealed, 48),
        target = blob(target, 32),
        claim = blob(claim, 16),
        shared = id(0, 1),
        digest = id(t, 18),
        gone = id(t, 19),
        notice = id(t, 20),
    )
}

/// Two seeded tenants following [`WALLET`], the shared fill and the global rows.
async fn seeded() -> TestResult<(SqliteBackend, SqliteStore, TenantId, TenantId)> {
    let (backend, store, a, b) = tenants().await?;
    exec(
        &store,
        [shared_fill(), global_rows(), seed(a, 1), seed(b, 2)].concat(),
    )
    .await?;
    Ok((backend, store, a, b))
}

async fn export_json(store: &SqliteStore, tenant: TenantId) -> TestResult<Value> {
    let exported = store
        .export_tenant(tenant)
        .await?
        .ok_or("the tenant exists")?;
    Ok(exported.to_json())
}

/// The allowlist of A §10.7, field by field.
fn allowlist() -> BTreeMap<&'static str, BTreeSet<&'static str>> {
    let sections: [(&str, &[&str]); 12] = [
        (
            "rules",
            &[
                "id",
                "status",
                "status_reason",
                "built_in",
                "current_version",
                "created_at",
                "updated_at",
                "deleted_at",
            ],
        ),
        (
            "rule_versions",
            &[
                "rule_id",
                "version",
                "body",
                "trigger_kind",
                "saved_at",
                "activated_at",
            ],
        ),
        ("lists", &["id", "name", "kind", "created_at", "updated_at"]),
        ("list_members", &["list_id", "item", "label", "position"]),
        (
            "destinations",
            &[
                "id",
                "kind",
                "class",
                "name",
                "auto_route",
                "status",
                "status_reason",
                "mentions",
                "digest_every_ms",
                "digest_max_items",
                "default_format",
                "quiet_schedule_id",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "mutes",
            &[
                "id",
                "subject",
                "target_destination_id",
                "spare_at",
                "expires_at",
                "created_at",
            ],
        ),
        (
            "schedules",
            &["id", "name", "schedule", "created_at", "updated_at"],
        ),
        (
            "alerts",
            &[
                "id",
                "rule_id",
                "rule_version",
                "fact_key",
                "fact_revision",
                "finality",
                "severity",
                "state",
                "origin",
                "flood_destination_id",
                "flood_latched",
                "created_at",
                "acknowledged_at",
                "last_n",
            ],
        ),
        (
            "alert_transitions",
            &[
                "id",
                "alert_id",
                "n",
                "kind",
                "seq",
                "at",
                "rule_version",
                "severity",
                "facts",
                "corrects",
                "event_id",
            ],
        ),
        (
            "deliveries",
            &[
                "id",
                "destination_id",
                "destination_kind",
                "alert_id",
                "transition_n",
                "digest_id",
                "status",
                "reason",
                "notify",
                "attempts",
                "created_at",
                "next_attempt_at",
                "last_attempt_at",
                "external_id",
            ],
        ),
        (
            "events",
            &[
                "id",
                "seq",
                "source_id",
                "dedup_key",
                "fact_key",
                "kind",
                "severity",
                "occurred_at",
                "observed_at",
                "payload",
            ],
        ),
        ("usage", &["day", "metric", "value"]),
    ];
    sections
        .into_iter()
        .map(|(name, fields)| (name, fields.iter().copied().collect()))
        .collect()
}

/// Every object key in `value`, at any depth, with the path to it.
fn keys(value: &Value, path: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (name, inner) in map {
                found.push(format!("{path}.{name}"));
                keys(inner, &format!("{path}.{name}"), found);
            }
        }
        Value::Array(items) => {
            for (n, inner) in items.iter().enumerate() {
                keys(inner, &format!("{path}[{n}]"), found);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn the_export_holds_exactly_the_allowlist() {
    let (_backend, store, a, _b) = seeded().await.unwrap();
    let document = export_json(&store, a).await.unwrap();
    let object = document.as_object().unwrap();
    let mut wanted: BTreeSet<&str> = allowlist().keys().copied().collect();
    wanted.extend(["format", "tenant"]);
    let found: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    assert_eq!(found, wanted);
    assert_eq!(document["format"], EXPORT_FORMAT);
    assert_eq!(document["tenant"]["slug"], "a");
    assert_eq!(document["tenant"]["id"], a.as_uuid().to_string());
    for (section, fields) in allowlist() {
        let rows = document[section].as_array().unwrap();
        assert!(!rows.is_empty(), "{section} is seeded");
        for row in rows {
            let names: BTreeSet<&str> = row
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(names, fields, "{section}");
        }
    }
    for section in ExportSection::ALL {
        assert!(allowlist().contains_key(section.as_str()), "{section:?}");
    }
}

#[tokio::test]
async fn the_export_writes_ids_as_uuids_json_as_json_and_flags_as_booleans() {
    let (_backend, store, a, _b) = seeded().await.unwrap();
    let document = export_json(&store, a).await.unwrap();
    let rule = &document["rules"][0];
    assert_eq!(rule["id"], uuid_text(1, 6));
    assert_eq!(rule["built_in"], false);
    assert_eq!(rule["deleted_at"], Value::Null);
    assert_eq!(
        document["rule_versions"][0]["body"],
        json!({"name": "follow"})
    );
    assert_eq!(document["list_members"][0]["item"], WALLET);
    let destination = &document["destinations"][0];
    assert_eq!(destination["auto_route"], true);
    assert_eq!(destination["quiet_schedule_id"], uuid_text(1, 3));
    assert_eq!(destination["mentions"], json!([]));
    assert_eq!(document["mutes"][0]["subject"], json!({"wallet": WALLET}));
    assert_eq!(document["schedules"][0]["schedule"], json!({"zone": "UTC"}));
    assert_eq!(
        document["usage"],
        json!([{"day": 20416, "metric": "alerts_created", "value": 2}])
    );
    let transitions = document["alert_transitions"].as_array().unwrap();
    assert_eq!(transitions.len(), 2);
    assert_eq!(transitions[0]["event_id"], uuid_text(0, 1));
    assert_eq!(transitions[0]["facts"], json!({"wallet": WALLET}));
    assert_eq!(document["deliveries"][0]["status"], "leased");
    assert_eq!(document["alerts"].as_array().map(Vec::len), Some(2));
}

#[tokio::test]
async fn a_scan_of_every_field_finds_no_hash_session_token_key_or_sealed_blob() {
    let (_backend, store, a, _b) = seeded().await.unwrap();
    let document = export_json(&store, a).await.unwrap();
    let mut names = Vec::new();
    keys(&document, "", &mut names);
    for name in &names {
        let field = name
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        for banned in [
            "hash",
            "session",
            "token",
            "secret",
            "sealed",
            "hmac",
            "credential",
            "password",
            "csrf",
            "claim",
            "config",
            "enc",
            "key_id",
            "scopes",
            "lease",
        ] {
            assert!(!field.contains(banned), "{name} looks like {banned}");
        }
    }
    let text = document.to_string().to_ascii_lowercase();
    for byte in secret_bytes(1) {
        let marker = format!("{byte:02x}").repeat(4);
        assert!(
            !text.contains(&marker),
            "stored secret bytes {marker} leaked"
        );
    }
    assert!(!text.contains("argon2"), "the password hash leaked");
    assert!(!text.contains(&password_hash(1).to_ascii_lowercase()));
    assert!(
        !text.contains("events:write"),
        "API key scopes are not exported"
    );
}

#[tokio::test]
async fn the_export_holds_connector_events_only_and_no_other_tenant_row() {
    let (_backend, store, a, b) = seeded().await.unwrap();
    let document = export_json(&store, a).await.unwrap();
    let events = document["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "the system event stays out");
    assert_eq!(events[0]["id"], uuid_text(1, 16));
    assert_eq!(events[0]["payload"], json!({"msg": "shipped"}));
    let text = document.to_string();
    assert!(!text.contains(&b.as_uuid().to_string()));
    assert!(!text.contains(&uuid_text(2, 0)[..8]), "a row of tenant b");
    assert!(!text.contains("fill:only-2"));
}

#[tokio::test]
async fn an_unknown_tenant_has_no_export_and_an_empty_one_has_empty_sections() {
    let (_backend, store, a, _b) = tenants().await.unwrap();
    assert_eq!(store.export_tenant(TenantId::new(T0)).await.unwrap(), None);
    let document = export_json(&store, a).await.unwrap();
    for section in ExportSection::ALL {
        assert_eq!(document[section.as_str()], json!([]), "{section:?}");
    }
}

/// Every table with a `tenant_id` column.
async fn tenant_tables(store: &SqliteStore) -> StoreResult<Vec<String>> {
    store
        .reads()
        .with(|tx| {
            let mut tables = tx.prepare(
                "SELECT m.name FROM sqlite_schema m JOIN pragma_table_info(m.name) c
                 WHERE m.type = 'table' AND c.name = 'tenant_id' ORDER BY m.name",
            )?;
            tables.query_map([], |row| row.get(0))?.collect()
        })
        .await
}

/// The tenant's rows in every table that has a `tenant_id`, by table.
async fn rows_of(store: &SqliteStore, tenant: TenantId) -> StoreResult<BTreeMap<String, i64>> {
    let mut rows = BTreeMap::new();
    for table in tenant_tables(store).await? {
        let sql = format!(
            "SELECT count(*) FROM {table} WHERE tenant_id = {}",
            key(tenant)
        );
        rows.insert(table, count(store, sql).await?);
    }
    Ok(rows)
}

#[tokio::test]
async fn the_export_header_is_the_tenant_as_the_snapshot_holds_it() {
    let (_backend, store, a, _b) = tenants().await.unwrap();
    let sql = format!(
        "UPDATE tenants SET config_revision = 5, status = 'suspended' WHERE id = {}",
        key(a)
    );
    exec(&store, sql).await.unwrap();
    let exported = store.export_tenant(a).await.unwrap().unwrap();
    assert_eq!(
        Some(exported.tenant.clone()),
        store.tenant(a).await.unwrap()
    );
    assert_eq!(exported.tenant.config_revision.get(), 5);
    assert_eq!(exported.to_json()["tenant"]["status"], "suspended");
}

#[tokio::test]
async fn every_tenant_table_is_exported_or_left_out_on_purpose() {
    let (_backend, store, _a, _b) = tenants().await.unwrap();
    let exported = [
        "rules",
        "rule_versions",
        "lists",
        "list_members",
        "destinations",
        "mutes",
        "schedules",
        "alerts",
        "alert_transitions",
        "deliveries",
        "events",
        "usage_daily",
    ];
    // Credentials, sessions, keys and their sources, Discord guild claims and their button
    // allowlists, the audit log, and the store's own bookkeeping. A new tenant table must be added to one list or the other,
    // after review.
    let left_out = [
        "users",
        "user_identities",
        "discord_installations",
        "discord_button_allows",
        "memberships",
        "sessions",
        "sources",
        "api_keys",
        "audit_log",
        "rule_lists",
        "rule_state",
        "rule_counters",
        "suppressions",
        "digests",
        "retention_marks",
        "delivery_failure_streaks",
        "deleted_destinations",
        "flood_assignments",
        "system_notices",
    ];
    let mut known: Vec<&str> = exported.iter().chain(&left_out).copied().collect();
    known.sort_unstable();
    assert_eq!(tenant_tables(&store).await.unwrap(), known);
}

#[tokio::test]
async fn deleting_one_of_two_tenants_following_one_wallet_keeps_the_other_whole() {
    let (_backend, store, a, b) = seeded().await.unwrap();
    let theirs = rows_of(&store, b).await.unwrap();
    let their_export = export_json(&store, b).await.unwrap();
    let ours = rows_of(&store, a).await.unwrap();
    assert!(
        ours.values().all(|rows| *rows > 0),
        "every tenant table is seeded: {ours:?}"
    );
    let pruned = erase_tenant(&store, a, PRUNE_BATCH).await.unwrap();
    assert_eq!(pruned, 1, "the fill only a's alert reflected");
    let left = rows_of(&store, a).await.unwrap();
    assert!(left.values().all(|rows| *rows == 0), "{left:?}");
    assert_eq!(store.tenant(a).await.unwrap(), None);
    assert_eq!(rows_of(&store, b).await.unwrap(), theirs);
    assert_eq!(export_json(&store, b).await.unwrap(), their_export);
    let fills =
        |fact: &str| format!("SELECT count(*) FROM public_events WHERE fact_key = '{fact}'");
    assert_eq!(
        count(&store, fills("fill:shared")).await.unwrap(),
        1,
        "b's alert still reflects it"
    );
    assert_eq!(
        count(&store, fills("fill:only-1")).await.unwrap(),
        0,
        "only a's alert reflected it"
    );
    assert_eq!(count(&store, fills("fill:only-2")).await.unwrap(), 1);
    for table in ["markets", "seen_facts"] {
        let sql = format!("SELECT count(*) FROM {table}");
        assert_eq!(
            count(&store, sql).await.unwrap(),
            1,
            "{table} is not tenant data"
        );
    }
}

#[tokio::test]
async fn an_orphan_of_both_tenants_goes_only_once_the_second_is_deleted() {
    let (_backend, store, a, b) = seeded().await.unwrap();
    assert_eq!(erase_tenant(&store, a, PRUNE_BATCH).await.unwrap(), 1);
    let shared = "SELECT count(*) FROM public_events WHERE fact_key = 'fill:shared'";
    assert_eq!(count(&store, shared.to_owned()).await.unwrap(), 1);
    assert_eq!(erase_tenant(&store, b, PRUNE_BATCH).await.unwrap(), 2);
    assert_eq!(
        count(&store, "SELECT count(*) FROM public_events".to_owned())
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn deleting_an_unknown_tenant_twice_or_the_default_one_changes_nothing() {
    let (_backend, store, a, b) = seeded().await.unwrap();
    let before = (
        rows_of(&store, a).await.unwrap(),
        rows_of(&store, b).await.unwrap(),
    );
    assert!(matches!(
        store.delete_tenant(TenantId::new(T0)).await,
        Err(StoreError::NotFound)
    ));
    let default = store.ensure_default_tenant(T0).await.unwrap();
    assert!(matches!(
        store.delete_tenant(default).await,
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        erase_tenant(&store, default, PRUNE_BATCH).await,
        Err(EraseError::NotDeleted(StoreError::Conflict))
    ));
    assert_eq!(
        store.tenant(default).await.unwrap().map(|t| t.id),
        Some(default)
    );
    assert_eq!(
        (
            rows_of(&store, a).await.unwrap(),
            rows_of(&store, b).await.unwrap()
        ),
        before
    );
    store.delete_tenant(a).await.unwrap();
    assert!(matches!(
        store.delete_tenant(a).await,
        Err(StoreError::NotFound)
    ));
}

/// Destination `n` of `tenant`, active at the generation fixture rows are committed with.
async fn destination(store: &SqliteStore, tenant: TenantId, n: u8) -> StoreResult<DestinationId> {
    exec(
        store,
        format!(
            "INSERT INTO destinations (tenant_id, id, kind, class, name, auto_route, config_enc,
                 target_hash, config_generation, status, mentions_json, created_at, updated_at)
             VALUES ({}, X'{n:032x}', 'webhook', 'machine', 'hook', 0, X'00', zeroblob(32), 7,
                 'active', '[]', 0, 0);",
            key(tenant)
        ),
    )
    .await?;
    Ok(DestinationId::from_uuid(Uuid::from_u128(u128::from(n))))
}

/// Commits an alert of `tenant` with a row due now to `to`.
async fn queue(store: &SqliteStore, tenant: TenantId, to: DestinationId) -> StoreResult<()> {
    let key = fact(T0);
    let fired = transition(
        tenant,
        RuleId::new(T0),
        &key,
        nth(1),
        TransitionKind::Fired,
        T0,
        Severity::Warn,
    );
    let rows = deliveries(&fired, &[(to, PUSH)], T0);
    let alert = new_alert(tenant, &key, fired, AlertOrigin::Rule, rows);
    store
        .commit_batch(Batch {
            items: vec![BatchItem::Alert(alert)],
            lane: BatchLane::Facts,
        })
        .await
        .map(|_| ())
        .map_err(|error| StoreError::Backend(error.to_string().into()))
}

#[tokio::test]
async fn a_deleted_tenants_claimed_delivery_is_never_authorized_to_send() {
    let (_backend, store, a, b) = tenants().await.unwrap();
    let (to_a, to_b) = (
        destination(&store, a, 1).await.unwrap(),
        destination(&store, b, 2).await.unwrap(),
    );
    queue(&store, a, to_a).await.unwrap();
    queue(&store, b, to_b).await.unwrap();
    let lease = Duration::from_secs(60);
    let max = PRUNE_BATCH;
    let token = ClaimToken::new(T0);
    let ours = store
        .claim(a, to_a, &token, at(1), lease, max)
        .await
        .unwrap();
    let theirs = store
        .claim(b, to_b, &token, at(1), lease, max)
        .await
        .unwrap();
    assert_eq!((ours.len(), theirs.len()), (1, 1));
    store.delete_tenant(a).await.unwrap();
    assert_eq!(
        store.mark_sent(a, ours[0].id, &token, at(2)).await.unwrap(),
        LeaseOutcome::Lost,
        "the actor holding the lease must not send"
    );
    assert_eq!(
        store
            .mark_sent(b, theirs[0].id, &token, at(2))
            .await
            .unwrap(),
        LeaseOutcome::Applied
    );
    let later = ClaimToken::new(at(120));
    let again = store
        .claim(a, to_a, &later, at(120), lease, max)
        .await
        .unwrap();
    assert!(
        again.is_empty(),
        "nothing of the deleted tenant is claimed again"
    );
}

/// Commits connector events `keys` of `tenant`.
async fn events(store: &SqliteStore, tenant: TenantId, keys: &[&str]) -> TestResult<()> {
    let mut items = Vec::new();
    for key in keys {
        let event = connector(tenant, SourceId::new(T0), key.parse()?, "app.deploy", T0);
        items.push(BatchItem::Event(event));
    }
    store
        .commit_batch(Batch {
            items,
            lane: BatchLane::Facts,
        })
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// The tenant's highest event `seq`.
async fn max_seq(store: &SqliteStore, tenant: TenantId) -> StoreResult<i64> {
    let sql = format!(
        "SELECT coalesce(max(seq), 0) FROM events WHERE tenant_id = {}",
        key(tenant)
    );
    count(store, sql).await
}

async fn seq_floor(store: &SqliteStore) -> StoreResult<i64> {
    count(store, "SELECT seq_floor FROM instance".to_owned()).await
}

#[tokio::test]
async fn a_seq_never_goes_back_after_a_deleted_tenant_and_a_restart() {
    let (backend, store, a, b) = tenants().await.unwrap();
    events(&store, b, &["b-1", "b-2"]).await.unwrap();
    events(&store, a, &["a-1", "a-2", "a-3"]).await.unwrap();
    let theirs = max_seq(&store, b).await.unwrap();
    let ours = max_seq(&store, a).await.unwrap();
    assert!(theirs < ours);
    erase_tenant(&store, a, PRUNE_BATCH).await.unwrap();
    let store = backend.reopen(store).await.unwrap();
    events(&store, b, &["b-3"]).await.unwrap();
    let next = max_seq(&store, b).await.unwrap();
    assert!(
        next > ours,
        "a cursor past {ours} would never see seq {next} of the surviving tenant"
    );
    assert_eq!(seq_floor(&store).await.unwrap(), ours);
}

#[tokio::test]
async fn a_refused_or_unknown_deletion_leaves_the_seq_floor_alone() {
    let (_backend, store, a, _b) = tenants().await.unwrap();
    events(&store, a, &["a-1", "a-2"]).await.unwrap();
    assert_eq!(seq_floor(&store).await.unwrap(), 0);
    let default = store.ensure_default_tenant(T0).await.unwrap();
    assert!(matches!(
        store.delete_tenant(default).await,
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        store.delete_tenant(TenantId::new(T0)).await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(seq_floor(&store).await.unwrap(), 0);
}

#[tokio::test]
async fn erasing_prunes_every_unreferenced_fact_and_keeps_what_the_other_tenant_references() {
    let (_backend, store, a, _b) = seeded().await.unwrap();
    let stray = format!(
        "INSERT INTO public_events (fact_key, revision, id, kind, occurred_at, observed_at,
             payload_json, content_hash)
         VALUES ('fill:stray', 0, {}, 'trade', {ts}, {ts}, '{{}}', zeroblob(32));",
        id(0, 2),
        ts = T0.as_millis()
    );
    exec(&store, stray).await.unwrap();
    assert_eq!(erase_tenant(&store, a, PRUNE_BATCH).await.unwrap(), 2);
    let fills =
        |fact: &str| format!("SELECT count(*) FROM public_events WHERE fact_key = '{fact}'");
    assert_eq!(
        count(&store, fills("fill:stray")).await.unwrap(),
        0,
        "a young orphan unrelated to a goes too (decision 2b)"
    );
    assert_eq!(count(&store, fills("fill:only-1")).await.unwrap(), 0);
    assert_eq!(count(&store, fills("fill:shared")).await.unwrap(), 1);
    assert_eq!(count(&store, fills("fill:only-2")).await.unwrap(), 1);
}

/// A store with tenant `a` and no instance row yet: before first boot's bootstrap.
async fn before_bootstrap() -> TestResult<(SqliteBackend, SqliteStore, TenantId)> {
    let backend = SqliteBackend::default();
    let store = backend.open().await?;
    let a = store.create_tenant(&TenantSlug::new("a")?, T0).await?;
    Ok((backend, store, a))
}

#[tokio::test]
async fn an_unknown_tenant_is_not_found_even_before_bootstrap() {
    let (_backend, store, _a) = before_bootstrap().await.unwrap();
    let deleted = store.delete_tenant(TenantId::new(T0)).await;
    assert!(matches!(deleted, Err(StoreError::NotFound)), "{deleted:?}");
}

#[tokio::test]
async fn erasing_a_tenant_before_bootstrap_fails_closed_and_deletes_nothing() {
    let (_backend, store, a) = before_bootstrap().await.unwrap();
    events(&store, a, &["a-1"]).await.unwrap();
    let before = rows_of(&store, a).await.unwrap();
    let erased = erase_tenant(&store, a, PRUNE_BATCH).await;
    assert!(
        matches!(erased, Err(EraseError::NotDeleted(StoreError::Backend(_)))),
        "{erased:?}"
    );
    assert!(store.tenant(a).await.unwrap().is_some());
    assert_eq!(rows_of(&store, a).await.unwrap(), before);
}
