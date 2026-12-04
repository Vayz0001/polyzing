//! U24b: `polyzing tenant export` and `delete` on the real binary.

use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output, Stdio};
use std::sync::Arc;

use polyzing::cli::{Exit, UsageError};
use polyzing::cmd::tenant::{TenantCommand, TenantDelete, TenantExport, parse};
use polyzing_app::config::core::{DATA_DIR, DATABASE_FILE};
use polyzing_app::lock::InstanceLock;
use polyzing_app::start::backups::pending;
use polyzing_core::clock::UtcMillis;
use polyzing_store::error::StoreError;
use polyzing_store::tenancy::{TenantSlug, TenantStore as _};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use serde_json::Value;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|&word| word.to_owned()).collect()
}

/// What a helper failed on, outside the assertions.
type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[test]
fn export_takes_a_slug_and_delete_also_takes_its_confirmation() {
    assert_eq!(
        parse(&args(&["export", "acme"])),
        Ok(TenantCommand::Export(TenantExport {
            slug: TenantSlug::new("acme").unwrap()
        }))
    );
    assert_eq!(
        parse(&args(&["delete", "acme", "--yes"])),
        Ok(TenantCommand::Delete(TenantDelete {
            slug: TenantSlug::new("acme").unwrap()
        }))
    );
    let refused = [
        (&[][..], "missing"),
        (&["export"][..], "missing"),
        (&["delete", "acme"][..], "missing"),
        (&["delete"][..], "missing"),
        (&["export", "Acme"][..], "unexpected"),
        (&["delete", "--yes"][..], "unexpected"),
        (&["export", "acme", "--yes"][..], "unexpected"),
        (&["delete", "acme", "--force"][..], "unexpected"),
        (&["delete", "acme", "--yes", "now"][..], "unexpected"),
        (&["purge", "acme"][..], "unknown"),
    ];
    for (words, kind) in refused {
        let error = parse(&args(words)).unwrap_err();
        let found = match error {
            UsageError::Missing(_) => "missing",
            UsageError::Unexpected(_) => "unexpected",
            UsageError::Unknown(_) => "unknown",
            UsageError::NotUnicode | UsageError::NotBuilt { .. } => "other",
        };
        assert_eq!(found, kind, "{words:?}");
    }
}

/// A data directory whose database has the default tenant and tenant `acme` with a list.
async fn data_dir(dir: &TempDir) -> TestResult<PathBuf> {
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data)?;
    let clock = Arc::new(ManualClock::new(NOW));
    let store = SqliteStore::open(&data.join(DATABASE_FILE), clock).await?;
    store.ensure_default_tenant(NOW).await?;
    let acme = store.create_tenant(&TenantSlug::new("acme")?, NOW).await?;
    store.close().await?;
    // A list, and an alert reflecting a public fact no other tenant's alert reflects.
    let sql = format!(
        "INSERT INTO lists (tenant_id, id, name, kind, created_at, updated_at)
         VALUES ({acme}, X'{:032x}', 'whales', 'wallets', 0, 0);
         INSERT INTO public_events (fact_key, revision, id, kind, occurred_at, observed_at,
             payload_json, content_hash)
         VALUES ('fill:acme', 0, X'{:032x}', 'trade', 0, 0, '{{}}', zeroblob(32));
         INSERT INTO alerts (tenant_id, id, rule_id, rule_version, fact_key, fact_revision,
             content_hash, finality, severity, state, origin, created_at, last_n, last_seq)
         VALUES ({acme}, X'{:032x}', X'{:032x}', 1, 'fill:acme', 0, zeroblob(32), 'final',
             'warn', 'cleared', 'rule', 0, 1, 1);
         INSERT INTO alert_transitions (tenant_id, id, alert_id, n, kind, seq, at, rule_version,
             severity, facts_json, event_id)
         VALUES ({acme}, X'{:032x}', X'{:032x}', 1, 'fired', 1, 0, 1, 'warn', '{{}}',
             X'{:032x}');",
        1,
        2,
        3,
        4,
        5,
        3,
        2,
        acme = format_args!("X'{}'", acme.as_uuid().simple()),
    );
    write_sql(&data, sql).await?;
    Ok(data)
}

/// Runs `sql` on the database in `data`, then closes it.
async fn write_sql(data: &Path, sql: String) -> TestResult<()> {
    let clock = Arc::new(ManualClock::new(NOW));
    let store = SqliteStore::open(&data.join(DATABASE_FILE), clock).await?;
    store
        .writer()
        .run(WriteLane::Control, move |tx, _| {
            tx.execute_batch(&sql)
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await?;
    store.close().await?;
    Ok(())
}

/// The public facts in the database in `data`.
async fn public_facts(data: &Path) -> TestResult<i64> {
    let clock = Arc::new(ManualClock::new(NOW));
    let store = SqliteStore::open(&data.join(DATABASE_FILE), clock).await?;
    let facts = store
        .reads()
        .with(|tx| tx.query_row("SELECT count(*) FROM public_events", [], |row| row.get(0)))
        .await;
    store.close().await?;
    Ok(facts?)
}

/// Runs `polyzing tenant <words>` on `data`.
fn tenant(data: &Path, words: &[&str]) -> std::io::Result<Output> {
    Process::new(env!("CARGO_BIN_EXE_polyzing"))
        .arg("tenant")
        .args(words)
        .env_clear()
        .env(DATA_DIR, data)
        .stdin(Stdio::null())
        .output()
}

fn shown(output: &Output) -> String {
    format!(
        "{:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn code(exit: Exit) -> Option<i32> {
    Some(exit.code().into())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tenant_is_exported_as_json_then_deleted_once_confirmed() {
    let dir = TempDir::new().unwrap();
    let data = data_dir(&dir).await.unwrap();
    let exported = tenant(&data, &["export", "acme"]).unwrap();
    assert_eq!(
        exported.status.code(),
        code(Exit::Success),
        "{}",
        shown(&exported)
    );
    let document: Value = serde_json::from_slice(&exported.stdout).unwrap();
    assert_eq!(document["tenant"]["slug"], "acme");
    assert_eq!(document["lists"][0]["name"], "whales");
    let unconfirmed = tenant(&data, &["delete", "acme"]).unwrap();
    assert_eq!(
        unconfirmed.status.code(),
        code(Exit::Usage),
        "{}",
        shown(&unconfirmed)
    );
    assert!(String::from_utf8_lossy(&unconfirmed.stderr).contains("--yes"));
    assert_eq!(public_facts(&data).await.unwrap(), 1);
    let deleted = tenant(&data, &["delete", "acme", "--yes"]).unwrap();
    assert_eq!(
        deleted.status.code(),
        code(Exit::Success),
        "{}",
        shown(&deleted)
    );
    assert!(
        String::from_utf8_lossy(&deleted.stdout).contains("1 public fact(s)"),
        "{}",
        shown(&deleted)
    );
    assert_eq!(
        public_facts(&data).await.unwrap(),
        0,
        "the fact only acme's alert reflected is pruned with it"
    );
    assert!(String::from_utf8_lossy(&deleted.stdout).contains("Deleted tenant acme"));
    for words in [&["export", "acme"][..], &["delete", "acme", "--yes"][..]] {
        let gone = tenant(&data, words).unwrap();
        assert_eq!(gone.status.code(), code(Exit::Failure), "{}", shown(&gone));
        assert!(gone.stdout.is_empty(), "{}", shown(&gone));
        assert!(String::from_utf8_lossy(&gone.stderr).contains("no tenant acme"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_default_tenant_is_exported_but_never_deleted() {
    let dir = TempDir::new().unwrap();
    let data = data_dir(&dir).await.unwrap();
    let refused = tenant(&data, &["delete", "default", "--yes"]).unwrap();
    assert_eq!(
        refused.status.code(),
        code(Exit::Failure),
        "{}",
        shown(&refused)
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("default tenant"));
    let exported = tenant(&data, &["export", "default"]).unwrap();
    assert_eq!(
        exported.status.code(),
        code(Exit::Success),
        "{}",
        shown(&exported)
    );
    let document: Value = serde_json::from_slice(&exported.stdout).unwrap();
    assert_eq!(document["tenant"]["slug"], "default");
}

#[tokio::test(flavor = "multi_thread")]
async fn both_refuse_while_another_process_holds_the_instance_lock() {
    let dir = TempDir::new().unwrap();
    let data = data_dir(&dir).await.unwrap();
    let lock = InstanceLock::acquire(&data).unwrap();
    for words in [&["export", "acme"][..], &["delete", "acme", "--yes"][..]] {
        let refused = tenant(&data, words).unwrap();
        assert_eq!(
            refused.status.code(),
            code(Exit::Failure),
            "{}",
            shown(&refused)
        );
        assert!(String::from_utf8_lossy(&refused.stderr).contains("stop polyzing serve first"));
    }
    drop(lock);
    let exported = tenant(&data, &["export", "acme"]).unwrap();
    assert_eq!(
        exported.status.code(),
        code(Exit::Success),
        "{}",
        shown(&exported)
    );
}

#[test]
fn without_a_database_there_is_no_tenant_and_none_is_created() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let refused = tenant(&data, &["export", "acme"]).unwrap();
    assert_eq!(
        refused.status.code(),
        code(Exit::Failure),
        "{}",
        shown(&refused)
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("no database"));
    assert!(!data.join(DATABASE_FILE).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn both_refuse_while_migrations_are_pending_and_migrate_nothing() {
    let dir = TempDir::new().unwrap();
    let data = data_dir(&dir).await.unwrap();
    let last = "DELETE FROM schema_migrations
                WHERE version = (SELECT max(version) FROM schema_migrations)";
    write_sql(&data, last.to_owned()).await.unwrap();
    let database = data.join(DATABASE_FILE);
    assert_eq!(pending(&database).await.unwrap().len(), 1);
    for words in [&["export", "acme"][..], &["delete", "acme", "--yes"][..]] {
        let refused = tenant(&data, words).unwrap();
        assert_eq!(
            refused.status.code(),
            code(Exit::Failure),
            "{}",
            shown(&refused)
        );
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("migrations are pending"),
            "{}",
            shown(&refused)
        );
        assert!(refused.stdout.is_empty(), "{}", shown(&refused));
        assert_eq!(
            pending(&database).await.unwrap().len(),
            1,
            "nothing was migrated"
        );
    }
}
