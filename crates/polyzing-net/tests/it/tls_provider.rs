//! `ensure_provider` installs ring once, is idempotent, and refuses a foreign provider
//! with an error instead of a panic.

use std::process::Command;
use std::sync::Arc;

use polyzing_net::tls::{TlsError, ensure_provider};
use rustls::crypto::CryptoProvider;

/// Set in the child process that installs a foreign provider first.
const CHILD_ENV: &str = "POLYZING_TEST_TLS_FOREIGN_CHILD";

#[test]
fn ensure_provider_is_idempotent() {
    assert_eq!(ensure_provider(), Ok(()));
    let first = Arc::clone(CryptoProvider::get_default().unwrap());
    assert_eq!(ensure_provider(), Ok(()));
    let second = CryptoProvider::get_default().unwrap();
    assert!(Arc::ptr_eq(&first, second), "the provider was replaced");
    assert_eq!(
        format!("{second:?}"),
        format!("{:?}", rustls::crypto::ring::default_provider())
    );
}

#[test]
fn ensure_provider_is_safe_to_race() {
    let outcomes: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(ensure_provider))
        .collect::<Vec<_>>()
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    assert!(outcomes.iter().all(|outcome| *outcome == Ok(())));
}

#[test]
fn a_foreign_provider_is_an_error_not_a_panic() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tls_provider::foreign_provider_installed_first",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed:\n{stdout}\n{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "child ran no test:\n{stdout}"
    );
}

/// Runs only in the child of `a_foreign_provider_is_an_error_not_a_panic`: installing a
/// provider here would leak into every other test of this process.
#[test]
fn foreign_provider_installed_first() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let mut foreign = rustls::crypto::ring::default_provider();
    foreign.cipher_suites.truncate(1);
    foreign.install_default().unwrap();

    assert_eq!(ensure_provider(), Err(TlsError::ForeignProvider));
    assert_eq!(ensure_provider(), Err(TlsError::ForeignProvider));
}
