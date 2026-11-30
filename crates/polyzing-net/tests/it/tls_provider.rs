//! `ensure_provider` installs ring once and is idempotent for its own installation. A
//! provider installed by anyone else first, even ring's unchanged default, is a typed
//! error and never a panic. Tests that install or race on the process-wide provider run
//! in a fresh child process, because the provider cannot be uninstalled.

use std::process::{Command, Output};
use std::sync::{Arc, Barrier};

use polyzing_net::tls::{TlsError, ensure_provider};
use rustls::crypto::CryptoProvider;

/// Names the one child test a re-executed test binary should actually run.
const CHILD_ENV: &str = "POLYZING_TEST_TLS_CHILD";

/// Runs `tls_provider::<name>` alone in a fresh copy of this test binary.
fn run_in_child(name: &str) -> std::io::Result<Output> {
    Command::new(std::env::current_exe()?)
        .args(["--exact", &format!("tls_provider::{name}"), "--nocapture"])
        .env(CHILD_ENV, name)
        .output()
}

fn assert_child_passed(output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed:\n{stdout}\n{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "child ran no test:\n{stdout}"
    );
}

/// True only inside the child started for `name`; in the parent the test returns early.
fn is_child(name: &str) -> bool {
    std::env::var_os(CHILD_ENV).is_some_and(|value| value == name)
}

#[test]
fn ensure_provider_is_idempotent() {
    assert_eq!(ensure_provider(), Ok(()));
    let first = Arc::clone(CryptoProvider::get_default().unwrap());
    assert_eq!(ensure_provider(), Ok(()));
    let second = CryptoProvider::get_default().unwrap();
    assert!(Arc::ptr_eq(&first, second), "the provider was replaced");
}

#[test]
fn preinstalled_ring_default_is_an_error() {
    assert_child_passed(&run_in_child("child_preinstalled_ring_default").unwrap());
}

#[test]
fn child_preinstalled_ring_default() {
    if !is_child("child_preinstalled_ring_default") {
        return;
    }
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();

    assert_eq!(ensure_provider(), Err(TlsError::ProviderPreinstalled));
    assert_eq!(ensure_provider(), Err(TlsError::ProviderPreinstalled));
}

#[test]
fn preinstalled_ring_with_other_verification_algorithms_is_an_error() {
    assert_child_passed(
        &run_in_child("child_preinstalled_ring_other_verification_algorithms").unwrap(),
    );
}

#[test]
fn child_preinstalled_ring_other_verification_algorithms() {
    if !is_child("child_preinstalled_ring_other_verification_algorithms") {
        return;
    }
    let mut changed = rustls::crypto::ring::default_provider();
    let all = changed.signature_verification_algorithms.all;
    changed.signature_verification_algorithms.all = &all[..1];
    changed.install_default().unwrap();

    assert_eq!(ensure_provider(), Err(TlsError::ProviderPreinstalled));
}

#[test]
fn racing_first_calls_install_once() {
    assert_child_passed(&run_in_child("child_racing_first_calls").unwrap());
}

#[test]
fn child_racing_first_calls() {
    if !is_child("child_racing_first_calls") {
        return;
    }
    assert!(CryptoProvider::get_default().is_none());
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let outcome = ensure_provider();
                (outcome, Arc::clone(CryptoProvider::get_default().unwrap()))
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();

    assert!(results.iter().all(|(outcome, _)| *outcome == Ok(())));
    let (_, installed) = &results[0];
    assert!(
        results
            .iter()
            .all(|(_, provider)| Arc::ptr_eq(provider, installed)),
        "more than one provider was installed"
    );
}
