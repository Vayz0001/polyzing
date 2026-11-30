//! U0T: TempDir cleanup.

use std::fs;
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use polyzing_testkit::tempdir::TempDir;

/// Every test in this file takes this lock. A squatter occupies upcoming counter names, so any
/// TempDir that is gone (removed by hand, dropped or closed) can have its name taken by a squatter
/// and then be seen as still present or be removed by that test's own drop or close.
static TEMPDIR_TESTS: Mutex<()> = Mutex::new(());

fn serialise_tempdir_tests() -> MutexGuard<'static, ()> {
    TEMPDIR_TESTS.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn new_dir_is_empty_and_distinct() {
    let _guard = serialise_tempdir_tests();
    let a = TempDir::new().unwrap();
    let b = TempDir::new().unwrap();
    assert_ne!(a.path(), b.path());
    for dir in [&a, &b] {
        assert!(dir.path().is_dir());
        assert!(dir.path().starts_with(std::env::temp_dir()));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[cfg(unix)]
#[test]
fn new_dir_is_private() {
    let _guard = serialise_tempdir_tests();
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let mode = fs::metadata(dir.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn drop_removes_the_dir_and_its_contents() {
    let _guard = serialise_tempdir_tests();
    let dir = TempDir::new().unwrap();
    let path = dir.path().to_path_buf();
    fs::create_dir_all(path.join("a/b")).unwrap();
    fs::write(path.join("a/b/file"), b"x").unwrap();
    fs::write(path.join("top"), b"").unwrap();
    drop(dir);
    assert!(!path.exists());
}

#[test]
fn close_removes_and_reports_success() {
    let _guard = serialise_tempdir_tests();
    let dir = TempDir::new().unwrap();
    let path = dir.path().to_path_buf();
    fs::write(path.join("file"), b"x").unwrap();
    dir.close().unwrap();
    assert!(!path.exists());
}

#[test]
fn close_reports_a_dir_already_gone() {
    let _guard = serialise_tempdir_tests();
    let dir = TempDir::new().unwrap();
    fs::remove_dir(dir.path()).unwrap();
    let err = dir.close().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn drop_of_a_dir_already_gone_does_not_panic() {
    let _guard = serialise_tempdir_tests();
    let dir = TempDir::new().unwrap();
    fs::remove_dir(dir.path()).unwrap();
    drop(dir);
}

#[test]
fn a_taken_name_is_skipped_not_reused() {
    let _guard = serialise_tempdir_tests();
    // Names come from one counter, so the name after this one is predictable: occupy it.
    let probe = TempDir::new().unwrap();
    let name = probe
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let (prefix, n) = name.rsplit_once('-').unwrap();
    let n: u64 = n.parse().unwrap();
    // Tests run in parallel and may take some of the next names first; those are skipped.
    let squatters: Vec<_> = (n + 1..=n + 100)
        .map(|k| probe.path().with_file_name(format!("{prefix}-{k}")))
        .filter(|path| fs::create_dir(path).is_ok())
        .collect();
    assert!(!squatters.is_empty());
    for squatter in &squatters {
        fs::write(squatter.join("theirs"), b"keep").unwrap();
    }

    let dir = TempDir::new().unwrap();
    assert!(!squatters.iter().any(|squatter| squatter == dir.path()));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    drop(dir);
    for squatter in &squatters {
        assert!(squatter.join("theirs").exists());
        fs::remove_dir_all(squatter).unwrap();
    }
}
