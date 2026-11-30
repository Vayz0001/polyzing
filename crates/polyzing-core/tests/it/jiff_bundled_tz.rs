//! IANA zones come from the time-zone database bundled into the binary, never from the
//! host: a DST transition still resolves with `TZ` unset and `TZDIR` naming an empty
//! directory.

use std::path::{Path, PathBuf};
use std::process::Command;

use jiff::civil::date;
use jiff::tz::{TimeZone, offset};

/// Set in the child process that runs the DST test under the hidden host database.
const CHILD_ENV: &str = "POLYZING_TEST_JIFF_CHILD";

fn empty_tzdir() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("jiff-empty-tzdir")
}

#[test]
fn dst_transition_resolves_with_host_zoneinfo_hidden() {
    let tzdir = empty_tzdir();
    std::fs::create_dir_all(&tzdir).unwrap();
    assert!(std::fs::read_dir(&tzdir).unwrap().next().is_none());

    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "jiff_bundled_tz::new_york_springs_forward_on_2026_03_08",
            "--nocapture",
        ])
        .env_remove("TZ")
        .env("TZDIR", &tzdir)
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

#[test]
fn new_york_springs_forward_on_2026_03_08() {
    if std::env::var_os(CHILD_ENV).is_some() {
        assert_eq!(std::env::var_os("TZ"), None);
        assert_eq!(
            std::env::var_os("TZDIR"),
            Some(empty_tzdir().into_os_string())
        );
    }

    let tz = TimeZone::get("America/New_York").unwrap();
    let before = date(2026, 3, 8)
        .at(1, 59, 59, 0)
        .to_zoned_datetime(tz.clone())
        .unwrap();
    let after = date(2026, 3, 8)
        .at(3, 0, 0, 0)
        .to_zoned_datetime(tz.clone())
        .unwrap();
    assert_eq!(before.offset(), offset(-5));
    assert_eq!(after.offset(), offset(-4));
    assert_eq!(
        after.timestamp().as_second() - before.timestamp().as_second(),
        1
    );

    // 02:30 does not exist that night; the compatible disambiguation moves it forward.
    let in_gap = date(2026, 3, 8)
        .at(2, 30, 0, 0)
        .to_zoned_datetime(tz)
        .unwrap();
    assert_eq!(
        in_gap.to_string(),
        "2026-03-08T03:30:00-04:00[America/New_York]"
    );
}
