//! U00b3: the command line parses every command of the usage text and refuses the rest.

use std::ffi::OsString;
use std::process::Command as Process;

use polyzing::cli::{
    AdminCommand, Command, ConfigCommand, Exit, MigrateMode, USAGE, UsageError, parse,
};
use polyzing::cmd;

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn every_command_without_options_parses() {
    let cases = [
        (&[][..], Command::Help),
        (&["help"][..], Command::Help),
        (&["-h"][..], Command::Help),
        (&["--help"][..], Command::Help),
        (&["serve"][..], Command::Serve),
        (&["migrate"][..], Command::Migrate(MigrateMode::Apply)),
        (
            &["migrate", "--check"][..],
            Command::Migrate(MigrateMode::Check),
        ),
        (&["backup"][..], Command::Backup),
        (
            &["admin", "set-password"][..],
            Command::Admin(AdminCommand::SetPassword),
        ),
        (
            &["admin", "setup-url"][..],
            Command::Admin(AdminCommand::SetupUrl),
        ),
        (&["healthcheck"][..], Command::Healthcheck),
        (
            &["config", "check"][..],
            Command::Config(ConfigCommand::Check),
        ),
    ];
    for (words, command) in cases {
        assert_eq!(parse(args(words)), Ok(command), "{words:?}");
    }
}

#[test]
fn anything_else_is_a_usage_error() {
    let cases = [
        (&["serv"][..], UsageError::Unknown("serv".to_owned())),
        (&["SERVE"][..], UsageError::Unknown("SERVE".to_owned())),
        (&[""][..], UsageError::Unknown(String::new())),
        (
            &["--role", "all"][..],
            UsageError::Unknown("--role".to_owned()),
        ),
        (
            &["serve", "--role"][..],
            UsageError::Unexpected("--role".to_owned()),
        ),
        (
            &["help", "serve"][..],
            UsageError::Unexpected("serve".to_owned()),
        ),
        (
            &["migrate", "--force"][..],
            UsageError::Unexpected("--force".to_owned()),
        ),
        (
            &["migrate", "--check", "x"][..],
            UsageError::Unexpected("--check".to_owned()),
        ),
        (
            &["backup", "now"][..],
            UsageError::Unexpected("now".to_owned()),
        ),
        (
            &["healthcheck", "-v"][..],
            UsageError::Unexpected("-v".to_owned()),
        ),
        (
            &["admin", "setup-url", "x"][..],
            UsageError::Unexpected("x".to_owned()),
        ),
        (
            &["admin", "reset"][..],
            UsageError::Unknown("admin reset".to_owned()),
        ),
        (
            &["config"][..],
            UsageError::Missing("a config command: check"),
        ),
        (
            &["config", "print"][..],
            UsageError::Unknown("config print".to_owned()),
        ),
        (
            &["config", "check", "x"][..],
            UsageError::Unexpected("x".to_owned()),
        ),
    ];
    for (words, error) in cases {
        assert_eq!(parse(args(words)), Err(error), "{words:?}");
    }
    assert!(matches!(
        parse(args(&["admin"])),
        Err(UsageError::Missing(_))
    ));
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStringExt;

    let bad = OsString::from_vec(vec![0x73, 0xff]);
    assert_eq!(parse([bad]), Err(UsageError::NotUnicode));
    let later = vec![OsString::from("serve"), OsString::from_vec(vec![0xfe])];
    assert_eq!(parse(later), Err(UsageError::NotUnicode));
}

#[test]
fn commands_not_built_yet_are_refused_by_name() {
    if !cmd::record::BUILT {
        assert_eq!(
            parse(args(&["record"])),
            Err(UsageError::NotBuilt {
                command: "record",
                unit: "U45"
            })
        );
    }
    if !cmd::tenant::BUILT {
        assert_eq!(
            parse(args(&["tenant", "export"])),
            Err(UsageError::NotBuilt {
                command: "tenant",
                unit: "U24b"
            })
        );
    }
}

#[test]
fn the_binary_refuses_commands_not_built_without_panicking() {
    let unbuilt = [
        (cmd::record::BUILT, &["record"][..]),
        (cmd::tenant::BUILT, &["tenant", "export"][..]),
        (cmd::tenant::BUILT, &["tenant", "delete"][..]),
    ];
    for (_, words) in unbuilt.iter().filter(|(built, _)| !built) {
        let output = Process::new(env!("CARGO_BIN_EXE_polyzing"))
            .args(*words)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(Exit::Usage.code().into()),
            "{words:?}: {stderr}"
        );
        assert!(stderr.contains("not built"), "{words:?}: {stderr}");
        assert!(!stderr.contains("panicked"), "{words:?}: {stderr}");
    }
}

#[test]
fn exit_codes_follow_the_supervisor_contract() {
    assert_eq!(Exit::Success.code(), 0);
    assert_eq!(Exit::Failure.code(), 1);
    assert_eq!(Exit::Usage.code(), 2);
    assert_eq!(Exit::Restart.code(), 75);
}

#[test]
fn the_usage_text_names_every_command() {
    for command in [
        "serve",
        "migrate [--check]",
        "backup",
        "admin set-password",
        "admin setup-url",
        "healthcheck",
        "config check",
        "tenant export|delete",
        "record",
        "help",
    ] {
        assert!(USAGE.contains(command), "{command}");
    }
}
