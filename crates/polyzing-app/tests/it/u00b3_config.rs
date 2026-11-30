//! U00b3: the environment snapshot sections parse from.

use polyzing_app::config::{Env, PREFIX};

#[test]
fn an_environment_holds_exactly_its_pairs() {
    let env = Env::from_pairs([
        ("POLYZING_BIND", "127.0.0.1:0"),
        ("POLYZING_PUBLIC_URL", ""),
    ]);
    assert_eq!(env.get("POLYZING_BIND"), Some("127.0.0.1:0"));
    assert_eq!(env.get("POLYZING_PUBLIC_URL"), Some(""));
    assert_eq!(env.get("POLYZING_DATA_DIR"), None);
    assert_eq!(env.get("polyzing_bind"), None);
    assert_eq!(
        Env::from_pairs::<[(&str, &str); 0], _, _>([]),
        Env::default()
    );
}

#[test]
fn debug_output_names_variables_but_never_shows_values() {
    let secret = "wss://rpc.example.com/v2/k3y-s3cr3t";
    let env = Env::from_pairs([
        ("POLYZING_RPC_WSS", secret),
        ("POLYZING_DISCORD_PROXY", "http://user:pw@127.0.0.1:18090"),
    ]);
    let shown = format!("{env:?}");
    assert!(shown.contains("POLYZING_RPC_WSS"), "{shown}");
    assert!(shown.contains("POLYZING_DISCORD_PROXY"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
    assert!(!shown.contains("k3y-s3cr3t"), "{shown}");
    assert!(!shown.contains("pw@"), "{shown}");
    assert!(!format!("{env:#?}").contains("k3y-s3cr3t"));
}

#[test]
fn a_later_pair_replaces_an_earlier_one() {
    let env = Env::from_pairs([("POLYZING_LOG", "info"), ("POLYZING_LOG", "debug")]);
    assert_eq!(env.get("POLYZING_LOG"), Some("debug"));
}

#[test]
fn the_process_environment_keeps_only_polyzing_variables() {
    // Reads the real environment without changing it: whatever it holds, nothing without the
    // prefix is kept, and every kept value matches the process's.
    let env = Env::from_process().unwrap();
    for (name, value) in std::env::vars_os() {
        let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
            continue;
        };
        let expected = name.starts_with(PREFIX).then_some(value);
        assert_eq!(env.get(name), expected, "{name}");
    }
}
