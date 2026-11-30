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
