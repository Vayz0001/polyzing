//! Logs and metrics: tracing-subscriber JSON logs filtered by `POLYZING_LOG`, and the Prometheus
//! recorder whose handle `/metrics` renders (A §12).
//!
//! The binary installs the log subscriber once, before `run`; in-process runs keep whatever
//! subscriber their test set. The metrics recorder is process-wide: the first [`metrics`] call
//! installs it and every later one, such as a second `run_with` in one test binary, gets the
//! same handle.

use std::io;
use std::sync::OnceLock;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing::Subscriber;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// Dependencies whose debug and trace lines can name the hosts they connect to, and an RPC
/// provider's host can carry its API key. hyper-util logs its connection-pool keys; h2 logs each
/// frame it reads, and a GOAWAY frame's debug data is the peer's own text; reqwest and rustls log
/// through the `log` crate, which nothing forwards to tracing yet, so their caps guard a later
/// bridge; hyper logs only when built with its unstable tracing.
const HOST_LOGGING_TARGETS: [&str; 5] = ["h2", "hyper", "hyper_util", "reqwest", "rustls"];

/// The most verbose level [`HOST_LOGGING_TARGETS`] log at unless the filter lifts the cap.
const HOST_LOGGING_CAP: LevelFilter = LevelFilter::INFO;

/// Why the log subscriber was not installed.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    /// `POLYZING_LOG` is not a filter.
    #[error("POLYZING_LOG: not a log filter: {0}")]
    Filter(#[source] tracing_subscriber::filter::ParseError),
    /// A global subscriber was installed already.
    #[error("a log subscriber was installed already")]
    AlreadyInstalled,
}

/// Installs the process's log subscriber: one JSON object per line on stdout, filtered by
/// `filter` (`POLYZING_LOG` syntax, such as `info` or `warn,polyzing_engine=debug`).
///
/// The dependencies in [`HOST_LOGGING_TARGETS`] log at most at [`HOST_LOGGING_CAP`], whatever
/// the default level, unless a directive in `filter` names one of them or a module in it, with a
/// level more verbose than the cap and no span or field part: `debug,hyper_util=debug` shows
/// hyper-util's debug lines; `debug,hyper=debug` and `debug,hyper_util[conn]=debug` do not.
///
/// # Errors
///
/// [`TelemetryError`] when the filter does not parse or a subscriber is installed already.
pub fn init_logs(filter: &str) -> Result<(), TelemetryError> {
    subscriber(filter, io::stdout)?
        .try_init()
        .map_err(|_| TelemetryError::AlreadyInstalled)
}

/// The subscriber [`init_logs`] installs, writing to `writer` instead of stdout.
fn subscriber<W>(
    filter: &str,
    writer: W,
) -> Result<impl Subscriber + Send + Sync + use<W>, TelemetryError>
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let caps = host_logging_caps(filter);
    let filter = EnvFilter::try_new(filter).map_err(TelemetryError::Filter)?;
    Ok(tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(writer)
        .finish()
        .with(caps))
}

/// A second filter, on top of `filter`'s own: it caps each of [`HOST_LOGGING_TARGETS`] that
/// `filter` does not lift, and passes everything else, including the targets `filter` lifts in
/// them, for `filter` to judge.
fn host_logging_caps(filter: &str) -> Targets {
    let named: Vec<&str> = filter.split(',').filter_map(lifting_target).collect();
    let capped = HOST_LOGGING_TARGETS
        .into_iter()
        .filter(|target| !named.contains(target))
        .map(|target| (target, HOST_LOGGING_CAP));
    // Targets match by prefix like the filter does, so the longest matching entry decides.
    let uncapped = named
        .iter()
        .filter(|name| {
            HOST_LOGGING_TARGETS
                .iter()
                .any(|target| name.starts_with(target))
        })
        .map(|name| (*name, LevelFilter::TRACE));
    Targets::new()
        .with_default(LevelFilter::TRACE)
        .with_targets(capped)
        .with_targets(uncapped)
}

/// The target one `POLYZING_LOG` directive lifts the cap for, as `EnvFilter` reads the
/// directive: `target=level` with a level more verbose than [`HOST_LOGGING_CAP`], or a bare
/// target, which means trace. A span or field part (`[...]`) never lifts it: the directive
/// applies only inside that span, and the cap must still hold outside it.
fn lifting_target(directive: &str) -> Option<&str> {
    if directive.contains('[') {
        return None;
    }
    let (target, level) = match directive.split_once('=') {
        // EnvFilter reads an empty level as trace, as it does a bare target.
        Some((target, "")) => (target, LevelFilter::TRACE),
        Some((target, level)) => (target, level.parse::<LevelFilter>().ok()?),
        None if directive.parse::<LevelFilter>().is_ok() => return None,
        None => (directive, LevelFilter::TRACE),
    };
    (!target.is_empty() && level > HOST_LOGGING_CAP).then_some(target)
}

/// The handle of the process's Prometheus recorder, installing the recorder on the first call.
#[must_use]
pub fn metrics() -> PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE
        .get_or_init(|| {
            let recorder = PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            if metrics::set_global_recorder(recorder).is_err() {
                // Only a test that installed its own recorder gets here; /metrics then shows
                // nothing the app records.
                tracing::warn!("a metrics recorder was installed already; /metrics stays empty");
            }
            handle
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    /// A host whose first label is a credential, as some keyed RPC providers issue.
    const HOST: &str = "hostcred0451.rpc.example";

    /// Everything a subscriber wrote.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What the subscriber `init_logs` would install for `filter` writes while `emit` runs.
    fn logged(filter: &str, emit: impl FnOnce()) -> String {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = subscriber(filter, move || writer.clone()).unwrap();
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = logs.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    /// The debug lines hyper-util's connection pool writes, keyed by scheme and host.
    fn pool_debug() {
        tracing::debug!(
            target: "hyper_util::client::legacy::pool",
            "reuse idle connection for {:?}",
            ("https", HOST)
        );
        tracing::debug!(
            target: "hyper_util::client::legacy::pool",
            "pooling idle connection for {:?}",
            ("https", HOST)
        );
    }

    /// Debug lines naming the host from the other dependencies that log one: reqwest and rustls
    /// through the `log` crate, and hyper itself when built with its tracing.
    fn other_dependency_debug() {
        tracing::debug!(target: "reqwest::connect", "starting new connection '{HOST}'");
        tracing::debug!(target: "rustls::client::hs", "No cached session for {HOST}");
        tracing::debug!(target: "hyper::client::conn", "connecting to {HOST}");
    }

    #[test]
    fn a_debug_filter_never_logs_a_dependencys_host() {
        for filter in [
            "debug",
            "trace",
            "info,debug",
            "debug,hyper_util=info",
            "debug,polyzing_app=trace",
        ] {
            let shown = logged(filter, || {
                pool_debug();
                other_dependency_debug();
                tracing::debug!(target: "polyzing_net::ws", "polyzing debug line");
            });
            assert!(!shown.contains("hostcred0451"), "{filter}: {shown}");
            assert!(shown.contains("polyzing debug line"), "{filter}: {shown}");
        }
    }

    #[test]
    fn naming_a_dependency_lets_its_debug_logs_through() {
        for filter in [
            "debug,hyper_util=debug",
            "info,hyper_util=debug",
            "hyper_util=trace",
            "hyper_util",
            "warn,hyper_util::client::legacy::pool=debug",
            "debug,hyper_util=info,hyper_util=debug",
            "hyper_util=",
            "info,hyper_util=",
        ] {
            let shown = logged(filter, pool_debug);
            assert!(shown.contains("reuse idle connection"), "{filter}: {shown}");
            assert!(
                shown.contains("pooling idle connection"),
                "{filter}: {shown}"
            );
        }
        let shown = logged("info,reqwest=debug,rustls=debug", other_dependency_debug);
        assert!(shown.contains("starting new connection"), "{shown}");
        assert!(shown.contains("No cached session"), "{shown}");
    }

    #[test]
    fn naming_one_dependency_keeps_the_others_capped() {
        // `hyper` is a prefix of `hyper_util` in filter matching, but naming hyper does not name
        // hyper-util.
        for filter in [
            "debug,hyper=debug",
            "debug,reqwest=debug",
            "debug,hyper_util::client::legacy::connect=debug",
        ] {
            let shown = logged(filter, pool_debug);
            assert!(!shown.contains("hostcred0451"), "{filter}: {shown}");
        }
    }

    #[test]
    fn the_cap_keeps_a_dependencys_info_lines_and_never_adds_any() {
        let info =
            || tracing::info!(target: "hyper_util::client::legacy::client", "dependency info line");
        assert!(logged("debug", info).contains("dependency info line"));
        assert!(logged("info", info).contains("dependency info line"));
        assert!(!logged("warn", info).contains("dependency info line"));
        assert!(!logged("off", info).contains("dependency info line"));
    }

    #[test]
    fn every_call_shares_one_recorder() {
        let first = metrics();
        metrics::counter!("telemetry_test_total").increment(3);
        let rendered = metrics().render();
        assert!(rendered.contains("telemetry_test_total 3"), "{rendered}");
        assert_eq!(first.render(), rendered);
    }

    #[test]
    fn an_invalid_filter_is_refused() {
        assert!(matches!(
            init_logs("info,=[="),
            Err(TelemetryError::Filter(_))
        ));
    }

    /// The line h2 writes for each frame it reads. A GOAWAY frame carries debug data, which is
    /// the peer's own text and can name the host.
    fn h2_goaway_debug() {
        tracing::debug!(
            target: "h2::codec::framed_read",
            frame = %format_args!("GoAway {{ error_code: NO_ERROR, last_stream_id: StreamId(1), debug_data: \"{HOST} closing\" }}"),
            "received"
        );
    }

    #[test]
    fn a_span_or_field_scoped_directive_never_lifts_the_cap() {
        for filter in [
            "debug,hyper_util[foo]=off",
            "debug,hyper_util[foo]=debug",
            "debug,hyper_util[foo]=info",
            "debug,hyper_util[{x}]=off",
            "debug,hyper_util[foo{x}]=trace",
            "debug,hyper_util::client::legacy::pool[foo]=trace",
        ] {
            let shown = logged(filter, pool_debug);
            assert!(!shown.contains("hostcred0451"), "{filter}: {shown}");
        }
    }

    #[test]
    fn a_directive_no_louder_than_the_cap_never_lifts_it() {
        for filter in [
            "debug,hyper_util=info",
            "debug,hyper_util=warn",
            "debug,hyper_util=off",
            "trace,hyper_util=error",
            "debug,hyper_util=info,hyper_util[{message}]=debug",
        ] {
            let shown = logged(filter, pool_debug);
            assert!(!shown.contains("hostcred0451"), "{filter}: {shown}");
        }
        let shown = logged("debug,hyper_util=debug", pool_debug);
        assert!(shown.contains("reuse idle connection"), "{shown}");
    }

    #[test]
    fn h2_frames_are_capped_unless_h2_is_named() {
        for filter in ["debug", "trace", "debug,hyper_util=debug"] {
            let shown = logged(filter, h2_goaway_debug);
            assert!(!shown.contains("hostcred0451"), "{filter}: {shown}");
        }
        for filter in ["debug,h2=debug", "info,h2::codec=trace"] {
            let shown = logged(filter, h2_goaway_debug);
            assert!(shown.contains("hostcred0451"), "{filter}: {shown}");
        }
    }
}
