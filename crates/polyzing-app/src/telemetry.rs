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
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::util::SubscriberInitExt as _;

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
    let filter = EnvFilter::try_new(filter).map_err(TelemetryError::Filter)?;
    Ok(tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(writer)
        .finish())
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
    use super::*;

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
}
