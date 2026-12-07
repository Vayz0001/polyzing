//! `polyzing record`: records live public data through the normal wiring as development fixtures,
//! within the 25% budgets (milestone 2).
//!
//! The app runs in-process on a throwaway data directory, `<out>/.scratch`, which holds its
//! master key and database and is deleted at the end. Sources start only for rules, so `record`
//! first starts the app once to make its tenant, stops it, saves one rule per input (each with no
//! routes, so nothing is delivered anywhere), and starts it again with the recording tap
//! installed (`polyzing_net::tap`): every Polymarket and RPC exchange and every socket frame of
//! that app is written as it arrives. Discord is switched off for the run, whatever
//! `POLYZING_DISCORD_*` say, and the web server binds a free loopback port.
//!
//! The recording stops on SIGINT or SIGTERM, when the duration passes, when the files reach
//! `--max-bytes`, or when a budget family goes over its limit in a 10 s window, which exits 1.
//! Then the app shuts down and drains, the alerts it committed are exported to `alerts.jsonl`,
//! and the manifest is written last. A second signal exits at once, without a manifest, leaving
//! the recording incomplete.
//!
//! Frozen by U00b3: [`parse`], [`run`], [`RecordArgs`] and [`BUILT`].

mod format;
mod redact;

use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::CoreConfig;
use polyzing_app::config::discord::DiscordConfig;
use polyzing_app::config::discord_bot::DiscordBotConfig;
use polyzing_app::config::sources::{DEFAULT_RPC_HTTPS, DEFAULT_RPC_WSS, RPC_HTTPS, RPC_WSS};
use polyzing_app::config::{Config, ConfigError, Env};
use polyzing_app::run::{Deps, RunError, run_with};
use polyzing_app::start::StartError;
use polyzing_app::telemetry;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{TenantId, TokenId, Wallet};
use polyzing_core::money::{Usdc, parse_strict};
use polyzing_core::rules::ast::{RuleBody, RuleDuration, RuleStatus};
use polyzing_core::seams::{StopTrigger, stop_signal};
use polyzing_net::tap::{
    self, ALERTS_FILE, AlertLine, Drops, FORMAT_VERSION, Inputs, MANIFEST_FILE, Manifest,
    ProviderEntry, StopReason,
};
use polyzing_store::alerts::{AlertFilter, AlertStore as _};
use polyzing_store::error::StoreError;
use polyzing_store::rules::RuleStore as _;
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use serde_json::json;
use url::Url;

use self::format::{Halt, Targets};
use super::config::report;
use crate::cli::{Exit, UsageError};

/// Whether `record` is built: until then the command line refuses it as not built rather than
/// running a stub. U45 sets it when it fills this module.
pub const BUILT: bool = true;

/// How long a recording runs without `--duration`.
pub const DEFAULT_DURATION: Duration = Duration::from_secs(10 * 60);

/// The longest `--duration`.
pub const MAX_DURATION: Duration = Duration::from_secs(2 * 60 * 60);

/// The most `--wallet`s.
pub const MAX_WALLETS: usize = 5;

/// The size of the files without `--max-bytes`: 32 MiB.
pub const DEFAULT_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// The scratch data directory inside `--out`.
const SCRATCH: &str = ".scratch";

/// The alerts read per page when they are exported.
const ALERT_PAGE: NonZeroU32 = NonZeroU32::MIN.saturating_add(499);

/// The options of `record`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordArgs {
    /// `--out`: the recording's directory, which must not exist yet.
    pub out: PathBuf,
    /// `--duration`: how long to record, such as `30m`; at most [`MAX_DURATION`].
    pub duration: Duration,
    /// `--wallet`, repeatable: wallets to follow, at most [`MAX_WALLETS`].
    pub wallets: Vec<Wallet>,
    /// `--book-token`: one token whose book to watch.
    pub book_token: Option<TokenId>,
    /// `--lifecycle`: watch new markets and resolutions.
    pub lifecycle: bool,
    /// `--large-trade`: watch trades of at least this many USD.
    pub large_trade_usd: Option<Usdc>,
    /// `--max-bytes`: stop once the files reach this size.
    pub max_bytes: u64,
}

/// Parses the arguments after `record`.
///
/// # Errors
///
/// [`UsageError`] for anything else.
pub fn parse(args: &[String]) -> Result<RecordArgs, UsageError> {
    let mut out = None;
    let mut duration = None;
    let mut wallets = Vec::new();
    let mut book_token = None;
    let mut lifecycle = false;
    let mut large_trade_usd = None;
    let mut max_bytes = None;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let mut value = || {
            rest.next()
                .ok_or(UsageError::Missing("a value after the flag"))
        };
        match flag.as_str() {
            "--out" if out.is_none() => out = Some(PathBuf::from(value()?)),
            "--duration" if duration.is_none() => duration = Some(parse_duration(value()?)?),
            "--wallet" if wallets.len() < MAX_WALLETS => {
                let text = value()?;
                let wallet = text.parse().map_err(|_| invalid("--wallet", text))?;
                wallets.push(wallet);
            }
            "--book-token" if book_token.is_none() => {
                let text = value()?;
                book_token = Some(text.parse().map_err(|_| invalid("--book-token", text))?);
            }
            "--lifecycle" if !lifecycle => lifecycle = true,
            "--large-trade" if large_trade_usd.is_none() => {
                let text = value()?;
                large_trade_usd = Some(
                    parse_strict::<Usdc>(text)
                        .ok()
                        .filter(|usd| *usd > Usdc::ZERO)
                        .ok_or_else(|| invalid("--large-trade", text))?,
                );
            }
            "--max-bytes" if max_bytes.is_none() => {
                let text = value()?;
                max_bytes = Some(
                    text.parse::<u64>()
                        .ok()
                        .filter(|bytes| *bytes > 0)
                        .ok_or_else(|| invalid("--max-bytes", text))?,
                );
            }
            _ => return Err(UsageError::Unexpected(flag.clone())),
        }
    }
    let out = out.ok_or(UsageError::Missing("--out <directory>"))?;
    if fs::symlink_metadata(&out).is_ok() {
        return Err(UsageError::Unexpected(format!(
            "--out {}: it exists already; name a new directory",
            out.display()
        )));
    }
    if wallets.is_empty() && book_token.is_none() && !lifecycle && large_trade_usd.is_none() {
        return Err(UsageError::Missing(
            "something to record: --wallet, --book-token, --lifecycle or --large-trade",
        ));
    }
    Ok(RecordArgs {
        out,
        duration: duration.unwrap_or(DEFAULT_DURATION),
        wallets,
        book_token,
        lifecycle,
        large_trade_usd,
        max_bytes: max_bytes.unwrap_or(DEFAULT_MAX_BYTES),
    })
}

/// A flag's value that is not valid.
fn invalid(flag: &str, text: &str) -> UsageError {
    UsageError::Unexpected(format!("{flag} {text}"))
}

/// A duration such as `90s`, `30m` or `2h`, from one second to [`MAX_DURATION`].
fn parse_duration(text: &str) -> Result<Duration, UsageError> {
    text.parse::<RuleDuration>()
        .ok()
        .map(RuleDuration::as_duration)
        .filter(|duration| (Duration::from_secs(1)..=MAX_DURATION).contains(duration))
        .ok_or_else(|| invalid("--duration", text))
}

/// Records until stopped.
pub async fn run(env: Env, args: RecordArgs) -> Exit {
    let logs = CoreConfig::from_env(&env)
        .map_err(|error| error.to_string())
        .and_then(|core| telemetry::init_logs(&core.log).map_err(|error| error.to_string()));
    if let Err(error) = logs {
        report(&error);
        return Exit::Failure;
    }
    let (trigger, shutdown) = stop_signal();
    let deps = Deps {
        clock: Arc::new(SystemClock),
        shutdown,
    };
    tokio::select! {
        recorded = record_with(&env, args, deps) => match recorded {
            Ok(manifest) => {
                tracing::info!(stop = ?manifest.stop, truncated = manifest.truncated, "record: done");
                if manifest.stop == StopReason::Budget {
                    report(&"stopped: a budget family went over its limit; see the manifest");
                    Exit::Failure
                } else {
                    Exit::Success
                }
            }
            Err(error) => {
                report(&error);
                Exit::Failure
            }
        },
        () = signals(trigger) => {
            report(&"a second signal: stopped at once; the recording has no manifest");
            Exit::Failure
        }
    }
}

/// Asks for a clean stop on the first SIGINT or SIGTERM and completes on the second. Never
/// completes when the signals cannot be watched, which is logged; the duration still ends the
/// recording.
async fn signals(trigger: StopTrigger) {
    use tokio::signal::unix::{SignalKind, signal};
    match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(mut terminate), Ok(mut interrupt)) => {
            for _ in 0..2 {
                tokio::select! {
                    _ = terminate.recv() => {}
                    _ = interrupt.recv() => {}
                }
                tracing::info!("record: stop requested");
                trigger.stop();
            }
        }
        (Err(error), _) | (_, Err(error)) => {
            tracing::error!(%error, "SIGTERM and SIGINT cannot be watched");
            std::future::pending::<()>().await;
        }
    }
}

/// Why a recording failed. Nothing here holds a URL.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// The configuration was refused.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The sources section is not built, so there is nothing to record.
    #[error("the sources are not built")]
    NoSources,
    /// The output directory could not be made or written.
    #[error("{what}: {source}")]
    Io {
        /// What was being done.
        what: &'static str,
        /// Why it failed.
        #[source]
        source: io::Error,
    },
    /// The app did not start.
    #[error(transparent)]
    Start(#[from] StartError),
    /// The app failed while it ran or stopped.
    #[error(transparent)]
    Run(#[from] RunError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A rule of the recording was refused.
    #[error("the rule {name}: {reason}")]
    Rule {
        /// The rule's name.
        name: String,
        /// Why.
        reason: String,
    },
    /// Another recording runs in this process.
    #[error(transparent)]
    Tap(#[from] tap::AlreadyInstalled),
    /// The app stopped on its own before the recording ended.
    #[error("the app stopped before the recording ended")]
    AppStopped,
    /// The app's task panicked.
    #[error("the app panicked")]
    AppPanicked,
}

fn io_error(what: &'static str) -> impl FnOnce(io::Error) -> RecordError {
    move |source| RecordError::Io { what, source }
}

/// Records with the configuration of `env` on `deps`' clock until `deps.shutdown` fires or
/// another stop comes, and returns the manifest it wrote. Tests pass a `ManualClock` and fakes.
///
/// # Errors
///
/// [`RecordError`]; the scratch directory is deleted whatever happens, and no manifest is
/// written.
pub async fn record_with(env: &Env, args: RecordArgs, deps: Deps) -> Result<Manifest, RecordError> {
    let cfg = Config::from_env(env)?;
    let (targets, providers) = targets(env, &cfg)?;
    let scratch = args.out.join(SCRATCH);
    let dirs = [args.out.clone(), scratch.clone()];
    blocking("creating the output directory", move || {
        dirs.iter().try_for_each(fs::create_dir)
    })
    .await?;
    let cfg = recording_config(cfg, scratch.clone());
    let recorded = record_in(&cfg, &args, deps, targets, providers).await;
    let removed = blocking("deleting the scratch directory", move || {
        fs::remove_dir_all(&scratch)
    })
    .await;
    let manifest = recorded?;
    removed?;
    Ok(manifest)
}

/// The configuration for the run: data in `scratch`, a free loopback port, no Owner password
/// file, and Discord switched off as if no `POLYZING_DISCORD_*` were set.
fn recording_config(mut cfg: Config, scratch: PathBuf) -> Config {
    cfg.core.data_dir = scratch;
    cfg.core.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.core.admin_password_file = None;
    cfg.discord = cfg.discord.map(|_| DiscordConfig::default());
    cfg.discord_bot = cfg.discord_bot.map(|_| DiscordBotConfig { token: None });
    cfg
}

/// Where the app's requests go, and the providers as the manifest shows them. The providers'
/// URLs are not in the parsed configuration, so they are read from the same variables it was
/// parsed from, in the same order as its providers.
fn targets(env: &Env, cfg: &Config) -> Result<(Targets, Vec<ProviderEntry>), RecordError> {
    let sources = cfg.sources.as_ref().ok_or(RecordError::NoSources)?;
    let list = |name: &str, default: &'static str| -> Vec<Option<Url>> {
        env.get(name)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or(default)
            .split(',')
            .map(|entry| Url::parse(entry.trim()).ok())
            .collect()
    };
    let (https, wss) = (
        list(RPC_HTTPS, DEFAULT_RPC_HTTPS),
        list(RPC_WSS, DEFAULT_RPC_WSS),
    );
    let mut rpc = Vec::new();
    let mut providers = Vec::new();
    for (index, provider) in sources.providers.iter().enumerate() {
        let label = provider.name().as_str().to_owned();
        let scheme = |urls: &[Option<Url>]| {
            urls.get(index)
                .and_then(Option::as_ref)
                .map_or_else(String::new, |url| url.scheme().to_owned())
        };
        providers.push(ProviderEntry {
            label: label.clone(),
            wss: scheme(&wss),
            https: scheme(&https),
        });
        if let Some(Some(url)) = https.get(index) {
            rpc.push((label, url.clone()));
        }
    }
    let targets = Targets {
        data_api: sources.data_api_url.clone(),
        gamma: sources.gamma_url.clone(),
        clob: sources.clob_url.clone(),
        rpc,
    };
    Ok((targets, providers))
}

/// Runs `job` on a blocking thread.
async fn blocking<T, F>(what: &'static str, job: F) -> Result<T, RecordError>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(job)
        .await
        .map_err(io::Error::other)
        .and_then(|done| done)
        .map_err(io_error(what))
}

/// The app's task, joined.
type Joined = Result<Result<(), RunError>, tokio::task::JoinError>;

/// How the recording run ended.
enum Ending {
    /// A stop: shut the app down.
    Stop(StopReason),
    /// The writer failed.
    WriterFailed,
    /// The app stopped on its own.
    AppEnded(Joined),
}

/// The app's outcome, from its joined task.
fn app_outcome(joined: Joined) -> Result<(), RecordError> {
    joined
        .map_err(|_| RecordError::AppPanicked)?
        .map_err(RecordError::Run)
}

/// Prepares the tenant and rules, records, exports the alerts and writes the manifest.
async fn record_in(
    cfg: &Config,
    args: &RecordArgs,
    deps: Deps,
    targets: Targets,
    providers: Vec<ProviderEntry>,
) -> Result<Manifest, RecordError> {
    let Deps { clock, shutdown } = deps;
    let tenant = prepare(cfg, args, &clock).await?;

    let started_at = clock.now();
    let (recorder, writer) = format::start(
        &args.out,
        targets,
        Arc::clone(&clock),
        started_at,
        args.max_bytes,
    );
    let guard = tap::install(Arc::clone(&recorder) as Arc<dyn tap::Tap>)?;
    let (stop_app, app_shutdown) = stop_signal();
    let started = run_with(
        cfg.clone(),
        Deps {
            clock: Arc::clone(&clock),
            shutdown: app_shutdown,
        },
    )
    .await;
    let (ending, ran) = match started {
        Err(error) => (Err(RecordError::Start(error)), None),
        Ok(app) => {
            let mut running = tokio::spawn(app.wait());
            let mut halt = writer.halt.clone();
            let ending = tokio::select! {
                () = shutdown.stopped() => Ending::Stop(StopReason::Signal),
                () = clock.sleep(args.duration) => Ending::Stop(StopReason::Duration),
                halted = halt.wait_for(Option::is_some) => match halted.ok().and_then(|halt| *halt) {
                    Some(Halt::Size) => Ending::Stop(StopReason::Size),
                    Some(Halt::Budget) => Ending::Stop(StopReason::Budget),
                    Some(Halt::Failed) | None => Ending::WriterFailed,
                },
                ended = &mut running => Ending::AppEnded(ended),
            };
            stop_app.stop();
            let ran = match &ending {
                Ending::AppEnded(_) => None,
                Ending::Stop(_) | Ending::WriterFailed => Some(running.await),
            };
            (Ok(ending), ran)
        }
    };
    drop(guard);
    let lost = recorder.lost();
    drop(recorder);
    let written = writer
        .finish()
        .await
        .map_err(io_error("writing the recording"));
    let reason = match ending? {
        Ending::Stop(reason) => reason,
        Ending::WriterFailed => {
            written?;
            return Err(RecordError::Io {
                what: "writing the recording",
                source: io::Error::other("the writer stopped"),
            });
        }
        Ending::AppEnded(joined) => {
            app_outcome(joined)?;
            return Err(RecordError::AppStopped);
        }
    };
    if let Some(joined) = ran {
        app_outcome(joined)?;
    }
    let written = written?;
    let alerts = export_alerts(cfg, &clock, tenant).await?;
    let manifest = Manifest {
        format: FORMAT_VERSION,
        started_at: started_at.as_millis(),
        duration_ms: u64::try_from(
            clock
                .now()
                .saturating_duration_since(started_at)
                .as_millis(),
        )
        .unwrap_or(u64::MAX),
        stop: reason,
        inputs: inputs(args),
        providers,
        streams: written.streams,
        budgets: written.budgets,
        drops: Drops {
            tap: lost,
            unclassified: written.unclassified,
            over_size: written.over_size,
        },
        truncated: lost > 0,
    };
    let out = args.out.clone();
    let alert_lines = alerts
        .iter()
        .map(|line| serde_json::to_string(line).map(|line| line + "\n"))
        .collect::<Result<String, _>>()
        .map_err(|error| io_error("writing the alerts")(io::Error::other(error)))?;
    let manifest_json = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| io_error("writing the manifest")(io::Error::other(error)))?;
    blocking("writing the alerts and the manifest", move || {
        fs::write(out.join(ALERTS_FILE), alert_lines)?;
        // Last: its presence marks the recording complete.
        fs::write(out.join(MANIFEST_FILE), manifest_json)
    })
    .await?;
    Ok(manifest)
}

/// Starts the app once so it makes its tenant, stops it, and saves the recording's rules.
async fn prepare(
    cfg: &Config,
    args: &RecordArgs,
    clock: &Arc<dyn Clock>,
) -> Result<TenantId, RecordError> {
    let (stop, shutdown) = stop_signal();
    let app = run_with(
        cfg.clone(),
        Deps {
            clock: Arc::clone(clock),
            shutdown,
        },
    )
    .await?;
    stop.stop();
    app.wait().await?;
    let store = SqliteStore::open(&cfg.core.database_path(), Arc::clone(clock)).await?;
    let saved = save_rules(&store, cfg, args, clock.now()).await;
    let closed = store.close().await;
    let tenant = saved?;
    closed?;
    Ok(tenant)
}

/// Saves one rule per input, each active and with no routes.
async fn save_rules(
    store: &SqliteStore,
    cfg: &Config,
    args: &RecordArgs,
    now: UtcMillis,
) -> Result<TenantId, RecordError> {
    let tenant = store.ensure_default_tenant(now).await?;
    let limits = cfg
        .limits
        .as_ref()
        .map_or_else(Limits::default, |limits| limits.limits.clone());
    for body in rules(args) {
        let name = body["name"].as_str().unwrap_or_default().to_owned();
        let parsed: RuleBody = serde_json::from_value(body).map_err(|error| RecordError::Rule {
            name: name.clone(),
            reason: error.to_string(),
        })?;
        store
            .create_rule(tenant, &parsed, RuleStatus::Active, &limits, now)
            .await
            .map_err(|error| RecordError::Rule {
                name,
                reason: error.to_string(),
            })?;
    }
    Ok(tenant)
}

/// The rules that make the app's sources read what `args` asks for.
fn rules(args: &RecordArgs) -> Vec<serde_json::Value> {
    let rule = |name: &str, trigger: serde_json::Value| {
        json!({
            "schema": "polyzing.rule/v1",
            "name": name,
            "trigger": trigger,
            "routes": [],
        })
    };
    let mut rules = Vec::new();
    if !args.wallets.is_empty() {
        let wallets: Vec<String> = args.wallets.iter().map(ToString::to_string).collect();
        rules.push(rule(
            "Recorded wallets",
            json!({"kind": "position.changed", "wallets": {"ids": wallets}}),
        ));
    }
    if let Some(token) = &args.book_token {
        rules.push(rule(
            "Recorded book",
            json!({
                "kind": "book.price_move",
                "tokens": {"ids": [token.to_string()]},
                "price": "best_bid",
                "direction": "either",
                "delta": "0.05",
                "window": "1m",
            }),
        ));
    }
    if args.lifecycle {
        rules.push(rule(
            "Recorded new markets",
            json!({"kind": "market.created"}),
        ));
        rules.push(rule(
            "Recorded resolutions",
            json!({"kind": "market.resolution", "markets": "any"}),
        ));
    }
    if let Some(usd) = &args.large_trade_usd {
        let mut large = rule(
            "Recorded large trades",
            json!({"kind": "trade", "markets": "any", "role": "taker"}),
        );
        large["where"] =
            json!({"field": "trade.notional_usd", "op": "gte", "value": usd.to_string()});
        rules.push(large);
    }
    rules
}

/// The inputs as the manifest shows them.
fn inputs(args: &RecordArgs) -> Inputs {
    Inputs {
        wallets: args.wallets.iter().map(ToString::to_string).collect(),
        book_token: args.book_token.as_ref().map(ToString::to_string),
        lifecycle: args.lifecycle,
        large_trade_usd: args.large_trade_usd.as_ref().map(ToString::to_string),
    }
}

/// The alerts of the recording's rules, sorted, without ids. The built-in system rule's alerts
/// are about PolyZing itself and left out.
async fn export_alerts(
    cfg: &Config,
    clock: &Arc<dyn Clock>,
    tenant: TenantId,
) -> Result<Vec<AlertLine>, RecordError> {
    let store = SqliteStore::open(&cfg.core.database_path(), Arc::clone(clock)).await?;
    let read = read_alerts(&store, tenant).await;
    let closed = store.close().await;
    let lines = read?;
    closed?;
    Ok(lines)
}

async fn read_alerts(store: &SqliteStore, tenant: TenantId) -> Result<Vec<AlertLine>, RecordError> {
    let rules = store.rules(tenant).await?;
    let mut lines = Vec::new();
    let mut before = None;
    loop {
        let page = store
            .recent_alerts(tenant, before, &AlertFilter::default(), ALERT_PAGE)
            .await?;
        for alert in &page {
            let Some(rule) = rules.iter().find(|rule| rule.id == alert.rule) else {
                continue;
            };
            if rule.built_in {
                continue;
            }
            let key = alert.fact_key.as_str();
            let fact = key
                .strip_prefix(&format!("sig:{}:", alert.rule))
                .map_or_else(|| key.to_owned(), |rest| format!("sig:{rest}"));
            lines.push(AlertLine {
                rule: rule.current.body.name.to_string(),
                kind: rule.current.body.trigger.kind.as_str().to_owned(),
                fact,
                severity: alert.severity.as_str().to_owned(),
                transition: alert.last_kind.type_name().to_owned(),
            });
        }
        match page.last() {
            Some(last) if page.len() == usize::try_from(ALERT_PAGE.get()).unwrap_or(usize::MAX) => {
                before = Some(last.last_seq);
            }
            _ => break,
        }
    }
    lines.sort();
    Ok(lines)
}
