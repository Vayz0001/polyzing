//! `polyzing record`: records live public data through the normal wiring as development fixtures,
//! within the 25% budgets (milestone 2).
//!
//! The app runs in-process on a throwaway data directory, `<out>/.scratch`, which holds its
//! master key and database and is deleted before the recording completes. Sources start only for
//! rules, so `record` first starts the app once to make its tenant, stops it, saves one rule per
//! input (each with no routes, so nothing is delivered anywhere), and starts it again with the
//! recording tap installed (`polyzing_net::tap`): every Polymarket and RPC exchange and every
//! socket frame of that app is written as it arrives. Discord is switched off for the run: its
//! sections are not parsed at all, so `POLYZING_DISCORD_*` are never read, nor the bot token's
//! file opened. The web server binds a free loopback port.
//!
//! The recording stops on SIGINT or SIGTERM, when the duration has passed since it started, when
//! the files would go past `--max-bytes`, or when a budget family's requests outrun a replay of the
//! app's own limiter, which exits 1, even when found while the app drains after another stop.
//! Then the app shuts down and drains, the alerts it committed are read, the scratch directory is
//! deleted, `alerts.jsonl` is written, and the manifest last, through a rename: a failure at any
//! step leaves no manifest and exits 1. A second signal exits at once, deleting the scratch
//! directory as best it can and leaving the recording incomplete.
//!
//! Frozen by U00b3: [`parse`], [`run`], [`RecordArgs`] and [`BUILT`].

mod budget;
mod format;
mod redact;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use polyzing_app::config::backup::{self, BackupConfig};
use polyzing_app::config::core::CoreConfig;
use polyzing_app::config::discord::{self, DiscordConfig};
use polyzing_app::config::discord_bot::{self, DiscordBotConfig};
use polyzing_app::config::limits::{self, LimitsConfig};
use polyzing_app::config::retention::{self, RetentionConfig};
use polyzing_app::config::sources::{
    self, DEFAULT_RPC_HTTPS, DEFAULT_RPC_WSS, RPC_HTTPS, RPC_WSS, SourcesConfig,
};
use polyzing_app::config::webhooks::{self, WebhooksConfig};
use polyzing_app::config::{Config, ConfigError, Env};
use polyzing_app::run::{Deps, RunError, run_with};
use polyzing_app::start::StartError;
use polyzing_app::telemetry;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{AlertId, Seq, TenantId, TokenId, Wallet};
use polyzing_core::money::{Usdc, parse_strict};
use polyzing_core::rules::ast::{RuleBody, RuleDuration, RuleStatus};
use polyzing_core::seams::{StopTrigger, stop_signal};
use polyzing_net::tap::{
    self, ALERTS_FILE, AlertLine, Drops, FORMAT_VERSION, Inputs, MANIFEST_FILE, Manifest,
    ProviderEntry, StopReason,
};
use polyzing_store::alerts::{AlertFilter, AlertStore as _, TransitionRow};
use polyzing_store::error::StoreError;
use polyzing_store::rules::{RuleStore as _, StoredRule};
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use serde_json::{Map, Value, json};
use url::Url;

use self::format::{Counted, Halt, SharedOrigin, Targets, Written};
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

/// The manifest's name while it is written, before the rename that completes the recording.
const MANIFEST_TEMPORARY: &str = "manifest.json.partial";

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
    match record_or_abort(&env, args, deps, signals(trigger)).await {
        Ok(manifest) => {
            tracing::info!(stop = ?manifest.stop, truncated = manifest.truncated, "record: done");
            if manifest.stop == StopReason::Budget {
                report(&"stopped: a budget family outran its limit; see the manifest");
                Exit::Failure
            } else {
                Exit::Success
            }
        }
        Err(error @ RecordError::SharedOrigin { .. }) => {
            report(&error);
            Exit::Usage
        }
        Err(error) => {
            report(&error);
            Exit::Failure
        }
    }
}

/// [`record_with`] until `abort` completes first: then the recording is dropped where it stands,
/// the scratch directory it created deleted, and no manifest published, even by a completion
/// already under way, unless the manifest was in place already: then that is returned. `run`
/// aborts on a second signal.
///
/// # Errors
///
/// [`RecordError::Aborted`] on an abort, or [`RecordError::Io`] when the scratch directory then
/// cannot be deleted; otherwise [`record_with`]'s.
pub async fn record_or_abort(
    env: &Env,
    args: RecordArgs,
    deps: Deps,
    abort: impl Future<Output = ()>,
) -> Result<Manifest, RecordError> {
    let scratch = args.out.join(SCRATCH);
    let publication = Arc::new(Publication::new());
    let recording = record_published(env, args, deps, Arc::clone(&publication));
    unless_aborted(recording, publication, scratch, abort).await
}

/// `recording`, publishing through `publication`, until `abort` completes first: then the run
/// is aborted through `publication`, deleting `scratch` when it created it.
async fn unless_aborted(
    recording: impl Future<Output = Result<Manifest, RecordError>>,
    publication: Arc<Publication>,
    scratch: PathBuf,
    abort: impl Future<Output = ()>,
) -> Result<Manifest, RecordError> {
    tokio::select! {
        recorded = recording => recorded,
        () = abort => {
            let published = blocking("deleting the scratch directory", move || {
                publication.abort(&scratch)
            })
            .await?;
            // An abort that came once the manifest was in place finds the recording complete.
            published.ok_or(RecordError::Aborted)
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
    /// Two Polymarket sources share one origin, so their requests could not be told apart.
    #[error(
        "{first} and {second} share one origin, so a recording could not tell their requests apart"
    )]
    SharedOrigin {
        /// One variable.
        first: &'static str,
        /// The other.
        second: &'static str,
    },
    /// A second signal stopped the recording at once: it has no manifest.
    #[error("stopped at once: the recording has no manifest")]
    Aborted,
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
/// [`RecordError`]; the scratch directory is deleted as far as it can be, and no manifest is
/// written.
pub async fn record_with(env: &Env, args: RecordArgs, deps: Deps) -> Result<Manifest, RecordError> {
    record_published(env, args, deps, Arc::new(Publication::new())).await
}

/// [`record_with`], deciding with an abort through `publication` whether the manifest is
/// published.
async fn record_published(
    env: &Env,
    args: RecordArgs,
    deps: Deps,
    publication: Arc<Publication>,
) -> Result<Manifest, RecordError> {
    let scratch = args.out.join(SCRATCH);
    let cfg = recording_config(env, scratch.clone())?;
    let (targets, providers) = targets(env, &cfg)?;
    let (out, creating, created) = (args.out.clone(), scratch.clone(), Arc::clone(&publication));
    blocking("creating the output directory", move || {
        created.create(&out, &creating)
    })
    .await?;
    let recorded = match record_in(&cfg, &args, deps, targets, providers).await {
        Ok(recorded) => recorded,
        Err(error) => {
            let removed = blocking("deleting the scratch directory", move || {
                fs::remove_dir_all(&scratch)
            })
            .await;
            if let Err(cleanup) = removed {
                tracing::error!(%cleanup, "record: the scratch directory is left behind");
            }
            return Err(error);
        }
    };
    let out = args.out.clone();
    let Recorded { manifest, alerts } = recorded;
    let alert_lines = alerts
        .iter()
        .map(|line| serde_json::to_string(line).map(|line| line + "\n"))
        .collect::<Result<String, _>>()
        .map_err(|error| io_error("writing the alerts")(io::Error::other(error)))?;
    let published = manifest.clone();
    blocking("completing the recording", move || {
        complete(&out, &alert_lines, &published, &publication, &|| {})
    })
    .await?;
    Ok(manifest)
}

/// Where a run stands, for an abort.
#[derive(Debug)]
enum Stage {
    /// Nothing of the run is on disk yet.
    Starting,
    /// The run created its output and scratch directories.
    Scratch,
    /// The manifest is in place: the recording is complete.
    Published(Box<Manifest>),
    /// An abort stopped the run: nothing more is created or published.
    Aborted,
}

/// The one decision between completing a recording and aborting it, taken under one lock: the
/// abort deletes only a scratch directory this run created, and the manifest is renamed into
/// place only while the run is not aborted, so an abort never returns while a detached
/// completion can still publish.
#[derive(Debug)]
struct Publication(Mutex<Stage>);

/// The error of a step an abort forbade.
fn aborted() -> io::Error {
    io::Error::other("the recording was aborted")
}

impl Publication {
    const fn new() -> Self {
        Self(Mutex::new(Stage::Starting))
    }

    fn stage(&self) -> MutexGuard<'_, Stage> {
        // Every step leaves the stage consistent, so a poisoned lock is still safe to use.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates `out` and `scratch`, which must not exist, unless the run was aborted.
    fn create(&self, out: &Path, scratch: &Path) -> io::Result<()> {
        let mut stage = self.stage();
        if matches!(*stage, Stage::Aborted) {
            return Err(aborted());
        }
        fs::create_dir(out)?;
        fs::create_dir(scratch)?;
        *stage = Stage::Scratch;
        Ok(())
    }

    /// Renames `temporary` to `manifest`'s place unless the run was aborted.
    fn publish(&self, temporary: &Path, out: &Path, manifest: &Manifest) -> io::Result<()> {
        let mut stage = self.stage();
        if matches!(*stage, Stage::Aborted) {
            return Err(aborted());
        }
        fs::rename(temporary, out.join(MANIFEST_FILE))?;
        *stage = Stage::Published(Box::new(manifest.clone()));
        Ok(())
    }

    /// Aborts the run unless its manifest is in place already, which it then returns, and
    /// deletes `scratch` when this run created it. Blocking file I/O.
    fn abort(&self, scratch: &Path) -> io::Result<Option<Manifest>> {
        let mut stage = self.stage();
        match std::mem::replace(&mut *stage, Stage::Aborted) {
            Stage::Published(manifest) => {
                let published = (*manifest).clone();
                *stage = Stage::Published(manifest);
                Ok(Some(published))
            }
            Stage::Scratch => match fs::remove_dir_all(scratch) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                Ok(()) | Err(_) => Ok(None),
            },
            Stage::Starting | Stage::Aborted => Ok(None),
        }
    }
}

/// Completes a recording that ran to its end: deletes the scratch directory, writes the alerts
/// and the manifest to a temporary file, and, unless the run was aborted meanwhile, renames it
/// into place, so the manifest appears whole or not at all and only once every other step
/// succeeded. `before_rename` runs just before the rename; tests abort there. Blocking file I/O.
fn complete(
    out: &Path,
    alerts: &str,
    manifest: &Manifest,
    publication: &Publication,
    before_rename: &dyn Fn(),
) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(manifest).map_err(io::Error::other)?;
    fs::remove_dir_all(out.join(SCRATCH))?;
    fs::write(out.join(ALERTS_FILE), alerts)?;
    let temporary = out.join(MANIFEST_TEMPORARY);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let written = file
        .write_all(&json)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            before_rename();
            publication.publish(&temporary, out, manifest)
        });
    if written.is_err() {
        // Best effort: the partial file is not a manifest either way.
        drop(fs::remove_file(&temporary));
    }
    written
}

/// `parse(env)` when its section is `built`, `None` otherwise, as `Config::from_env` does.
fn section<T>(
    built: bool,
    env: &Env,
    parse: fn(&Env) -> Result<T, ConfigError>,
) -> Result<Option<T>, ConfigError> {
    if built {
        parse(env).map(Some)
    } else {
        Ok(None)
    }
}

/// The configuration for the run, parsed section by section as `Config::from_env` does but for
/// Discord's two, which are never read: Discord is switched off as if no `POLYZING_DISCORD_*` were
/// set, and its settings can neither fail a recording nor open the bot token's file. Data goes
/// to `scratch`, the web server binds a free loopback port, and there is no Owner password file.
fn recording_config(env: &Env, scratch: PathBuf) -> Result<Config, ConfigError> {
    let mut cfg = Config {
        core: CoreConfig::from_env(env)?,
        limits: section(limits::BUILT, env, LimitsConfig::from_env)?,
        backup: section(backup::BUILT, env, BackupConfig::from_env)?,
        webhooks: section(webhooks::BUILT, env, WebhooksConfig::from_env)?,
        discord: discord::BUILT.then(DiscordConfig::default),
        discord_bot: discord_bot::BUILT.then(DiscordBotConfig::default),
        retention: section(retention::BUILT, env, RetentionConfig::from_env)?,
        sources: section(sources::BUILT, env, SourcesConfig::from_env)?,
    };
    cfg.core.data_dir = scratch;
    cfg.core.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.core.admin_password_file = None;
    Ok(cfg)
}

/// Where the app's requests go, and the providers as the manifest shows them. The providers'
/// URLs are not in the parsed configuration, so they are read from the same variables it was
/// parsed from, in the same order as its providers.
fn targets(env: &Env, cfg: &Config) -> Result<(Arc<Targets>, Vec<ProviderEntry>), RecordError> {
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
    let sockets: Vec<Url> = wss.into_iter().flatten().collect();
    let targets = Targets::new(
        sources.data_api_url.clone(),
        sources.gamma_url.clone(),
        sources.clob_url.clone(),
        rpc,
        &sockets,
    )
    .map_err(|SharedOrigin(first, second)| RecordError::SharedOrigin { first, second })?;
    Ok((Arc::new(targets), providers))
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

/// A run that ended well: its manifest and alerts, not yet written.
struct Recorded {
    manifest: Manifest,
    alerts: Vec<AlertLine>,
}

/// The stop reason a manifest records: a budget breach wins over any other stop, found at any
/// time before the tap is uninstalled.
const fn final_reason(stop: StopReason, breached: bool) -> StopReason {
    if breached { StopReason::Budget } else { stop }
}

/// How a run ended, as its manifest says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Outcome {
    stop: StopReason,
    drops: Drops,
    truncated: bool,
}

/// The manifest's stop reason, drops and truncation, from the stop `selected` and what the tap
/// and the writer counted.
const fn outcome(selected: StopReason, counted: &Counted, written: &Written) -> Outcome {
    let drops = Drops {
        tap: counted.lost,
        reader: counted.reader_drops,
        unclassified: written.unclassified,
        uncleared: written.uncleared,
        over_size: written.over_size,
    };
    Outcome {
        stop: final_reason(selected, counted.breached),
        drops,
        truncated: drops.truncate(),
    }
}

/// Prepares the tenant and rules, records, and reads the alerts back for the manifest.
async fn record_in(
    cfg: &Config,
    args: &RecordArgs,
    deps: Deps,
    targets: Arc<Targets>,
    providers: Vec<ProviderEntry>,
) -> Result<Recorded, RecordError> {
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
            let deadline = started_at.saturating_add(args.duration);
            let ending = tokio::select! {
                () = shutdown.stopped() => Ending::Stop(StopReason::Signal),
                () = clock.sleep_until(deadline) => Ending::Stop(StopReason::Duration),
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
    let counted = recorder.counted();
    drop(recorder);
    let written = writer
        .finish()
        .await
        .map_err(io_error("writing the recording"));
    let selected = match ending? {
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
    let Outcome {
        stop,
        drops,
        truncated,
    } = outcome(selected, &counted, &written);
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
        stop,
        inputs: inputs(args),
        providers,
        streams: written.streams,
        budgets: counted.budgets,
        drops,
        truncated,
    };
    Ok(Recorded { manifest, alerts })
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

/// Every alert's first and latest transition, read in commit order.
async fn read_alerts(store: &SqliteStore, tenant: TenantId) -> Result<Vec<AlertLine>, RecordError> {
    let rules = store.rules(tenant).await?;
    // In the order the alerts fired, so a missing sort shows.
    let mut alerts: Vec<(TransitionRow, Option<TransitionRow>)> = Vec::new();
    let mut places: BTreeMap<AlertId, usize> = BTreeMap::new();
    let mut after = Seq::ZERO;
    loop {
        let page = store
            .transitions_after(tenant, after, &AlertFilter::default(), ALERT_PAGE)
            .await?;
        let full = page.len() == usize::try_from(ALERT_PAGE.get()).unwrap_or(usize::MAX);
        let next = page.last().map(|row| row.seq);
        for row in page {
            match places
                .get(&row.transition.alert_id)
                .and_then(|place| alerts.get_mut(*place))
            {
                Some((_, latest)) => *latest = Some(row),
                None => {
                    places.insert(row.transition.alert_id, alerts.len());
                    alerts.push((row, None));
                }
            }
        }
        match next {
            Some(seq) if full => after = seq,
            _ => break,
        }
    }
    Ok(alert_lines(&rules, alerts))
}

/// One line per alert of a recording's rule, sorted: what fired, the evidence of its first
/// transition, and where its latest one left it.
fn alert_lines(
    rules: &[StoredRule],
    alerts: impl IntoIterator<Item = (TransitionRow, Option<TransitionRow>)>,
) -> Vec<AlertLine> {
    let mut lines: Vec<AlertLine> = alerts
        .into_iter()
        .filter_map(|(first, latest)| {
            let rule = rules
                .iter()
                .find(|rule| rule.id == first.transition.rule_id)
                .filter(|rule| !rule.built_in)?;
            let latest = latest.as_ref().unwrap_or(&first);
            let key = first.fact_key.as_str();
            let fact = key
                .strip_prefix(&format!("sig:{}:", first.transition.rule_id))
                .map_or_else(|| key.to_owned(), |rest| format!("sig:{rest}"));
            let facts = &first.transition.facts;
            Some(AlertLine {
                rule: rule.current.body.name.to_string(),
                kind: rule.current.body.trigger.kind.as_str().to_owned(),
                fact,
                wallet: text_fact(facts, "wallet"),
                token: text_fact(facts, "token"),
                market: text_fact(facts, "market"),
                tx: text_fact(facts, "tx"),
                block: facts.get("block").and_then(Value::as_u64),
                severity: latest.transition.severity.as_str().to_owned(),
                transition: latest.transition.kind.type_name().to_owned(),
            })
        })
        .collect();
    lines.sort();
    lines
}

/// The fact `name` when it is text.
fn text_fact(facts: &Map<String, Value>, name: &str) -> Option<String> {
    facts.get(name).and_then(Value::as_str).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    /// A recording directory as `record_in` leaves it: the streams, and the scratch directory
    /// with something in it.
    fn ran(dir: &TempDir) -> PathBuf {
        let out = dir.path().join("recorded");
        fs::create_dir_all(out.join(SCRATCH)).unwrap();
        fs::write(out.join(SCRATCH).join("master.key"), "key").unwrap();
        out
    }

    fn manifest() -> Manifest {
        Manifest {
            format: FORMAT_VERSION,
            started_at: 1_000,
            duration_ms: 5_000,
            stop: StopReason::Duration,
            inputs: Inputs {
                wallets: vec![],
                book_token: None,
                lifecycle: true,
                large_trade_usd: None,
            },
            providers: vec![],
            streams: vec![],
            budgets: vec![],
            drops: Drops::default(),
            truncated: false,
        }
    }

    fn completed(out: &Path, alerts: &str) -> io::Result<()> {
        complete(out, alerts, &manifest(), &Publication::new(), &|| {})
    }

    #[test]
    fn completing_deletes_the_scratch_directory_then_renames_the_manifest_into_place() {
        let dir = TempDir::new().unwrap();
        let out = ran(&dir);
        completed(&out, "alert\n").unwrap();
        assert!(!out.join(SCRATCH).exists());
        assert!(!out.join(MANIFEST_TEMPORARY).exists());
        assert_eq!(
            fs::read_to_string(out.join(ALERTS_FILE)).unwrap(),
            "alert\n"
        );
        assert_eq!(
            fs::read(out.join(MANIFEST_FILE)).unwrap(),
            serde_json::to_vec_pretty(&manifest()).unwrap()
        );
    }

    #[test]
    fn a_scratch_directory_that_cannot_be_deleted_leaves_no_manifest() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("recorded");
        fs::create_dir(&out).unwrap();
        // A file where the scratch directory should be: deleting it as a directory fails.
        fs::write(out.join(SCRATCH), "not a directory").unwrap();
        assert!(completed(&out, "").is_err());
        assert!(!out.join(MANIFEST_FILE).exists());
        assert!(!out.join(ALERTS_FILE).exists());
    }

    #[test]
    fn a_manifest_that_cannot_be_written_is_not_there_at_all() {
        let dir = TempDir::new().unwrap();
        let out = ran(&dir);
        fs::create_dir(out.join(MANIFEST_TEMPORARY)).unwrap();
        assert!(completed(&out, "").is_err());
        assert!(!out.join(MANIFEST_FILE).exists());
        assert!(
            !out.join(SCRATCH).exists(),
            "the scratch directory went first"
        );
    }

    /// A run that created its directories under `dir`, with the abort's scratch path.
    fn created(dir: &TempDir) -> (Publication, PathBuf, PathBuf) {
        let publication = Publication::new();
        let out = dir.path().join("recorded");
        let scratch = out.join(SCRATCH);
        publication.create(&out, &scratch).unwrap();
        fs::write(scratch.join("master.key"), "key").unwrap();
        (publication, out, scratch)
    }

    #[test]
    fn an_abort_after_the_scratch_is_gone_and_before_the_rename_leaves_no_manifest() {
        let dir = TempDir::new().unwrap();
        let (publication, out, scratch) = created(&dir);
        let aborted = std::cell::RefCell::new(None);
        let completed = complete(&out, "alert\n", &manifest(), &publication, &|| {
            assert!(!scratch.exists(), "the scratch directory went first");
            *aborted.borrow_mut() = Some(publication.abort(&scratch).unwrap());
        });
        assert!(completed.is_err());
        assert_eq!(aborted.into_inner(), Some(None), "nothing was published");
        assert!(!out.join(MANIFEST_FILE).exists());
        assert!(!out.join(MANIFEST_TEMPORARY).exists());
        // Nothing publishes later either.
        assert!(completed_again(&out, &publication).is_err());
        assert!(!out.join(MANIFEST_FILE).exists());
    }

    fn completed_again(out: &Path, publication: &Publication) -> io::Result<()> {
        fs::create_dir(out.join(SCRATCH))?;
        complete(out, "", &manifest(), publication, &|| {})
    }

    #[test]
    fn an_abort_after_the_rename_finds_the_recording_complete() {
        let dir = TempDir::new().unwrap();
        let (publication, out, scratch) = created(&dir);
        complete(&out, "", &manifest(), &publication, &|| {}).unwrap();
        assert_eq!(publication.abort(&scratch).unwrap(), Some(manifest()));
        assert!(out.join(MANIFEST_FILE).exists());
        assert_eq!(
            publication.abort(&scratch).unwrap(),
            Some(manifest()),
            "and keeps finding it"
        );
    }

    #[test]
    fn an_abort_deletes_only_a_scratch_directory_its_run_created() {
        let dir = TempDir::new().unwrap();
        let (publication, _, scratch) = created(&dir);
        assert_eq!(publication.abort(&scratch).unwrap(), None);
        assert!(!scratch.exists());

        // A run aborted before it created anything leaves an existing directory alone, and
        // creates nothing afterwards.
        let other = dir.path().join("someone-elses");
        let theirs = other.join(SCRATCH);
        fs::create_dir_all(&theirs).unwrap();
        let starting = Publication::new();
        assert_eq!(starting.abort(&theirs).unwrap(), None);
        assert!(theirs.exists());
        let fresh = dir.path().join("fresh");
        assert!(starting.create(&fresh, &fresh.join(SCRATCH)).is_err());
        assert!(!fresh.exists());
    }

    #[tokio::test]
    async fn an_abort_once_the_manifest_is_in_place_returns_it() {
        let dir = TempDir::new().unwrap();
        let (publication, out, scratch) = created(&dir);
        complete(&out, "", &manifest(), &publication, &|| {}).unwrap();
        // A recording that published and has not returned yet when the abort comes.
        let recording = std::future::pending::<Result<Manifest, RecordError>>();
        let ended = unless_aborted(recording, Arc::new(publication), scratch, async {}).await;
        assert_eq!(ended.unwrap(), manifest());
        assert!(out.join(MANIFEST_FILE).exists());
    }

    #[tokio::test]
    async fn an_abort_before_the_manifest_is_in_place_aborts() {
        let dir = TempDir::new().unwrap();
        let (publication, out, scratch) = created(&dir);
        let recording = std::future::pending::<Result<Manifest, RecordError>>();
        let ended =
            unless_aborted(recording, Arc::new(publication), scratch.clone(), async {}).await;
        assert!(matches!(ended, Err(RecordError::Aborted)), "{ended:?}");
        assert!(!scratch.exists());
        assert!(!out.join(MANIFEST_FILE).exists());
    }

    fn counted(lost: u64, reader_drops: u64, breached: bool) -> Counted {
        Counted {
            lost,
            reader_drops,
            budgets: vec![],
            breached,
        }
    }

    fn written(unclassified: u64, uncleared: u64, over_size: u64) -> Written {
        Written {
            streams: vec![],
            unclassified,
            uncleared,
            over_size,
        }
    }

    #[test]
    fn the_manifest_counts_every_drop_and_is_truncated_by_any_but_unclassified() {
        let whole = outcome(StopReason::Signal, &counted(0, 0, false), &written(0, 0, 0));
        assert_eq!(
            whole,
            Outcome {
                stop: StopReason::Signal,
                drops: Drops::default(),
                truncated: false,
            }
        );
        let drops = |tap, reader, unclassified, uncleared, over_size| Drops {
            tap,
            reader,
            unclassified,
            uncleared,
            over_size,
        };
        for (counted, written, expected) in [
            (counted(3, 0, false), written(0, 0, 0), drops(3, 0, 0, 0, 0)),
            (counted(0, 4, false), written(0, 0, 0), drops(0, 4, 0, 0, 0)),
            (counted(0, 0, false), written(0, 5, 0), drops(0, 0, 0, 5, 0)),
            (counted(0, 0, false), written(0, 0, 6), drops(0, 0, 0, 0, 6)),
        ] {
            assert_eq!(
                outcome(StopReason::Size, &counted, &written),
                Outcome {
                    stop: StopReason::Size,
                    drops: expected,
                    truncated: true,
                },
                "{expected:?}"
            );
        }
        // A report of no known source is not traffic the recording was meant to hold.
        assert_eq!(
            outcome(
                StopReason::Duration,
                &counted(0, 0, false),
                &written(7, 0, 0)
            ),
            Outcome {
                stop: StopReason::Duration,
                drops: drops(0, 0, 7, 0, 0),
                truncated: false,
            }
        );
    }

    #[test]
    fn a_breach_found_while_draining_makes_the_manifest_say_budget() {
        let drained = outcome(StopReason::Signal, &counted(0, 0, true), &written(0, 0, 0));
        assert_eq!(drained.stop, StopReason::Budget);
        assert!(!drained.truncated);
    }

    #[test]
    fn a_budget_breach_wins_over_any_other_stop() {
        for stop in [
            StopReason::Duration,
            StopReason::Signal,
            StopReason::Size,
            StopReason::Budget,
        ] {
            assert_eq!(final_reason(stop, true), StopReason::Budget);
            assert_eq!(final_reason(stop, false), stop);
        }
    }
}
