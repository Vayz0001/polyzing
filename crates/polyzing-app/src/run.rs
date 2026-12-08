//! Running the app: [`run_with`] for in-process tests and the e2e harness, [`run`] for the
//! binary (A §11, §16).
//!
//! [`run_with`] starts in this order:
//! 1. the instance lock on `data_dir/polyzing.lock` (A §10.1), then the master key, loaded or
//!    created (`crate::keys`);
//! 2. the store: a backup to `data_dir/backups` when migrations are pending (A §10.3), the
//!    migrations, then the writer, the read pool, the engine's reader and the maintenance thread;
//! 3. first boot: the default tenant and its system rule, and, while the tenant has no Owner,
//!    either the Owner from `POLYZING_ADMIN_PASSWORD_FILE` or the one-time setup token in
//!    `data_dir/setup-token` (0600; its path is logged, the token never is, A §9);
//! 4. `release_all_leases`: the lock proves no other process sends, so every row the last run
//!    had leased is due now and resent within seconds, not after its lease (A §7.2);
//! 5. the three start phases of `crate::start`: the engine and every other built component,
//!    then delivery actors with every contributed sender, then the web with every contributed
//!    destination kind and web part.
//!
//! A failed start stops whatever had started and closes the store before it returns. Shutdown
//! and its order are `crate::shutdown`'s. Frozen by U00b3: every signature here and [`RunError`].

use std::future::pending;
use std::io::{self, Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use metrics_exporter_prometheus::PrometheusHandle;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::crypto::{PasswordHash, SetupToken};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::{ConfigEntitlements, Limits};
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{StopSignal, stop_signal};
use polyzing_delivery::kinds::{DestinationKindOps, KindOpsRegistry};
use polyzing_delivery::registry::{Sender, SenderRegistry};
use polyzing_engine::engine::{Engine, EngineStats};
use polyzing_sources::chain::pipeline::ChainStats;
use polyzing_store::auth::{AuditActor, UserStore as _};
use polyzing_store::error::{BackendError, StoreError};
use polyzing_store::outbox::DeliveryQueue as _;
use polyzing_store::rules::RuleStore as _;
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
/// The fewest characters the Owner's password may have, from the setup page; the admin password
/// file and `polyzing admin set-password` hold to it too.
pub use polyzing_web::setup::MIN_PASSWORD_CHARS;
use secrecy::SecretString;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::config::core::{ADMIN_PASSWORD_FILE, CoreConfig};
use crate::config::{Config, ConfigError};
use crate::keys::{self, KeyOrigin};
use crate::lock::InstanceLock;
use crate::shutdown::Supervisor;
use crate::start::{
    self, ComponentName, StartCtx, StartError, SubKeys, WebParts, backups, delivery, digests,
    discord, discord_bot, gateway, lifecycle, retention, sources, web, webhooks,
};
use crate::telemetry;

/// The counter of delivery leases released at start. A resend after a kill counts here before
/// its row is claimed again, which shows it did not wait for the lease to expire.
pub const LEASES_RELEASED_METRIC: &str = "delivery_leases_released_at_start_total";

/// What `run_with` takes from outside the config: time and the shutdown request. Tests pass a
/// `ManualClock` and a signal they trigger.
#[derive(Clone, Debug)]
pub struct Deps {
    /// The clock every component reads.
    pub clock: Arc<dyn Clock>,
    /// Fires when the app should shut down.
    pub shutdown: StopSignal,
}

impl Deps {
    /// The host's clock, and a shutdown signal fired by SIGINT or SIGTERM. Needs a tokio runtime,
    /// where it spawns the task that waits for the signals.
    #[must_use]
    pub fn system() -> Self {
        let (trigger, shutdown) = stop_signal();
        // The task holds the trigger: dropping it would read as a stop.
        drop(tokio::spawn(async move {
            termination().await;
            tracing::info!("shutdown requested");
            trigger.stop();
        }));
        Self {
            clock: Arc::new(SystemClock),
            shutdown,
        }
    }
}

/// Completes on SIGTERM or SIGINT; never when they cannot be watched, which is logged.
async fn termination() {
    use tokio::signal::unix::{SignalKind, signal};
    match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(mut terminate), Ok(mut interrupt)) => {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        }
        (Err(error), _) | (_, Err(error)) => {
            tracing::error!(%error, "SIGTERM and SIGINT cannot be watched; only SIGKILL stops this process");
            pending::<()>().await;
        }
    }
}

/// A started app.
#[derive(Debug)]
pub struct RunningApp {
    local_addr: SocketAddr,
    chain_stats: Option<watch::Receiver<ChainStats>>,
    engine_stats: watch::Receiver<EngineStats>,
    supervisor: Supervisor,
    store: SqliteStore,
    clock: Arc<dyn Clock>,
    shutdown: StopSignal,
    /// Released once the store has closed.
    lock: InstanceLock,
}

impl RunningApp {
    /// The address the web server listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The chain task's counters, for test harnesses and operators: `None` when the sources
    /// component, which runs the chain task, is not built.
    #[must_use]
    pub fn chain_stats(&self) -> Option<watch::Receiver<ChainStats>> {
        self.chain_stats.clone()
    }

    /// The engine's progress on the facts lane, for test harnesses and operators.
    #[must_use]
    pub fn engine_stats(&self) -> watch::Receiver<EngineStats> {
        self.engine_stats.clone()
    }

    /// Runs until `Deps::shutdown` fires or a component fails, then shuts down in order: stop
    /// intake, drain the engine, flush the writer, stop actors, within 10 s (A §2).
    ///
    /// # Errors
    ///
    /// [`RunError`] when a component failed or shutdown overran.
    pub async fn wait(self) -> Result<(), RunError> {
        let Self {
            mut supervisor,
            store,
            clock,
            shutdown,
            lock,
            ..
        } = self;
        let failure = supervisor.until_stop(&shutdown).await;
        if failure.is_none() {
            tracing::info!("shutting down");
        }
        let stopped = supervisor.stop(failure, Some(&store), &clock).await;
        release(lock, stopped.writer_stopped);
        stopped.outcome
    }
}

/// Starts the app and returns once the web server listens.
///
/// # Errors
///
/// [`StartError`] when anything fails to start; whatever had started is stopped first.
pub async fn run_with(cfg: Config, deps: Deps) -> Result<RunningApp, StartError> {
    let Deps { clock, shutdown } = deps;
    let data_dir = cfg.core.data_dir.clone();
    let (lock, keys) = blocking("the data directory", move || lock_and_keys(&data_dir)).await?;
    let metrics = telemetry::metrics();
    backup_before_migrating(&cfg.core, clock.now(), &lock).await?;
    let store = SqliteStore::open(&cfg.core.database_path(), Arc::clone(&clock)).await?;
    let mut supervisor = Supervisor::new();
    match start_all(&cfg, &store, &clock, keys, metrics, &mut supervisor).await {
        Ok(Started {
            local_addr,
            chain_stats,
            engine_stats,
        }) => Ok(RunningApp {
            local_addr,
            chain_stats,
            engine_stats,
            supervisor,
            store,
            clock,
            shutdown,
            lock,
        }),
        Err(error) => {
            let stopped = supervisor.stop(None, Some(&store), &clock).await;
            if let Err(stopping) = &stopped.outcome {
                tracing::error!(error = %stopping, "stopping after a failed start");
            }
            release(lock, stopped.writer_stopped);
            Err(error)
        }
    }
}

/// Releases the instance lock once the writer has stopped. While it may still run, the lock is
/// kept for the rest of the process's life, so no other process opens the database under it.
fn release(lock: InstanceLock, writer_stopped: bool) {
    if writer_stopped {
        drop(lock);
    } else {
        tracing::error!(path = %lock.path().display(), "the writer may still run; the instance lock stays held until the process exits");
        std::mem::forget(lock);
    }
}

/// `run_with(cfg, Deps::system())` until shutdown (A §11).
///
/// # Errors
///
/// [`RunError`]; its [`RunError::exit_code`] is the process's.
pub async fn run(cfg: Config) -> Result<(), RunError> {
    run_with(cfg, Deps::system())
        .await
        .map_err(RunError::Start)?
        .wait()
        .await
}

/// Takes the instance lock, then loads or creates the master key. Blocking file I/O.
fn lock_and_keys(data_dir: &Path) -> Result<(InstanceLock, SubKeys), StartError> {
    let lock = InstanceLock::acquire(data_dir).map_err(|error| StartError::Io {
        what: "the instance lock",
        source: error.into_io(),
    })?;
    let (keys, origin) = keys::load_or_create(data_dir).map_err(|error| StartError::Io {
        what: "the master key",
        source: io::Error::other(error),
    })?;
    if origin == KeyOrigin::Created {
        tracing::info!(
            path = %keys::master_key_path(data_dir).display(),
            "first boot: created the master key; back it up apart from the database"
        );
    }
    Ok((lock, keys))
}

/// Writes a backup when the database has pending migrations, before they are applied
/// (A §10.3); a failed backup stops the start, so nothing is migrated without one.
async fn backup_before_migrating(
    core: &CoreConfig,
    now: UtcMillis,
    lock: &InstanceLock,
) -> Result<(), StartError> {
    let written = backups::before_migrating(&core.data_dir, &core.database_path(), now, lock)
        .await
        .map_err(|error| StartError::Io {
            what: "the backup before migrating",
            source: io::Error::other(error),
        })?;
    if let Some(backup) = written {
        tracing::info!(
            path = %backup.path.display(),
            bytes = backup.bytes,
            "backups: written before migrating; the master key is not in it, back it up separately"
        );
    }
    Ok(())
}

/// Runs `job` on a blocking thread.
async fn blocking<T, F>(what: &'static str, job: F) -> Result<T, StartError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StartError> + Send + 'static,
{
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|error| StartError::Io {
            what,
            source: io::Error::other(error),
        })?
}

/// What started components contribute, gathered for the later phases.
#[derive(Default)]
pub struct Contributions {
    /// Senders by destination kind.
    pub senders: Vec<(DestinationKind, Arc<dyn Sender>)>,
    /// Destination-kind operations by kind.
    pub kind_ops: Vec<(DestinationKind, Arc<dyn DestinationKindOps>)>,
    /// Web parts.
    pub web: WebParts,
}

impl Contributions {
    fn add(&mut self, more: Self) -> Result<(), StartError> {
        self.senders.extend(more.senders);
        self.kind_ops.extend(more.kind_ops);
        self.web = std::mem::take(&mut self.web).merge(more.web)?;
        Ok(())
    }
}

/// A built component's config section, which `Config::from_env` parses whenever the section is
/// built; its absence is a wiring bug.
fn section<T>(name: ComponentName, section: Option<&T>) -> Result<&T, StartError> {
    section.ok_or_else(|| StartError::Component {
        name,
        source: "its configuration section is not built".into(),
    })
}

/// What `start_all` hands to the `RunningApp`.
struct Started {
    local_addr: SocketAddr,
    chain_stats: Option<watch::Receiver<ChainStats>>,
    engine_stats: watch::Receiver<EngineStats>,
}

/// First boot, lease release and the three start phases; returns the web's address and the
/// progress watches.
async fn start_all(
    cfg: &Config,
    store: &SqliteStore,
    clock: &Arc<dyn Clock>,
    keys: SubKeys,
    metrics: PrometheusHandle,
    supervisor: &mut Supervisor,
) -> Result<Started, StartError> {
    let now = clock.now();
    let tenant = store.ensure_default_tenant(now).await?;
    store.ensure_system_rule(tenant, now).await?;
    first_owner(store, tenant, &cfg.core, clock).await?;
    let released = store.release_all_leases(now).await?;
    metrics::counter!(LEASES_RELEASED_METRIC).increment(released);
    if released > 0 {
        tracing::info!(
            released,
            "delivery: the last run's leases were released; their rows are due now"
        );
    }
    let (engine, handle) = Engine::new();
    let engine_stats = handle.stats();
    let ctx = StartCtx {
        store: store.clone(),
        clock: Arc::clone(clock),
        entitlements: Arc::new(ConfigEntitlements::new(limits(cfg))),
        engine: handle,
        keys: Arc::new(keys),
        public_url: cfg.core.public_url.clone(),
    };
    let mut gathered = Contributions::default();
    gathered.add(supervisor.watch(start::engine::start(&ctx, engine).await?))?;
    if webhooks::BUILT {
        let section = section(ComponentName::Webhooks, cfg.webhooks.as_ref())?;
        gathered.add(supervisor.watch(webhooks::start(&ctx, section).await?))?;
    }
    if discord::BUILT {
        let section = section(ComponentName::Discord, cfg.discord.as_ref())?;
        gathered.add(supervisor.watch(discord::start(&ctx, section).await?))?;
    }
    if discord_bot::BUILT {
        let discord = section(ComponentName::DiscordBot, cfg.discord.as_ref())?;
        let bot = section(ComponentName::DiscordBot, cfg.discord_bot.as_ref())?;
        gathered.add(supervisor.watch(discord_bot::start(&ctx, discord, bot).await?))?;
    }
    if digests::BUILT {
        gathered.add(supervisor.watch(digests::start(&ctx).await?))?;
    }
    if retention::BUILT {
        let section = section(ComponentName::Retention, cfg.retention.as_ref())?;
        gathered.add(supervisor.watch(retention::start(&ctx, section).await?))?;
    }
    if backups::BUILT {
        let section = section(ComponentName::Backups, cfg.backup.as_ref())?;
        gathered.add(supervisor.watch(backups::start(&ctx, section).await?))?;
    }
    let (links, chain_stats) = if sources::BUILT {
        let section = section(ComponentName::Sources, cfg.sources.as_ref())?;
        let (component, links, chain_stats) = sources::start_observed(&ctx, section).await?;
        gathered.add(supervisor.watch(component))?;
        (Some(links), Some(chain_stats))
    } else {
        (None, None)
    };
    if lifecycle::BUILT {
        let section = section(ComponentName::Lifecycle, cfg.sources.as_ref())?;
        let links = section_links(links.as_ref())?;
        gathered.add(supervisor.watch(lifecycle::start(&ctx, section, links).await?))?;
    }
    if gateway::BUILT {
        let discord = section(ComponentName::Gateway, cfg.discord.as_ref())?;
        let bot = section(ComponentName::Gateway, cfg.discord_bot.as_ref())?;
        gathered.add(supervisor.watch(gateway::start(&ctx, discord, bot).await?))?;
    }
    let Contributions {
        senders,
        kind_ops,
        web: parts,
    } = gathered;
    let senders = SenderRegistry::from_contributions(senders)?;
    let kinds = KindOpsRegistry::from_contributions(kind_ops)?;
    supervisor.watch(delivery::start(&ctx, senders).await?);
    let started = web::start(&ctx, &cfg.core, parts.complete(), kinds, metrics).await?;
    supervisor.watch(started.component);
    Ok(Started {
        local_addr: started.local_addr,
        chain_stats,
        engine_stats,
    })
}

/// The limits every tenant gets: `POLYZING_LIMIT_*`, or the defaults while that section is not
/// built (A §11).
fn limits(cfg: &Config) -> Limits {
    cfg.limits
        .as_ref()
        .map_or_else(Limits::default, |section| section.limits.clone())
}

/// The links lifecycle shares with sources, which start first.
fn section_links(
    links: Option<&sources::SourceLinks>,
) -> Result<&sources::SourceLinks, StartError> {
    links.ok_or_else(|| StartError::Component {
        name: ComponentName::Lifecycle,
        source: "it needs the sources component, which is not built".into(),
    })
}

/// While the tenant has no Owner: creates it from `POLYZING_ADMIN_PASSWORD_FILE` when that is
/// set, or else makes sure the setup token file exists. Once it has one, a setup token file left
/// behind is deleted.
async fn first_owner(
    store: &SqliteStore,
    tenant: TenantId,
    core: &CoreConfig,
    clock: &Arc<dyn Clock>,
) -> Result<(), StartError> {
    let path = core.setup_token_path();
    if store.owner_credentials(tenant).await?.is_some() {
        return blocking("the setup token file", move || {
            remove_stale_token(&path);
            Ok(())
        })
        .await;
    }
    if let Some(file) = core.admin_password_file.clone() {
        let hash = blocking("the admin password", move || password_from_file(&file)).await?;
        match store
            .create_owner(tenant, &hash, AuditActor::System, clock.now())
            .await
        {
            Ok(_) => tracing::info!("first boot: the Owner was created from {ADMIN_PASSWORD_FILE}"),
            Err(StoreError::Conflict) => {}
            Err(error) => return Err(error.into()),
        }
        return Ok(());
    }
    let shown = path.clone();
    blocking("the setup token file", move || {
        ensure_setup_token(&path).map_err(|source| StartError::Io {
            what: "the setup token file",
            source,
        })
    })
    .await?;
    tracing::info!(
        path = %shown.display(),
        "first boot: finish setup at the link polyzing admin setup-url prints; its token is in this file"
    );
    Ok(())
}

/// The longest admin password read, from `POLYZING_ADMIN_PASSWORD_FILE` or from stdin by
/// `polyzing admin set-password`; a password is far shorter.
pub const MAX_PASSWORD_BYTES: u64 = 1_024;

/// Why an admin password was refused. Names no part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordRefusal {
    /// More than [`MAX_PASSWORD_BYTES`].
    #[error("the password is longer than {MAX_PASSWORD_BYTES} bytes")]
    TooLong,
    /// Not UTF-8.
    #[error("the password is not UTF-8")]
    NotUnicode,
    /// Fewer than [`MIN_PASSWORD_CHARS`] characters.
    #[error("the password needs at least {MIN_PASSWORD_CHARS} characters")]
    TooShort,
}

/// The admin password in `bytes`, as read from the password file or stdin: one trailing
/// newline (`\n` or `\r\n`) dropped, held to the setup page's rules.
///
/// # Errors
///
/// [`PasswordRefusal`] for a password the setup page would refuse, or one too long to be one.
pub fn admin_password(bytes: &[u8]) -> Result<SecretString, PasswordRefusal> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PASSWORD_BYTES {
        return Err(PasswordRefusal::TooLong);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PasswordRefusal::NotUnicode)?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if text.chars().count() < MIN_PASSWORD_CHARS {
        return Err(PasswordRefusal::TooShort);
    }
    Ok(SecretString::from(text.to_owned()))
}

/// The hash of the password in `file`, as [`admin_password`] reads it. Blocking: reads the file
/// and runs argon2.
fn password_from_file(file: &Path) -> Result<PasswordHash, StartError> {
    let invalid = |reason: String| {
        StartError::Config(ConfigError::Invalid {
            variable: ADMIN_PASSWORD_FILE,
            reason,
        })
    };
    let unreadable = |source| {
        StartError::Config(ConfigError::Unreadable {
            variable: ADMIN_PASSWORD_FILE,
            source,
        })
    };
    // Checked before the open, which would block on a FIFO. Symlinks are followed, as
    // orchestrators mount secrets through them, and the mode is not checked, as Docker secrets
    // are often world-readable inside the container.
    let checked = std::fs::metadata(file).map_err(unreadable)?;
    if !checked.is_file() {
        return Err(invalid("not a regular file".to_owned()));
    }
    let opened = std::fs::File::open(file).map_err(unreadable)?;
    let metadata = opened.metadata().map_err(unreadable)?;
    if (metadata.dev(), metadata.ino()) != (checked.dev(), checked.ino()) {
        return Err(invalid(
            "the file was replaced while it was read".to_owned(),
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    opened
        .take(MAX_PASSWORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    let password = admin_password(&bytes).map_err(|refusal| invalid(refusal.to_string()))?;
    PasswordHash::hash(&password).map_err(|error| StartError::Io {
        what: "hashing the admin password",
        source: io::Error::other(error),
    })
}

/// A token file is never longer than this: 43 characters and a newline, with room to spare.
const MAX_TOKEN_FILE_BYTES: u64 = 64;

/// Keeps a usable token file at `path` (regular, mode 0600 or stricter, holding a token), so a
/// link printed before a restart still works; otherwise writes a new token there, mode 0600,
/// through a temporary file renamed into place. Blocking.
fn ensure_setup_token(path: &Path) -> io::Result<()> {
    if usable_token(path) {
        return Ok(());
    }
    let token = SetupToken::generate().map_err(io::Error::other)?;
    let new = temporary(path);
    match std::fs::remove_file(&new) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    let mut text = Zeroizing::new(String::with_capacity(MAX_TOKEN_FILE_BYTES as usize));
    text.push_str(token.expose_secret());
    text.push('\n');
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&new, path)
}

/// `path` with `.new` appended to its file name.
fn temporary(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(ToOwned::to_owned).unwrap_or_default();
    name.push(".new");
    path.with_file_name(name)
}

/// Whether `path` is a token file `/setup` accepts. Never logs or returns the token.
fn usable_token(path: &Path) -> bool {
    read_setup_token(path).is_ok()
}

/// Why there is no usable setup token. The rules are the setup page's
/// (`polyzing_web::setup`), so `polyzing admin setup-url` never prints a link `/setup` refuses.
#[derive(Debug, thiserror::Error)]
pub enum TokenFileError {
    /// No file: setup is done, or `serve` never started on this data directory.
    #[error(
        "no setup token: setup is done, or polyzing serve has not started on this data directory yet"
    )]
    Missing,
    /// A symlink, a directory or anything else but a regular file.
    #[error("not a regular file; polyzing serve writes the setup token as one")]
    NotRegular,
    /// A mode other than 0600 or stricter.
    #[error(
        "its mode lets others read it or carries more bits than 0600; it must be 0600 or stricter"
    )]
    Exposed,
    /// Owned by another user than this process's.
    #[error("it belongs to another user; run this as the user polyzing serve runs as")]
    ForeignOwner,
    /// This process's user cannot be found out (no `/proc/self`).
    #[error("this process's user cannot be found out from /proc/self")]
    UnknownUser,
    /// The file opened is not the one checked: it was replaced in between.
    #[error("the file was replaced while it was read")]
    Replaced,
    /// It does not hold a token.
    #[error("it does not hold a setup token")]
    Malformed,
    /// It could not be read.
    #[error(transparent)]
    Unreadable(#[from] io::Error),
}

/// The token in the setup token file at `path`, checked by the setup page's rules: checked
/// without following a symlink, a regular file of mode 0600 or stricter owned by this process's
/// user, and the file opened is the one checked. One trailing newline is allowed. Blocking.
/// Never logs the token.
///
/// # Errors
///
/// [`TokenFileError`] naming the rule the file breaks.
pub fn read_setup_token(path: &Path) -> Result<SetupToken, TokenFileError> {
    let checked = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(TokenFileError::Missing);
        }
        Err(error) => return Err(error.into()),
    };
    if !checked.file_type().is_file() {
        return Err(TokenFileError::NotRegular);
    }
    if checked.mode() & 0o7777 & !0o600 != 0 {
        return Err(TokenFileError::Exposed);
    }
    let user = std::fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|_| TokenFileError::UnknownUser)?;
    if checked.uid() != user {
        return Err(TokenFileError::ForeignOwner);
    }
    let file = std::fs::File::open(path)?;
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
        return Err(TokenFileError::Replaced);
    }
    let mut text = Zeroizing::new(String::new());
    file.take(MAX_TOKEN_FILE_BYTES).read_to_string(&mut text)?;
    SetupToken::parse(text.strip_suffix('\n').unwrap_or(&text))
        .map_err(|_| TokenFileError::Malformed)
}

/// Deletes a setup token file that outlived setup; a failure is logged, as setup refuses once
/// the Owner exists whatever the file holds.
fn remove_stale_token(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {
            tracing::info!(path = %path.display(), "deleted a setup token file left after setup")
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "a setup token file left after setup could not be deleted");
        }
    }
}

/// Why the app stopped other than by a requested shutdown.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// It did not start.
    #[error("start: {0}")]
    Start(#[source] StartError),
    /// A fatal storage error: an I/O, full-disk or corruption error on commit (A §6.7).
    #[error("fatal storage failure: {0}")]
    Fatal(#[source] StoreError),
    /// A component's task failed.
    #[error("{component}/{task}: {source}")]
    Task {
        /// The component.
        component: ComponentName,
        /// The task.
        task: &'static str,
        /// Why.
        #[source]
        source: BackendError,
    },
    /// A component's task panicked.
    #[error("{component}/{task} panicked")]
    Panicked {
        /// The component.
        component: ComponentName,
        /// The task.
        task: &'static str,
    },
    /// Shutdown took longer than 10 s; the process exits anyway.
    #[error("shutdown took longer than 10 s")]
    ShutdownTimedOut,
}

impl RunError {
    /// The exit code that asks the supervisor (Docker or systemd) for a restart (A §14).
    pub const RESTART_EXIT_CODE: u8 = 75;

    /// The process exit code: 75 after a fatal storage error, while running or while starting,
    /// so the supervisor restarts it and memory is rebuilt from the database; 1 otherwise.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Fatal(_) | Self::Start(StartError::Store(StoreError::Fatal(_))) => {
                Self::RESTART_EXIT_CODE
            }
            Self::Start(_) | Self::Task { .. } | Self::Panicked { .. } | Self::ShutdownTimedOut => {
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_is_kept_while_the_writer_may_run_and_released_once_it_stopped() {
        use crate::lock::LockError;

        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let kept = InstanceLock::acquire(dir.path()).unwrap();
        release(kept, false);
        assert!(matches!(
            InstanceLock::acquire(dir.path()),
            Err(LockError::Held { .. })
        ));
        let other = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let released = InstanceLock::acquire(other.path()).unwrap();
        release(released, true);
        drop(InstanceLock::acquire(other.path()).unwrap());
    }

    #[test]
    fn an_admin_password_drops_one_newline_and_needs_twelve_characters() {
        use secrecy::ExposeSecret as _;

        let read =
            |bytes: &[u8]| admin_password(bytes).map(|secret| secret.expose_secret().to_owned());
        assert_eq!(read(b"twelve chars").unwrap(), "twelve chars");
        assert_eq!(read(b"twelve chars\n").unwrap(), "twelve chars");
        assert_eq!(read(b"twelve chars\r\n").unwrap(), "twelve chars");
        assert_eq!(read(b"twelve chars\n\n").unwrap(), "twelve chars\n");
        let accents = "\u{e9}".repeat(12);
        assert_eq!(read(accents.as_bytes()).unwrap(), accents);
        for short in [&b""[..], b"\n", b"eleven char", b"eleven char\n"] {
            assert_eq!(
                admin_password(short).unwrap_err(),
                PasswordRefusal::TooShort
            );
        }
        assert_eq!(
            admin_password(&[0xff; 20]).unwrap_err(),
            PasswordRefusal::NotUnicode
        );
        assert!(admin_password(&[b'a'; 1_024]).is_ok());
        let refused = admin_password(&[b'a'; 1_025]).unwrap_err();
        assert_eq!(refused, PasswordRefusal::TooLong);
        assert!(!refused.to_string().contains("aaaa"));
        assert!(PasswordRefusal::TooShort.to_string().contains("12"));
    }

    #[test]
    fn a_setup_token_is_read_only_from_a_private_regular_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = polyzing_testkit::tempdir::TempDir::new().unwrap();
        let path = dir.path().join("setup-token");
        assert!(matches!(
            read_setup_token(&path),
            Err(TokenFileError::Missing)
        ));
        ensure_setup_token(&path).unwrap();
        let token = read_setup_token(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(format!("{}\n", token.expose_secret()), text);
        assert!(usable_token(&path));
        // The rules of the setup page: 0600 or stricter, so no execute bit either.
        for exposed in [0o640, 0o700, 0o604, 0o4600, 0o610] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(exposed)).unwrap();
            assert!(
                matches!(read_setup_token(&path), Err(TokenFileError::Exposed)),
                "{exposed:o}"
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read_setup_token(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(matches!(
            read_setup_token(&link),
            Err(TokenFileError::NotRegular)
        ));
        assert!(matches!(
            read_setup_token(dir.path()),
            Err(TokenFileError::NotRegular)
        ));
        std::fs::write(&path, b"not a token\n").unwrap();
        assert!(matches!(
            read_setup_token(&path),
            Err(TokenFileError::Malformed)
        ));
        assert!(!usable_token(&path));
        let error = read_setup_token(&dir.path().join("absent")).unwrap_err();
        assert!(error.to_string().contains("no setup token"), "{error}");
    }

    #[test]
    fn a_fatal_storage_error_while_starting_asks_for_a_restart_too() {
        let fatal = RunError::Start(StartError::Store(StoreError::Fatal("disk full".into())));
        assert_eq!(fatal.exit_code(), RunError::RESTART_EXIT_CODE);
        let backend = RunError::Start(StartError::Store(StoreError::Backend("busy".into())));
        assert_eq!(backend.exit_code(), 1);
        let held = RunError::Start(StartError::Io {
            what: "the instance lock",
            source: io::Error::from(io::ErrorKind::WouldBlock),
        });
        assert_eq!(held.exit_code(), 1);
        assert_eq!(
            RunError::Fatal(StoreError::Fatal("disk full".into())).exit_code(),
            RunError::RESTART_EXIT_CODE
        );
    }
}
