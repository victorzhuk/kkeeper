use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustix::fs::{CWD, FileType, FlockOperation, Mode, OFlags, fchmod, flock, fstat, openat};
use rustix::process::geteuid;
use thiserror::Error;
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

use crate::audit::{JsonlAuditSink, make_event};
use crate::config::{ConfigError, ConfigReloader, ReloadOutcome, RuntimeSnapshot, load_config};
use crate::kernel::{AuditSink, EngineHealth, Factories, PolicyEvaluator, Registry, RegistryError};
use crate::policy::PolicyEngine;
use crate::prompt::ApprovalQueue;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error("registry error: {0}")]
    Registry(#[from] RegistryError),
    #[error("runtime directory error: {0}")]
    RuntimeDir(String),
    #[error("runtime directory already locked by another kkeeper instance: {0}")]
    AlreadyRunning(String),
    #[error("signal setup error: {0}")]
    Signal(#[from] std::io::Error),
}

pub struct RuntimeLock {
    _file: File,
}

pub fn prepare_runtime_dir(path: &Path) -> Result<File, DaemonError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DaemonError::RuntimeDir(format!(
                    "runtime directory '{}' must not be a symlink",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(DaemonError::RuntimeDir(format!(
                    "runtime directory '{}' is not a directory",
                    path.display()
                )));
            }
            let uid = geteuid().as_raw();
            if meta.uid() != uid {
                return Err(DaemonError::RuntimeDir(format!(
                    "runtime directory '{}' owned by uid {}, expected {uid}",
                    path.display(),
                    meta.uid()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|err| {
                DaemonError::RuntimeDir(format!("failed to create '{}': {err}", path.display()))
            })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
                DaemonError::RuntimeDir(format!(
                    "failed to chmod '{}' to 0700: {err}",
                    path.display()
                ))
            })?;
        }
        Err(e) => {
            return Err(DaemonError::RuntimeDir(format!(
                "failed to stat '{}': {e}",
                path.display()
            )));
        }
    }

    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| DaemonError::RuntimeDir(format!("failed to open '{}': {e}", path.display())))?;

    let st = fstat(&fd).map_err(|e| DaemonError::RuntimeDir(format!("fstat failed: {e}")))?;
    let uid = geteuid().as_raw();
    if st.st_uid != uid {
        return Err(DaemonError::RuntimeDir(format!(
            "runtime directory '{}' owned by uid {}, expected {uid}",
            path.display(),
            st.st_uid
        )));
    }
    if (st.st_mode & 0o777) != 0o700 {
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| {
            DaemonError::RuntimeDir(format!(
                "failed to tighten '{}' to 0700: {e}",
                path.display()
            ))
        })?;
    }
    Ok(File::from(fd))
}

pub fn acquire_runtime_lock(dir_fd: &File, runtime_dir: &Path) -> Result<RuntimeLock, DaemonError> {
    let fd = openat(
        dir_fd,
        "kkeeper.lock",
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| {
        DaemonError::RuntimeDir(format!(
            "failed to open lock file in '{}': {e}",
            runtime_dir.display()
        ))
    })?;

    let st = fstat(&fd).map_err(|e| DaemonError::RuntimeDir(format!("fstat lock failed: {e}")))?;
    let uid = geteuid().as_raw();
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != uid
        || st.st_nlink != 1
    {
        return Err(DaemonError::RuntimeDir(format!(
            "unsafe lock file in '{}'",
            runtime_dir.display()
        )));
    }
    if (st.st_mode & 0o777) != 0o600 {
        fchmod(&fd, Mode::from_raw_mode(0o600))
            .map_err(|e| DaemonError::RuntimeDir(format!("failed to chmod lock file: {e}")))?;
    }

    let file = File::from(fd);
    flock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| DaemonError::AlreadyRunning(runtime_dir.display().to_string()))?;
    Ok(RuntimeLock { _file: file })
}

#[derive(Clone)]
pub struct SdNotify {
    target: Option<SocketAddr>,
    watchdog_interval: Option<Duration>,
}

impl SdNotify {
    pub fn from_env() -> Self {
        let sock = std::env::var("NOTIFY_SOCKET").ok();
        let watchdog = std::env::var("WATCHDOG_USEC")
            .ok()
            .and_then(|s| s.parse::<u64>().ok());
        Self::from_raw(sock.as_deref(), watchdog)
    }

    pub fn from_raw(socket: Option<&str>, watchdog_usec: Option<u64>) -> Self {
        let target = socket.and_then(|s| {
            if let Some(name) = s.strip_prefix('@') {
                SocketAddr::from_abstract_name(name.as_bytes()).ok()
            } else if !s.is_empty() {
                SocketAddr::from_pathname(s).ok()
            } else {
                None
            }
        });
        let watchdog_interval = watchdog_usec
            .filter(|&us| us > 0)
            .map(|us| Duration::from_micros((us / 2).max(1)));
        Self {
            target,
            watchdog_interval,
        }
    }

    pub fn notify(&self, state: &str) {
        let Some(addr) = &self.target else {
            return;
        };
        if let Ok(sock) = UnixDatagram::unbound() {
            let _ = sock.send_to_addr(state.as_bytes(), addr);
        }
    }

    pub fn ready(&self) {
        self.notify("READY=1");
    }

    pub fn watchdog(&self) {
        self.notify("WATCHDOG=1");
    }

    pub fn stopping(&self) {
        self.notify("STOPPING=1");
    }

    pub fn watchdog_interval(&self) -> Option<Duration> {
        self.watchdog_interval
    }
}

pub struct DaemonCore {
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    pub reloader: Arc<ConfigReloader>,
    pub registry: Arc<Registry>,
    pub policy: Arc<PolicyEngine>,
    pub approvals: Arc<ApprovalQueue>,
    pub audit: Arc<JsonlAuditSink>,
    pub shutdown: CancellationToken,
    pub sd_notify: SdNotify,
    _runtime_lock: RuntimeLock,
}

impl DaemonCore {
    pub fn start(
        config_path: &Path,
        factories: &Factories,
        sd_notify: SdNotify,
    ) -> Result<Self, DaemonError> {
        Self::start_with_options(config_path, false, factories, sd_notify)
    }

    pub fn start_with_options(
        config_path: &Path,
        allow_missing_config: bool,
        factories: &Factories,
        sd_notify: SdNotify,
    ) -> Result<Self, DaemonError> {
        let cfg = if allow_missing_config {
            let (cfg, used_defaults) = crate::config::load_config_or_default(config_path)?;
            if used_defaults {
                tracing::warn!(
                    path = %config_path.display(),
                    "config file not found; starting with fail-closed defaults"
                );
            }
            cfg
        } else {
            load_config(config_path)?
        };
        let dir_fd = prepare_runtime_dir(&cfg.runtime_dir)?;
        let runtime_lock = acquire_runtime_lock(&dir_fd, &cfg.runtime_dir)?;
        drop(dir_fd);

        let registry = Arc::new(Registry::build(&cfg, factories)?);
        let audit = Arc::new(JsonlAuditSink::new(
            cfg.state_dir.clone(),
            cfg.audit.max_bytes,
            cfg.audit.max_backups,
        ));
        let snapshot = Arc::new(ArcSwap::from_pointee(RuntimeSnapshot::new(1, cfg)?));
        let policy = Arc::new(PolicyEngine::new(Arc::clone(&snapshot)));
        let approvals = Arc::new(ApprovalQueue::new(
            Arc::clone(&policy),
            audit.clone() as Arc<dyn AuditSink>,
        ));
        let reloader = Arc::new(ConfigReloader::new(
            config_path.to_path_buf(),
            Arc::clone(&snapshot),
        ));

        let policy_for_hook = Arc::clone(&policy);
        let approvals_for_hook = Arc::clone(&approvals);
        reloader.add_invalidation_hook(Arc::new(move || {
            policy_for_hook.clear_grants();
            approvals_for_hook.cancel_all();
        }));

        sd_notify.ready();

        Ok(Self {
            snapshot,
            reloader,
            registry,
            policy,
            approvals,
            audit,
            shutdown: CancellationToken::new(),
            sd_notify,
            _runtime_lock: runtime_lock,
        })
    }

    pub async fn engine_health_snapshot(&self) -> BTreeMap<String, EngineHealth> {
        let mut out = BTreeMap::new();
        for (id, engine) in self.registry.engines() {
            out.insert(id.clone(), engine.health().await);
        }
        out
    }

    pub fn reload_and_audit(&self) -> Result<ReloadOutcome, ConfigError> {
        match self.reloader.reload() {
            Ok(outcome) => {
                let mut ev = make_event(
                    "config_reload",
                    match &outcome {
                        ReloadOutcome::Reloaded { .. } => "ok",
                        ReloadOutcome::RestartRequired { .. } => "restart_required",
                    },
                );
                ev.decision = None;
                self.audit.record(ev);
                Ok(outcome)
            }
            Err(err) => {
                self.audit.record(make_event("config_reload", "error"));
                Err(err)
            }
        }
    }

    pub fn shutdown_cleanup(self) {
        self.shutdown.cancel();
        self.approvals.cancel_all();
        self.policy.clear_grants();
        self.sd_notify.stopping();
        drop(self._runtime_lock);
    }

    pub async fn run_until_signal(self: Arc<Self>) -> Result<(), DaemonError> {
        let mut sighup = signal(SignalKind::hangup())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let shutdown = self.shutdown.clone();
        let watchdog_interval = self.sd_notify.watchdog_interval();
        let mut watchdog = watchdog_interval.map(tokio::time::interval);

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = sighup.recv() => {
                    match self.reload_and_audit() {
                        Ok(ReloadOutcome::Reloaded { revision, invalidated_state }) => {
                            tracing::info!(revision, invalidated_state, "configuration reloaded");
                        }
                        Ok(ReloadOutcome::RestartRequired { changed_keys }) => {
                            tracing::warn!(keys = ?changed_keys, "reload requires restart");
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "configuration reload failed; keeping last valid snapshot");
                        }
                    }
                }
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
                _ = async {
                    if let Some(interval) = watchdog.as_mut() {
                        interval.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    self.sd_notify.watchdog();
                }
            }
        }

        self.shutdown.cancel();
        self.approvals.cancel_all();
        self.policy.clear_grants();
        self.sd_notify.stopping();
        Ok(())
    }
}

pub async fn run_daemon(
    config_path: &Path,
    allow_missing_config: bool,
    factories: &Factories,
) -> Result<(), DaemonError> {
    let core = Arc::new(DaemonCore::start_with_options(
        config_path,
        allow_missing_config,
        factories,
        SdNotify::from_env(),
    )?);
    let snap = core.reloader.current();
    let runtime_dir = snap.config.runtime_dir.clone();

    let leases = crate::lease::LeaseManager::open_and_sweep(
        &runtime_dir,
        snap.config.leases.allow_non_tmpfs_leases,
        snap.config.leases.default_ttl_secs,
        snap.config.leases.max_lease_ttl_secs,
    )
    .map_err(|e| DaemonError::RuntimeDir(e.to_string()))?;

    let tokens_path = config_path
        .parent()
        .map(|p| p.join("tokens.toml"))
        .unwrap_or_else(crate::transport::tokens::default_tokens_path);
    let token_store = crate::transport::tokens::LiveTokenStore::load(tokens_path)
        .map_err(DaemonError::RuntimeDir)?;

    let mut admin_hooks = crate::control::AdminHooks::default();
    let leases_count = Arc::clone(&leases);
    admin_hooks.lease_count = Some(Arc::new(move || leases_count.active_count()));

    let http_state = if snap.config.transport.http.enabled {
        let addr: std::net::SocketAddr =
            snap.config.transport.http.listen.parse().map_err(|e| {
                DaemonError::RuntimeDir(format!("invalid http listen address: {e}"))
            })?;
        let state = Arc::new(crate::transport::http::HttpTransportState {
            core: Arc::clone(&core),
            leases: Arc::clone(&leases),
            tokens: Arc::clone(&token_store),
            sessions: Arc::new(crate::transport::http::HttpSessionRegistry::default()),
            session_manager: Arc::new(
                rmcp::transport::streamable_http_server::session::local::LocalSessionManager::default(),
            ),
            bound_port: addr.port(),
            allow_non_loopback: snap.config.transport.http.allow_non_loopback,
        });
        let http_cancel = core.shutdown.clone();
        let http_state_srv = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) =
                crate::transport::http::serve_http(addr, http_state_srv, http_cancel).await
            {
                tracing::error!(error = %err, "HTTP transport failed");
            }
        });
        Some(state)
    } else {
        None
    };

    let sync_tokens = Arc::clone(&token_store);
    let sync_http = http_state.clone();
    admin_hooks.token_sync = Some(Arc::new(move |expected_rev| {
        let tokens = Arc::clone(&sync_tokens);
        let http = sync_http.clone();
        Box::pin(async move {
            let (rev, newly_revoked) = tokens.reload()?;
            if rev < expected_rev {
                return Err(format!(
                    "token store revision {rev} < expected {expected_rev}"
                ));
            }
            if let Some(http_state) = http {
                for tid in newly_revoked {
                    http_state.revoke_token_sessions(&tid).await;
                }
            }
            Ok(rev)
        })
    }));

    let admin_path = runtime_dir.join("admin.sock");
    let admin_listener = crate::control::bind_private_uds(&admin_path)?;
    let admin_task = tokio::spawn(crate::control::serve_admin_socket(
        admin_listener,
        Arc::clone(&core),
        admin_hooks,
        core.shutdown.clone(),
    ));

    let (daemon_listener, per_agent_listeners) = crate::transport::uds::bind_agent_sockets(
        &runtime_dir,
        &snap.config.transport.uds.per_agent_sockets,
    )?;
    let mut uds_tasks = Vec::new();
    let mut socket_paths = vec![admin_path.clone(), runtime_dir.join("daemon.sock")];
    uds_tasks.push(tokio::spawn(crate::transport::uds::serve_agent_socket(
        daemon_listener,
        None,
        Arc::clone(&core),
        Arc::clone(&leases),
        core.shutdown.clone(),
    )));
    for (agent, path, listener) in per_agent_listeners {
        socket_paths.push(path);
        uds_tasks.push(tokio::spawn(crate::transport::uds::serve_agent_socket(
            listener,
            Some(agent),
            Arc::clone(&core),
            Arc::clone(&leases),
            core.shutdown.clone(),
        )));
    }

    let res = core.run_until_signal().await;
    leases.revoke_all();
    let _ = admin_task.await;
    for t in uds_tasks {
        let _ = t.await;
    }
    for path in socket_paths {
        let _ = fs::remove_file(&path);
    }
    res
}
