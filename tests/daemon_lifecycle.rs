use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kkeeper::config::{ReloadOutcome, load_config_from_str};
use kkeeper::daemon::{DaemonCore, DaemonError, SdNotify};
use kkeeper::kernel::{
    Action, ApprovalRequest, BoxFuture, CallerIdentity, CreateSecretInput, Decision, EngineError,
    EngineHealth, Factories, FieldSelector, GenerateSpec, GeneratedKeyInfo, GrantKey, GrantKind,
    KeyMetadata, KeystoreEngine, PolicyEvaluator, PromptResult, Prompter, Registry, SecretValue,
    UpdateSecretInput,
};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

struct UnavailableEngine {
    id: String,
    kind: String,
}

impl KeystoreEngine for UnavailableEngine {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &str {
        &self.kind
    }
    fn health(&self) -> BoxFuture<'_, EngineHealth> {
        Box::pin(async { EngineHealth::Unavailable })
    }
    fn list(&self, _pattern: Option<&str>) -> BoxFuture<'_, Result<Vec<KeyMetadata>, EngineError>> {
        Box::pin(async { Err(EngineError::Unavailable("offline".into())) })
    }
    fn get(
        &self,
        _key_path: &str,
        _field: &FieldSelector,
    ) -> BoxFuture<'_, Result<SecretValue, EngineError>> {
        Box::pin(async { Err(EngineError::Unavailable("offline".into())) })
    }
    fn create(&self, _input: CreateSecretInput) -> BoxFuture<'_, Result<KeyMetadata, EngineError>> {
        Box::pin(async { Err(EngineError::Unavailable("offline".into())) })
    }
    fn generate(
        &self,
        _spec: GenerateSpec,
    ) -> BoxFuture<'_, Result<GeneratedKeyInfo, EngineError>> {
        Box::pin(async { Err(EngineError::Unavailable("offline".into())) })
    }
    fn update(&self, _input: UpdateSecretInput) -> BoxFuture<'_, Result<KeyMetadata, EngineError>> {
        Box::pin(async { Err(EngineError::Unavailable("offline".into())) })
    }
    fn delete(&self, _key_path: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        Box::pin(async { Err(EngineError::Unavailable("offline".into())) })
    }
}

struct StubPrompter {
    id: String,
}

impl Prompter for StubPrompter {
    fn id(&self) -> &str {
        &self.id
    }
    fn is_modal(&self) -> bool {
        false
    }
    fn prompt(
        &self,
        _req: &ApprovalRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<'_, PromptResult> {
        Box::pin(async { PromptResult::Unavailable })
    }
}

fn substitute_factories() -> Factories {
    let mut f = Factories::default();
    for kind in ["keepassxc", "gnome"] {
        let k = kind.to_string();
        f.register_engine(
            kind,
            Arc::new(move |id, _| {
                Ok(Arc::new(UnavailableEngine {
                    id: id.to_string(),
                    kind: k.clone(),
                }))
            }),
        )
        .unwrap();
    }
    for kind in [
        "rofi",
        "zenity",
        "dbus-notify",
        "mcp-elicitation",
        "command",
        "http",
    ] {
        f.register_prompter(
            kind,
            Arc::new(|id, _| Ok(Arc::new(StubPrompter { id: id.to_string() }))),
        )
        .unwrap();
    }
    f
}

fn write_base_config(runtime_dir: &Path, state_dir: &Path, cfg_path: &Path) {
    fs::write(
        cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"

[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "allow-dev"
effect = "allow"
keys = ["proj/dev/*"]
"#,
            runtime_dir.display(),
            state_dir.display()
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn starts_lazily_sends_notify_and_clears_grants_on_shutdown() {
    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let cfg_path = dir.path().join("config.toml");
    let notify_path = dir.path().join("notify.sock");
    let notify_sock = UnixDatagram::bind(&notify_path).unwrap();
    notify_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    write_base_config(&runtime_dir, &state_dir, &cfg_path);

    let core = DaemonCore::start(
        &cfg_path,
        &substitute_factories(),
        SdNotify::from_raw(Some(notify_path.to_str().unwrap()), Some(10_000_000)),
    )
    .unwrap();

    assert_eq!(
        fs::metadata(&runtime_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let mut buf = [0u8; 64];
    let n = notify_sock.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"READY=1");

    let health = core.engine_health_snapshot().await;
    assert_eq!(health.get("keepassxc"), Some(&EngineHealth::Unavailable));

    core.policy.insert_grant(
        GrantKey::Target {
            agent: "codex".into(),
            project: dir.path().to_path_buf(),
            engine: "keepassxc".into(),
            action: Action::Inject,
            key_path: "proj/ask/token".into(),
            field: Some(FieldSelector::Secret),
        },
        GrantKind::Ttl(Duration::from_secs(60)),
    );
    assert_eq!(core.policy.list_grants().len(), 1);

    let policy_ref = Arc::clone(&core.policy);
    core.shutdown_cleanup();
    assert!(policy_ref.list_grants().is_empty());

    let n = notify_sock.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"STOPPING=1");
}

#[tokio::test]
async fn rejects_symlink_runtime_dir_and_second_instance() {
    let dir = tempdir().unwrap();
    let real_dir = dir.path().join("real");
    let sym_dir = dir.path().join("sym");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&real_dir).unwrap();
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&real_dir, &sym_dir).unwrap();

    let cfg_path = dir.path().join("config.toml");
    write_base_config(&sym_dir, &state_dir, &cfg_path);
    let err = match DaemonCore::start(
        &cfg_path,
        &substitute_factories(),
        SdNotify::from_raw(None, None),
    ) {
        Ok(_) => panic!("expected symlink rejection"),
        Err(err) => err,
    };
    assert!(matches!(err, DaemonError::RuntimeDir(_)));
    assert_eq!(
        fs::metadata(&real_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );

    let ok_runtime = dir.path().join("run");
    write_base_config(&ok_runtime, &state_dir, &cfg_path);
    let first = DaemonCore::start(
        &cfg_path,
        &substitute_factories(),
        SdNotify::from_raw(None, None),
    )
    .unwrap();
    let sentinel = ok_runtime.join("sentinel.sock");
    fs::write(&sentinel, "live").unwrap();

    let second = DaemonCore::start(
        &cfg_path,
        &substitute_factories(),
        SdNotify::from_raw(None, None),
    );
    assert!(matches!(second, Err(DaemonError::AlreadyRunning(_))));
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "live");
    first.shutdown_cleanup();
}

#[test]
fn reload_clears_grants_and_updates_policy_snapshot() {
    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let cfg_path = dir.path().join("config.toml");
    let policy_dir = dir.path().join("policy.d");
    fs::create_dir_all(&policy_dir).unwrap();
    write_base_config(&runtime_dir, &state_dir, &cfg_path);

    let core = DaemonCore::start(
        &cfg_path,
        &substitute_factories(),
        SdNotify::from_raw(None, None),
    )
    .unwrap();
    let caller = CallerIdentity {
        agent: "codex".into(),
        verified_project: Some(dir.path().to_path_buf()),
        transport: "uds".into(),
        session_id: None,
        token_id: None,
        pid: None,
        uid: None,
    };
    core.policy.insert_grant(
        GrantKey::Target {
            agent: "codex".into(),
            project: dir.path().to_path_buf(),
            engine: "keepassxc".into(),
            action: Action::Inject,
            key_path: "proj/ask/token".into(),
            field: Some(FieldSelector::Secret),
        },
        GrantKind::Ttl(Duration::from_secs(600)),
    );

    fs::write(
        policy_dir.join("10-deny.toml"),
        r#"
[[rules]]
id = "deny-ask"
effect = "deny"
keys = ["proj/ask/*"]
"#,
    )
    .unwrap();
    let outcome = core.reload_and_audit().unwrap();
    assert!(matches!(
        outcome,
        ReloadOutcome::Reloaded {
            invalidated_state: true,
            ..
        }
    ));
    assert!(core.policy.list_grants().is_empty());
    assert_eq!(
        core.policy
            .evaluate(
                &caller,
                "keepassxc",
                Action::Inject,
                "proj/ask/token",
                Some(&FieldSelector::Secret)
            )
            .decision,
        Decision::Deny
    );
    core.shutdown_cleanup();
}

#[test]
fn parses_docs_configuration_toml_examples_with_substitute_factories() {
    let doc = fs::read_to_string("docs/configuration.md").unwrap();
    let mut blocks = Vec::new();
    let mut in_toml = false;
    let mut current = String::new();
    for line in doc.lines() {
        if line.trim() == "```toml" {
            in_toml = true;
            current.clear();
        } else if in_toml && line.trim() == "```" {
            in_toml = false;
            blocks.push(current.clone());
        } else if in_toml {
            current.push_str(line);
            current.push('\n');
        }
    }
    assert!(
        blocks.len() >= 2,
        "expected config and drop-in blocks in docs/configuration.md"
    );
    let cfg = load_config_from_str(&blocks[0], &[("policy.d/10-doc.toml", &blocks[1])]).unwrap();
    let reg = Registry::build(&cfg, &substitute_factories()).unwrap();
    assert!(reg.engine("keepassxc").is_some());
    assert!(reg.engine("gnome").is_some());
    assert!(reg.prompter("rofi").is_some());
    assert!(reg.prompter("command-tern").is_some());
}

#[test]
fn daemon_binary_starts_with_missing_default_config_and_rejects_missing_explicit_config() {
    use std::process::Command;
    use std::thread;
    use std::time::Instant;

    let bin = env!("CARGO_BIN_EXE_kkeeper");
    let dir = tempdir().unwrap();
    let cfg_home = dir.path().join("config");
    let xdg_run = dir.path().join("run");
    let state_home = dir.path().join("state");
    let kkeeper_run = xdg_run.join("kkeeper");
    fs::create_dir_all(&cfg_home).unwrap();
    fs::create_dir_all(&xdg_run).unwrap();
    fs::set_permissions(&xdg_run, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(&state_home).unwrap();

    let missing_explicit = dir.path().join("nonexistent.toml");
    let explicit_out = Command::new(bin)
        .args(["daemon", "--config", missing_explicit.to_str().unwrap()])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(!explicit_out.status.success());

    let mut child = Command::new(bin)
        .arg("daemon")
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env("XDG_RUNTIME_DIR", &xdg_run)
        .env("XDG_STATE_HOME", &state_home)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .spawn()
        .unwrap();

    let admin_sock = kkeeper_run.join("admin.sock");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !admin_sock.exists() {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(admin_sock.exists(), "admin.sock did not appear");

    let status_out = Command::new(bin)
        .args(["--runtime-dir", kkeeper_run.to_str().unwrap(), "status"])
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env("XDG_RUNTIME_DIR", &xdg_run)
        .env("XDG_STATE_HOME", &state_home)
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "status stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );

    let pid = rustix::process::Pid::from_raw(child.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let exit = child.wait().unwrap();
    assert!(exit.success(), "daemon exit status: {exit}");
}
