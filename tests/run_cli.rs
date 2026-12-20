use std::fs;
use std::sync::Arc;
use std::time::Duration;

use kkeeper::config::KeepassxcConfig;
use kkeeper::daemon::{DaemonCore, SdNotify};
use kkeeper::engine::keepassxc::KeePassXcEngine;
use kkeeper::engine::secret_service::FakeSecretServiceTransport;
use kkeeper::kernel::{CreateSecretInput, Factories, SecretValue};
use kkeeper::lease::LeaseManager;
use kkeeper::transport::uds::{bind_agent_sockets, serve_agent_socket};
use tempfile::tempdir;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn kkeeper_run_handles_deny_tmpfs_memfd_duplicate_and_redaction() {
    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let cfg_path = dir.path().join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"

[engines.keepassxc]
type = "keepassxc"

[agents.codex]

[[policy.rules]]
id = "allow-app"
effect = "allow"
agents = ["codex"]
actions = ["inject"]
keys = ["app/*"]

[[policy.rules]]
id = "deny-prod"
effect = "deny"
keys = ["prod/*"]
"#,
            runtime_dir.display(),
            state_dir.display()
        ),
    )
    .unwrap();

    let fake = Arc::new(FakeSecretServiceTransport::default());
    let fake_c = Arc::clone(&fake);
    let mut factories = Factories::default();
    factories
        .register_engine(
            "keepassxc",
            Arc::new(move |id, _| {
                Ok(Arc::new(KeePassXcEngine::new(
                    id.to_string(),
                    KeepassxcConfig {
                        collection: "default".into(),
                        strip_group_prefix: None,
                        recycle_bin_prefix: "/Recycle Bin/".into(),
                        unlock_timeout_secs: 5,
                    },
                    fake_c.clone(),
                )))
            }),
        )
        .unwrap();

    let core =
        Arc::new(DaemonCore::start(&cfg_path, &factories, SdNotify::from_raw(None, None)).unwrap());
    let eng = core.registry.engine("keepassxc").unwrap();
    eng.create(CreateSecretInput {
        key_path: "app/tok".into(),
        secret: SecretValue::new("super-token-12345"),
        username: None,
        url: None,
        attributes: Default::default(),
    })
    .await
    .unwrap();
    eng.create(CreateSecretInput {
        key_path: "app/cert".into(),
        secret: SecretValue::new("cert-body-abcdef"),
        username: None,
        url: None,
        attributes: Default::default(),
    })
    .await
    .unwrap();

    let leases = LeaseManager::open_and_sweep(&runtime_dir, true, 300, 3600).unwrap();
    let (listener, _) = bind_agent_sockets(&runtime_dir, &[]).unwrap();
    let cancel = CancellationToken::new();
    let srv = tokio::spawn(serve_agent_socket(
        listener,
        None,
        Arc::clone(&core),
        leases,
        cancel.clone(),
    ));

    let bin = env!("CARGO_BIN_EXE_kkeeper");

    // Denied ref prevents spawn.
    let marker = dir.path().join("must-not-exist");
    let out = Command::new(bin)
        .args([
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--agent",
            "codex",
        ])
        .args(["--env", "A=kk://keepassxc/app/tok"])
        .args(["--env", "B=kk://keepassxc/prod/nope"])
        .args(["--", "sh", "-c", &format!("touch '{}'", marker.display())])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());
    assert!(!marker.exists());

    // Duplicate variable rejected before contacting daemon.
    let out = Command::new(bin)
        .args([
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--agent",
            "codex",
        ])
        .args(["--env", "A=kk://keepassxc/app/tok"])
        .args(["--file-env", "A=kk://keepassxc/app/cert"])
        .args(["--", "true"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());

    // Nested child reads tmpfs file secret, forwards exit code 7, redacts stdout, cleans file.
    let out = Command::new(bin)
        .args([
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--agent",
            "codex",
            "--allow-non-tmpfs",
        ])
        .args(["--env", "TOKEN=kk://keepassxc/app/tok"])
        .args(["--file-env", "CERT=kk://keepassxc/app/cert"])
        .args([
            "--",
            "sh",
            "-c",
            "printf '%s\\n' \"$TOKEN\"; sh -c 'cat \"$CERT\"'; echo; exit 7",
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(7));
    let stdout_text = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout_text.contains("super-token-12345"));
    assert!(!stdout_text.contains("cert-body-abcdef"));
    assert!(stdout_text.contains("[REDACTED:TOKEN]"));
    assert!(stdout_text.contains("[REDACTED:CERT]"));
    let run_dir = runtime_dir.join("run");
    if run_dir.exists() {
        assert_eq!(fs::read_dir(&run_dir).unwrap().count(), 0);
    }

    // Opt-in memfd mode.
    let out = Command::new(bin)
        .args([
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--agent",
            "codex",
            "--file-env-mode",
            "memfd",
            "--file-env",
            "CERT=kk://keepassxc/app/cert",
            "--",
            "sh",
            "-c",
            "printf '%s' \"$CERT\"; echo; test -r \"$CERT\"",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("/proc/self/fd/"));

    // --env-file parses literal NAME=kk://... with comments and blank lines; rejects shell syntax.
    let env_file = dir.path().join("good.env");
    fs::write(&env_file, "# comment\n\nTOK=kk://keepassxc/app/tok\n").unwrap();
    let out = Command::new(bin)
        .args([
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--agent",
            "codex",
            "--env-file",
            env_file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "printf '%s' \"$TOK\"",
        ])
        .output()
        .await
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("[REDACTED:TOK]")
    );

    let bad_env_file = dir.path().join("bad.env");
    fs::write(&bad_env_file, "BAD=$(whoami)\n").unwrap();
    let bad_marker = dir.path().join("bad-env-marker");
    let out = Command::new(bin)
        .args([
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--agent",
            "codex",
            "--env-file",
            bad_env_file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("touch '{}'", bad_marker.display()),
        ])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());
    assert!(!bad_marker.exists());

    // Later lookup failure exits non-zero, starts no child, leaves run dir empty.
    let miss_marker = dir.path().join("miss-marker");
    let out = Command::new(bin)
        .args([
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "run",
            "--agent",
            "codex",
            "--allow-non-tmpfs",
            "--file-env",
            "A=kk://keepassxc/app/tok",
            "--env",
            "B=kk://keepassxc/app/missing",
            "--",
            "sh",
            "-c",
            &format!("touch '{}'", miss_marker.display()),
        ])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());
    assert!(!miss_marker.exists());
    if run_dir.exists() {
        assert_eq!(fs::read_dir(&run_dir).unwrap().count(), 0);
    }

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}
