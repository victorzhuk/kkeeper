use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;
use std::time::Duration;

use kkeeper::config::KeepassxcConfig;
use kkeeper::control::{read_frame, write_frame};
use kkeeper::daemon::{DaemonCore, SdNotify};
use kkeeper::engine::keepassxc::KeePassXcEngine;
use kkeeper::engine::secret_service::FakeSecretServiceTransport;
use kkeeper::kernel::{CreateSecretInput, Factories, SecretValue};
use kkeeper::lease::LeaseManager;
use kkeeper::transport::uds::{
    AgentFrame, InjectItemRequest, InjectResponse, bind_agent_sockets, derive_verified_project,
    serve_agent_socket, verify_allowed_executables,
};
use tempfile::tempdir;
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn uds_rejects_control_frames_pins_agent_and_enforces_exec_and_project() {
    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let cfg_path = dir.path().join("config.toml");
    let proj_dir = dir.path().join("proj");
    let sub_dir = proj_dir.join("sub");
    fs::create_dir_all(proj_dir.join(".git")).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let escape = proj_dir.join("escape");
    symlink(&outside, &escape).unwrap();

    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"

[engines.keepassxc]
type = "keepassxc"

[transport.uds]
resolve_git_root = true
per_agent_sockets = ["codex"]

[agents.codex]

[agents.omp]
allowed_executables = ["/nonexistent/omp-only"]

[[policy.rules]]
id = "allow-codex"
effect = "allow"
agents = ["codex"]
keys = ["app/*"]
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
    core.registry
        .engine("keepassxc")
        .unwrap()
        .create(CreateSecretInput {
            key_path: "app/tok".into(),
            secret: SecretValue::new("secret-val-123"),
            username: None,
            url: None,
            attributes: Default::default(),
        })
        .await
        .unwrap();

    let leases = LeaseManager::open_and_sweep(&runtime_dir, true, 300, 3600).unwrap();
    let (daemon_l, per_agent) = bind_agent_sockets(&runtime_dir, &["codex".into()]).unwrap();
    let daemon_sock = runtime_dir.join("daemon.sock");
    let codex_sock = runtime_dir.join("agents/codex.sock");
    assert_eq!(
        fs::metadata(&daemon_sock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&codex_sock).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let cancel = CancellationToken::new();
    let s1 = tokio::spawn(serve_agent_socket(
        daemon_l,
        None,
        Arc::clone(&core),
        Arc::clone(&leases),
        cancel.clone(),
    ));
    let (_, _, codex_l) = per_agent.into_iter().next().unwrap();
    let s2 = tokio::spawn(serve_agent_socket(
        codex_l,
        Some("codex".into()),
        Arc::clone(&core),
        Arc::clone(&leases),
        cancel.clone(),
    ));

    // Control frame on daemon.sock is rejected.
    let mut c = UnixStream::connect(&daemon_sock).await.unwrap();
    write_frame(&mut c, br#"{"op":"reload"}"#).await.unwrap();
    let resp: serde_json::Value =
        serde_json::from_slice(&read_frame(&mut c).await.unwrap()).unwrap();
    assert_eq!(resp["status"], "err");

    // Claiming pinned agent codex on daemon.sock is rejected.
    let mut c = UnixStream::connect(&daemon_sock).await.unwrap();
    let req = serde_json::to_vec(&AgentFrame::Inject {
        agent: "codex".into(),
        project: None,
        items: vec![InjectItemRequest {
            var: "T".into(),
            reference: "kk://keepassxc/app/tok".into(),
        }],
    })
    .unwrap();
    write_frame(&mut c, &req).await.unwrap();
    let resp: InjectResponse = serde_json::from_slice(&read_frame(&mut c).await.unwrap()).unwrap();
    assert!(matches!(resp, InjectResponse::Err { code, .. } if code == "PolicyDenied"));

    // Per-agent socket pins identity to codex even when client claims omp.
    let mut c = UnixStream::connect(&codex_sock).await.unwrap();
    let req = serde_json::to_vec(&AgentFrame::Inject {
        agent: "omp".into(),
        project: None,
        items: vec![InjectItemRequest {
            var: "T".into(),
            reference: "kk://keepassxc/app/tok".into(),
        }],
    })
    .unwrap();
    write_frame(&mut c, &req).await.unwrap();
    let resp: InjectResponse = serde_json::from_slice(&read_frame(&mut c).await.unwrap()).unwrap();
    assert!(
        matches!(resp, InjectResponse::Ok { values } if values.get("T").map(String::as_str) == Some("secret-val-123"))
    );

    // Disallowed executable rejected on daemon.sock.
    let mut c = UnixStream::connect(&daemon_sock).await.unwrap();
    let req = serde_json::to_vec(&AgentFrame::Inject {
        agent: "omp".into(),
        project: None,
        items: vec![],
    })
    .unwrap();
    write_frame(&mut c, &req).await.unwrap();
    let resp: InjectResponse = serde_json::from_slice(&read_frame(&mut c).await.unwrap()).unwrap();
    assert!(matches!(resp, InjectResponse::Err { code, .. } if code == "PolicyDenied"));

    // Verify procfs git root and symlink escape rejection.
    let pid = std::process::id();
    let derived = derive_verified_project(Some(pid), None, true);
    assert!(derived.is_some());
    assert!(derive_verified_project(Some(999_999_999), None, true).is_none());
    assert!(derive_verified_project(Some(pid), Some(escape.to_str().unwrap()), true).is_none());
    assert!(verify_allowed_executables(None, &[proj_dir]).is_err());

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), s1).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), s2).await;
}
