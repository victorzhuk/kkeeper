use std::fs;
use std::process::Stdio;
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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn stdio_bridge_relays_mcp_frames_and_lists_tools() {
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
id = "allow-list"
effect = "allow"
agents = ["codex"]
actions = ["list"]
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
            key_path: "app/dev".into(),
            secret: SecretValue::new("secret-ignored"),
            username: Some("ci".into()),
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
    let mut child = Command::new(bin)
        .arg("--runtime-dir")
        .arg(&runtime_dir)
        .arg("stdio")
        .arg("--agent")
        .arg("codex")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
    stdin.write_all(init.as_bytes()).await.unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();
    let init_reply = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(init_reply.contains("2025-06-18"));

    let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    stdin.write_all(notif.as_bytes()).await.unwrap();
    stdin.write_all(b"\n").await.unwrap();
    let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
    stdin.write_all(list.as_bytes()).await.unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();
    let list_reply = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(list_reply.contains("list_keys"));
    assert!(list_reply.contains("materialize_lease"));

    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}
