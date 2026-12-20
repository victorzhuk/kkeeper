use std::fs;
use std::path::{Path, PathBuf};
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
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
const INITIALIZED: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;

struct Daemon {
    runtime_dir: PathBuf,
    cancel: CancellationToken,
    srv: JoinHandle<()>,
}

impl Daemon {
    async fn stop(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.srv).await;
    }
}

async fn start_daemon(dir: &Path) -> Daemon {
    let runtime_dir = dir.join("run");
    let state_dir = dir.join("state");
    let cfg_path = dir.join("config.toml");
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
    let srv = tokio::spawn({
        let cancel = cancel.clone();
        async move {
            let _ = serve_agent_socket(listener, None, core, leases, cancel).await;
        }
    });
    Daemon {
        runtime_dir,
        cancel,
        srv,
    }
}

fn spawn_bridge(runtime_dir: &Path) -> tokio::process::Child {
    Command::new(env!("CARGO_BIN_EXE_kkeeper"))
        .arg("--runtime-dir")
        .arg(runtime_dir)
        .arg("stdio")
        .arg("--agent")
        .arg("codex")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

#[tokio::test]
async fn stdio_bridge_relays_mcp_frames_and_lists_tools() {
    let dir = tempdir().unwrap();
    let daemon = start_daemon(dir.path()).await;
    let mut child = spawn_bridge(&daemon.runtime_dir);

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    stdin.write_all(INIT.as_bytes()).await.unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();
    let init_reply = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(init_reply.contains("2025-06-18"));

    stdin.write_all(INITIALIZED.as_bytes()).await.unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.write_all(LIST.as_bytes()).await.unwrap();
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
    daemon.stop().await;
}

#[tokio::test]
async fn stdio_bridge_drains_replies_after_stdin_eof() {
    let dir = tempdir().unwrap();
    let daemon = start_daemon(dir.path()).await;
    let mut child = spawn_bridge(&daemon.runtime_dir);

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdin
        .write_all(format!("{INIT}\n{INITIALIZED}\n{LIST}\n").as_bytes())
        .await
        .unwrap();
    drop(stdin);

    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(5), stdout.read_to_string(&mut out))
        .await
        .expect("bridge did not exit after daemon closed")
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "bridge exit status: {status}");

    let replies: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let init = replies
        .iter()
        .find(|r| r["id"] == 1)
        .expect("initialize reply");
    assert_eq!(init["result"]["serverInfo"]["name"], "kkeeper");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    let list = replies
        .iter()
        .find(|r| r["id"] == 2)
        .expect("tools/list reply");
    assert!(list.to_string().contains("list_keys"));

    daemon.stop().await;
}
