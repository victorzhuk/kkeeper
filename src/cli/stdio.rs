use std::path::{Path, PathBuf};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::control::{read_frame, write_frame};
use crate::kernel::default_runtime_dir;
use crate::transport::uds::AgentFrame;

pub fn select_agent_socket(runtime_dir: Option<&Path>, agent: &str) -> PathBuf {
    let base = runtime_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_runtime_dir);
    let pinned = base.join("agents").join(format!("{agent}.sock"));
    if pinned.exists() {
        pinned
    } else {
        base.join("daemon.sock")
    }
}

pub async fn run_stdio_bridge(
    runtime_dir: Option<&Path>,
    agent: String,
    project: Option<String>,
) -> Result<(), String> {
    let sock_path = select_agent_socket(runtime_dir, &agent);
    let mut stream = UnixStream::connect(&sock_path)
        .await
        .map_err(|e| format!("failed to connect to {}: {e}", sock_path.display()))?;

    let handshake = AgentFrame::McpStdio { agent, project };
    let encoded = serde_json::to_vec(&handshake).map_err(|e| format!("serialize error: {e}"))?;
    write_frame(&mut stream, &encoded)
        .await
        .map_err(|e| format!("handshake write failed: {e}"))?;
    let ack_bytes = read_frame(&mut stream)
        .await
        .map_err(|e| format!("handshake ack failed: {e}"))?;
    let ack: serde_json::Value =
        serde_json::from_slice(&ack_bytes).map_err(|e| format!("bad handshake ack: {e}"))?;
    if ack.get("status").and_then(|s| s.as_str()) != Some("ok") {
        let code = ack
            .get("code")
            .and_then(|s| s.as_str())
            .unwrap_or("Unavailable");
        let msg = ack
            .get("message")
            .and_then(|s| s.as_str())
            .unwrap_or("connection rejected");
        return Err(format!("{code}: {msg}"));
    }

    let (mut sock_read, mut sock_write) = stream.into_split();
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut sock_lines = BufReader::new(&mut sock_read).lines();
    let mut stdout = tokio::io::stdout();

    let mut stdin_open = true;
    loop {
        tokio::select! {
            line = stdin_lines.next_line(), if stdin_open => match line {
                Ok(Some(text)) => {
                    sock_write.write_all(text.as_bytes()).await.map_err(|e| e.to_string())?;
                    sock_write.write_all(b"\n").await.map_err(|e| e.to_string())?;
                    sock_write.flush().await.map_err(|e| e.to_string())?;
                }
                Ok(None) => {
                    stdin_open = false;
                    sock_write.shutdown().await.map_err(|e| e.to_string())?;
                }
                Err(e) => return Err(format!("stdin error: {e}")),
            },
            line = sock_lines.next_line() => match line {
                Ok(Some(text)) => {
                    stdout.write_all(text.as_bytes()).await.map_err(|e| e.to_string())?;
                    stdout.write_all(b"\n").await.map_err(|e| e.to_string())?;
                    stdout.flush().await.map_err(|e| e.to_string())?;
                }
                Ok(None) => break,
                Err(e) => return Err(format!("daemon read error: {e}")),
            }
        }
    }

    Ok(())
}
