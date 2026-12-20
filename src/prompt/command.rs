use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::config::CommandAdapterConfig;
use crate::kernel::{ApprovalRequest, BoxFuture, PromptResult, Prompter};
use crate::prompt::{MINIMAL_ENV_KEYS, WireApprovalRequest, parse_wire_response};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

pub struct CommandPrompter {
    id: String,
    cfg: CommandAdapterConfig,
}

impl CommandPrompter {
    pub fn new(id: String, cfg: CommandAdapterConfig) -> Self {
        Self { id, cfg }
    }
}

impl Prompter for CommandPrompter {
    fn id(&self) -> &str {
        &self.id
    }

    fn is_modal(&self) -> bool {
        false
    }

    fn fallthrough_on_error(&self) -> bool {
        self.cfg.fallthrough_on_error
    }

    fn prompt(
        &self,
        req: &ApprovalRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, PromptResult> {
        let req = req.clone();
        Box::pin(async move {
            let mut cmd = Command::new(&self.cfg.exec[0]);
            cmd.args(&self.cfg.exec[1..])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            for key in MINIMAL_ENV_KEYS {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(_) => return PromptResult::Unavailable,
            };

            let payload = match serde_json::to_vec(&WireApprovalRequest::from(&req)) {
                Ok(b) => b,
                Err(e) => return PromptResult::Error(format!("serialize failed: {e}")),
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&payload).await;
                let _ = stdin.write_all(b"\n").await;
                let _ = stdin.shutdown().await;
            }

            let mut stdout = match child.stdout.take() {
                Some(s) => s,
                None => return PromptResult::Error("missing stdout pipe".into()),
            };
            let timeout = Duration::from_secs(self.cfg.timeout_secs);

            let fut = async {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = stdout
                        .read(&mut chunk)
                        .await
                        .map_err(|e| format!("read error: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    if buf.len() + n > MAX_RESPONSE_BYTES {
                        return Err("response exceeded size cap".to_string());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let status = child.wait().await.map_err(|e| format!("wait error: {e}"))?;
                if !status.success() {
                    return Err(format!("command exited with status {status}"));
                }
                parse_wire_response(&buf)
            };

            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = child.kill().await;
                    PromptResult::Cancelled
                }
                res = tokio::time::timeout(timeout, fut) => match res {
                    Ok(Ok(result)) => result,
                    Ok(Err(msg)) => PromptResult::Error(msg),
                    Err(_) => {
                        let _ = child.kill().await;
                        PromptResult::Error("command prompter timed out".into())
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;
    use tokio_util::sync::CancellationToken;

    use super::CommandPrompter;
    use crate::config::CommandAdapterConfig;
    use crate::kernel::{
        Action, ApprovalRequest, ApprovalTarget, FieldSelector, PromptResult, Prompter,
    };

    fn make_script(dir: &std::path::Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path.display().to_string()
    }

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            approval_id: "apr-1".into(),
            agent: "omp".into(),
            project: Some("/work/app".into()),
            action: Action::Inject,
            targets: vec![
                ApprovalTarget {
                    engine: "keepassxc".into(),
                    key_path: "same/path".into(),
                    field: Some(FieldSelector::Secret),
                },
                ApprovalTarget {
                    engine: "gnome".into(),
                    key_path: "same/path".into(),
                    field: Some(FieldSelector::Username),
                },
            ],
            pattern: None,
            reason: "ask".into(),
            timeout_secs: 5,
            session_id: None,
            elicitation_handle: None,
        }
    }

    #[tokio::test]
    async fn valid_ttl_deny_malformed_and_distinct_targets() {
        let dir = tempdir().unwrap();
        let captured = dir.path().join("req.json");
        let ok_script = make_script(
            dir.path(),
            "ok.sh",
            &format!(
                "#!/bin/sh\ncat > '{}'\necho '{{\"version\":1,\"decision\":\"allow_ttl\",\"ttl_secs\":300}}'\n",
                captured.display()
            ),
        );
        let p = CommandPrompter::new(
            "cmd".into(),
            CommandAdapterConfig {
                exec: vec![ok_script],
                timeout_secs: 5,
                fallthrough_on_error: true,
            },
        );
        assert_eq!(
            p.prompt(&req(), CancellationToken::new()).await,
            PromptResult::AllowTtl(300)
        );
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&captured).unwrap()).unwrap();
        assert_eq!(json["targets"].as_array().unwrap().len(), 2);
        assert_ne!(json["targets"][0]["engine"], json["targets"][1]["engine"]);

        let bad_script = make_script(dir.path(), "bad.sh", "#!/bin/sh\necho 'not-json'\n");
        let p_bad = CommandPrompter::new(
            "bad".into(),
            CommandAdapterConfig {
                exec: vec![bad_script],
                timeout_secs: 5,
                fallthrough_on_error: false,
            },
        );
        assert!(matches!(
            p_bad.prompt(&req(), CancellationToken::new()).await,
            PromptResult::Error(_)
        ));

        let slow_script = make_script(dir.path(), "slow.sh", "#!/bin/sh\nsleep 10\n");
        let p_slow = CommandPrompter::new(
            "slow".into(),
            CommandAdapterConfig {
                exec: vec![slow_script],
                timeout_secs: 1,
                fallthrough_on_error: false,
            },
        );
        assert!(matches!(
            p_slow.prompt(&req(), CancellationToken::new()).await,
            PromptResult::Error(_)
        ));
    }
}
