use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

use crate::kernel::{ApprovalRequest, BoxFuture, PromptResult, Prompter};
use crate::prompt::{MINIMAL_ENV_KEYS, format_approval_summary};

const CHOICE_DENY: &str = "Deny";
const CHOICE_ONCE: &str = "Allow once";
const CHOICE_TTL_15M: &str = "Allow 15m";
const CHOICE_TTL_1H: &str = "Allow 1h";

pub trait EnvLookup: Send + Sync {
    fn get(&self, key: &str) -> Option<String>;
}

pub struct SystemEnv;

impl EnvLookup for SystemEnv {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopKind {
    Rofi,
    Zenity,
}

pub struct DesktopPrompter {
    id: String,
    kind: DesktopKind,
    binary: String,
    modal_lock: Arc<AsyncMutex<()>>,
    env: Arc<dyn EnvLookup>,
}

impl DesktopPrompter {
    pub fn rofi(
        id: String,
        binary: String,
        modal_lock: Arc<AsyncMutex<()>>,
        env: Arc<dyn EnvLookup>,
    ) -> Self {
        Self {
            id,
            kind: DesktopKind::Rofi,
            binary,
            modal_lock,
            env,
        }
    }

    pub fn zenity(
        id: String,
        binary: String,
        modal_lock: Arc<AsyncMutex<()>>,
        env: Arc<dyn EnvLookup>,
    ) -> Self {
        Self {
            id,
            kind: DesktopKind::Zenity,
            binary,
            modal_lock,
            env,
        }
    }

    fn has_display(&self) -> bool {
        self.env
            .get("WAYLAND_DISPLAY")
            .is_some_and(|v| !v.is_empty())
            || self.env.get("DISPLAY").is_some_and(|v| !v.is_empty())
    }

    fn resolve_binary(&self) -> Option<PathBuf> {
        let candidate = Path::new(&self.binary);
        if candidate.is_absolute() {
            return candidate.is_file().then(|| candidate.to_path_buf());
        }
        let path_var = self.env.get("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(&self.binary);
            if full.is_file() {
                return Some(full);
            }
        }
        None
    }

    pub fn build_args(&self, req: &ApprovalRequest) -> Vec<String> {
        let summary = format_approval_summary(req, self.kind == DesktopKind::Rofi);
        match self.kind {
            DesktopKind::Rofi => vec![
                "-dmenu".to_string(),
                "-no-custom".to_string(),
                "-p".to_string(),
                "kkeeper approval".to_string(),
                "-mesg".to_string(),
                summary,
            ],
            DesktopKind::Zenity => vec![
                "--list".to_string(),
                "--title=kkeeper approval".to_string(),
                format!("--text={summary}"),
                "--column=Decision".to_string(),
                CHOICE_DENY.to_string(),
                CHOICE_ONCE.to_string(),
                CHOICE_TTL_15M.to_string(),
                CHOICE_TTL_1H.to_string(),
            ],
        }
    }

    pub fn parse_choice(stdout: &str) -> PromptResult {
        match stdout.trim() {
            CHOICE_ONCE => PromptResult::AllowOnce,
            CHOICE_TTL_15M => PromptResult::AllowTtl(900),
            CHOICE_TTL_1H => PromptResult::AllowTtl(3600),
            CHOICE_DENY => PromptResult::Deny,
            _ => PromptResult::Deny,
        }
    }
}

impl Prompter for DesktopPrompter {
    fn id(&self) -> &str {
        &self.id
    }

    fn is_modal(&self) -> bool {
        true
    }

    fn prompt(
        &self,
        req: &ApprovalRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, PromptResult> {
        let req = req.clone();
        Box::pin(async move {
            if !self.has_display() {
                return PromptResult::Unavailable;
            }
            let Some(bin) = self.resolve_binary() else {
                return PromptResult::Unavailable;
            };

            let _modal_guard = tokio::select! {
                _ = cancel.cancelled() => return PromptResult::Cancelled,
                g = self.modal_lock.lock() => g,
            };
            if cancel.is_cancelled() {
                return PromptResult::Cancelled;
            }

            let args = self.build_args(&req);
            let mut cmd = Command::new(bin);
            cmd.args(&args)
                .env_clear()
                .stdin(if self.kind == DesktopKind::Rofi {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            for key in MINIMAL_ENV_KEYS {
                if let Some(val) = self.env.get(key) {
                    cmd.env(key, val);
                }
            }

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(_) => return PromptResult::Unavailable,
            };

            if self.kind == DesktopKind::Rofi
                && let Some(mut stdin) = child.stdin.take()
            {
                use tokio::io::AsyncWriteExt;
                let choices =
                    format!("{CHOICE_DENY}\n{CHOICE_ONCE}\n{CHOICE_TTL_15M}\n{CHOICE_TTL_1H}\n");
                let _ = stdin.write_all(choices.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }

            let mut stdout = match child.stdout.take() {
                Some(s) => s,
                None => return PromptResult::Deny,
            };

            let mut buf = Vec::new();
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = child.kill().await;
                    PromptResult::Cancelled
                }
                res = async {
                    let _ = stdout.read_to_end(&mut buf).await;
                    child.wait().await
                } => match res {
                    Ok(status) if status.success() => {
                        Self::parse_choice(&String::from_utf8_lossy(&buf))
                    }
                    Ok(_) => PromptResult::Deny,
                    Err(_) => PromptResult::Deny,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tempfile::tempdir;
    use tokio::sync::Mutex as AsyncMutex;
    use tokio_util::sync::CancellationToken;

    use super::{DesktopPrompter, EnvLookup};
    use crate::kernel::{
        Action, ApprovalRequest, ApprovalTarget, FieldSelector, PromptResult, Prompter,
    };

    struct MapEnv(HashMap<String, String>);
    impl EnvLookup for MapEnv {
        fn get(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
    }

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            approval_id: "apr-1".into(),
            agent: "codex".into(),
            project: Some("/work/<tag>&\"x\"".into()),
            action: Action::Inject,
            targets: vec![ApprovalTarget {
                engine: "keepassxc".into(),
                key_path: "app/dev\nkey".into(),
                field: Some(FieldSelector::Secret),
            }],
            pattern: None,
            reason: "ask".into(),
            timeout_secs: 5,
            session_id: None,
            elicitation_handle: None,
        }
    }

    #[tokio::test]
    async fn missing_display_returns_unavailable_and_markup_is_escaped() {
        let env = Arc::new(MapEnv(HashMap::new()));
        let p = DesktopPrompter::rofi(
            "rofi".into(),
            "rofi".into(),
            Arc::new(AsyncMutex::new(())),
            env,
        );
        assert_eq!(
            p.prompt(&req(), CancellationToken::new()).await,
            PromptResult::Unavailable
        );

        let args = p.build_args(&req());
        let mesg = args.last().unwrap();
        assert!(mesg.contains("&lt;tag&gt;&amp;"));
        assert!(!mesg.contains('\n') || mesg.lines().all(|l| !l.starts_with("key")));
    }

    #[tokio::test]
    async fn mock_script_serializes_modal_and_kills_on_cancel() {
        let dir = tempdir().unwrap();
        let mock = dir.path().join("mock-rofi");
        fs::write(&mock, "#!/bin/sh\nsleep 0.15\necho 'Allow 15m'\n").unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();

        let mut env_map = HashMap::new();
        env_map.insert("WAYLAND_DISPLAY".into(), "headless-mock".into());
        let env = Arc::new(MapEnv(env_map));
        let lock = Arc::new(AsyncMutex::new(()));
        let p1 = Arc::new(DesktopPrompter::rofi(
            "rofi".into(),
            mock.display().to_string(),
            Arc::clone(&lock),
            env.clone(),
        ));
        let p2 = Arc::clone(&p1);

        let start = Instant::now();
        let (r1, r2) = tokio::join!(
            p1.prompt(&req(), CancellationToken::new()),
            p2.prompt(&req(), CancellationToken::new())
        );
        assert_eq!(r1, PromptResult::AllowTtl(900));
        assert_eq!(r2, PromptResult::AllowTtl(900));
        assert!(start.elapsed() >= Duration::from_millis(250));

        let sleeper = dir.path().join("mock-sleep");
        fs::write(&sleeper, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&sleeper, fs::Permissions::from_mode(0o700)).unwrap();
        let p_cancel =
            DesktopPrompter::zenity("zenity".into(), sleeper.display().to_string(), lock, env);
        let tok = CancellationToken::new();
        let t2 = tok.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            t2.cancel();
        });
        assert_eq!(p_cancel.prompt(&req(), tok).await, PromptResult::Cancelled);
    }

    #[test]
    fn parses_all_choices_fail_closed() {
        assert_eq!(
            DesktopPrompter::parse_choice("Allow once\n"),
            PromptResult::AllowOnce
        );
        assert_eq!(
            DesktopPrompter::parse_choice("Allow 15m"),
            PromptResult::AllowTtl(900)
        );
        assert_eq!(
            DesktopPrompter::parse_choice("Allow 1h"),
            PromptResult::AllowTtl(3600)
        );
        assert_eq!(DesktopPrompter::parse_choice("Deny"), PromptResult::Deny);
        assert_eq!(
            DesktopPrompter::parse_choice("unexpected"),
            PromptResult::Deny
        );
    }
}
