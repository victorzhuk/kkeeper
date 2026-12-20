use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use crate::config::{ReloadOutcome, normalize_project_path};
use crate::daemon::DaemonCore;
use crate::kernel::{
    Action, CallerIdentity, DryRunTrace, EngineHealth, FieldSelector, GrantSummary, PolicyEvaluator,
};
use crate::prompt::{ApprovalOutcome, PendingApprovalSummary, ResolveDecision, ResolveError};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    Status,
    ApprovalsList,
    Approve {
        id: String,
        decision: String,
        ttl_secs: Option<u64>,
        has_tty: bool,
    },
    PolicyTest {
        agent: String,
        project: String,
        engine: String,
        action: Action,
        key_path: String,
        field: Option<FieldSelector>,
    },
    Reload,
    GrantsList,
    GrantsRevoke {
        id: Option<String>,
        all: bool,
    },
    TokenSync {
        expected_revision: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok { data: serde_json::Value },
    Err { code: String, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusPayload {
    pub uptime_secs: u64,
    pub config_revision: u64,
    pub engines: BTreeMap<String, EngineHealth>,
    pub active_leases: usize,
    pub pending_approvals: usize,
    pub active_grants: usize,
    pub adapters: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovePayload {
    pub approval_id: String,
    pub decision: String,
    pub effective_ttl_secs: Option<u64>,
    pub one_shot_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadPayload {
    pub status: String,
    pub revision: Option<u64>,
    pub changed_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSyncPayload {
    pub revision: u64,
}

pub type LeaseCountFn = Arc<dyn Fn() -> usize + Send + Sync>;
pub type TokenSyncFn =
    Arc<dyn Fn(u64) -> crate::kernel::BoxFuture<'static, Result<u64, String>> + Send + Sync>;

#[derive(Clone, Default)]
pub struct AdminHooks {
    pub lease_count: Option<LeaseCountFn>,
    pub token_sync: Option<TokenSyncFn>,
}

pub fn bind_private_uds(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => {
            return Err(std::io::Error::new(
                ErrorKind::AddrInUse,
                format!("socket '{}' is already active", path.display()),
            ));
        }
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            let _ = fs::remove_file(path);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub async fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> std::io::Result<()> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "frame exceeds maximum length",
        ));
    }
    let len = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

pub async fn read_frame(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn send_control_request(
    admin_sock: &Path,
    req: &ControlRequest,
) -> Result<ControlResponse, String> {
    let mut stream = UnixStream::connect(admin_sock)
        .await
        .map_err(|e| format!("failed to connect to {}: {e}", admin_sock.display()))?;
    let payload = serde_json::to_vec(req).map_err(|e| format!("serialize error: {e}"))?;
    write_frame(&mut stream, &payload)
        .await
        .map_err(|e| format!("write error: {e}"))?;
    let reply = read_frame(&mut stream)
        .await
        .map_err(|e| format!("read error: {e}"))?;
    serde_json::from_slice(&reply).map_err(|e| format!("invalid control response: {e}"))
}

pub async fn serve_admin_socket(
    listener: UnixListener,
    core: Arc<DaemonCore>,
    hooks: AdminHooks,
    cancel: CancellationToken,
) {
    let started_at = Instant::now();
    let expected_uid = geteuid().as_raw();

    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((mut stream, _)) = accepted else {
            break;
        };
        let Ok(cred) = stream.peer_cred() else {
            continue;
        };
        if cred.uid() != expected_uid {
            continue;
        }
        let core_clone = Arc::clone(&core);
        let hooks_clone = hooks.clone();
        tokio::spawn(async move {
            let Ok(bytes) = read_frame(&mut stream).await else {
                return;
            };
            let req: ControlRequest = match serde_json::from_slice(&bytes) {
                Ok(r) => r,
                Err(e) => {
                    let resp = ControlResponse::Err {
                        code: "InvalidInput".into(),
                        message: format!("invalid control request: {e}"),
                    };
                    if let Ok(encoded) = serde_json::to_vec(&resp) {
                        let _ = write_frame(&mut stream, &encoded).await;
                    }
                    return;
                }
            };
            let resp = handle_control_request(req, &core_clone, &hooks_clone, started_at).await;
            if let Ok(encoded) = serde_json::to_vec(&resp) {
                let _ = write_frame(&mut stream, &encoded).await;
            }
        });
    }
}

async fn handle_control_request(
    req: ControlRequest,
    core: &DaemonCore,
    hooks: &AdminHooks,
    started_at: Instant,
) -> ControlResponse {
    match req {
        ControlRequest::Status => {
            let snap = core.reloader.current();
            let engines = core.engine_health_snapshot().await;
            let mut adapters: Vec<String> =
                snap.config.prompters.adapters.keys().cloned().collect();
            adapters.sort();
            let active_leases = hooks.lease_count.as_ref().map(|f| f()).unwrap_or(0);
            let payload = StatusPayload {
                uptime_secs: started_at.elapsed().as_secs(),
                config_revision: snap.revision,
                engines,
                active_leases,
                pending_approvals: core.approvals.list_pending().len(),
                active_grants: core.policy.list_grants().len(),
                adapters,
            };
            ControlResponse::Ok {
                data: serde_json::to_value(payload).unwrap(),
            }
        }
        ControlRequest::ApprovalsList => {
            let list: Vec<PendingApprovalSummary> = core.approvals.list_pending();
            ControlResponse::Ok {
                data: serde_json::to_value(list).unwrap(),
            }
        }
        ControlRequest::Approve {
            id,
            decision,
            ttl_secs,
            has_tty,
        } => {
            let allow_non_tty = core
                .reloader
                .current()
                .config
                .prompters
                .allow_non_tty_approve;
            if !has_tty && !allow_non_tty {
                return ControlResponse::Err {
                    code: "PolicyDenied".into(),
                    message: "interactive TTY required for kkeeper approve".into(),
                };
            }
            let parsed = match decision.as_str() {
                "deny" => ResolveDecision::Deny,
                "once" => ResolveDecision::AllowOnce,
                "ttl" => match ttl_secs {
                    Some(secs) if secs > 0 => ResolveDecision::AllowTtl(secs),
                    _ => {
                        return ControlResponse::Err {
                            code: "InvalidInput".into(),
                            message: "--decision ttl requires positive --ttl duration".into(),
                        };
                    }
                },
                other => {
                    return ControlResponse::Err {
                        code: "InvalidInput".into(),
                        message: format!("invalid decision '{other}'"),
                    };
                }
            };
            match core.approvals.resolve(&id, parsed, None) {
                Ok(ApprovalOutcome::Approved {
                    approval_id,
                    effective_ttl_secs,
                    one_shot_only,
                }) => ControlResponse::Ok {
                    data: serde_json::to_value(ApprovePayload {
                        approval_id,
                        decision: "approved".into(),
                        effective_ttl_secs,
                        one_shot_only,
                    })
                    .unwrap(),
                },
                Ok(ApprovalOutcome::Denied { approval_id, .. }) => ControlResponse::Ok {
                    data: serde_json::to_value(ApprovePayload {
                        approval_id,
                        decision: "denied".into(),
                        effective_ttl_secs: None,
                        one_shot_only: false,
                    })
                    .unwrap(),
                },
                Ok(_) => ControlResponse::Err {
                    code: "NotFound".into(),
                    message: "approval already resolved".into(),
                },
                Err(ResolveError::NotFound) => ControlResponse::Err {
                    code: "NotFound".into(),
                    message: format!("approval '{id}' not found or already resolved"),
                },
                Err(ResolveError::Expired) => ControlResponse::Err {
                    code: "ApprovalTimeout".into(),
                    message: format!("approval '{id}' expired"),
                },
                Err(ResolveError::DeniedByPolicy) => ControlResponse::Err {
                    code: "PolicyDenied".into(),
                    message: "approval denied by updated policy".into(),
                },
                Err(ResolveError::StaleInvocation) => ControlResponse::Err {
                    code: "NotFound".into(),
                    message: "stale approval invocation".into(),
                },
                Err(ResolveError::InvalidDecision(msg)) => ControlResponse::Err {
                    code: "InvalidInput".into(),
                    message: msg,
                },
            }
        }
        ControlRequest::PolicyTest {
            agent,
            project,
            engine,
            action,
            key_path,
            field,
        } => {
            let caller = CallerIdentity {
                agent,
                verified_project: Some(normalize_project_path(&project)),
                transport: "cli-dry-run".into(),
                session_id: None,
                token_id: None,
                pid: None,
                uid: None,
            };
            let trace: DryRunTrace =
                core.policy
                    .dry_run(&caller, &engine, action, &key_path, field.as_ref());
            ControlResponse::Ok {
                data: serde_json::to_value(trace).unwrap(),
            }
        }
        ControlRequest::Reload => match core.reload_and_audit() {
            Ok(ReloadOutcome::Reloaded { revision, .. }) => ControlResponse::Ok {
                data: serde_json::to_value(ReloadPayload {
                    status: "reloaded".into(),
                    revision: Some(revision),
                    changed_keys: vec![],
                })
                .unwrap(),
            },
            Ok(ReloadOutcome::RestartRequired { changed_keys }) => ControlResponse::Ok {
                data: serde_json::to_value(ReloadPayload {
                    status: "restart_required".into(),
                    revision: None,
                    changed_keys,
                })
                .unwrap(),
            },
            Err(err) => ControlResponse::Err {
                code: "InvalidInput".into(),
                message: err.to_string(),
            },
        },
        ControlRequest::GrantsList => {
            let grants: Vec<GrantSummary> = core.policy.list_grants();
            ControlResponse::Ok {
                data: serde_json::to_value(grants).unwrap(),
            }
        }
        ControlRequest::GrantsRevoke { id, all } => {
            if all {
                core.policy.clear_grants();
                ControlResponse::Ok {
                    data: serde_json::json!({"revoked": "all"}),
                }
            } else if let Some(id) = id {
                if core.policy.revoke_grant(&id) {
                    ControlResponse::Ok {
                        data: serde_json::json!({"revoked": id}),
                    }
                } else {
                    ControlResponse::Err {
                        code: "NotFound".into(),
                        message: format!("grant '{id}' not found"),
                    }
                }
            } else {
                ControlResponse::Err {
                    code: "InvalidInput".into(),
                    message: "specify --id or --all".into(),
                }
            }
        }
        ControlRequest::TokenSync { expected_revision } => match &hooks.token_sync {
            Some(sync) => match sync(expected_revision).await {
                Ok(revision) => ControlResponse::Ok {
                    data: serde_json::to_value(TokenSyncPayload { revision }).unwrap(),
                },
                Err(msg) => ControlResponse::Err {
                    code: "Unavailable".into(),
                    message: msg,
                },
            },
            None => ControlResponse::Ok {
                data: serde_json::to_value(TokenSyncPayload {
                    revision: expected_revision,
                })
                .unwrap(),
            },
        },
    }
}
