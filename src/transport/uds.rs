use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use crate::config::ResolvedConfig;
use crate::control::{bind_private_uds, read_frame, write_frame};
use crate::daemon::DaemonCore;
use crate::kernel::{
    Action, ApprovalRequest, ApprovalTarget, AuditSink, BatchDecision, CallerIdentity, EngineError,
    FieldSelector, PolicyTarget, SecretRef,
};
use crate::lease::LeaseManager;
use crate::prompt::{ApprovalOutcome, PrompterChain};
use crate::transport::mcp_tools::KKeeperMcpServer;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InjectItemRequest {
    pub var: String,
    #[serde(rename = "ref")]
    pub reference: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentFrame {
    McpStdio {
        agent: String,
        #[serde(default)]
        project: Option<String>,
    },
    Inject {
        agent: String,
        #[serde(default)]
        project: Option<String>,
        items: Vec<InjectItemRequest>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InjectResponse {
    Ok { values: BTreeMap<String, String> },
    Err { code: String, message: String },
}

pub type PerAgentListener = (String, PathBuf, UnixListener);

pub fn bind_agent_sockets(
    runtime_dir: &Path,
    per_agent_sockets: &[String],
) -> std::io::Result<(UnixListener, Vec<PerAgentListener>)> {
    let daemon_sock = runtime_dir.join("daemon.sock");
    let main_listener = bind_private_uds(&daemon_sock)?;

    let mut per_agent = Vec::new();
    if !per_agent_sockets.is_empty() {
        let agents_dir = runtime_dir.join("agents");
        fs::create_dir_all(&agents_dir)?;
        fs::set_permissions(&agents_dir, fs::Permissions::from_mode(0o700))?;
        for agent in per_agent_sockets {
            let path = agents_dir.join(format!("{agent}.sock"));
            let listener = bind_private_uds(&path)?;
            per_agent.push((agent.clone(), path, listener));
        }
    }
    Ok((main_listener, per_agent))
}

pub fn resolve_git_root(cwd: &Path) -> PathBuf {
    let mut cur = cwd;
    loop {
        if cur.join(".git").exists() {
            return cur.to_path_buf();
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => return cwd.to_path_buf(),
        }
    }
}

pub fn derive_verified_project(
    pid: Option<u32>,
    claimed_project: Option<&str>,
    resolve_git: bool,
) -> Option<PathBuf> {
    let pid = pid?;
    let raw_cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
    let canon_cwd = fs::canonicalize(&raw_cwd).ok()?;
    let base = if resolve_git {
        resolve_git_root(&canon_cwd)
    } else {
        canon_cwd
    };

    let Some(claim) = claimed_project else {
        return Some(base);
    };
    let canon_claim = fs::canonicalize(claim).ok()?;
    if canon_claim == base || canon_claim.starts_with(&base) {
        Some(canon_claim)
    } else {
        None
    }
}

pub fn verify_allowed_executables(
    pid: Option<u32>,
    allowlist: &[PathBuf],
) -> Result<(), EngineError> {
    if allowlist.is_empty() {
        return Ok(());
    }
    let Some(mut cur_pid) = pid else {
        return Err(EngineError::PolicyDenied(
            "peer executable identity unavailable".into(),
        ));
    };
    for _ in 0..8 {
        let Ok(exe) = fs::read_link(format!("/proc/{cur_pid}/exe")) else {
            return Err(EngineError::PolicyDenied(
                "peer executable identity unreadable".into(),
            ));
        };
        let canon = fs::canonicalize(&exe).unwrap_or(exe);
        if allowlist.iter().any(|allowed| allowed == &canon) {
            return Ok(());
        }
        let Some(ppid) = read_ppid(cur_pid) else {
            break;
        };
        if ppid <= 1 || ppid == cur_pid {
            break;
        }
        cur_pid = ppid;
    }
    Err(EngineError::PolicyDenied(
        "peer executable not in allowed_executables".into(),
    ))
}

fn read_ppid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close_paren = stat.rfind(')')?;
    let rest = stat.get(close_paren + 2..)?;
    let mut parts = rest.split_whitespace();
    let _state = parts.next()?;
    parts.next()?.parse::<u32>().ok()
}

fn authenticate_uds_agent(
    cfg: &ResolvedConfig,
    pinned_agent: Option<&str>,
    claimed_agent: &str,
    peer_pid: Option<u32>,
) -> Result<String, EngineError> {
    let agent = if let Some(pinned) = pinned_agent {
        pinned.to_string()
    } else {
        if claimed_agent.trim().is_empty() {
            return Err(EngineError::InvalidInput("agent name required".into()));
        }
        if cfg
            .transport
            .uds
            .per_agent_sockets
            .iter()
            .any(|p| p == claimed_agent)
        {
            return Err(EngineError::PolicyDenied(format!(
                "agent '{claimed_agent}' must use its dedicated socket"
            )));
        }
        if !cfg.agents.contains_key(claimed_agent) {
            return Err(EngineError::PolicyDenied(format!(
                "unknown agent '{claimed_agent}'"
            )));
        }
        claimed_agent.to_string()
    };

    if let Some(agent_cfg) = cfg.agents.get(&agent) {
        verify_allowed_executables(peer_pid, &agent_cfg.allowed_executables)?;
    }

    Ok(agent)
}

pub async fn serve_agent_socket(
    listener: UnixListener,
    pinned_agent: Option<String>,
    core: Arc<DaemonCore>,
    leases: Arc<LeaseManager>,
    cancel: CancellationToken,
) {
    let expected_uid = geteuid().as_raw();
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((stream, _)) = accepted else {
            break;
        };
        let Ok(cred) = stream.peer_cred() else {
            continue;
        };
        if cred.uid() != expected_uid {
            continue;
        }
        let peer_pid = cred.pid().map(|p| p as u32);
        let pinned_clone = pinned_agent.clone();
        let core_clone = Arc::clone(&core);
        let leases_clone = Arc::clone(&leases);
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            handle_agent_conn(
                stream,
                pinned_clone.as_deref(),
                peer_pid,
                core_clone,
                leases_clone,
                cancel_clone,
            )
            .await;
        });
    }
}

async fn handle_agent_conn(
    mut stream: UnixStream,
    pinned_agent: Option<&str>,
    peer_pid: Option<u32>,
    core: Arc<DaemonCore>,
    leases: Arc<LeaseManager>,
    daemon_cancel: CancellationToken,
) {
    let Ok(bytes) = read_frame(&mut stream).await else {
        return;
    };
    let frame: AgentFrame = match serde_json::from_slice(&bytes) {
        Ok(f) => f,
        Err(_) => {
            let err = serde_json::json!({
                "status": "err",
                "code": "PolicyDenied",
                "message": "invalid or forbidden agent frame"
            });
            if let Ok(encoded) = serde_json::to_vec(&err) {
                let _ = write_frame(&mut stream, &encoded).await;
            }
            return;
        }
    };

    let snap = core.reloader.current();
    match frame {
        AgentFrame::McpStdio { agent, project } => {
            let resolved_agent =
                match authenticate_uds_agent(&snap.config, pinned_agent, &agent, peer_pid) {
                    Ok(a) => a,
                    Err(e) => {
                        let err = serde_json::json!({
                            "status": "err",
                            "code": e.code(),
                            "message": e.to_string(),
                        });
                        if let Ok(encoded) = serde_json::to_vec(&err) {
                            let _ = write_frame(&mut stream, &encoded).await;
                        }
                        return;
                    }
                };
            let ack = serde_json::json!({ "status": "ok" });
            if write_frame(&mut stream, &serde_json::to_vec(&ack).unwrap())
                .await
                .is_err()
            {
                return;
            }

            let session_id = format!("uds_{}", crate::lease::random_hex_128().unwrap_or_default());
            let verified_project = derive_verified_project(
                peer_pid,
                project.as_deref(),
                snap.config.transport.uds.resolve_git_root,
            );
            let caller = CallerIdentity {
                agent: resolved_agent,
                verified_project,
                transport: "uds".into(),
                session_id: Some(session_id.clone()),
                token_id: None,
                pid: peer_pid,
                uid: Some(geteuid().as_raw()),
            };
            let session_cancel = daemon_cancel.child_token();
            let server = KKeeperMcpServer {
                core: Arc::clone(&core),
                leases: Arc::clone(&leases),
                fixed_caller: Some(caller),
                cancel: session_cancel.clone(),
            };
            if let Ok(running) = rmcp::service::serve_server(server, stream).await {
                let _ = running.waiting().await;
            }
            session_cancel.cancel();
            core.approvals.cancel_by_session(&session_id);
            leases.revoke_by_session(&session_id);
        }
        AgentFrame::Inject {
            agent,
            project,
            items,
        } => {
            let resp = handle_inject(
                &core,
                &snap.config,
                pinned_agent,
                &agent,
                project.as_deref(),
                peer_pid,
                &items,
                daemon_cancel,
            )
            .await;
            if let Ok(encoded) = serde_json::to_vec(&resp) {
                let _ = write_frame(&mut stream, &encoded).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inject(
    core: &Arc<DaemonCore>,
    cfg: &ResolvedConfig,
    pinned_agent: Option<&str>,
    claimed_agent: &str,
    project: Option<&str>,
    peer_pid: Option<u32>,
    items: &[InjectItemRequest],
    cancel: CancellationToken,
) -> InjectResponse {
    let start = std::time::Instant::now();
    let mut audit_agent = pinned_agent.unwrap_or(claimed_agent).to_string();
    let mut audit_project: Option<String> = None;
    let resp = handle_inject_inner(
        core,
        cfg,
        pinned_agent,
        claimed_agent,
        project,
        peer_pid,
        items,
        cancel,
        &mut audit_agent,
        &mut audit_project,
    )
    .await;
    let outcome = match &resp {
        InjectResponse::Ok { .. } => "ok",
        InjectResponse::Err { code, .. } => code.as_str(),
    };
    let mut ev = crate::audit::make_event("access", outcome);
    ev.agent = (!audit_agent.is_empty()).then_some(audit_agent);
    ev.project = audit_project;
    ev.transport = Some("uds".into());
    ev.action = Some("inject".into());
    ev.latency_ms = Some(start.elapsed().as_millis() as u64);
    core.audit.record(ev);
    resp
}

#[allow(clippy::too_many_arguments)]
async fn handle_inject_inner(
    core: &Arc<DaemonCore>,
    cfg: &ResolvedConfig,
    pinned_agent: Option<&str>,
    claimed_agent: &str,
    project: Option<&str>,
    peer_pid: Option<u32>,
    items: &[InjectItemRequest],
    cancel: CancellationToken,
    audit_agent: &mut String,
    audit_project: &mut Option<String>,
) -> InjectResponse {
    let agent = match authenticate_uds_agent(cfg, pinned_agent, claimed_agent, peer_pid) {
        Ok(a) => a,
        Err(e) => {
            return InjectResponse::Err {
                code: e.code().into(),
                message: e.to_string(),
            };
        }
    };
    *audit_agent = agent.clone();
    let verified_project =
        derive_verified_project(peer_pid, project, cfg.transport.uds.resolve_git_root);
    *audit_project = verified_project.as_ref().map(|p| p.display().to_string());
    let caller = CallerIdentity {
        agent: agent.clone(),
        verified_project,
        transport: "uds".into(),
        session_id: None,
        token_id: None,
        pid: peer_pid,
        uid: Some(geteuid().as_raw()),
    };

    let mut parsed_items = Vec::with_capacity(items.len());
    let mut targets = Vec::with_capacity(items.len());
    for item in items {
        let parsed = match SecretRef::parse(&item.reference) {
            Ok(p) => p,
            Err(e) => {
                return InjectResponse::Err {
                    code: e.code().into(),
                    message: e.to_string(),
                };
            }
        };
        if let FieldSelector::Attr(name) = &parsed.field
            && crate::engine::is_reserved_attr_name(name)
        {
            return InjectResponse::Err {
                code: "InvalidInput".into(),
                message: "attribute name is reserved or forbidden".into(),
            };
        }
        targets.push(PolicyTarget {
            engine: parsed.engine.clone(),
            key_path: parsed.key_path.clone(),
            field: Some(parsed.field.clone()),
        });
        parsed_items.push((item.var.clone(), parsed));
    }

    let snap = core.reloader.current();
    match core.policy.evaluate_batch_against_snapshot(
        &snap,
        &caller,
        Action::Inject,
        &targets,
        true,
    ) {
        BatchDecision::Allow { .. } => {}
        BatchDecision::Deny { reason, .. } => {
            return InjectResponse::Err {
                code: "PolicyDenied".into(),
                message: reason,
            };
        }
        BatchDecision::Ask { unresolved, reason } => {
            let chain = PrompterChain::resolve(&snap.config, &core.registry, &agent);
            let req = ApprovalRequest {
                approval_id: String::new(),
                agent: agent.clone(),
                project: caller
                    .verified_project
                    .as_ref()
                    .map(|p| p.display().to_string()),
                action: Action::Inject,
                targets: unresolved
                    .iter()
                    .map(|t| ApprovalTarget {
                        engine: t.engine.clone(),
                        key_path: t.key_path.clone(),
                        field: t.field.clone(),
                    })
                    .collect(),
                pattern: None,
                reason,
                timeout_secs: snap.config.daemon.approval_timeout_secs,
                session_id: None,
                elicitation_handle: None,
            };
            match core
                .approvals
                .ask(caller.clone(), req, chain, cancel.clone())
                .await
            {
                Ok(ApprovalOutcome::Approved { .. }) => {
                    if !core
                        .policy
                        .recheck_targets_not_denied(&caller, Action::Inject, &targets)
                    {
                        return InjectResponse::Err {
                            code: "PolicyDenied".into(),
                            message: "policy changed to deny during approval".into(),
                        };
                    }
                }
                Ok(ApprovalOutcome::Denied { reason, .. }) => {
                    return InjectResponse::Err {
                        code: "PolicyDenied".into(),
                        message: reason,
                    };
                }
                Ok(ApprovalOutcome::Timeout { .. }) => {
                    return InjectResponse::Err {
                        code: "ApprovalTimeout".into(),
                        message: "approval timed out".into(),
                    };
                }
                Ok(ApprovalOutcome::Cancelled { .. }) => {
                    return InjectResponse::Err {
                        code: "PolicyDenied".into(),
                        message: "approval cancelled".into(),
                    };
                }
                Err(e) => {
                    return InjectResponse::Err {
                        code: e.code().into(),
                        message: e.to_string(),
                    };
                }
            }
        }
    }

    let mut values = BTreeMap::new();
    for (var, parsed) in parsed_items {
        let Some(engine) = core.registry.engine(&parsed.engine) else {
            return InjectResponse::Err {
                code: "NotFound".into(),
                message: format!("engine '{}' not found", parsed.engine),
            };
        };
        match engine.get(&parsed.key_path, &parsed.field).await {
            Ok(secret) => {
                values.insert(var, secret.expose().to_string());
            }
            Err(e) => {
                return InjectResponse::Err {
                    code: e.code().into(),
                    message: e.to_string(),
                };
            }
        }
    }

    if cancel.is_cancelled() {
        return InjectResponse::Err {
            code: "PolicyDenied".into(),
            message: "session or token revoked".into(),
        };
    }

    InjectResponse::Ok { values }
}
