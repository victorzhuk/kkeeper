use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use crate::control::{
    ApprovePayload, ControlRequest, ControlResponse, ReloadPayload, StatusPayload,
    send_control_request,
};
use crate::kernel::{Action, DryRunTrace, FieldSelector, GrantSummary, default_runtime_dir};
use crate::prompt::PendingApprovalSummary;

pub fn admin_socket_path(runtime_dir: Option<&Path>) -> PathBuf {
    runtime_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_runtime_dir)
        .join("admin.sock")
}

pub fn has_controlling_tty() -> bool {
    OpenOptions::new().read(true).open("/dev/tty").is_ok()
}

pub fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration must not be empty".into());
    }
    let (num_str, mult) = if let Some(v) = s.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600u64)
    } else {
        (s, 1u64)
    };
    let n: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid duration '{raw}'"))?;
    let total = n
        .checked_mul(mult)
        .ok_or_else(|| format!("duration overflow '{raw}'"))?;
    if total == 0 {
        return Err("duration must be positive".into());
    }
    Ok(total)
}

pub fn parse_action(raw: &str) -> Result<Action, String> {
    match raw {
        "list" => Ok(Action::List),
        "inject" => Ok(Action::Inject),
        "lease" => Ok(Action::Lease),
        "create" => Ok(Action::Create),
        "read_raw" => Ok(Action::ReadRaw),
        "update" => Ok(Action::Update),
        "delete" => Ok(Action::Delete),
        other => Err(format!("unknown action '{other}'")),
    }
}

pub async fn cmd_approve(
    admin_sock: &Path,
    id: Option<String>,
    decision: Option<String>,
    ttl: Option<String>,
    has_tty: bool,
) -> Result<String, String> {
    let Some(id) = id else {
        let resp = send_control_request(admin_sock, &ControlRequest::ApprovalsList).await?;
        let list: Vec<PendingApprovalSummary> = decode_ok(resp)?;
        if list.is_empty() {
            return Ok("no pending approvals\n".to_string());
        }
        let mut out = String::new();
        for item in list {
            out.push_str(&format!(
                "{} age={}s remaining={}s agent={} project={} action={}",
                item.id,
                item.age_secs,
                item.remaining_secs,
                item.agent,
                item.project.as_deref().unwrap_or("<unverified>"),
                item.action
            ));
            if let Some(pat) = &item.pattern {
                out.push_str(&format!(" pattern={pat}"));
            }
            for t in &item.targets {
                match &t.field {
                    Some(f) => out.push_str(&format!(" target={}:{}:#{}", t.engine, t.key_path, f)),
                    None => out.push_str(&format!(" target={}:{}", t.engine, t.key_path)),
                }
            }
            out.push('\n');
        }
        return Ok(out);
    };

    let decision = decision.ok_or_else(|| "--decision is required with --id".to_string())?;
    let ttl_secs = match ttl.as_deref() {
        Some(t) => Some(parse_duration_secs(t)?),
        None => None,
    };
    let resp = send_control_request(
        admin_sock,
        &ControlRequest::Approve {
            id,
            decision,
            ttl_secs,
            has_tty,
        },
    )
    .await?;
    let payload: ApprovePayload = decode_ok(resp)?;
    if let Some(secs) = payload.effective_ttl_secs {
        Ok(format!(
            "{}: {} (effective_ttl={}s)\n",
            payload.approval_id, payload.decision, secs
        ))
    } else if payload.one_shot_only {
        Ok(format!(
            "{}: {} (one_shot)\n",
            payload.approval_id, payload.decision
        ))
    } else {
        Ok(format!("{}: {}\n", payload.approval_id, payload.decision))
    }
}

pub async fn cmd_status(admin_sock: &Path) -> Result<String, String> {
    let resp = send_control_request(admin_sock, &ControlRequest::Status).await?;
    let s: StatusPayload = decode_ok(resp)?;
    let mut out = format!(
        "uptime_secs: {}\nconfig_revision: {}\nactive_leases: {}\npending_approvals: {}\nactive_grants: {}\nadapters: {}\n",
        s.uptime_secs,
        s.config_revision,
        s.active_leases,
        s.pending_approvals,
        s.active_grants,
        if s.adapters.is_empty() {
            "none".to_string()
        } else {
            s.adapters.join(", ")
        }
    );
    for (id, health) in s.engines {
        out.push_str(&format!("engine.{id}: {}\n", health.as_str()));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_policy_test(
    admin_sock: &Path,
    agent: String,
    project: String,
    engine: String,
    action: String,
    key: String,
    field: Option<String>,
) -> Result<String, String> {
    let action = parse_action(&action)?;
    let field = match field.as_deref() {
        Some(raw) => Some(FieldSelector::parse(raw).map_err(|e| e.to_string())?),
        None => Some(FieldSelector::Secret),
    };
    let resp = send_control_request(
        admin_sock,
        &ControlRequest::PolicyTest {
            agent,
            project,
            engine,
            action,
            key_path: key,
            field,
        },
    )
    .await?;
    let trace: DryRunTrace = decode_ok(resp)?;
    let mut out = format!("decision: {}\n", trace.decision);
    if let Some(f) = &trace.field {
        out.push_str(&format!("field: {f}\n"));
    }
    if !trace.matched_rules.is_empty() {
        out.push_str(&format!(
            "matched_rules: {}\n",
            trace.matched_rules.join(", ")
        ));
    }
    if let Some(g) = &trace.active_grant_id {
        out.push_str(&format!("active_grant_id: {g}\n"));
    }
    if let Some(d) = &trace.default_reason {
        out.push_str(&format!("default_reason: {d}\n"));
    }
    out.push_str(&format!("reason: {}\n", trace.reason));
    Ok(out)
}

pub async fn cmd_reload(admin_sock: &Path) -> Result<String, String> {
    let resp = send_control_request(admin_sock, &ControlRequest::Reload).await?;
    let p: ReloadPayload = decode_ok(resp)?;
    if p.status == "restart_required" {
        Ok(format!("restart_required: {}\n", p.changed_keys.join(", ")))
    } else {
        Ok(format!(
            "reloaded (revision {})\n",
            p.revision.unwrap_or_default()
        ))
    }
}

pub async fn cmd_grants_list(admin_sock: &Path) -> Result<String, String> {
    let resp = send_control_request(admin_sock, &ControlRequest::GrantsList).await?;
    let list: Vec<GrantSummary> = decode_ok(resp)?;
    if list.is_empty() {
        return Ok("no active grants\n".to_string());
    }
    let mut out = String::new();
    for g in list {
        let scope = g
            .key_path
            .as_deref()
            .or(g.pattern.as_deref())
            .unwrap_or("*");
        let expiry = g
            .remaining_secs
            .map(|s| format!("{s}s"))
            .unwrap_or_else(|| "once".to_string());
        out.push_str(&format!(
            "{} agent={} project={} engine={} action={} scope={} expires={}\n",
            g.id, g.agent, g.project, g.engine, g.action, scope, expiry
        ));
    }
    Ok(out)
}

pub async fn cmd_grants_revoke(
    admin_sock: &Path,
    id: Option<String>,
    all: bool,
) -> Result<String, String> {
    let resp = send_control_request(admin_sock, &ControlRequest::GrantsRevoke { id, all }).await?;
    let val: serde_json::Value = decode_ok(resp)?;
    Ok(format!(
        "revoked: {}\n",
        val["revoked"].as_str().unwrap_or("ok")
    ))
}

fn decode_ok<T: serde::de::DeserializeOwned>(resp: ControlResponse) -> Result<T, String> {
    match resp {
        ControlResponse::Ok { data } => {
            serde_json::from_value(data).map_err(|e| format!("invalid response payload: {e}"))
        }
        ControlResponse::Err { code, message } => Err(format!("{code}: {message}")),
    }
}
