use std::io::ErrorKind;
use std::path::Path;

use crate::control::{ControlRequest, ControlResponse, TokenSyncPayload, send_control_request};
use crate::transport::tokens::{create_token_in_file, load_tokens_file, revoke_token_in_file};

enum SyncStatus {
    Synced,
    DaemonStopped,
    Failed(String),
}

async fn try_sync_daemon(admin_sock: &Path, expected_revision: u64) -> SyncStatus {
    match std::os::unix::net::UnixStream::connect(admin_sock) {
        Ok(_) => {}
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return SyncStatus::DaemonStopped;
        }
        Err(e) => return SyncStatus::Failed(format!("admin socket unreachable: {e}")),
    }

    match send_control_request(admin_sock, &ControlRequest::TokenSync { expected_revision }).await {
        Ok(ControlResponse::Ok { data }) => {
            match serde_json::from_value::<TokenSyncPayload>(data) {
                Ok(p) if p.revision >= expected_revision => SyncStatus::Synced,
                Ok(p) => SyncStatus::Failed(format!(
                    "daemon acknowledged stale token revision {} < {expected_revision}",
                    p.revision
                )),
                Err(e) => SyncStatus::Failed(format!("invalid token_sync reply: {e}")),
            }
        }
        Ok(ControlResponse::Err { code, message }) => {
            SyncStatus::Failed(format!("{code}: {message}"))
        }
        Err(msg) => SyncStatus::Failed(msg),
    }
}

pub async fn cmd_token_create(
    tokens_path: &Path,
    admin_sock: &Path,
    agent: String,
    label: Option<String>,
) -> Result<String, String> {
    let (rec, plaintext, revision) = create_token_in_file(tokens_path, &agent, label)?;
    match try_sync_daemon(admin_sock, revision).await {
        SyncStatus::Synced | SyncStatus::DaemonStopped => Ok(format!(
            "id: {}\nagent: {}\ntoken: {}\n",
            rec.id,
            rec.agent,
            plaintext.expose()
        )),
        SyncStatus::Failed(msg) => Err(format!(
            "token file updated (revision {revision}) but daemon sync failed (active state uncertain): {msg}"
        )),
    }
}

pub fn cmd_token_list(tokens_path: &Path) -> Result<String, String> {
    let store = load_tokens_file(tokens_path)?;
    let active: Vec<_> = store.tokens.iter().filter(|t| !t.revoked).collect();
    if active.is_empty() {
        return Ok("no active tokens\n".to_string());
    }
    let mut out = String::new();
    for t in active {
        out.push_str(&format!(
            "{} agent={} label={} created_at={}\n",
            t.id,
            t.agent,
            t.label.as_deref().unwrap_or("-"),
            t.created_at
        ));
    }
    Ok(out)
}

pub async fn cmd_token_revoke(
    tokens_path: &Path,
    admin_sock: &Path,
    token_id: String,
) -> Result<String, String> {
    let revision = revoke_token_in_file(tokens_path, &token_id)?;
    match try_sync_daemon(admin_sock, revision).await {
        SyncStatus::Synced | SyncStatus::DaemonStopped => Ok(format!("revoked: {token_id}\n")),
        SyncStatus::Failed(msg) => Err(format!(
            "token file updated (revision {revision}) but daemon sync failed (revocation unconfirmed): {msg}"
        )),
    }
}
