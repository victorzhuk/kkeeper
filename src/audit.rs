use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};
use rustix::process::geteuid;

use crate::kernel::{AuditEvent, AuditSink};

pub struct JsonlAuditSink {
    state_dir: PathBuf,
    max_bytes: u64,
    max_backups: u32,
    lock: Mutex<()>,
}

impl JsonlAuditSink {
    pub fn new(state_dir: PathBuf, max_bytes: u64, max_backups: u32) -> Self {
        Self {
            state_dir,
            max_bytes,
            max_backups,
            lock: Mutex::new(()),
        }
    }

    pub fn audit_path(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    pub fn record_checked(&self, event: &AuditEvent) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap();
        let dir_fd = open_verified_private_dir(&self.state_dir)?;
        let line = serde_json::to_string(event)
            .map_err(|_| "failed to serialize audit event".to_string())?;

        let mut file = open_verified_audit_file(&dir_fd, "audit.jsonl")?;
        writeln!(file, "{line}").map_err(|e| format!("failed to append audit log: {e}"))?;
        file.flush()
            .map_err(|e| format!("failed to flush audit log: {e}"))?;

        let st = fstat(&file).map_err(|e| format!("failed to stat audit log: {e}"))?;
        if st.st_size as u64 > self.max_bytes {
            drop(file);
            self.rotate_locked(&dir_fd)?;
        }
        Ok(())
    }

    fn rotate_locked(&self, dir_fd: &File) -> Result<(), String> {
        // Re-verify destination immediately before rotating so swapped symlinks/hardlinks stay untouched.
        let _ = open_verified_audit_file(dir_fd, "audit.jsonl")?;

        if self.max_backups == 0 {
            let truncated = openat(
                dir_fd,
                "audit.jsonl",
                OFlags::WRONLY | OFlags::TRUNC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| format!("failed to truncate audit log: {e}"))?;
            let _ = fchmod(&truncated, Mode::from_raw_mode(0o600));
            return Ok(());
        }

        let oldest = self
            .state_dir
            .join(format!("audit.jsonl.{}", self.max_backups));
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }

        for idx in (1..self.max_backups).rev() {
            let src = self.state_dir.join(format!("audit.jsonl.{idx}"));
            let dst = self.state_dir.join(format!("audit.jsonl.{}", idx + 1));
            if src.exists() {
                fs::rename(&src, &dst)
                    .map_err(|e| format!("failed to rotate audit backup {idx}: {e}"))?;
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
            }
        }

        let first_backup = self.state_dir.join("audit.jsonl.1");
        fs::rename(self.audit_path(), &first_backup)
            .map_err(|e| format!("failed to rotate audit.jsonl: {e}"))?;
        let _ = fs::set_permissions(&first_backup, fs::Permissions::from_mode(0o600));

        let fresh = open_verified_audit_file(dir_fd, "audit.jsonl")?;
        drop(fresh);
        Ok(())
    }
}

impl AuditSink for JsonlAuditSink {
    fn record(&self, event: AuditEvent) {
        if let Err(msg) = self.record_checked(&event) {
            eprintln!("kkeeper: audit write failed: {msg}");
        }
    }
}

fn open_verified_private_dir(dir: &Path) -> Result<File, String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("audit directory '{}' is a symlink", dir.display()));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "audit directory '{}' is not a directory",
                    dir.display()
                ));
            }
            let uid = geteuid().as_raw();
            if meta.uid() != uid {
                return Err(format!(
                    "audit directory '{}' is owned by uid {}, expected {uid}",
                    dir.display(),
                    meta.uid()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|err| {
                format!(
                    "failed to create audit directory '{}': {err}",
                    dir.display()
                )
            })?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                format!("failed to chmod audit directory '{}': {err}", dir.display())
            })?;
        }
        Err(e) => {
            return Err(format!(
                "failed to inspect audit directory '{}': {e}",
                dir.display()
            ));
        }
    }

    let fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("failed to open audit directory '{}': {e}", dir.display()))?;

    let st = fstat(&fd).map_err(|e| format!("failed to stat audit directory: {e}"))?;
    let uid = geteuid().as_raw();
    if st.st_uid != uid {
        return Err(format!(
            "audit directory '{}' is owned by uid {}, expected {uid}",
            dir.display(),
            st.st_uid
        ));
    }
    if (st.st_mode & 0o777) != 0o700 {
        fchmod(&fd, Mode::from_raw_mode(0o700))
            .map_err(|e| format!("failed to set audit directory mode 0700: {e}"))?;
    }
    Ok(File::from(fd))
}

fn open_verified_audit_file(dir_fd: &File, name: &str) -> Result<File, String> {
    let fd = openat(
        dir_fd,
        name,
        OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("unsafe or unwritable audit file '{name}': {e}"))?;

    let st = fstat(&fd).map_err(|e| format!("failed to stat audit file '{name}': {e}"))?;
    let uid = geteuid().as_raw();
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("audit file '{name}' is not a regular file"));
    }
    if st.st_uid != uid {
        return Err(format!(
            "audit file '{name}' is owned by uid {}, expected {uid}",
            st.st_uid
        ));
    }
    if st.st_nlink != 1 {
        return Err(format!(
            "audit file '{name}' has {} hard links, expected 1",
            st.st_nlink
        ));
    }
    if (st.st_mode & 0o777) != 0o600 {
        fchmod(&fd, Mode::from_raw_mode(0o600))
            .map_err(|e| format!("failed to set audit file mode 0600: {e}"))?;
    }
    Ok(File::from(fd))
}

pub fn utc_timestamp_rfc3339() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let millis = now.subsec_millis();
    let (year, month, day) = days_to_ymd((secs / 86_400) as i64);
    let tod = secs % 86_400;
    let hour = tod / 3_600;
    let minute = (tod % 3_600) / 60;
    let second = tod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

// Howard Hinnant's civil_from_days algorithm avoids external date crate dependencies.
fn days_to_ymd(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

pub fn make_event(event: impl Into<String>, outcome: impl Into<String>) -> AuditEvent {
    AuditEvent {
        timestamp: utc_timestamp_rfc3339(),
        event: event.into(),
        request_id: None,
        agent: None,
        project: None,
        transport: None,
        engine: None,
        action: None,
        key_path: None,
        decision: None,
        matched_rule: None,
        outcome: outcome.into(),
        latency_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use serde_json::Value;
    use tempfile::tempdir;

    use super::{JsonlAuditSink, make_event};
    use crate::kernel::AuditSink;

    #[test]
    fn writes_private_jsonl_with_all_required_fields_and_no_secret() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let sink = JsonlAuditSink::new(state_dir.clone(), 1024 * 1024, 3);
        let sentinel = "do-not-log-this-secret-9988";

        let mut ev = make_event("access", "ok");
        ev.request_id = Some("req-1".into());
        ev.agent = Some("codex".into());
        ev.project = Some("/work/app".into());
        ev.transport = Some("uds".into());
        ev.engine = Some("keepassxc".into());
        ev.action = Some("inject".into());
        ev.key_path = Some("app/dev/token".into());
        ev.decision = Some("allow".into());
        ev.matched_rule = Some("allow-dev".into());
        ev.latency_ms = Some(2);
        sink.record_checked(&ev).unwrap();

        assert_eq!(
            fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let path = sink.audit_path();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let content = fs::read_to_string(&path).unwrap();
        assert!(!content.contains(sentinel));
        let val: Value = serde_json::from_str(content.trim()).unwrap();
        for key in [
            "timestamp",
            "event",
            "request_id",
            "agent",
            "project",
            "transport",
            "engine",
            "action",
            "key_path",
            "decision",
            "matched_rule",
            "outcome",
            "latency_ms",
        ] {
            assert!(val.get(key).is_some(), "missing field {key}");
        }

        let reload_ev = make_event("config_reload", "error");
        sink.record_checked(&reload_ev).unwrap();
        let all_text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = all_text.lines().collect();
        let v2: Value = serde_json::from_str(lines[1]).unwrap();
        assert!(v2["agent"].is_null());
        assert_eq!(v2["event"], "config_reload");
        assert_eq!(v2["outcome"], "error");
    }

    #[test]
    fn rotates_oversized_log_and_keeps_owner_only_mode() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let sink = JsonlAuditSink::new(state_dir.clone(), 200, 2);

        for i in 0..8 {
            let mut ev = make_event("access", "ok");
            ev.request_id = Some(format!("req-{i}-padding-padding-padding"));
            sink.record_checked(&ev).unwrap();
        }

        let b1 = state_dir.join("audit.jsonl.1");
        let b2 = state_dir.join("audit.jsonl.2");
        let b3 = state_dir.join("audit.jsonl.3");
        assert!(b1.exists());
        assert!(b2.exists());
        assert!(!b3.exists());
        assert_eq!(
            fs::metadata(sink.audit_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(b1).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(b2).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn refuses_symlink_and_hardlink_destinations_without_modifying_target() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "keep-me").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o644)).unwrap();

        let link_path = state_dir.join("audit.jsonl");
        symlink(&outside, &link_path).unwrap();

        let sink = JsonlAuditSink::new(state_dir.clone(), 1024, 2);
        let ev = make_event("access", "ok");
        assert!(sink.record_checked(&ev).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep-me");
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o644
        );

        fs::remove_file(&link_path).unwrap();
        fs::hard_link(&outside, &link_path).unwrap();
        assert_eq!(fs::metadata(&outside).unwrap().nlink(), 2);
        assert!(sink.record_checked(&ev).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep-me");
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn unwritable_directory_does_not_panic() {
        let dir = tempdir().unwrap();
        let file_as_dir = dir.path().join("not-a-dir");
        fs::write(&file_as_dir, "blocker").unwrap();
        let sink = JsonlAuditSink::new(file_as_dir, 1024, 2);
        sink.record(make_event("access", "error"));
    }
}
