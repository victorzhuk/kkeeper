use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fchmod, fstat, fstatfs, openat, unlinkat};
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::kernel::{EngineError, SecretValue};

const TMPFS_MAGIC: u64 = 0x0102_1994;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LeaseFormat {
    Env,
    Raw,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseInfo {
    pub lease_id: String,
    pub path: PathBuf,
    pub expires_at: u64,
    pub keys: Vec<String>,
}

struct ActiveLease {
    id: String,
    filename: String,
    path: PathBuf,
    dev: u64,
    ino: u64,
    owner_agent: String,
    owner_session: Option<String>,
    owner_token: Option<String>,
    expires_at_unix: u64,
    timer: Option<JoinHandle<()>>,
}

pub struct LeaseManager {
    lease_dir: PathBuf,
    dir_fd: File,
    allow_non_tmpfs: bool,
    default_ttl_secs: u64,
    max_ttl_secs: u64,
    entries: Mutex<HashMap<String, ActiveLease>>,
}

impl LeaseManager {
    pub fn open_and_sweep(
        runtime_dir: &Path,
        allow_non_tmpfs: bool,
        default_ttl_secs: u64,
        max_ttl_secs: u64,
    ) -> Result<Arc<Self>, EngineError> {
        let lease_dir = runtime_dir.join("leases");
        let dir_fd = open_verified_lease_dir(&lease_dir, allow_non_tmpfs)?;
        sweep_stale_leases(&lease_dir, &dir_fd)?;
        Ok(Arc::new(Self {
            lease_dir,
            dir_fd,
            allow_non_tmpfs,
            default_ttl_secs,
            max_ttl_secs,
            entries: Mutex::new(HashMap::new()),
        }))
    }

    pub fn dir_path(&self) -> &Path {
        &self.lease_dir
    }

    pub fn allow_non_tmpfs(&self) -> bool {
        self.allow_non_tmpfs
    }

    pub fn active_count(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn materialize(
        self: &Arc<Self>,
        owner_agent: &str,
        owner_session: Option<String>,
        owner_token: Option<String>,
        entries: &[(String, String, SecretValue)],
        format: LeaseFormat,
        requested_ttl_secs: Option<u64>,
    ) -> Result<LeaseInfo, EngineError> {
        let ttl_secs = match requested_ttl_secs {
            Some(0) => {
                return Err(EngineError::InvalidInput(
                    "lease TTL must be positive".into(),
                ));
            }
            Some(s) => s.min(self.max_ttl_secs),
            None => self.default_ttl_secs.min(self.max_ttl_secs),
        };
        if entries.is_empty() {
            return Err(EngineError::InvalidInput(
                "lease requires at least one entry".into(),
            ));
        }
        if format == LeaseFormat::Raw && entries.len() != 1 {
            return Err(EngineError::InvalidInput(
                "raw lease format requires exactly one secret".into(),
            ));
        }

        let payload = render_lease_payload(entries, format);
        let filename = random_hex_128()?;
        let path = self.lease_dir.join(&filename);

        let fd = openat(
            &self.dir_fd,
            filename.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| EngineError::Unavailable(format!("failed to create lease file: {e}")))?;

        let st = fstat(&fd)
            .map_err(|e| EngineError::Unavailable(format!("failed to stat lease file: {e}")))?;
        let dev = st.st_dev;
        let ino = st.st_ino;
        let mut file = File::from(fd);

        if let Err(err) = file
            .write_all(payload.as_bytes())
            .and_then(|()| file.flush())
        {
            let written = fstat(&file).map(|s| s.st_size.max(0) as u64).unwrap_or(0);
            drop(file);
            let _ = zero_and_unlink_verified(&self.dir_fd, &filename, Some((dev, ino)), written);
            return Err(EngineError::Unavailable(format!(
                "failed to write lease file: {err}"
            )));
        }
        drop(file);

        let expires_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + ttl_secs;

        let lease_id = format!("lse_{filename}");
        let keys: Vec<String> = entries.iter().map(|(_, k, _)| k.clone()).collect();

        let timer_mgr = Arc::clone(self);
        let timer_id = lease_id.clone();
        let timer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl_secs)).await;
            let _ = timer_mgr.destroy_by_id(&timer_id);
        });

        self.entries.lock().unwrap().insert(
            lease_id.clone(),
            ActiveLease {
                id: lease_id.clone(),
                filename,
                path: path.clone(),
                dev,
                ino,
                owner_agent: owner_agent.to_string(),
                owner_session,
                owner_token,
                expires_at_unix: expires_at,
                timer: Some(timer),
            },
        );

        Ok(LeaseInfo {
            lease_id,
            path,
            expires_at,
            keys,
        })
    }

    pub fn materialize_with_writer<F>(
        self: &Arc<Self>,
        owner_agent: &str,
        writer: F,
    ) -> Result<LeaseInfo, EngineError>
    where
        F: FnOnce(&mut File) -> std::io::Result<()>,
    {
        let filename = random_hex_128()?;
        let path = self.lease_dir.join(&filename);
        let fd = openat(
            &self.dir_fd,
            filename.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| EngineError::Unavailable(format!("failed to create lease file: {e}")))?;
        let st = fstat(&fd)
            .map_err(|e| EngineError::Unavailable(format!("failed to stat lease file: {e}")))?;
        let (dev, ino) = (st.st_dev, st.st_ino);
        let mut file = File::from(fd);

        if let Err(err) = writer(&mut file) {
            let written = fstat(&file).map(|s| s.st_size.max(0) as u64).unwrap_or(0);
            drop(file);
            let _ = zero_and_unlink_verified(&self.dir_fd, &filename, Some((dev, ino)), written);
            return Err(EngineError::Unavailable(format!(
                "failed to write lease file: {err}"
            )));
        }

        let lease_id = format!("lse_{filename}");
        self.entries.lock().unwrap().insert(
            lease_id.clone(),
            ActiveLease {
                id: lease_id.clone(),
                filename,
                path: path.clone(),
                dev,
                ino,
                owner_agent: owner_agent.to_string(),
                owner_session: None,
                owner_token: None,
                expires_at_unix: 0,
                timer: None,
            },
        );
        Ok(LeaseInfo {
            lease_id,
            path,
            expires_at: 0,
            keys: vec![],
        })
    }

    pub fn revoke(
        &self,
        lease_id: &str,
        caller_agent: &str,
        caller_session: Option<&str>,
    ) -> Result<(), EngineError> {
        let removed = {
            let mut guard = self.entries.lock().unwrap();
            let Some(entry) = guard.get(lease_id) else {
                return Err(EngineError::NotFound("lease not found".into()));
            };
            if entry.owner_agent != caller_agent || entry.owner_session.as_deref() != caller_session
            {
                return Err(EngineError::PolicyDenied(
                    "lease belongs to a different caller session".into(),
                ));
            }
            guard.remove(lease_id).unwrap()
        };
        cleanup_lease(&self.dir_fd, removed)
    }

    pub fn revoke_by_session(&self, session_id: &str) {
        let matched = self.drain_matching(|e| e.owner_session.as_deref() == Some(session_id));
        for entry in matched {
            if let Err(err) = cleanup_lease(&self.dir_fd, entry) {
                eprintln!("kkeeper: lease cleanup failed: {err}");
            }
        }
    }

    pub fn revoke_by_token(&self, token_id: &str) {
        let matched = self.drain_matching(|e| e.owner_token.as_deref() == Some(token_id));
        for entry in matched {
            if let Err(err) = cleanup_lease(&self.dir_fd, entry) {
                eprintln!("kkeeper: lease cleanup failed: {err}");
            }
        }
    }

    pub fn revoke_all(&self) {
        let entries: Vec<ActiveLease> = {
            let mut guard = self.entries.lock().unwrap();
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in entries {
            if let Err(err) = cleanup_lease(&self.dir_fd, entry) {
                eprintln!("kkeeper: lease cleanup failed: {err}");
            }
        }
    }

    fn destroy_by_id(&self, lease_id: &str) -> Result<(), EngineError> {
        let Some(entry) = self.entries.lock().unwrap().remove(lease_id) else {
            return Ok(());
        };
        cleanup_lease(&self.dir_fd, entry)
    }

    fn drain_matching<F>(&self, pred: F) -> Vec<ActiveLease>
    where
        F: Fn(&ActiveLease) -> bool,
    {
        let mut guard = self.entries.lock().unwrap();
        let keys: Vec<String> = guard
            .iter()
            .filter(|(_, e)| pred(e))
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
    }

    pub fn lease_paths(&self) -> Vec<(String, PathBuf, u64)> {
        self.entries
            .lock()
            .unwrap()
            .values()
            .map(|e| (e.id.clone(), e.path.clone(), e.expires_at_unix))
            .collect()
    }
}

fn cleanup_lease(dir_fd: &File, mut entry: ActiveLease) -> Result<(), EngineError> {
    if let Some(timer) = entry.timer.take() {
        timer.abort();
    }
    zero_and_unlink_verified(dir_fd, &entry.filename, Some((entry.dev, entry.ino)), 0)
        .map_err(|e| EngineError::Unavailable(format!("lease cleanup failed: {e}")))
}

pub fn open_verified_lease_dir(dir: &Path, allow_non_tmpfs: bool) -> Result<File, EngineError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(EngineError::Unavailable(format!(
                    "lease directory '{}' is invalid or a symlink",
                    dir.display()
                )));
            }
            let uid = geteuid().as_raw();
            if meta.uid() != uid {
                return Err(EngineError::Unavailable(format!(
                    "lease directory '{}' owned by unexpected uid",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|err| {
                EngineError::Unavailable(format!("mkdir lease dir failed: {err}"))
            })?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                EngineError::Unavailable(format!("chmod lease dir failed: {err}"))
            })?;
        }
        Err(e) => {
            return Err(EngineError::Unavailable(format!(
                "failed to stat lease dir: {e}"
            )));
        }
    }

    let fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| EngineError::Unavailable(format!("failed to open lease dir: {e}")))?;

    let st = fstat(&fd).map_err(|e| EngineError::Unavailable(format!("fstat lease dir: {e}")))?;
    let uid = geteuid().as_raw();
    if st.st_uid != uid {
        return Err(EngineError::Unavailable(
            "lease directory owned by unexpected uid".into(),
        ));
    }
    if (st.st_mode & 0o777) != 0o700 {
        fchmod(&fd, Mode::from_raw_mode(0o700))
            .map_err(|e| EngineError::Unavailable(format!("chmod lease dir failed: {e}")))?;
    }

    let fs_stat =
        fstatfs(&fd).map_err(|e| EngineError::Unavailable(format!("fstatfs lease dir: {e}")))?;
    let is_tmpfs = (fs_stat.f_type as u64) == TMPFS_MAGIC;
    if !is_tmpfs && !allow_non_tmpfs {
        return Err(EngineError::Unavailable(
            "lease directory is not on tmpfs and allow_non_tmpfs_leases is false".into(),
        ));
    }

    Ok(File::from(fd))
}

fn sweep_stale_leases(lease_dir: &Path, dir_fd: &File) -> Result<(), EngineError> {
    let uid = geteuid().as_raw();
    let entries = fs::read_dir(lease_dir)
        .map_err(|e| EngineError::Unavailable(format!("read lease dir failed: {e}")))?;

    let mut to_clean = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| EngineError::Unavailable(format!("lease dir entry error: {e}")))?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(EngineError::Unavailable(
                "unexpected non-UTF-8 entry in lease directory".into(),
            ));
        };
        if !is_valid_lease_filename(name) {
            return Err(EngineError::Unavailable(
                "unexpected entry name in lease directory".into(),
            ));
        }
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| EngineError::Unavailable(format!("stat stale lease failed: {e}")))?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.uid() != uid
            || meta.nlink() != 1
            || (meta.permissions().mode() & 0o777) != 0o600
        {
            return Err(EngineError::Unavailable(
                "unsafe entry found in lease directory; refusing to serve leases".into(),
            ));
        }
        to_clean.push(name.to_string());
    }

    for name in to_clean {
        zero_and_unlink_verified(dir_fd, &name, None, 0)
            .map_err(|e| EngineError::Unavailable(format!("stale lease sweep failed: {e}")))?;
    }
    Ok(())
}

pub fn zero_and_unlink_verified(
    dir_fd: &File,
    name: &str,
    expected_identity: Option<(u64, u64)>,
    min_zero_len: u64,
) -> Result<(), String> {
    let uid = geteuid().as_raw();
    let fd = openat(
        dir_fd,
        name,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open lease '{name}' failed: {e}"))?;
    let st = fstat(&fd).map_err(|e| format!("fstat lease '{name}' failed: {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != uid
        || st.st_nlink != 1
        || (st.st_mode & 0o777) != 0o600
    {
        return Err(format!("unsafe lease entry '{name}'"));
    }
    if let Some((dev, ino)) = expected_identity
        && (st.st_dev != dev || st.st_ino != ino)
    {
        return Err(format!("lease '{name}' identity changed before cleanup"));
    }

    let mut file = File::from(fd);
    let len = (st.st_size.max(0) as u64).max(min_zero_len);
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek failed: {e}"))?;
    let zeros = [0u8; 4096];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..n])
            .map_err(|e| format!("zero overwrite failed: {e}"))?;
        remaining -= n as u64;
    }
    let _ = file.sync_all();
    drop(file);

    unlinkat(dir_fd, name, AtFlags::empty()).map_err(|e| format!("unlink failed: {e}"))
}

pub fn is_valid_lease_filename(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn random_hex_128() -> Result<String, EngineError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| EngineError::Internal(format!("rng error: {e}")))?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn render_lease_payload(
    entries: &[(String, String, SecretValue)],
    format: LeaseFormat,
) -> SecretValue {
    match format {
        LeaseFormat::Raw => entries[0].2.clone(),
        LeaseFormat::Env => {
            let mut out = String::new();
            for (var, _, secret) in entries {
                out.push_str(var);
                out.push('=');
                out.push_str(&shell_single_quote(secret.expose()));
                out.push('\n');
            }
            SecretValue::new(out)
        }
    }
}

pub fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use tempfile::tempdir;

    use super::{LeaseFormat, LeaseManager, random_hex_128};
    use crate::kernel::{EngineError, SecretValue};

    #[tokio::test]
    async fn materializes_env_raw_enforces_owner_and_clamps_ttl() {
        let dir = tempdir().unwrap();
        let mgr = LeaseManager::open_and_sweep(dir.path(), true, 300, 60).unwrap();

        let entries = vec![
            ("A".into(), "k/a".into(), SecretValue::new("hello 'world'")),
            ("B".into(), "k/b".into(), SecretValue::new("two words")),
        ];
        let info = mgr
            .materialize(
                "codex",
                Some("sess-1".into()),
                Some("tok-1".into()),
                &entries,
                LeaseFormat::Env,
                Some(9999),
            )
            .unwrap();
        assert_eq!(
            fs::metadata(&info.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let content = fs::read_to_string(&info.path).unwrap();
        assert_eq!(content, "A='hello '\\''world'\\'''\nB='two words'\n");

        assert!(matches!(
            mgr.revoke(&info.lease_id, "pi", Some("sess-2")),
            Err(EngineError::PolicyDenied(_))
        ));
        assert!(info.path.exists());

        mgr.revoke(&info.lease_id, "codex", Some("sess-1")).unwrap();
        assert!(!info.path.exists());

        let exp = mgr
            .materialize(
                "codex",
                Some("sess-1".into()),
                None,
                &[("R".into(), "k/r".into(), SecretValue::new("rawval"))],
                LeaseFormat::Raw,
                Some(1),
            )
            .unwrap();
        assert_eq!(fs::read_to_string(&exp.path).unwrap(), "rawval");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!exp.path.exists());
    }

    #[tokio::test]
    async fn sweep_refuses_hardlink_and_partial_write_cleans_up() {
        let dir = tempdir().unwrap();
        let lease_dir = dir.path().join("leases");
        fs::create_dir_all(&lease_dir).unwrap();
        fs::set_permissions(&lease_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let outside = dir.path().join("outside");
        fs::write(&outside, "keep-me").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
        let name = random_hex_128().unwrap();
        fs::hard_link(&outside, lease_dir.join(&name)).unwrap();

        assert!(LeaseManager::open_and_sweep(dir.path(), true, 300, 3600).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep-me");
        assert!(lease_dir.join(&name).exists());

        fs::remove_file(lease_dir.join(&name)).unwrap();
        let mgr = LeaseManager::open_and_sweep(dir.path(), true, 300, 3600).unwrap();
        let err = mgr.materialize_with_writer("codex", |f| {
            f.write_all(b"partial-secret")?;
            Err(std::io::Error::other("disk full"))
        });
        assert!(err.is_err());
        assert_eq!(mgr.active_count(), 0);
        assert_eq!(fs::read_dir(&lease_dir).unwrap().count(), 0);
    }
}
