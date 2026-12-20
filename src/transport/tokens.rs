use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustix::fs::{CWD, FlockOperation, Mode, OFlags, fchmod, flock, openat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::audit::utc_timestamp_rfc3339;
use crate::kernel::{SecretValue, default_config_dir};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenRecord {
    pub id: String,
    pub agent: String,
    #[serde(default)]
    pub label: Option<String>,
    pub sha256_hex: String,
    pub created_at: String,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenStoreFile {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub tokens: Vec<TokenRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedToken {
    pub token_id: String,
    pub agent: String,
}

pub fn default_tokens_path() -> PathBuf {
    default_config_dir().join("tokens.toml")
}

pub fn hash_token_hex(plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn generate_bearer_token() -> Result<SecretValue, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("rng error: {e}"))?;
    let mut raw = String::with_capacity(71);
    raw.push_str("kk_tok_");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(raw, "{b:02x}");
    }
    Ok(SecretValue::new(raw))
}

pub fn acquire_tokens_lock(tokens_path: &Path) -> Result<File, String> {
    let parent = tokens_path
        .parent()
        .ok_or_else(|| "tokens path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("failed to create config dir: {e}"))?;
    let lock_path = parent.join("tokens.toml.lock");
    let fd = openat(
        CWD,
        &lock_path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("failed to open token lock: {e}"))?;
    let _ = fchmod(&fd, Mode::from_raw_mode(0o600));
    let file = File::from(fd);
    flock(&file, FlockOperation::LockExclusive)
        .map_err(|e| format!("failed to lock tokens file: {e}"))?;
    Ok(file)
}

pub fn load_tokens_file(path: &Path) -> Result<TokenStoreFile, String> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).map_err(|e| format!("invalid tokens file: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TokenStoreFile::default()),
        Err(e) => Err(format!("failed to read tokens file: {e}")),
    }
}

pub fn write_tokens_file_atomic(path: &Path, store: &TokenStoreFile) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "tokens path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("failed to create config dir: {e}"))?;
    let text = toml::to_string_pretty(store).map_err(|e| format!("serialize error: {e}"))?;
    let tmp_name = format!(".tokens.tmp.{}", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let _ = fs::remove_file(&tmp_path);
    let fd = openat(
        CWD,
        &tmp_path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("failed to create temp tokens file: {e}"))?;
    let mut file = File::from(fd);
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed to write temp tokens file: {e}"))?;
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| format!("failed to replace tokens file: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to chmod tokens file: {e}"))?;
    Ok(())
}

pub struct LiveTokenStore {
    path: PathBuf,
    current: ArcSwap<TokenStoreFile>,
}

impl LiveTokenStore {
    pub fn load(path: PathBuf) -> Result<Arc<Self>, String> {
        let _lock = acquire_tokens_lock(&path)?;
        let file = load_tokens_file(&path)?;
        Ok(Arc::new(Self {
            path,
            current: ArcSwap::from_pointee(file),
        }))
    }

    pub fn reload(&self) -> Result<(u64, Vec<String>), String> {
        let _lock = acquire_tokens_lock(&self.path)?;
        let old = self.current.load_full();
        let next = load_tokens_file(&self.path)?;
        let newly_revoked: Vec<String> = next
            .tokens
            .iter()
            .filter(|t| t.revoked)
            .filter(|t| {
                old.tokens
                    .iter()
                    .find(|o| o.id == t.id)
                    .is_some_and(|o| !o.revoked)
            })
            .map(|t| t.id.clone())
            .collect();
        let rev = next.revision;
        self.current.store(Arc::new(next));
        Ok((rev, newly_revoked))
    }

    pub fn revision(&self) -> u64 {
        self.current.load().revision
    }

    pub fn authenticate(&self, bearer_plaintext: &str) -> Option<AuthenticatedToken> {
        let candidate_hash = hash_token_hex(bearer_plaintext);
        let candidate_bytes = candidate_hash.as_bytes();
        let snap = self.current.load();
        let mut matched = None;
        for record in &snap.tokens {
            if record.revoked {
                continue;
            }
            if record.sha256_hex.len() == candidate_bytes.len()
                && bool::from(record.sha256_hex.as_bytes().ct_eq(candidate_bytes))
            {
                matched = Some(AuthenticatedToken {
                    token_id: record.id.clone(),
                    agent: record.agent.clone(),
                });
            }
        }
        matched
    }
}

pub fn create_token_in_file(
    path: &Path,
    agent: &str,
    label: Option<String>,
) -> Result<(TokenRecord, SecretValue, u64), String> {
    if agent.trim().is_empty() {
        return Err("agent name must not be empty".into());
    }
    let _lock = acquire_tokens_lock(path)?;
    let mut store = load_tokens_file(path)?;
    let plaintext = generate_bearer_token()?;
    let sha256_hex = hash_token_hex(plaintext.expose());
    let mut id_bytes = [0u8; 6];
    getrandom::fill(&mut id_bytes).map_err(|e| format!("rng error: {e}"))?;
    let mut id = String::from("tid_");
    for b in id_bytes {
        use std::fmt::Write;
        let _ = write!(id, "{b:02x}");
    }
    let record = TokenRecord {
        id,
        agent: agent.to_string(),
        label,
        sha256_hex,
        created_at: utc_timestamp_rfc3339(),
        revoked: false,
    };
    store.revision += 1;
    store.tokens.push(record.clone());
    write_tokens_file_atomic(path, &store)?;
    Ok((record, plaintext, store.revision))
}

pub fn revoke_token_in_file(path: &Path, token_id: &str) -> Result<u64, String> {
    let _lock = acquire_tokens_lock(path)?;
    let mut store = load_tokens_file(path)?;
    let Some(record) = store.tokens.iter_mut().find(|t| t.id == token_id) else {
        return Err(format!("token '{token_id}' not found"));
    };
    if record.revoked {
        return Err(format!("token '{token_id}' is already revoked"));
    }
    record.revoked = true;
    store.revision += 1;
    write_tokens_file_atomic(path, &store)?;
    Ok(store.revision)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::{LiveTokenStore, create_token_in_file, revoke_token_in_file};

    #[test]
    fn stores_only_hash_0600_and_revokes_immediately_on_reload() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        let (rec, plain, rev1) =
            create_token_in_file(&path, "chatgpt", Some("desktop".into())).unwrap();
        assert_eq!(rev1, 1);
        assert!(plain.expose().starts_with("kk_tok_"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let raw_file = fs::read_to_string(&path).unwrap();
        assert!(!raw_file.contains(plain.expose()));
        assert!(raw_file.contains(&rec.sha256_hex));

        let live = LiveTokenStore::load(path.clone()).unwrap();
        let authed = live.authenticate(plain.expose()).unwrap();
        assert_eq!(authed.agent, "chatgpt");
        assert_eq!(authed.token_id, rec.id);

        let rev2 = revoke_token_in_file(&path, &rec.id).unwrap();
        assert_eq!(rev2, 2);
        let (loaded_rev, revoked) = live.reload().unwrap();
        assert_eq!(loaded_rev, 2);
        assert_eq!(revoked, vec![rec.id]);
        assert!(live.authenticate(plain.expose()).is_none());
    }
}
