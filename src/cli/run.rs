use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use rustix::fs::{MemfdFlags, Mode, OFlags, memfd_create, openat};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;

use crate::cli::redact::Redactor;
use crate::cli::stdio::select_agent_socket;
use crate::control::{read_frame, write_frame};
use crate::kernel::{SecretRef, default_runtime_dir};
use crate::lease::{open_verified_lease_dir, random_hex_128, zero_and_unlink_verified};
use crate::transport::uds::{AgentFrame, InjectItemRequest, InjectResponse};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileEnvMode {
    Tmpfs,
    Memfd,
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub runtime_dir: Option<PathBuf>,
    pub agent: String,
    pub project: Option<String>,
    pub env_specs: Vec<String>,
    pub env_files: Vec<PathBuf>,
    pub file_env_specs: Vec<String>,
    pub file_env_mode: FileEnvMode,
    pub no_redact: Vec<String>,
    pub min_redact_len: usize,
    pub allow_non_tmpfs: bool,
    pub cmd: Vec<String>,
}

struct TempSecretFile {
    dir_fd: File,
    filename: String,
    path: PathBuf,
    identity: (u64, u64),
    size: u64,
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        let _ =
            zero_and_unlink_verified(&self.dir_fd, &self.filename, Some(self.identity), self.size);
    }
}

#[derive(Debug, Clone)]
struct PreparedTarget {
    var: String,
    reference: SecretRef,
    is_file: bool,
}

fn validate_env_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("environment variable name must not be empty".into());
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(format!("invalid environment variable name '{name}'"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("invalid environment variable name '{name}'"));
    }
    Ok(())
}

fn parse_assignment(raw: &str) -> Result<(String, SecretRef), String> {
    let Some((var, rhs)) = raw.split_once('=') else {
        return Err(format!("expected VAR=kk://..., got '{raw}'"));
    };
    validate_env_name(var)?;
    let parsed = SecretRef::parse(rhs).map_err(|e| format!("{}: {e}", e.code()))?;
    Ok((var.to_string(), parsed))
}

fn prepare_targets(opts: &RunOptions) -> Result<Vec<PreparedTarget>, String> {
    let mut seen = HashSet::new();
    let mut targets = Vec::new();

    for spec in &opts.env_specs {
        let (var, reference) = parse_assignment(spec)?;
        if !seen.insert(var.clone()) {
            return Err(format!("duplicate destination variable '{var}'"));
        }
        targets.push(PreparedTarget {
            var,
            reference,
            is_file: false,
        });
    }

    for path in &opts.env_files {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read env-file '{}': {e}", path.display()))?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (var, reference) = parse_assignment(trimmed)?;
            if !seen.insert(var.clone()) {
                return Err(format!("duplicate destination variable '{var}'"));
            }
            targets.push(PreparedTarget {
                var,
                reference,
                is_file: false,
            });
        }
    }

    for spec in &opts.file_env_specs {
        let (var, reference) = parse_assignment(spec)?;
        if !seen.insert(var.clone()) {
            return Err(format!("duplicate destination variable '{var}'"));
        }
        targets.push(PreparedTarget {
            var,
            reference,
            is_file: true,
        });
    }

    Ok(targets)
}

pub async fn run_command(opts: RunOptions) -> Result<i32, String> {
    if opts.cmd.is_empty() {
        return Err("missing command after '--'".into());
    }
    let targets = prepare_targets(&opts)?;

    let mut values: BTreeMap<String, String> = BTreeMap::new();
    if !targets.is_empty() {
        let sock_path = select_agent_socket(opts.runtime_dir.as_deref(), &opts.agent);
        let mut stream = UnixStream::connect(&sock_path)
            .await
            .map_err(|e| format!("failed to connect to {}: {e}", sock_path.display()))?;
        let req = AgentFrame::Inject {
            agent: opts.agent.clone(),
            project: opts.project.clone(),
            items: targets
                .iter()
                .map(|t| InjectItemRequest {
                    var: t.var.clone(),
                    reference: t.reference.canonical_uri(),
                })
                .collect(),
        };
        let encoded = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        write_frame(&mut stream, &encoded)
            .await
            .map_err(|e| e.to_string())?;
        let reply_bytes = read_frame(&mut stream).await.map_err(|e| e.to_string())?;
        let reply: InjectResponse =
            serde_json::from_slice(&reply_bytes).map_err(|e| format!("bad daemon reply: {e}"))?;
        match reply {
            InjectResponse::Ok { values: resolved } => {
                values = resolved;
            }
            InjectResponse::Err { code, message } => {
                return Err(format!("{code}: {message}"));
            }
        }
    }

    let mut temp_files: Vec<TempSecretFile> = Vec::new();
    let mut memfds: Vec<File> = Vec::new();
    let mut child_env: Vec<(String, String)> = Vec::new();
    let mut redact_pairs: Vec<(String, String)> = Vec::new();

    for t in &targets {
        let Some(val) = values.remove(&t.var) else {
            return Err(format!("missing resolved secret for '{}'", t.var));
        };
        redact_pairs.push((t.var.clone(), val.clone()));

        if t.is_file {
            match opts.file_env_mode {
                FileEnvMode::Tmpfs => {
                    let run_dir = opts
                        .runtime_dir
                        .as_deref()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(default_runtime_dir)
                        .join("run");
                    let dir_fd = open_verified_lease_dir(&run_dir, opts.allow_non_tmpfs)
                        .map_err(|e| e.to_string())?;
                    let rand = random_hex_128().map_err(|e| e.to_string())?;
                    let filename = format!("{}-{rand}", std::process::id());
                    let fd = openat(
                        &dir_fd,
                        filename.as_str(),
                        OFlags::WRONLY
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o600),
                    )
                    .map_err(|e| format!("failed to create file-env file: {e}"))?;
                    let st = rustix::fs::fstat(&fd).map_err(|e| format!("fstat failed: {e}"))?;
                    let mut file = File::from(fd);
                    let size = val.len() as u64;
                    let temp = TempSecretFile {
                        dir_fd,
                        filename,
                        path: run_dir.join(format!("{}-{rand}", std::process::id())),
                        identity: (st.st_dev, st.st_ino),
                        size,
                    };
                    if let Err(e) = file.write_all(val.as_bytes()).and_then(|()| file.flush()) {
                        drop(file);
                        drop(temp);
                        return Err(format!("failed to write file-env payload: {e}"));
                    }
                    let path_str = temp.path.display().to_string();
                    child_env.push((t.var.clone(), path_str));
                    temp_files.push(temp);
                }
                FileEnvMode::Memfd => {
                    // Inheritable memfd (no CLOEXEC) so the direct child reads /proc/self/fd/<fd>.
                    let fd = memfd_create(format!("kkeeper_{}", t.var), MemfdFlags::empty())
                        .map_err(|e| format!("memfd_create failed: {e}"))?;
                    let mut file = File::from(fd);
                    file.write_all(val.as_bytes())
                        .and_then(|()| file.seek(SeekFrom::Start(0)))
                        .map_err(|e| format!("memfd write failed: {e}"))?;
                    let raw_fd = file.as_raw_fd();
                    child_env.push((t.var.clone(), format!("/proc/self/fd/{raw_fd}")));
                    memfds.push(file);
                }
            }
        } else {
            child_env.push((t.var.clone(), val));
        }
    }

    let no_redact: HashSet<String> = opts.no_redact.iter().cloned().collect();
    let redactor = Redactor::new(&redact_pairs, opts.min_redact_len, &no_redact);

    let mut cmd = Command::new(&opts.cmd[0]);
    cmd.args(&opts.cmd[1..])
        .envs(child_env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {e}", opts.cmd[0]))?;

    let mut child_out = child.stdout.take().unwrap();
    let mut child_err = child.stderr.take().unwrap();

    let redactor = std::sync::Arc::new(redactor);
    let r_out = std::sync::Arc::clone(&redactor);
    let r_err = std::sync::Arc::clone(&redactor);

    let out_task = tokio::spawn(async move {
        let mut sr = r_out.new_stream();
        let mut stdout = tokio::io::stdout();
        let mut buf = [0u8; 4096];
        loop {
            match child_out.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let masked = sr.push(&buf[..n]);
                    if !masked.is_empty() {
                        let _ = stdout.write_all(&masked).await;
                        let _ = stdout.flush().await;
                    }
                }
                Err(_) => break,
            }
        }
        let tail = sr.finish();
        if !tail.is_empty() {
            let _ = stdout.write_all(&tail).await;
            let _ = stdout.flush().await;
        }
    });

    let err_task = tokio::spawn(async move {
        let mut sr = r_err.new_stream();
        let mut stderr = tokio::io::stderr();
        let mut buf = [0u8; 4096];
        loop {
            match child_err.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let masked = sr.push(&buf[..n]);
                    if !masked.is_empty() {
                        let _ = stderr.write_all(&masked).await;
                        let _ = stderr.flush().await;
                    }
                }
                Err(_) => break,
            }
        }
        let tail = sr.finish();
        if !tail.is_empty() {
            let _ = stderr.write_all(&tail).await;
            let _ = stderr.flush().await;
        }
    });

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| e.to_string())?;

    let status = loop {
        tokio::select! {
            res = child.wait() => break res.map_err(|e| e.to_string())?,
            _ = sigterm.recv() => {
                if let Some(pid) = child.id() {
                    let _ = rustix::process::kill_process(
                        rustix::process::Pid::from_raw(pid as i32).unwrap(),
                        rustix::process::Signal::TERM,
                    );
                }
            }
            _ = sigint.recv() => {
                if let Some(pid) = child.id() {
                    let _ = rustix::process::kill_process(
                        rustix::process::Pid::from_raw(pid as i32).unwrap(),
                        rustix::process::Signal::INT,
                    );
                }
            }
        }
    };

    let _ = out_task.await;
    let _ = err_task.await;
    drop(memfds);
    drop(temp_files);

    Ok(status.code().unwrap_or(1))
}
