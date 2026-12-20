use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use globset::GlobBuilder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::kernel::{
    Action, Decision, FieldSelector, default_config_dir, default_runtime_dir, default_state_dir,
    home_dir, validate_engine_id, validate_non_empty_set,
};

pub use reload::{ConfigReloader, ReloadOutcome, RuntimeSnapshot};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid TOML in {file}: {message}")]
    Parse { file: String, message: String },
    #[error("invalid config in {file}: {message}")]
    Validation { file: String, message: String },
}

pub fn default_config_path() -> PathBuf {
    default_config_dir().join("config.toml")
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub engines: BTreeMap<String, EngineConfig>,
    #[serde(default)]
    pub prompters: PromptersConfig,
    #[serde(default)]
    pub transport: TransportConfig,
    #[serde(default)]
    pub leases: LeasesConfig,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentConfig>,
    #[serde(default)]
    pub policy: PolicySectionConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default = "default_runtime_dir_str")]
    pub runtime_dir: String,
    #[serde(default = "default_state_dir_str")]
    pub state_dir: String,
    #[serde(default = "default_approval_timeout_secs")]
    pub approval_timeout_secs: u64,
    #[serde(default = "default_max_grant_ttl_secs")]
    pub max_grant_ttl_secs: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            runtime_dir: default_runtime_dir_str(),
            state_dir: default_state_dir_str(),
            approval_timeout_secs: default_approval_timeout_secs(),
            max_grant_ttl_secs: default_max_grant_ttl_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default = "default_audit_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_audit_max_backups")]
    pub max_backups: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_bytes: default_audit_max_bytes(),
            max_backups: default_audit_max_backups(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EngineConfig {
    Keepassxc(KeepassxcConfig),
    Gnome(GnomeConfig),
}

impl EngineConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Keepassxc(_) => "keepassxc",
            Self::Gnome(_) => "gnome",
        }
    }

    pub fn unlock_timeout_secs(&self) -> u64 {
        match self {
            Self::Keepassxc(c) => c.unlock_timeout_secs,
            Self::Gnome(c) => c.unlock_timeout_secs,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeepassxcConfig {
    #[serde(default = "default_collection")]
    pub collection: String,
    #[serde(default)]
    pub strip_group_prefix: Option<String>,
    #[serde(default = "default_recycle_bin_prefix")]
    pub recycle_bin_prefix: String,
    #[serde(default = "default_unlock_timeout_secs")]
    pub unlock_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GnomeConfig {
    #[serde(default = "default_collection")]
    pub collection: String,
    #[serde(default = "default_gnome_schema")]
    pub schema: String,
    #[serde(default = "default_unlock_timeout_secs")]
    pub unlock_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PromptersConfig {
    #[serde(default = "default_prompter_chain")]
    pub default_chain: Vec<String>,
    #[serde(default = "default_max_pending_approvals")]
    pub max_pending_approvals: usize,
    #[serde(default = "default_max_pending_per_agent")]
    pub max_pending_per_agent: usize,
    #[serde(default)]
    pub allow_non_tty_approve: bool,
    #[serde(default)]
    pub adapters: BTreeMap<String, PrompterAdapterConfig>,
}

impl Default for PromptersConfig {
    fn default() -> Self {
        Self {
            default_chain: default_prompter_chain(),
            max_pending_approvals: default_max_pending_approvals(),
            max_pending_per_agent: default_max_pending_per_agent(),
            allow_non_tty_approve: false,
            adapters: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PrompterAdapterConfig {
    Rofi(BinaryAdapterConfig),
    Zenity(BinaryAdapterConfig),
    DbusNotify,
    McpElicitation,
    Command(CommandAdapterConfig),
    Http(HttpAdapterConfig),
}

impl PrompterAdapterConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Rofi(_) => "rofi",
            Self::Zenity(_) => "zenity",
            Self::DbusNotify => "dbus-notify",
            Self::McpElicitation => "mcp-elicitation",
            Self::Command(_) => "command",
            Self::Http(_) => "http",
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BinaryAdapterConfig {
    pub binary: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandAdapterConfig {
    pub exec: Vec<String>,
    #[serde(default = "default_adapter_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub fallthrough_on_error: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpAdapterConfig {
    pub url: String,
    #[serde(default = "default_adapter_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub allow_remote: bool,
    #[serde(default)]
    pub fallthrough_on_error: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    #[serde(default)]
    pub uds: UdsTransportConfig,
    #[serde(default)]
    pub http: HttpTransportConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UdsTransportConfig {
    #[serde(default = "default_true")]
    pub resolve_git_root: bool,
    #[serde(default)]
    pub per_agent_sockets: Vec<String>,
}

impl Default for UdsTransportConfig {
    fn default() -> Self {
        Self {
            resolve_git_root: true,
            per_agent_sockets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpTransportConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_http_listen")]
    pub listen: String,
    #[serde(default)]
    pub allow_non_loopback: bool,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_http_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_http_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
    #[serde(default = "default_http_header_timeout_secs")]
    pub header_timeout_secs: u64,
    #[serde(default = "default_http_request_timeout_secs")]
    pub request_timeout_secs: u64,
}

impl Default for HttpTransportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_http_listen(),
            allow_non_loopback: false,
            allowed_origins: Vec::new(),
            max_body_bytes: default_http_max_body_bytes(),
            max_concurrent_requests: default_http_max_concurrent_requests(),
            header_timeout_secs: default_http_header_timeout_secs(),
            request_timeout_secs: default_http_request_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LeasesConfig {
    #[serde(default = "default_lease_ttl_secs")]
    pub default_ttl_secs: u64,
    #[serde(default = "default_max_lease_ttl_secs")]
    pub max_lease_ttl_secs: u64,
    #[serde(default)]
    pub allow_non_tmpfs_leases: bool,
}

impl Default for LeasesConfig {
    fn default() -> Self {
        Self {
            default_ttl_secs: default_lease_ttl_secs(),
            max_lease_ttl_secs: default_max_lease_ttl_secs(),
            allow_non_tmpfs_leases: false,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(default)]
    pub prompter_chain: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_projects: Vec<String>,
    #[serde(default)]
    pub allowed_executables: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicySectionConfig {
    #[serde(default)]
    pub rules: Vec<PolicyRuleConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DropInPolicyFile {
    #[serde(default)]
    pub rules: Vec<PolicyRuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyRuleConfig {
    pub id: String,
    pub effect: Decision,
    #[serde(default)]
    pub agents: Option<Vec<String>>,
    #[serde(default)]
    pub projects: Option<Vec<String>>,
    #[serde(default)]
    pub engines: Option<Vec<String>>,
    #[serde(default)]
    pub actions: Option<Vec<Action>>,
    #[serde(default)]
    pub fields: Option<Vec<FieldSelector>>,
    #[serde(default)]
    pub keys: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAgentConfig {
    pub prompter_chain: Option<Vec<String>>,
    pub allowed_projects: Vec<PathBuf>,
    pub allowed_executables: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfig {
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub daemon: DaemonConfig,
    pub audit: AuditConfig,
    pub engines: BTreeMap<String, EngineConfig>,
    pub prompters: PromptersConfig,
    pub transport: TransportConfig,
    pub leases: LeasesConfig,
    pub agents: BTreeMap<String, ResolvedAgentConfig>,
    pub policy_rules: Vec<PolicyRuleConfig>,
}

fn default_runtime_dir_str() -> String {
    "$XDG_RUNTIME_DIR/kkeeper".to_string()
}

fn default_state_dir_str() -> String {
    "$XDG_STATE_HOME/kkeeper".to_string()
}

fn default_approval_timeout_secs() -> u64 {
    60
}

fn default_max_grant_ttl_secs() -> u64 {
    3600
}

fn default_audit_max_bytes() -> u64 {
    10 * 1024 * 1024
}

fn default_audit_max_backups() -> u32 {
    5
}

fn default_collection() -> String {
    "default".to_string()
}

fn default_recycle_bin_prefix() -> String {
    "/Recycle Bin/".to_string()
}

fn default_gnome_schema() -> String {
    "org.kkeeper.Secret".to_string()
}

fn default_unlock_timeout_secs() -> u64 {
    30
}

fn default_prompter_chain() -> Vec<String> {
    vec!["cli".to_string()]
}

fn default_max_pending_approvals() -> usize {
    16
}

fn default_max_pending_per_agent() -> usize {
    4
}

fn default_adapter_timeout_secs() -> u64 {
    55
}

fn default_http_listen() -> String {
    "127.0.0.1:8787".to_string()
}

fn default_http_max_body_bytes() -> usize {
    1024 * 1024
}

fn default_http_max_concurrent_requests() -> usize {
    32
}

fn default_http_header_timeout_secs() -> u64 {
    10
}

fn default_http_request_timeout_secs() -> u64 {
    120
}

fn default_lease_ttl_secs() -> u64 {
    300
}

fn default_max_lease_ttl_secs() -> u64 {
    3600
}

fn default_true() -> bool {
    true
}

pub fn load_config(config_path: &Path) -> Result<ResolvedConfig, ConfigError> {
    load_config_with_fallback(config_path, false).map(|(cfg, _)| cfg)
}

pub fn load_config_or_default(config_path: &Path) -> Result<(ResolvedConfig, bool), ConfigError> {
    load_config_with_fallback(config_path, true)
}

fn load_config_with_fallback(
    config_path: &Path,
    allow_missing_base: bool,
) -> Result<(ResolvedConfig, bool), ConfigError> {
    let (base_text, used_defaults) = match fs::read_to_string(config_path) {
        Ok(text) => (text, false),
        Err(err) if allow_missing_base && err.kind() == std::io::ErrorKind::NotFound => {
            (String::new(), true)
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: config_path.to_path_buf(),
                source,
            });
        }
    };
    let base_name = config_path.display().to_string();

    let mut drop_ins = Vec::new();
    if let Some(parent) = config_path.parent() {
        let policy_dir = parent.join("policy.d");
        if policy_dir.is_dir() {
            let mut entries = fs::read_dir(&policy_dir)
                .map_err(|source| ConfigError::Io {
                    path: policy_dir.clone(),
                    source,
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|source| ConfigError::Io {
                    path: policy_dir.clone(),
                    source,
                })?;
            entries.sort_by_key(|e| e.file_name());

            for entry in entries {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                    continue;
                }
                let text = fs::read_to_string(&path).map_err(|source| ConfigError::Io {
                    path: path.clone(),
                    source,
                })?;
                drop_ins.push((path.display().to_string(), text));
            }
        }
    }

    let drop_in_refs: Vec<(&str, &str)> = drop_ins
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_str()))
        .collect();
    let resolved = load_config_named(&base_name, &base_text, &drop_in_refs)?;
    Ok((resolved, used_defaults))
}

pub fn load_config_from_str(
    base_toml: &str,
    drop_ins: &[(&str, &str)],
) -> Result<ResolvedConfig, ConfigError> {
    load_config_named("config.toml", base_toml, drop_ins)
}

pub fn load_config_named(
    base_name: &str,
    base_toml: &str,
    drop_ins: &[(&str, &str)],
) -> Result<ResolvedConfig, ConfigError> {
    let raw: RawConfig = toml::from_str(base_toml).map_err(|err| ConfigError::Parse {
        file: base_name.to_string(),
        message: err.to_string(),
    })?;

    let mut rules_with_source: Vec<(String, PolicyRuleConfig)> = raw
        .policy
        .rules
        .into_iter()
        .map(|r| (base_name.to_string(), r))
        .collect();

    for (file_name, text) in drop_ins {
        let drop_in: DropInPolicyFile = toml::from_str(text).map_err(|err| ConfigError::Parse {
            file: (*file_name).to_string(),
            message: err.to_string(),
        })?;
        for rule in drop_in.rules {
            rules_with_source.push(((*file_name).to_string(), rule));
        }
    }

    resolve_and_validate(
        base_name,
        raw.daemon,
        raw.audit,
        raw.engines,
        raw.prompters,
        raw.transport,
        raw.leases,
        raw.agents,
        rules_with_source,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_and_validate(
    base_name: &str,
    daemon: DaemonConfig,
    audit: AuditConfig,
    engines: BTreeMap<String, EngineConfig>,
    prompters: PromptersConfig,
    transport: TransportConfig,
    leases: LeasesConfig,
    agents: BTreeMap<String, AgentConfig>,
    rules_with_source: Vec<(String, PolicyRuleConfig)>,
) -> Result<ResolvedConfig, ConfigError> {
    let err = |file: &str, message: String| ConfigError::Validation {
        file: file.to_string(),
        message,
    };

    if daemon.approval_timeout_secs == 0 {
        return Err(err(
            base_name,
            "daemon.approval_timeout_secs must be > 0".into(),
        ));
    }
    if daemon.max_grant_ttl_secs == 0 {
        return Err(err(
            base_name,
            "daemon.max_grant_ttl_secs must be > 0".into(),
        ));
    }
    if audit.max_bytes == 0 {
        return Err(err(base_name, "audit.max_bytes must be > 0".into()));
    }
    if prompters.max_pending_approvals == 0 {
        return Err(err(
            base_name,
            "prompters.max_pending_approvals must be > 0".into(),
        ));
    }
    if prompters.max_pending_per_agent == 0 {
        return Err(err(
            base_name,
            "prompters.max_pending_per_agent must be > 0".into(),
        ));
    }
    if leases.default_ttl_secs == 0 || leases.max_lease_ttl_secs == 0 {
        return Err(err(base_name, "lease TTL values must be > 0".into()));
    }
    if leases.default_ttl_secs > leases.max_lease_ttl_secs {
        return Err(err(
            base_name,
            "leases.default_ttl_secs must not exceed leases.max_lease_ttl_secs".into(),
        ));
    }

    let listen_addr: SocketAddr = transport.http.listen.parse().map_err(|_| {
        err(
            base_name,
            format!(
                "invalid transport.http.listen address '{}'",
                transport.http.listen
            ),
        )
    })?;
    if !transport.http.allow_non_loopback && !listen_addr.ip().is_loopback() {
        return Err(err(
            base_name,
            format!(
                "transport.http.listen '{}' must be loopback unless allow_non_loopback = true",
                transport.http.listen
            ),
        ));
    }
    if transport.http.max_body_bytes == 0 {
        return Err(err(
            base_name,
            "transport.http.max_body_bytes must be > 0".into(),
        ));
    }
    if transport.http.max_concurrent_requests == 0 {
        return Err(err(
            base_name,
            "transport.http.max_concurrent_requests must be > 0".into(),
        ));
    }
    if transport.http.header_timeout_secs == 0 || transport.http.request_timeout_secs == 0 {
        return Err(err(
            base_name,
            "transport.http timeout values must be > 0".into(),
        ));
    }

    validate_non_empty_set(
        &transport.uds.per_agent_sockets,
        "transport.uds.per_agent_sockets",
    )
    .map_err(|m| err(base_name, m))?;

    for (id, eng) in &engines {
        validate_engine_id(id).map_err(|e| err(base_name, e.to_string()))?;
        if eng.unlock_timeout_secs() == 0 {
            return Err(err(
                base_name,
                format!("engines.{id}.unlock_timeout_secs must be > 0"),
            ));
        }
        match eng {
            EngineConfig::Keepassxc(c) => {
                if c.collection.is_empty() {
                    return Err(err(
                        base_name,
                        format!("engines.{id}.collection must not be empty"),
                    ));
                }
            }
            EngineConfig::Gnome(c) => {
                if c.collection.is_empty() || c.schema.is_empty() {
                    return Err(err(
                        base_name,
                        format!("engines.{id}.collection and schema must not be empty"),
                    ));
                }
            }
        }
    }

    for (id, adapter) in &prompters.adapters {
        if id.is_empty() || id == "cli" {
            return Err(err(
                base_name,
                format!("prompters.adapters.{id} uses a reserved or empty id"),
            ));
        }
        match adapter {
            PrompterAdapterConfig::Rofi(c) | PrompterAdapterConfig::Zenity(c) => {
                if c.binary.trim().is_empty() {
                    return Err(err(
                        base_name,
                        format!("prompters.adapters.{id}.binary must not be empty"),
                    ));
                }
            }
            PrompterAdapterConfig::Command(c) => {
                if c.exec.is_empty() || c.exec[0].trim().is_empty() {
                    return Err(err(
                        base_name,
                        format!("prompters.adapters.{id}.exec must not be empty"),
                    ));
                }
                if c.timeout_secs == 0 {
                    return Err(err(
                        base_name,
                        format!("prompters.adapters.{id}.timeout_secs must be > 0"),
                    ));
                }
            }
            PrompterAdapterConfig::Http(c) => {
                if c.timeout_secs == 0 {
                    return Err(err(
                        base_name,
                        format!("prompters.adapters.{id}.timeout_secs must be > 0"),
                    ));
                }
                if !c.allow_remote && !is_loopback_or_unix_url(&c.url) {
                    return Err(err(
                        base_name,
                        format!(
                            "prompters.adapters.{id}.url '{}' must target loopback unless allow_remote = true",
                            c.url
                        ),
                    ));
                }
            }
            PrompterAdapterConfig::DbusNotify | PrompterAdapterConfig::McpElicitation => {}
        }
    }

    for id in &prompters.default_chain {
        if id != "cli" && !prompters.adapters.contains_key(id) {
            return Err(err(
                base_name,
                format!("prompters.default_chain references unknown adapter '{id}'"),
            ));
        }
    }

    let mut resolved_agents = BTreeMap::new();
    for (name, agent) in agents {
        if name.is_empty() {
            return Err(err(base_name, "agent name must not be empty".into()));
        }
        if let Some(chain) = &agent.prompter_chain {
            for id in chain {
                if id != "cli" && !prompters.adapters.contains_key(id) {
                    return Err(err(
                        base_name,
                        format!("agents.{name}.prompter_chain references unknown adapter '{id}'"),
                    ));
                }
            }
        }
        let allowed_projects = agent
            .allowed_projects
            .into_iter()
            .map(|p| normalize_project_path(&p))
            .collect();
        let allowed_executables = agent
            .allowed_executables
            .into_iter()
            .map(|p| normalize_project_path(&p))
            .collect();
        resolved_agents.insert(
            name,
            ResolvedAgentConfig {
                prompter_chain: agent.prompter_chain,
                allowed_projects,
                allowed_executables,
            },
        );
    }

    let mut seen_rule_ids = BTreeSet::new();
    let mut resolved_rules = Vec::with_capacity(rules_with_source.len());
    for (file, mut rule) in rules_with_source {
        if rule.id.trim().is_empty() {
            return Err(err(&file, "policy rule id must not be empty".into()));
        }
        if !seen_rule_ids.insert(rule.id.clone()) {
            return Err(err(
                &file,
                format!("duplicate policy rule id '{}'", rule.id),
            ));
        }
        if let Some(engines_filter) = &rule.engines {
            for eng in engines_filter {
                if !engines.contains_key(eng) {
                    return Err(err(
                        &file,
                        format!(
                            "policy rule '{}' references unknown engine '{}'",
                            rule.id, eng
                        ),
                    ));
                }
            }
        }
        if let Some(keys) = &rule.keys {
            for pat in keys {
                if pat.is_empty() {
                    return Err(err(
                        &file,
                        format!("policy rule '{}' has empty key pattern", rule.id),
                    ));
                }
                GlobBuilder::new(pat)
                    .literal_separator(true)
                    .build()
                    .map_err(|e| {
                        err(
                            &file,
                            format!("policy rule '{}' has invalid glob '{}': {e}", rule.id, pat),
                        )
                    })?;
            }
        }
        if let Some(projects) = rule.projects.take() {
            rule.projects = Some(
                projects
                    .into_iter()
                    .map(|p| normalize_project_path(&p).display().to_string())
                    .collect(),
            );
        }
        resolved_rules.push(rule);
    }

    let runtime_dir = expand_env_path(&daemon.runtime_dir, default_runtime_dir());
    let state_dir = expand_env_path(&daemon.state_dir, default_state_dir());

    Ok(ResolvedConfig {
        runtime_dir,
        state_dir,
        daemon,
        audit,
        engines,
        prompters,
        transport,
        leases,
        agents: resolved_agents,
        policy_rules: resolved_rules,
    })
}

pub fn expand_env_path(raw: &str, default_fallback: PathBuf) -> PathBuf {
    if raw == "$XDG_RUNTIME_DIR/kkeeper" {
        return default_runtime_dir();
    }
    if raw == "$XDG_STATE_HOME/kkeeper" {
        return default_state_dir();
    }
    if raw == "$XDG_CONFIG_HOME/kkeeper" {
        return default_config_dir();
    }

    let mut out = raw.to_string();
    for (var, fallback) in [
        (
            "$XDG_RUNTIME_DIR",
            default_runtime_dir()
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_fallback.clone()),
        ),
        (
            "$XDG_STATE_HOME",
            default_state_dir()
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_fallback.clone()),
        ),
        (
            "$XDG_CONFIG_HOME",
            default_config_dir()
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_fallback.clone()),
        ),
        ("$HOME", home_dir()),
    ] {
        if out.contains(var) {
            let env_name = &var[1..];
            let replacement = std::env::var(env_name)
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| fallback.display().to_string());
            out = out.replace(var, &replacement);
        }
    }

    if let Some(rest) = out.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    if out == "~" {
        return home_dir();
    }
    PathBuf::from(out)
}

pub fn normalize_project_path(raw: &str) -> PathBuf {
    let expanded = if let Some(rest) = raw.strip_prefix("~/") {
        home_dir().join(rest)
    } else if raw == "~" {
        home_dir()
    } else {
        PathBuf::from(raw)
    };

    if let Ok(canonical) = fs::canonicalize(&expanded) {
        return canonical;
    }
    lexical_normalize(&expanded)
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() && !path.is_absolute() {
                    normalized.push("..");
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

pub fn is_loopback_or_unix_url(raw: &str) -> bool {
    if raw.starts_with("unix://") {
        return true;
    }
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

pub fn restart_only_diff(old: &ResolvedConfig, new: &ResolvedConfig) -> Vec<String> {
    let mut changed = Vec::new();
    if old.runtime_dir != new.runtime_dir {
        changed.push("daemon.runtime_dir".to_string());
    }
    if old.state_dir != new.state_dir {
        changed.push("daemon.state_dir".to_string());
    }
    if old.audit != new.audit {
        changed.push("audit".to_string());
    }
    if old.engines != new.engines {
        changed.push("engines".to_string());
    }
    if old.transport.uds != new.transport.uds {
        changed.push("transport.uds".to_string());
    }
    if old.transport.http.enabled != new.transport.http.enabled {
        changed.push("transport.http.enabled".to_string());
    }
    if old.transport.http.listen != new.transport.http.listen {
        changed.push("transport.http.listen".to_string());
    }
    if old.transport.http.allow_non_loopback != new.transport.http.allow_non_loopback {
        changed.push("transport.http.allow_non_loopback".to_string());
    }
    if old.transport.http.max_body_bytes != new.transport.http.max_body_bytes {
        changed.push("transport.http.max_body_bytes".to_string());
    }
    if old.transport.http.max_concurrent_requests != new.transport.http.max_concurrent_requests {
        changed.push("transport.http.max_concurrent_requests".to_string());
    }
    if old.transport.http.header_timeout_secs != new.transport.http.header_timeout_secs {
        changed.push("transport.http.header_timeout_secs".to_string());
    }
    if old.transport.http.request_timeout_secs != new.transport.http.request_timeout_secs {
        changed.push("transport.http.request_timeout_secs".to_string());
    }
    if old.leases.allow_non_tmpfs_leases != new.leases.allow_non_tmpfs_leases {
        changed.push("leases.allow_non_tmpfs_leases".to_string());
    }
    changed
}

pub mod reload {
    use std::path::PathBuf;
    use std::sync::Arc;

    use arc_swap::ArcSwap;

    use super::{ConfigError, ResolvedConfig, load_config, restart_only_diff};
    use crate::policy::CompiledPolicy;

    #[derive(Debug, Clone)]
    pub struct RuntimeSnapshot {
        pub revision: u64,
        pub config: ResolvedConfig,
        pub compiled_policy: Arc<CompiledPolicy>,
    }

    impl RuntimeSnapshot {
        pub fn new(revision: u64, config: ResolvedConfig) -> Result<Self, ConfigError> {
            let compiled_policy = Arc::new(CompiledPolicy::compile(&config.policy_rules)?);
            Ok(Self {
                revision,
                config,
                compiled_policy,
            })
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ReloadOutcome {
        Reloaded {
            revision: u64,
            invalidated_state: bool,
        },
        RestartRequired {
            changed_keys: Vec<String>,
        },
    }

    pub type InvalidateCallback = Arc<dyn Fn() + Send + Sync>;

    pub struct ConfigReloader {
        config_path: PathBuf,
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        on_invalidate: std::sync::Mutex<Vec<InvalidateCallback>>,
    }

    impl ConfigReloader {
        pub fn new(config_path: PathBuf, snapshot: Arc<ArcSwap<RuntimeSnapshot>>) -> Self {
            Self {
                config_path,
                snapshot,
                on_invalidate: std::sync::Mutex::new(Vec::new()),
            }
        }

        pub fn add_invalidation_hook(&self, hook: InvalidateCallback) {
            self.on_invalidate.lock().unwrap().push(hook);
        }

        pub fn snapshot(&self) -> Arc<ArcSwap<RuntimeSnapshot>> {
            Arc::clone(&self.snapshot)
        }

        pub fn current(&self) -> Arc<RuntimeSnapshot> {
            self.snapshot.load_full()
        }

        pub fn reload(&self) -> Result<ReloadOutcome, ConfigError> {
            let candidate = load_config(&self.config_path)?;
            self.apply_candidate(candidate)
        }

        pub fn apply_candidate(
            &self,
            candidate: ResolvedConfig,
        ) -> Result<ReloadOutcome, ConfigError> {
            let current = self.snapshot.load_full();
            let restart_keys = restart_only_diff(&current.config, &candidate);
            if !restart_keys.is_empty() {
                return Ok(ReloadOutcome::RestartRequired {
                    changed_keys: restart_keys,
                });
            }

            let invalidated_state = current.config.policy_rules != candidate.policy_rules
                || current.config.agents != candidate.agents;
            let next_rev = current.revision + 1;
            let next = Arc::new(RuntimeSnapshot::new(next_rev, candidate)?);
            self.snapshot.store(next);

            if invalidated_state {
                let hooks: Vec<InvalidateCallback> = self.on_invalidate.lock().unwrap().clone();
                for hook in hooks {
                    hook();
                }
            }

            Ok(ReloadOutcome::Reloaded {
                revision: next_rev,
                invalidated_state,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use arc_swap::ArcSwap;
        use tempfile::tempdir;

        use super::{ConfigReloader, ReloadOutcome, RuntimeSnapshot};
        use crate::config::load_config;

        #[test]
        fn reload_swaps_dynamic_fields_and_invokes_invalidation_hook() {
            let dir = tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            let policy_dir = dir.path().join("policy.d");
            fs::create_dir_all(&policy_dir).unwrap();
            fs::write(
                &cfg_path,
                r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "allow-dev"
effect = "allow"
keys = ["proj/dev/*"]
"#,
            )
            .unwrap();

            let initial = load_config(&cfg_path).unwrap();
            let snapshot = Arc::new(ArcSwap::from_pointee(
                RuntimeSnapshot::new(1, initial).unwrap(),
            ));
            let reloader = ConfigReloader::new(cfg_path.clone(), Arc::clone(&snapshot));
            let invalidated = Arc::new(AtomicUsize::new(0));
            let invalidated_clone = Arc::clone(&invalidated);
            reloader.add_invalidation_hook(Arc::new(move || {
                invalidated_clone.fetch_add(1, Ordering::SeqCst);
            }));

            fs::write(
                policy_dir.join("10-deny.toml"),
                r#"
[[rules]]
id = "deny-prod"
effect = "deny"
keys = ["proj/prod/**"]
"#,
            )
            .unwrap();

            let outcome = reloader.reload().unwrap();
            assert_eq!(
                outcome,
                ReloadOutcome::Reloaded {
                    revision: 2,
                    invalidated_state: true,
                }
            );
            assert_eq!(reloader.current().config.policy_rules.len(), 2);
            assert_eq!(invalidated.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn reload_reports_restart_required_without_partial_swap() {
            let dir = tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            fs::write(
                &cfg_path,
                r#"
[daemon]
approval_timeout_secs = 60

[transport.http]
listen = "127.0.0.1:8787"
"#,
            )
            .unwrap();

            let initial = load_config(&cfg_path).unwrap();
            let snapshot = Arc::new(ArcSwap::from_pointee(
                RuntimeSnapshot::new(1, initial).unwrap(),
            ));
            let reloader = ConfigReloader::new(cfg_path.clone(), Arc::clone(&snapshot));
            let invalidated = Arc::new(AtomicUsize::new(0));
            let invalidated_clone = Arc::clone(&invalidated);
            reloader.add_invalidation_hook(Arc::new(move || {
                invalidated_clone.fetch_add(1, Ordering::SeqCst);
            }));

            fs::write(
                &cfg_path,
                r#"
[daemon]
approval_timeout_secs = 90

[transport.http]
listen = "127.0.0.1:9999"
"#,
            )
            .unwrap();

            let outcome = reloader.reload().unwrap();
            assert_eq!(
                outcome,
                ReloadOutcome::RestartRequired {
                    changed_keys: vec!["transport.http.listen".to_string()],
                }
            );
            assert_eq!(reloader.current().revision, 1);
            assert_eq!(reloader.current().config.daemon.approval_timeout_secs, 60);
            assert_eq!(invalidated.load(Ordering::SeqCst), 0);
        }

        #[test]
        fn invalid_reload_preserves_last_good_snapshot() {
            let dir = tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");
            fs::write(
                &cfg_path,
                r#"
[daemon]
approval_timeout_secs = 45
"#,
            )
            .unwrap();

            let initial = load_config(&cfg_path).unwrap();
            let snapshot = Arc::new(ArcSwap::from_pointee(
                RuntimeSnapshot::new(1, initial).unwrap(),
            ));
            let reloader = ConfigReloader::new(cfg_path.clone(), Arc::clone(&snapshot));

            fs::write(&cfg_path, "allow_all_keys = true\n").unwrap();
            assert!(reloader.reload().is_err());
            assert_eq!(reloader.current().revision, 1);
            assert_eq!(reloader.current().config.daemon.approval_timeout_secs, 45);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::{load_config, load_config_from_str};

    #[test]
    fn merges_lexically_sorted_drop_ins() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let policy_dir = dir.path().join("policy.d");
        fs::create_dir_all(&policy_dir).unwrap();
        fs::write(
            &cfg_path,
            r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "base"
effect = "ask"
keys = ["proj/*"]
"#,
        )
        .unwrap();
        fs::write(
            policy_dir.join("20-prod.toml"),
            r#"
[[rules]]
id = "prod"
effect = "deny"
keys = ["**/prod/**"]
"#,
        )
        .unwrap();
        fs::write(
            policy_dir.join("10-dev.toml"),
            r#"
[[rules]]
id = "dev"
effect = "allow"
keys = ["proj/dev/*"]
"#,
        )
        .unwrap();

        let cfg = load_config(&cfg_path).unwrap();
        let ids: Vec<&str> = cfg.policy_rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["base", "dev", "prod"]);
    }

    #[test]
    fn rejects_unknown_fields_in_base_and_drop_in() {
        let err = load_config_from_str("allow_all_keys = true\n", &[]).unwrap_err();
        assert!(err.to_string().contains("allow_all_keys"));

        let err = load_config_from_str(
            "",
            &[(
                "policy.d/bad.toml",
                "[[rules]]\nid = \"x\"\neffect = \"allow\"\nextra = 1\n",
            )],
        )
        .unwrap_err();
        assert!(err.to_string().contains("policy.d/bad.toml"));
    }

    #[test]
    fn rejects_invalid_glob_duplicate_rule_and_remote_http() {
        let err = load_config_from_str(
            r#"
[[policy.rules]]
id = "bad-glob"
effect = "allow"
keys = ["proj/[unclosed"]
"#,
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid glob"));

        let err = load_config_from_str(
            r#"
[[policy.rules]]
id = "dup"
effect = "allow"
"#,
            &[(
                "policy.d/dup.toml",
                "[[rules]]\nid = \"dup\"\neffect = \"deny\"\n",
            )],
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate policy rule id"));

        let err = load_config_from_str(
            r#"
[prompters.adapters.hook]
type = "http"
url = "https://example.com/ask"
"#,
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("loopback"));

        let err = load_config_from_str(
            r#"
[transport.http]
enabled = true
listen = "0.0.0.0:8787"
"#,
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("loopback"));
    }

    #[test]
    fn load_config_or_default_returns_fail_closed_defaults_when_missing() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("config.toml");

        assert!(matches!(
            load_config(&missing),
            Err(super::ConfigError::Io { .. })
        ));

        let (cfg, used_defaults) = super::load_config_or_default(&missing).unwrap();
        assert!(used_defaults);
        assert!(cfg.engines.is_empty());
        assert!(cfg.agents.is_empty());
        assert!(!cfg.transport.http.enabled);
        assert_eq!(cfg.prompters.default_chain, vec!["cli".to_string()]);
    }
}
