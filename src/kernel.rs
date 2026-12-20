use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub use registry::{Factories, Registry, RegistryError};
pub use secret::SecretValue;
pub use secret_ref::{FieldSelector, SecretRef, validate_engine_id, validate_key_path};

pub mod secret {
    use std::fmt;

    use zeroize::{Zeroize, Zeroizing};

    #[derive(Clone, PartialEq, Eq)]
    pub struct SecretValue(Zeroizing<String>);

    impl SecretValue {
        pub fn new(value: impl Into<String>) -> Self {
            Self(Zeroizing::new(value.into()))
        }

        pub fn expose(&self) -> &str {
            self.0.as_str()
        }

        pub fn as_bytes(&self) -> &[u8] {
            self.0.as_bytes()
        }

        pub fn len(&self) -> usize {
            self.0.len()
        }

        pub fn is_empty(&self) -> bool {
            self.0.is_empty()
        }

        pub fn zeroize_now(&mut self) {
            self.0.zeroize();
        }
    }

    impl fmt::Debug for SecretValue {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("[REDACTED]")
        }
    }

    impl From<String> for SecretValue {
        fn from(value: String) -> Self {
            Self::new(value)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::SecretValue;

        #[test]
        fn debug_output_is_redacted() {
            let sentinel = "super-secret-sentinel-987654";
            let secret = SecretValue::new(sentinel);
            let rendered = format!("{secret:?}");
            assert_eq!(rendered, "[REDACTED]");
            assert!(!rendered.contains(sentinel));
        }

        #[test]
        fn zeroize_now_clears_buffer() {
            let mut secret = SecretValue::new("sensitive-payload");
            assert_eq!(secret.len(), 17);
            secret.zeroize_now();
            assert!(secret.is_empty());
        }
    }
}

pub mod secret_ref {
    use std::fmt;

    use serde::{Deserialize, Serialize};

    use super::EngineError;

    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum FieldSelector {
        Secret,
        Username,
        Url,
        Notes,
        Totp,
        Attr(String),
    }

    impl FieldSelector {
        pub fn parse(raw: &str) -> Result<Self, EngineError> {
            if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(EngineError::InvalidReference(
                    "invalid field selector".to_string(),
                ));
            }
            match raw {
                "secret" => Ok(Self::Secret),
                "username" => Ok(Self::Username),
                "url" => Ok(Self::Url),
                "notes" => Ok(Self::Notes),
                "totp" => Ok(Self::Totp),
                _ if raw.starts_with("attr:") => {
                    let name = &raw["attr:".len()..];
                    if name.is_empty()
                        || name.contains('#')
                        || name.chars().any(char::is_whitespace)
                    {
                        return Err(EngineError::InvalidReference(
                            "invalid custom attribute selector".to_string(),
                        ));
                    }
                    Ok(Self::Attr(name.to_string()))
                }
                _ => Err(EngineError::InvalidReference(format!(
                    "unsupported field selector: {raw}"
                ))),
            }
        }

        pub fn as_canonical(&self) -> String {
            match self {
                Self::Secret => "secret".to_string(),
                Self::Username => "username".to_string(),
                Self::Url => "url".to_string(),
                Self::Notes => "notes".to_string(),
                Self::Totp => "totp".to_string(),
                Self::Attr(name) => format!("attr:{name}"),
            }
        }
    }

    impl fmt::Display for FieldSelector {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.as_canonical())
        }
    }

    impl Serialize for FieldSelector {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&self.as_canonical())
        }
    }

    impl<'de> Deserialize<'de> for FieldSelector {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let s = String::deserialize(deserializer)?;
            Self::parse(&s).map_err(serde::de::Error::custom)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub struct SecretRef {
        pub engine: String,
        pub key_path: String,
        pub field: FieldSelector,
        pub has_explicit_field: bool,
    }

    impl SecretRef {
        pub fn parse(raw: &str) -> Result<Self, EngineError> {
            if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(EngineError::InvalidReference(
                    "reference contains control characters".to_string(),
                ));
            }
            let Some(rest) = raw.strip_prefix("kk://") else {
                return Err(EngineError::InvalidReference(
                    "reference must start with kk://".to_string(),
                ));
            };

            let (authority_and_path, field, has_explicit_field) = match rest.split_once('#') {
                Some((left, frag)) => {
                    if frag.contains('#') {
                        return Err(EngineError::InvalidReference(
                            "reference contains multiple '#' delimiters".to_string(),
                        ));
                    }
                    (left, FieldSelector::parse(frag)?, true)
                }
                None => (rest, FieldSelector::Secret, false),
            };

            let Some((engine, key_path)) = authority_and_path.split_once('/') else {
                return Err(EngineError::InvalidReference(
                    "reference must include engine and key path".to_string(),
                ));
            };

            validate_engine_id(engine)?;
            validate_key_path(key_path)?;

            Ok(Self {
                engine: engine.to_string(),
                key_path: key_path.to_string(),
                field,
                has_explicit_field,
            })
        }

        pub fn canonical_entry_uri(&self) -> String {
            format!("kk://{}/{}", self.engine, self.key_path)
        }

        pub fn canonical_uri(&self) -> String {
            if self.field == FieldSelector::Secret {
                self.canonical_entry_uri()
            } else {
                format!("kk://{}/{}#{}", self.engine, self.key_path, self.field)
            }
        }
    }

    pub fn validate_engine_id(engine: &str) -> Result<(), EngineError> {
        if engine.is_empty()
            || !engine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(EngineError::InvalidReference(
                "invalid engine identifier".to_string(),
            ));
        }
        Ok(())
    }

    pub fn validate_key_path(key_path: &str) -> Result<(), EngineError> {
        if key_path.is_empty() {
            return Err(EngineError::InvalidReference(
                "key path must not be empty".to_string(),
            ));
        }
        if key_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(EngineError::InvalidReference(
                "key path contains control characters".to_string(),
            ));
        }
        if key_path.starts_with('/') || key_path.ends_with('/') {
            return Err(EngineError::InvalidReference(
                "key path must not start or end with '/'".to_string(),
            ));
        }
        for segment in key_path.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(EngineError::InvalidReference(
                    "key path contains empty or traversal segment".to_string(),
                ));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::{FieldSelector, SecretRef};

        #[test]
        fn parses_valid_references() {
            let cases = [
                (
                    "kk://keepassxc/work/api/github",
                    "keepassxc",
                    "work/api/github",
                    FieldSelector::Secret,
                    false,
                ),
                (
                    "kk://keepassxc/work/api/github#username",
                    "keepassxc",
                    "work/api/github",
                    FieldSelector::Username,
                    true,
                ),
                (
                    "kk://gnome/service/token#url",
                    "gnome",
                    "service/token",
                    FieldSelector::Url,
                    true,
                ),
                (
                    "kk://gnome/service/token#notes",
                    "gnome",
                    "service/token",
                    FieldSelector::Notes,
                    true,
                ),
                (
                    "kk://keepassxc/service/token#totp",
                    "keepassxc",
                    "service/token",
                    FieldSelector::Totp,
                    true,
                ),
                (
                    "kk://keepassxc/service/token#attr:env",
                    "keepassxc",
                    "service/token",
                    FieldSelector::Attr("env".to_string()),
                    true,
                ),
            ];

            for (raw, engine, key_path, field, explicit) in cases {
                let parsed = SecretRef::parse(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
                assert_eq!(parsed.engine, engine);
                assert_eq!(parsed.key_path, key_path);
                assert_eq!(parsed.field, field);
                assert_eq!(parsed.has_explicit_field, explicit);
            }
        }

        #[test]
        fn rejects_adversarial_references() {
            let bad = [
                "",
                "http://keepassxc/a/b",
                "kk://keepassxc",
                "kk://keepassxc/",
                "kk:///a/b",
                "kk://keepassxc/work/../prod/db",
                "kk://keepassxc/./prod/db",
                "kk://keepassxc//root",
                "kk://keepassxc/a//b",
                "kk://keepassxc/a/b/",
                "kk://keepassxc/a/b\n",
                "kk://keepassxc/a/b\0c",
                "kk://keepassxc/work/token#password",
                "kk://keepassxc/work/token#attr:",
                "kk://keepassxc/work/token#attr:bad name",
                "kk://keepassxc/work/token#",
                "kk://keepassxc/work/token#username#extra",
                "kk://bad!engine/work/token",
            ];

            for raw in bad {
                let err = SecretRef::parse(raw).expect_err(&format!("expected error for {raw:?}"));
                assert_eq!(err.code(), "InvalidReference");
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    List,
    Inject,
    Lease,
    Create,
    ReadRaw,
    Update,
    Delete,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Inject => "inject",
            Self::Lease => "lease",
            Self::Create => "create",
            Self::ReadRaw => "read_raw",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }

    pub fn more_restrictive(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Ask, _) | (_, Self::Ask) => Self::Ask,
            _ => Self::Allow,
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineHealth {
    Ready,
    Locked,
    Unavailable,
}

impl EngineHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Locked => "locked",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub agent: String,
    pub verified_project: Option<PathBuf>,
    pub transport: String,
    pub session_id: Option<String>,
    pub token_id: Option<String>,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub key_path: String,
    pub reference: String,
    pub label: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub uuid: Option<String>,
    pub attr_names: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CreateSecretInput {
    pub key_path: String,
    pub secret: SecretValue,
    pub username: Option<String>,
    pub url: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct UpdateSecretInput {
    pub key_path: String,
    pub secret: Option<SecretValue>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub label: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CharsetPreset {
    Alphanumeric,
    AsciiSymbols,
    Hex,
    #[default]
    Base64url,
}

impl CharsetPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alphanumeric => "alphanumeric",
            Self::AsciiSymbols => "ascii_symbols",
            Self::Hex => "hex",
            Self::Base64url => "base64url",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GenerateSpec {
    pub key_path: String,
    pub length: usize,
    pub charset: CharsetPreset,
    pub username: Option<String>,
    pub url: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

impl Default for GenerateSpec {
    fn default() -> Self {
        Self {
            key_path: String::new(),
            length: 32,
            charset: CharsetPreset::Base64url,
            username: None,
            url: None,
            attributes: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedKeyInfo {
    #[serde(rename = "ref")]
    pub reference: String,
    pub engine: String,
    pub key_path: String,
    pub length: usize,
    pub charset: CharsetPreset,
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("{0}")]
    PolicyDenied(String),
    #[error("approval timed out")]
    ApprovalTimeout,
    #[error("{0}")]
    RateLimited(String),
    #[error("{0}")]
    AlreadyExists(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    KeystoreLocked(String),
    #[error("{0}")]
    InvalidReference(String),
    #[error("{0}")]
    InvalidInput(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Ambiguous(String),
    #[error("{0}")]
    OutcomeUnknown(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
}

impl EngineError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::PolicyDenied(_) => "PolicyDenied",
            Self::ApprovalTimeout => "ApprovalTimeout",
            Self::RateLimited(_) => "RateLimited",
            Self::AlreadyExists(_) => "AlreadyExists",
            Self::NotFound(_) => "NotFound",
            Self::KeystoreLocked(_) => "KeystoreLocked",
            Self::InvalidReference(_) => "InvalidReference",
            Self::InvalidInput(_) => "InvalidInput",
            Self::Unsupported(_) => "Unsupported",
            Self::Ambiguous(_) => "Ambiguous",
            Self::OutcomeUnknown(_) => "OutcomeUnknown",
            Self::Unavailable(_) | Self::Internal(_) => "Unavailable",
        }
    }
}

pub trait KeystoreEngine: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> &str;
    fn health(&self) -> BoxFuture<'_, EngineHealth>;
    fn list(&self, pattern: Option<&str>) -> BoxFuture<'_, Result<Vec<KeyMetadata>, EngineError>>;
    fn get(
        &self,
        key_path: &str,
        field: &FieldSelector,
    ) -> BoxFuture<'_, Result<SecretValue, EngineError>>;
    fn create(&self, input: CreateSecretInput) -> BoxFuture<'_, Result<KeyMetadata, EngineError>>;
    fn generate(&self, spec: GenerateSpec) -> BoxFuture<'_, Result<GeneratedKeyInfo, EngineError>>;
    fn update(&self, input: UpdateSecretInput) -> BoxFuture<'_, Result<KeyMetadata, EngineError>>;
    fn delete(&self, key_path: &str) -> BoxFuture<'_, Result<(), EngineError>>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalTarget {
    pub engine: String,
    pub key_path: String,
    pub field: Option<FieldSelector>,
}

pub trait ElicitationSession: Send + Sync {
    fn elicit<'a>(
        &'a self,
        req: &'a ApprovalRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, PromptResult>;
}

#[derive(Clone)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub agent: String,
    pub project: Option<String>,
    pub action: Action,
    pub targets: Vec<ApprovalTarget>,
    pub pattern: Option<String>,
    pub reason: String,
    pub timeout_secs: u64,
    pub session_id: Option<String>,
    pub elicitation_handle: Option<Arc<dyn ElicitationSession>>,
}

impl fmt::Debug for ApprovalRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRequest")
            .field("approval_id", &self.approval_id)
            .field("agent", &self.agent)
            .field("project", &self.project)
            .field("action", &self.action)
            .field("targets", &self.targets)
            .field("pattern", &self.pattern)
            .field("reason", &self.reason)
            .field("timeout_secs", &self.timeout_secs)
            .field("session_id", &self.session_id)
            .field("has_elicitation", &self.elicitation_handle.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptResult {
    AllowOnce,
    AllowTtl(u64),
    Deny,
    Unavailable,
    Error(String),
    Cancelled,
}

pub trait Prompter: Send + Sync {
    fn id(&self) -> &str;
    fn is_modal(&self) -> bool;
    fn fallthrough_on_error(&self) -> bool {
        false
    }
    fn prompt(
        &self,
        req: &ApprovalRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, PromptResult>;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GrantKey {
    Target {
        agent: String,
        project: PathBuf,
        engine: String,
        action: Action,
        key_path: String,
        field: Option<FieldSelector>,
    },
    ListScope {
        agent: String,
        project: PathBuf,
        engine: String,
        pattern: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    Once,
    Ttl(Duration),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSummary {
    pub id: String,
    pub agent: String,
    pub project: String,
    pub engine: String,
    pub action: Action,
    pub key_path: Option<String>,
    pub field: Option<FieldSelector>,
    pub pattern: Option<String>,
    pub once: bool,
    pub remaining_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyTarget {
    pub engine: String,
    pub key_path: String,
    pub field: Option<FieldSelector>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    pub decision: Decision,
    pub matched_rules: Vec<String>,
    pub grant_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchDecision {
    Allow {
        consumed_grants: Vec<String>,
    },
    Ask {
        unresolved: Vec<PolicyTarget>,
        reason: String,
    },
    Deny {
        target: PolicyTarget,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListFilterResult {
    pub allowed: Vec<KeyMetadata>,
    pub ask: Vec<KeyMetadata>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunTrace {
    pub decision: Decision,
    pub field: Option<FieldSelector>,
    pub matched_rules: Vec<String>,
    pub active_grant_id: Option<String>,
    pub default_reason: Option<String>,
    pub reason: String,
}

pub trait PolicyEvaluator: Send + Sync {
    fn evaluate(
        &self,
        caller: &CallerIdentity,
        engine: &str,
        action: Action,
        key_path: &str,
        field: Option<&FieldSelector>,
    ) -> PolicyDecision;

    fn evaluate_batch(
        &self,
        caller: &CallerIdentity,
        action: Action,
        targets: &[PolicyTarget],
    ) -> BatchDecision;

    fn filter_list(
        &self,
        caller: &CallerIdentity,
        engine: &str,
        pattern: &str,
        candidates: Vec<KeyMetadata>,
    ) -> ListFilterResult;

    fn dry_run(
        &self,
        caller: &CallerIdentity,
        engine: &str,
        action: Action,
        key_path: &str,
        field: Option<&FieldSelector>,
    ) -> DryRunTrace;

    fn insert_grant(&self, key: GrantKey, kind: GrantKind) -> Option<GrantSummary>;
    fn list_grants(&self) -> Vec<GrantSummary>;
    fn revoke_grant(&self, id: &str) -> bool;
    fn clear_grants(&self);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: String,
    pub event: String,
    pub request_id: Option<String>,
    pub agent: Option<String>,
    pub project: Option<String>,
    pub transport: Option<String>,
    pub engine: Option<String>,
    pub action: Option<String>,
    pub key_path: Option<String>,
    pub decision: Option<String>,
    pub matched_rule: Option<String>,
    pub outcome: String,
    pub latency_ms: Option<u64>,
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

pub mod registry {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use thiserror::Error;

    use super::{KeystoreEngine, Prompter};
    use crate::config::{EngineConfig, PrompterAdapterConfig, ResolvedConfig};

    #[derive(Debug, Error)]
    pub enum RegistryError {
        #[error("duplicate {kind} id: {id}")]
        DuplicateId { kind: &'static str, id: String },
        #[error("missing {kind} factory for type '{factory_type}' (component '{id}')")]
        MissingFactory {
            kind: &'static str,
            id: String,
            factory_type: String,
        },
        #[error("dangling {kind} reference '{reference}' in {context}")]
        DanglingReference {
            kind: &'static str,
            reference: String,
            context: String,
        },
        #[error("failed to build {kind} '{id}': {message}")]
        BuildFailed {
            kind: &'static str,
            id: String,
            message: String,
        },
    }

    pub type EngineFactoryFn =
        Arc<dyn Fn(&str, &EngineConfig) -> Result<Arc<dyn KeystoreEngine>, String> + Send + Sync>;
    pub type PrompterFactoryFn = Arc<
        dyn Fn(&str, &PrompterAdapterConfig) -> Result<Arc<dyn Prompter>, String> + Send + Sync,
    >;

    #[derive(Default, Clone)]
    pub struct Factories {
        engines: BTreeMap<String, EngineFactoryFn>,
        prompters: BTreeMap<String, PrompterFactoryFn>,
    }

    impl Factories {
        pub fn register_engine(
            &mut self,
            kind: impl Into<String>,
            factory: EngineFactoryFn,
        ) -> Result<(), RegistryError> {
            let kind = kind.into();
            if self.engines.contains_key(&kind) {
                return Err(RegistryError::DuplicateId {
                    kind: "engine_factory",
                    id: kind,
                });
            }
            self.engines.insert(kind, factory);
            Ok(())
        }

        pub fn register_prompter(
            &mut self,
            kind: impl Into<String>,
            factory: PrompterFactoryFn,
        ) -> Result<(), RegistryError> {
            let kind = kind.into();
            if self.prompters.contains_key(&kind) {
                return Err(RegistryError::DuplicateId {
                    kind: "prompter_factory",
                    id: kind,
                });
            }
            self.prompters.insert(kind, factory);
            Ok(())
        }

        pub fn engine_factory(&self, kind: &str) -> Option<&EngineFactoryFn> {
            self.engines.get(kind)
        }

        pub fn prompter_factory(&self, kind: &str) -> Option<&PrompterFactoryFn> {
            self.prompters.get(kind)
        }
    }

    #[derive(Default)]
    pub struct Registry {
        engines: BTreeMap<String, Arc<dyn KeystoreEngine>>,
        prompters: BTreeMap<String, Arc<dyn Prompter>>,
    }

    impl Registry {
        pub fn register_engine(
            &mut self,
            engine: Arc<dyn KeystoreEngine>,
        ) -> Result<(), RegistryError> {
            let id = engine.id().to_string();
            if self.engines.contains_key(&id) {
                return Err(RegistryError::DuplicateId { kind: "engine", id });
            }
            self.engines.insert(id, engine);
            Ok(())
        }

        pub fn register_prompter(
            &mut self,
            prompter: Arc<dyn Prompter>,
        ) -> Result<(), RegistryError> {
            let id = prompter.id().to_string();
            if self.prompters.contains_key(&id) {
                return Err(RegistryError::DuplicateId {
                    kind: "prompter",
                    id,
                });
            }
            self.prompters.insert(id, prompter);
            Ok(())
        }

        pub fn build(
            config: &ResolvedConfig,
            factories: &Factories,
        ) -> Result<Self, RegistryError> {
            let mut registry = Self::default();

            for (id, cfg) in &config.engines {
                let kind = cfg.kind();
                let Some(factory) = factories.engine_factory(kind) else {
                    return Err(RegistryError::MissingFactory {
                        kind: "engine",
                        id: id.clone(),
                        factory_type: kind.to_string(),
                    });
                };
                let engine = factory(id, cfg).map_err(|message| RegistryError::BuildFailed {
                    kind: "engine",
                    id: id.clone(),
                    message,
                })?;
                registry.register_engine(engine)?;
            }

            for (id, cfg) in &config.prompters.adapters {
                let kind = cfg.kind();
                let Some(factory) = factories.prompter_factory(kind) else {
                    return Err(RegistryError::MissingFactory {
                        kind: "prompter",
                        id: id.clone(),
                        factory_type: kind.to_string(),
                    });
                };
                let prompter = factory(id, cfg).map_err(|message| RegistryError::BuildFailed {
                    kind: "prompter",
                    id: id.clone(),
                    message,
                })?;
                registry.register_prompter(prompter)?;
            }

            registry.validate_references(config)?;
            Ok(registry)
        }

        pub fn validate_references(&self, config: &ResolvedConfig) -> Result<(), RegistryError> {
            let engine_ids: BTreeSet<&str> = self.engines.keys().map(String::as_str).collect();
            let prompter_ids: BTreeSet<&str> = self.prompters.keys().map(String::as_str).collect();

            for rule in &config.policy_rules {
                if let Some(engines) = &rule.engines {
                    for engine in engines {
                        if !engine_ids.contains(engine.as_str()) {
                            return Err(RegistryError::DanglingReference {
                                kind: "engine",
                                reference: engine.clone(),
                                context: format!("policy rule '{}'", rule.id),
                            });
                        }
                    }
                }
            }

            for id in &config.prompters.default_chain {
                if id != "cli" && !prompter_ids.contains(id.as_str()) {
                    return Err(RegistryError::DanglingReference {
                        kind: "prompter",
                        reference: id.clone(),
                        context: "prompters.default_chain".to_string(),
                    });
                }
            }

            for (agent, agent_cfg) in &config.agents {
                if let Some(chain) = &agent_cfg.prompter_chain {
                    for id in chain {
                        if id != "cli" && !prompter_ids.contains(id.as_str()) {
                            return Err(RegistryError::DanglingReference {
                                kind: "prompter",
                                reference: id.clone(),
                                context: format!("agents.{agent}.prompter_chain"),
                            });
                        }
                    }
                }
            }

            Ok(())
        }

        pub fn engine(&self, id: &str) -> Option<&Arc<dyn KeystoreEngine>> {
            self.engines.get(id)
        }

        pub fn engines(&self) -> &BTreeMap<String, Arc<dyn KeystoreEngine>> {
            &self.engines
        }

        pub fn prompter(&self, id: &str) -> Option<&Arc<dyn Prompter>> {
            self.prompters.get(id)
        }

        pub fn prompters(&self) -> &BTreeMap<String, Arc<dyn Prompter>> {
            &self.prompters
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;

        use tokio_util::sync::CancellationToken;

        use super::{Factories, Registry, RegistryError};
        use crate::config::load_config_from_str;
        use crate::kernel::{
            ApprovalRequest, BoxFuture, CreateSecretInput, EngineError, EngineHealth,
            FieldSelector, GenerateSpec, GeneratedKeyInfo, KeyMetadata, KeystoreEngine,
            PromptResult, Prompter, SecretValue, UpdateSecretInput,
        };

        struct DummyEngine {
            id: String,
            kind: String,
        }

        impl KeystoreEngine for DummyEngine {
            fn id(&self) -> &str {
                &self.id
            }
            fn kind(&self) -> &str {
                &self.kind
            }
            fn health(&self) -> BoxFuture<'_, EngineHealth> {
                Box::pin(async { EngineHealth::Unavailable })
            }
            fn list(
                &self,
                _pattern: Option<&str>,
            ) -> BoxFuture<'_, Result<Vec<KeyMetadata>, EngineError>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn get(
                &self,
                _key_path: &str,
                _field: &FieldSelector,
            ) -> BoxFuture<'_, Result<SecretValue, EngineError>> {
                Box::pin(async { Err(EngineError::NotFound("missing".into())) })
            }
            fn create(
                &self,
                _input: CreateSecretInput,
            ) -> BoxFuture<'_, Result<KeyMetadata, EngineError>> {
                Box::pin(async { Err(EngineError::Unsupported("stub".into())) })
            }
            fn generate(
                &self,
                _spec: GenerateSpec,
            ) -> BoxFuture<'_, Result<GeneratedKeyInfo, EngineError>> {
                Box::pin(async { Err(EngineError::Unsupported("stub".into())) })
            }
            fn update(
                &self,
                _input: UpdateSecretInput,
            ) -> BoxFuture<'_, Result<KeyMetadata, EngineError>> {
                Box::pin(async { Err(EngineError::Unsupported("stub".into())) })
            }
            fn delete(&self, _key_path: &str) -> BoxFuture<'_, Result<(), EngineError>> {
                Box::pin(async { Err(EngineError::Unsupported("stub".into())) })
            }
        }

        struct DummyPrompter {
            id: String,
            modal: bool,
        }

        impl Prompter for DummyPrompter {
            fn id(&self) -> &str {
                &self.id
            }
            fn is_modal(&self) -> bool {
                self.modal
            }
            fn prompt(
                &self,
                _req: &ApprovalRequest,
                _cancel: CancellationToken,
            ) -> BoxFuture<'_, PromptResult> {
                Box::pin(async { PromptResult::Unavailable })
            }
        }

        #[test]
        fn rejects_duplicate_engine_and_prompter_ids() {
            let mut reg = Registry::default();
            reg.register_engine(Arc::new(DummyEngine {
                id: "kp".into(),
                kind: "keepassxc".into(),
            }))
            .unwrap();
            let err = reg
                .register_engine(Arc::new(DummyEngine {
                    id: "kp".into(),
                    kind: "keepassxc".into(),
                }))
                .unwrap_err();
            assert!(matches!(
                err,
                RegistryError::DuplicateId { kind: "engine", .. }
            ));

            reg.register_prompter(Arc::new(DummyPrompter {
                id: "rofi".into(),
                modal: true,
            }))
            .unwrap();
            let err = reg
                .register_prompter(Arc::new(DummyPrompter {
                    id: "rofi".into(),
                    modal: true,
                }))
                .unwrap_err();
            assert!(matches!(
                err,
                RegistryError::DuplicateId {
                    kind: "prompter",
                    ..
                }
            ));
        }

        #[test]
        fn rejects_dangling_engine_and_prompter_references() {
            let mut factories = Factories::default();
            factories
                .register_engine(
                    "keepassxc",
                    Arc::new(|id, _| {
                        Ok(Arc::new(DummyEngine {
                            id: id.to_string(),
                            kind: "keepassxc".to_string(),
                        }))
                    }),
                )
                .unwrap();

            let mut cfg = load_config_from_str(
                r#"
[engines.keepassxc]
type = "keepassxc"
"#,
                &[],
            )
            .unwrap();
            cfg.policy_rules.push(crate::config::PolicyRuleConfig {
                id: "bad-engine".into(),
                effect: crate::kernel::Decision::Allow,
                agents: None,
                projects: None,
                engines: Some(vec!["missing".into()]),
                actions: None,
                fields: None,
                keys: None,
            });

            let err = match Registry::build(&cfg, &factories) {
                Ok(_) => panic!("expected dangling engine error"),
                Err(err) => err,
            };
            assert!(matches!(
                err,
                RegistryError::DanglingReference { kind: "engine", .. }
            ));

            let mut cfg = load_config_from_str(
                r#"
[engines.keepassxc]
type = "keepassxc"

[agents.omp]
"#,
                &[],
            )
            .unwrap();
            cfg.agents.get_mut("omp").unwrap().prompter_chain =
                Some(vec!["missing-prompter".into(), "cli".into()]);
            let err = match Registry::build(&cfg, &factories) {
                Ok(_) => panic!("expected dangling prompter error"),
                Err(err) => err,
            };
            assert!(matches!(
                err,
                RegistryError::DanglingReference {
                    kind: "prompter",
                    ..
                }
            ));
        }

        #[test]
        fn allows_implicit_cli_prompter() {
            let mut factories = Factories::default();
            factories
                .register_engine(
                    "keepassxc",
                    Arc::new(|id, _| {
                        Ok(Arc::new(DummyEngine {
                            id: id.to_string(),
                            kind: "keepassxc".to_string(),
                        }))
                    }),
                )
                .unwrap();

            let cfg = load_config_from_str(
                r#"
[engines.keepassxc]
type = "keepassxc"

[prompters]
default_chain = ["cli"]
"#,
                &[],
            )
            .unwrap();

            let reg = Registry::build(&cfg, &factories).unwrap();
            assert!(reg.engine("keepassxc").is_some());
        }
    }
}

pub fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("kkeeper");
    }
    home_dir().join(".local").join("state").join("kkeeper")
}

pub fn default_runtime_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("kkeeper");
    }
    let uid = rustix::process::geteuid().as_raw();
    PathBuf::from(format!("/run/user/{uid}/kkeeper"))
}

pub fn default_config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("kkeeper");
    }
    home_dir().join(".config").join("kkeeper")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn validate_non_empty_set(values: &[String], what: &str) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for v in values {
        if v.is_empty() {
            return Err(format!("{what} must not contain empty values"));
        }
        if !seen.insert(v.as_str()) {
            return Err(format!("{what} contains duplicate value '{v}'"));
        }
    }
    Ok(())
}
