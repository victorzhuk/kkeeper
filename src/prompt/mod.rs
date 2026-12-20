pub mod chain;
pub mod command;
pub mod desktop;
pub mod elicitation;
pub mod http;
pub mod notify;
pub mod queue;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::config::PrompterAdapterConfig;
use crate::kernel::{
    Action, ApprovalRequest, ApprovalTarget, Factories, FieldSelector, PromptResult, RegistryError,
};

pub use chain::{ChainOutcome, PrompterChain};
pub use desktop::{EnvLookup, SystemEnv};
pub use queue::{
    ApprovalOutcome, ApprovalQueue, PendingApprovalSummary, ResolveDecision, ResolveError,
};

pub const WIRE_VERSION: u32 = 1;
pub const MINIMAL_ENV_KEYS: &[&str] = &[
    "PATH",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];

#[derive(Debug, Clone, Serialize)]
pub struct WireApprovalRequest {
    pub version: u32,
    pub approval_id: String,
    pub agent: String,
    pub project: Option<String>,
    pub action: Action,
    pub targets: Vec<WireApprovalTarget>,
    pub pattern: Option<String>,
    pub reason: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireApprovalTarget {
    pub engine: String,
    pub key_path: String,
    pub field: Option<FieldSelector>,
}

impl From<&ApprovalRequest> for WireApprovalRequest {
    fn from(req: &ApprovalRequest) -> Self {
        Self {
            version: WIRE_VERSION,
            approval_id: req.approval_id.clone(),
            agent: req.agent.clone(),
            project: req.project.clone(),
            action: req.action,
            targets: req
                .targets
                .iter()
                .map(|t| WireApprovalTarget {
                    engine: t.engine.clone(),
                    key_path: t.key_path.clone(),
                    field: t.field.clone(),
                })
                .collect(),
            pattern: req.pattern.clone(),
            reason: req.reason.clone(),
            timeout_secs: req.timeout_secs,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireApprovalResponse {
    version: u32,
    decision: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

pub fn parse_wire_response(bytes: &[u8]) -> Result<PromptResult, String> {
    let parsed: WireApprovalResponse =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid response JSON: {e}"))?;
    if parsed.version != WIRE_VERSION {
        return Err(format!("unsupported response version {}", parsed.version));
    }
    match parsed.decision.as_str() {
        "deny" => Ok(PromptResult::Deny),
        "allow_once" => Ok(PromptResult::AllowOnce),
        "allow_ttl" => match parsed.ttl_secs {
            Some(secs) if secs > 0 => Ok(PromptResult::AllowTtl(secs)),
            _ => Err("allow_ttl requires positive integer ttl_secs".to_string()),
        },
        other => Err(format!("unknown decision '{other}'")),
    }
}

pub fn escape_markup(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

pub fn sanitize_plain(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub fn format_approval_summary(req: &ApprovalRequest, escape_for_markup: bool) -> String {
    let clean = |s: &str| {
        if escape_for_markup {
            escape_markup(s)
        } else {
            sanitize_plain(s)
        }
    };
    let project = req.project.as_deref().unwrap_or("<unverified>");
    let mut lines = vec![
        format!("Agent: {}", clean(&req.agent)),
        format!("Project: {}", clean(project)),
        format!("Action: {}", req.action),
    ];
    if let Some(pat) = &req.pattern {
        lines.push(format!("Pattern: {}", clean(pat)));
    }
    for t in &req.targets {
        lines.push(format_target_line(t, escape_for_markup));
    }
    if !req.reason.is_empty() {
        lines.push(format!("Reason: {}", clean(&req.reason)));
    }
    lines.join("\n")
}

fn format_target_line(t: &ApprovalTarget, escape_for_markup: bool) -> String {
    let clean = |s: &str| {
        if escape_for_markup {
            escape_markup(s)
        } else {
            sanitize_plain(s)
        }
    };
    match &t.field {
        Some(f) => format!(
            "Target: {}:{}:#{}",
            clean(&t.engine),
            clean(&t.key_path),
            clean(&f.as_canonical())
        ),
        None => format!("Target: {}:{}", clean(&t.engine), clean(&t.key_path)),
    }
}

pub fn register_builtin_prompter_factories(factories: &mut Factories) -> Result<(), RegistryError> {
    let modal_lock = Arc::new(AsyncMutex::new(()));
    let env: Arc<dyn EnvLookup> = Arc::new(SystemEnv);

    let rofi_lock = Arc::clone(&modal_lock);
    let rofi_env = Arc::clone(&env);
    factories.register_prompter(
        "rofi",
        Arc::new(move |id, cfg| match cfg {
            PrompterAdapterConfig::Rofi(c) => Ok(Arc::new(desktop::DesktopPrompter::rofi(
                id.to_string(),
                c.binary.clone(),
                Arc::clone(&rofi_lock),
                Arc::clone(&rofi_env),
            ))),
            _ => Err("prompter config mismatch for rofi".into()),
        }),
    )?;

    let zenity_lock = Arc::clone(&modal_lock);
    let zenity_env = Arc::clone(&env);
    factories.register_prompter(
        "zenity",
        Arc::new(move |id, cfg| match cfg {
            PrompterAdapterConfig::Zenity(c) => Ok(Arc::new(desktop::DesktopPrompter::zenity(
                id.to_string(),
                c.binary.clone(),
                Arc::clone(&zenity_lock),
                Arc::clone(&zenity_env),
            ))),
            _ => Err("prompter config mismatch for zenity".into()),
        }),
    )?;

    factories.register_prompter(
        "dbus-notify",
        Arc::new(|id, cfg| match cfg {
            PrompterAdapterConfig::DbusNotify => Ok(Arc::new(notify::DbusNotifyPrompter::session(
                id.to_string(),
            ))),
            _ => Err("prompter config mismatch for dbus-notify".into()),
        }),
    )?;

    factories.register_prompter(
        "mcp-elicitation",
        Arc::new(|id, cfg| match cfg {
            PrompterAdapterConfig::McpElicitation => Ok(Arc::new(
                elicitation::McpElicitationPrompter::new(id.to_string()),
            )),
            _ => Err("prompter config mismatch for mcp-elicitation".into()),
        }),
    )?;

    factories.register_prompter(
        "command",
        Arc::new(|id, cfg| match cfg {
            PrompterAdapterConfig::Command(c) => Ok(Arc::new(command::CommandPrompter::new(
                id.to_string(),
                c.clone(),
            ))),
            _ => Err("prompter config mismatch for command".into()),
        }),
    )?;

    factories.register_prompter(
        "http",
        Arc::new(|id, cfg| match cfg {
            PrompterAdapterConfig::Http(c) => http::HttpPrompter::new(id.to_string(), c.clone())
                .map(|p| Arc::new(p) as Arc<dyn crate::kernel::Prompter>),
            _ => Err("prompter config mismatch for http".into()),
        }),
    )?;

    Ok(())
}
