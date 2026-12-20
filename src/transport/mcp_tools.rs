use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use rmcp::ErrorData as McpError;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
    Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::daemon::DaemonCore;
use crate::engine::{is_reserved_attr_name, validate_custom_attributes};
use crate::kernel::{
    Action, ApprovalRequest, ApprovalTarget, AuditSink, BatchDecision, CallerIdentity,
    CharsetPreset, CreateSecretInput, Decision, ElicitationSession, EngineError, FieldSelector,
    GenerateSpec, PolicyEvaluator, PolicyTarget, PromptResult, SecretRef, SecretValue,
    UpdateSecretInput,
};
use crate::lease::{LeaseFormat, LeaseManager};
use crate::prompt::{ApprovalOutcome, PrompterChain};

pub struct McpContext {
    pub core: Arc<DaemonCore>,
    pub leases: Arc<LeaseManager>,
    pub caller: CallerIdentity,
    pub cancel: CancellationToken,
    pub elicitation_handle: Option<Arc<dyn ElicitationSession>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListKeysArgs {
    pub engine: String,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub prompt: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSecretArgs {
    #[serde(rename = "ref")]
    pub reference: String,
    pub value: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenerateSecretArgs {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub charset: Option<CharsetPreset>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeaseEntryArg {
    pub var: String,
    #[serde(rename = "ref")]
    pub reference: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MaterializeLeaseArgs {
    pub entries: Vec<LeaseEntryArg>,
    #[serde(default)]
    pub format: Option<LeaseFormat>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeLeaseArgs {
    pub lease_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSecretArgs {
    #[serde(rename = "ref")]
    pub reference: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSecretArgs {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteSecretArgs {
    #[serde(rename = "ref")]
    pub reference: String,
}

fn schema_obj<T: JsonSchema>() -> Arc<rmcp::model::JsonObject> {
    let v = serde_json::to_value(schemars::schema_for!(T)).unwrap_or_else(|_| json!({}));
    match v {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(rmcp::model::JsonObject::new()),
    }
}

pub fn all_tool_definitions() -> Vec<Tool> {
    vec![
        Tool::new(
            "list_keys",
            "List non-secret metadata for allowed keys",
            schema_obj::<ListKeysArgs>(),
        ),
        Tool::new(
            "create_secret",
            "Create a new secret entry without overwriting",
            schema_obj::<CreateSecretArgs>(),
        ),
        Tool::new(
            "generate_secret",
            "Generate and store a CSPRNG secret returning only its reference",
            schema_obj::<GenerateSecretArgs>(),
        ),
        Tool::new(
            "materialize_lease",
            "Materialize an ephemeral tmpfs lease file",
            schema_obj::<MaterializeLeaseArgs>(),
        ),
        Tool::new(
            "revoke_lease",
            "Zero and remove a caller-owned ephemeral lease",
            schema_obj::<RevokeLeaseArgs>(),
        ),
        Tool::new(
            "get_secret",
            "Read a single authorized secret field",
            schema_obj::<GetSecretArgs>(),
        ),
        Tool::new(
            "update_secret",
            "Partially update an existing secret entry",
            schema_obj::<UpdateSecretArgs>(),
        ),
        Tool::new(
            "delete_secret",
            "Delete an existing secret entry",
            schema_obj::<DeleteSecretArgs>(),
        ),
    ]
}

fn reject_fragment(parsed: &SecretRef, op: &str) -> Result<(), EngineError> {
    if parsed.has_explicit_field {
        return Err(EngineError::InvalidInput(format!(
            "{op} does not accept field fragments"
        )));
    }
    Ok(())
}

fn reject_reserved_field_attr(field: &FieldSelector) -> Result<(), EngineError> {
    if let FieldSelector::Attr(name) = field
        && is_reserved_attr_name(name)
    {
        return Err(EngineError::InvalidInput(
            "attribute name is reserved or forbidden".to_string(),
        ));
    }
    Ok(())
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, EngineError> {
    serde_json::from_value(args).map_err(|_| {
        // Avoid echoing rejected input values that may carry sensitive fields.
        EngineError::InvalidInput("invalid or forbidden tool arguments".to_string())
    })
}

async fn authorize_batch_with_prompt(
    ctx: &McpContext,
    action: Action,
    targets: &[PolicyTarget],
) -> Result<(), EngineError> {
    let snap = ctx.core.reloader.current();
    match ctx
        .core
        .policy
        .evaluate_batch_against_snapshot(&snap, &ctx.caller, action, targets, true)
    {
        BatchDecision::Allow { .. } => Ok(()),
        BatchDecision::Deny { reason, .. } => Err(EngineError::PolicyDenied(reason)),
        BatchDecision::Ask { unresolved, reason } => {
            let chain = PrompterChain::resolve(&snap.config, &ctx.core.registry, &ctx.caller.agent);
            let req = ApprovalRequest {
                approval_id: String::new(),
                agent: ctx.caller.agent.clone(),
                project: ctx
                    .caller
                    .verified_project
                    .as_ref()
                    .map(|p| p.display().to_string()),
                action,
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
                session_id: ctx.caller.session_id.clone(),
                elicitation_handle: ctx.elicitation_handle.clone(),
            };
            match ctx
                .core
                .approvals
                .ask(ctx.caller.clone(), req, chain, ctx.cancel.clone())
                .await?
            {
                ApprovalOutcome::Approved { .. } => {
                    if !ctx
                        .core
                        .policy
                        .recheck_targets_not_denied(&ctx.caller, action, targets)
                    {
                        return Err(EngineError::PolicyDenied(
                            "policy changed to deny during approval".into(),
                        ));
                    }
                    Ok(())
                }
                ApprovalOutcome::Denied { reason, .. } => Err(EngineError::PolicyDenied(reason)),
                ApprovalOutcome::Timeout { .. } => Err(EngineError::ApprovalTimeout),
                ApprovalOutcome::Cancelled { .. } => {
                    Err(EngineError::PolicyDenied("approval cancelled".into()))
                }
            }
        }
    }
}

pub async fn dispatch_tool(
    ctx: &McpContext,
    name: &str,
    args: Value,
) -> Result<Value, EngineError> {
    let start = std::time::Instant::now();
    let action = match name {
        "list_keys" => "list",
        "create_secret" => "create",
        "generate_secret" => "generate",
        "materialize_lease" => "lease",
        "revoke_lease" => "revoke_lease",
        "get_secret" => "read_raw",
        "update_secret" => "update",
        "delete_secret" => "delete",
        _ => "unknown",
    };
    let result = dispatch_tool_inner(ctx, name, args).await;
    let outcome = match &result {
        Ok(_) => "ok",
        Err(err) => err.code(),
    };
    let mut ev = crate::audit::make_event("access", outcome);
    ev.agent = Some(ctx.caller.agent.clone());
    ev.project = ctx
        .caller
        .verified_project
        .as_ref()
        .map(|p| p.display().to_string());
    ev.transport = Some(ctx.caller.transport.clone());
    ev.action = Some(action.to_string());
    ev.latency_ms = Some(start.elapsed().as_millis() as u64);
    ctx.core.audit.record(ev);
    result
}

async fn dispatch_tool_inner(
    ctx: &McpContext,
    name: &str,
    args: Value,
) -> Result<Value, EngineError> {
    match name {
        "list_keys" => {
            let a: ListKeysArgs = parse_args(args)?;
            let engine =
                ctx.core.registry.engine(&a.engine).ok_or_else(|| {
                    EngineError::NotFound(format!("engine '{}' not found", a.engine))
                })?;
            let pattern = a.pattern.as_deref().unwrap_or("**");
            let candidates = engine.list(a.pattern.as_deref()).await?;
            let filtered = ctx
                .core
                .policy
                .filter_list(&ctx.caller, &a.engine, pattern, candidates);

            let mut results = filtered.allowed;
            if !filtered.ask.is_empty() && a.prompt.unwrap_or(true) {
                let snap = ctx.core.reloader.current();
                let chain =
                    PrompterChain::resolve(&snap.config, &ctx.core.registry, &ctx.caller.agent);
                let req = ApprovalRequest {
                    approval_id: String::new(),
                    agent: ctx.caller.agent.clone(),
                    project: ctx
                        .caller
                        .verified_project
                        .as_ref()
                        .map(|p| p.display().to_string()),
                    action: Action::List,
                    targets: filtered
                        .ask
                        .iter()
                        .map(|m| ApprovalTarget {
                            engine: a.engine.clone(),
                            key_path: m.key_path.clone(),
                            field: None,
                        })
                        .collect(),
                    pattern: Some(pattern.to_string()),
                    reason: filtered
                        .reason
                        .unwrap_or_else(|| "list scope requires approval".into()),
                    timeout_secs: snap.config.daemon.approval_timeout_secs,
                    session_id: ctx.caller.session_id.clone(),
                    elicitation_handle: ctx.elicitation_handle.clone(),
                };
                match ctx
                    .core
                    .approvals
                    .ask(ctx.caller.clone(), req, chain, ctx.cancel.clone())
                    .await?
                {
                    ApprovalOutcome::Approved { .. } => {
                        let recheck = ctx.core.policy.filter_list(
                            &ctx.caller,
                            &a.engine,
                            pattern,
                            filtered.ask,
                        );
                        results.extend(recheck.allowed);
                        results.extend(recheck.ask);
                    }
                    ApprovalOutcome::Denied { .. }
                    | ApprovalOutcome::Timeout { .. }
                    | ApprovalOutcome::Cancelled { .. } => {}
                }
            }
            Ok(json!({ "keys": results }))
        }
        "create_secret" => {
            let a: CreateSecretArgs = parse_args(args)?;
            let parsed = SecretRef::parse(&a.reference)?;
            reject_fragment(&parsed, "create_secret")?;
            validate_custom_attributes(&a.attributes)?;

            let mut targets = vec![PolicyTarget {
                engine: parsed.engine.clone(),
                key_path: parsed.key_path.clone(),
                field: Some(FieldSelector::Secret),
            }];
            if a.username.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Username),
                });
            }
            if a.url.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Url),
                });
            }
            for k in a.attributes.keys() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Attr(k.clone())),
                });
            }
            authorize_batch_with_prompt(ctx, Action::Create, &targets).await?;

            let engine = ctx
                .core
                .registry
                .engine(&parsed.engine)
                .ok_or_else(|| EngineError::NotFound("engine not found".into()))?;
            let meta = engine
                .create(CreateSecretInput {
                    key_path: parsed.key_path,
                    secret: SecretValue::new(a.value),
                    username: a.username,
                    url: a.url,
                    attributes: a.attributes,
                })
                .await?;
            Ok(serde_json::to_value(meta).unwrap())
        }
        "generate_secret" => {
            let a: GenerateSecretArgs = parse_args(args)?;
            let parsed = SecretRef::parse(&a.reference)?;
            reject_fragment(&parsed, "generate_secret")?;
            validate_custom_attributes(&a.attributes)?;

            let mut targets = vec![PolicyTarget {
                engine: parsed.engine.clone(),
                key_path: parsed.key_path.clone(),
                field: Some(FieldSelector::Secret),
            }];
            if a.username.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Username),
                });
            }
            if a.url.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Url),
                });
            }
            for k in a.attributes.keys() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Attr(k.clone())),
                });
            }
            authorize_batch_with_prompt(ctx, Action::Create, &targets).await?;

            let engine = ctx
                .core
                .registry
                .engine(&parsed.engine)
                .ok_or_else(|| EngineError::NotFound("engine not found".into()))?;
            let info = engine
                .generate(GenerateSpec {
                    key_path: parsed.key_path,
                    length: a.length.unwrap_or(32),
                    charset: a.charset.unwrap_or_default(),
                    username: a.username,
                    url: a.url,
                    attributes: a.attributes,
                })
                .await?;
            Ok(serde_json::to_value(info).unwrap())
        }
        "materialize_lease" => {
            let a: MaterializeLeaseArgs = parse_args(args)?;
            if a.entries.is_empty() {
                return Err(EngineError::InvalidInput(
                    "materialize_lease requires at least one entry".into(),
                ));
            }
            let format = a.format.unwrap_or(LeaseFormat::Env);
            let mut parsed_entries = Vec::with_capacity(a.entries.len());
            let mut targets = Vec::with_capacity(a.entries.len());
            for entry in &a.entries {
                let parsed = SecretRef::parse(&entry.reference)?;
                reject_reserved_field_attr(&parsed.field)?;
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(parsed.field.clone()),
                });
                parsed_entries.push((entry.var.clone(), parsed));
            }
            authorize_batch_with_prompt(ctx, Action::Lease, &targets).await?;
            if ctx.cancel.is_cancelled() {
                return Err(EngineError::PolicyDenied("session or token revoked".into()));
            }

            let mut resolved = Vec::with_capacity(parsed_entries.len());
            for (var, parsed) in parsed_entries {
                let engine = ctx
                    .core
                    .registry
                    .engine(&parsed.engine)
                    .ok_or_else(|| EngineError::NotFound("engine not found".into()))?;
                let val = engine.get(&parsed.key_path, &parsed.field).await?;
                resolved.push((var, parsed.canonical_uri(), val));
            }
            if ctx.cancel.is_cancelled() {
                return Err(EngineError::PolicyDenied("session or token revoked".into()));
            }
            let info = ctx.leases.materialize(
                &ctx.caller.agent,
                ctx.caller.session_id.clone(),
                ctx.caller.token_id.clone(),
                &resolved,
                format,
                a.ttl_secs,
            )?;
            Ok(serde_json::to_value(info).unwrap())
        }
        "revoke_lease" => {
            let a: RevokeLeaseArgs = parse_args(args)?;
            ctx.leases.revoke(
                &a.lease_id,
                &ctx.caller.agent,
                ctx.caller.session_id.as_deref(),
            )?;
            Ok(json!({ "revoked": a.lease_id }))
        }
        "get_secret" => {
            let a: GetSecretArgs = parse_args(args)?;
            let parsed = SecretRef::parse(&a.reference)?;
            reject_reserved_field_attr(&parsed.field)?;
            let target = PolicyTarget {
                engine: parsed.engine.clone(),
                key_path: parsed.key_path.clone(),
                field: Some(parsed.field.clone()),
            };
            authorize_batch_with_prompt(ctx, Action::ReadRaw, &[target]).await?;
            if ctx.cancel.is_cancelled() {
                return Err(EngineError::PolicyDenied("session or token revoked".into()));
            }
            let engine = ctx
                .core
                .registry
                .engine(&parsed.engine)
                .ok_or_else(|| EngineError::NotFound("engine not found".into()))?;
            let val = engine.get(&parsed.key_path, &parsed.field).await?;
            if ctx.cancel.is_cancelled() {
                return Err(EngineError::PolicyDenied("session or token revoked".into()));
            }
            Ok(json!({
                "ref": parsed.canonical_uri(),
                "field": parsed.field.as_canonical(),
                "value": val.expose(),
            }))
        }
        "update_secret" => {
            let a: UpdateSecretArgs = parse_args(args)?;
            let parsed = SecretRef::parse(&a.reference)?;
            reject_fragment(&parsed, "update_secret")?;
            validate_custom_attributes(&a.attributes)?;
            if a.value.is_none()
                && a.username.is_none()
                && a.url.is_none()
                && a.label.is_none()
                && a.attributes.is_empty()
            {
                return Err(EngineError::InvalidInput("update patch is empty".into()));
            }
            let mut targets = Vec::new();
            if a.value.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Secret),
                });
            }
            if a.username.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Username),
                });
            }
            if a.url.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Url),
                });
            }
            if a.label.is_some() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: None,
                });
            }
            for k in a.attributes.keys() {
                targets.push(PolicyTarget {
                    engine: parsed.engine.clone(),
                    key_path: parsed.key_path.clone(),
                    field: Some(FieldSelector::Attr(k.clone())),
                });
            }
            authorize_batch_with_prompt(ctx, Action::Update, &targets).await?;
            let engine = ctx
                .core
                .registry
                .engine(&parsed.engine)
                .ok_or_else(|| EngineError::NotFound("engine not found".into()))?;
            let meta = engine
                .update(UpdateSecretInput {
                    key_path: parsed.key_path,
                    secret: a.value.map(SecretValue::new),
                    username: a.username,
                    url: a.url,
                    label: a.label,
                    attributes: a.attributes,
                })
                .await?;
            Ok(serde_json::to_value(meta).unwrap())
        }
        "delete_secret" => {
            let a: DeleteSecretArgs = parse_args(args)?;
            let parsed = SecretRef::parse(&a.reference)?;
            reject_fragment(&parsed, "delete_secret")?;
            let target = PolicyTarget {
                engine: parsed.engine.clone(),
                key_path: parsed.key_path.clone(),
                field: None,
            };
            let snap = ctx.core.reloader.current();
            if snap
                .compiled_policy
                .evaluate_rules(
                    &ctx.caller,
                    &target.engine,
                    Action::Delete,
                    &target.key_path,
                    None,
                )
                .decision
                == Decision::Deny
            {
                return Err(EngineError::PolicyDenied("delete denied by policy".into()));
            }
            authorize_batch_with_prompt(ctx, Action::Delete, &[target]).await?;
            let engine = ctx
                .core
                .registry
                .engine(&parsed.engine)
                .ok_or_else(|| EngineError::NotFound("engine not found".into()))?;
            engine.delete(&parsed.key_path).await?;
            Ok(json!({ "deleted": parsed.canonical_entry_uri() }))
        }
        _ => Err(EngineError::InvalidInput(format!("unknown tool '{name}'"))),
    }
}

#[derive(Clone)]
pub struct HttpAuthContext {
    pub agent: String,
    pub token_id: String,
    pub session_id: Option<String>,
    pub explicit_project: Option<PathBuf>,
    pub cancel: CancellationToken,
}

#[derive(Clone)]
pub struct KKeeperMcpServer {
    pub core: Arc<DaemonCore>,
    pub leases: Arc<LeaseManager>,
    pub fixed_caller: Option<CallerIdentity>,
    pub cancel: CancellationToken,
}

impl KKeeperMcpServer {
    fn make_elicitation_handle(
        &self,
        agent: &str,
        context: &RequestContext<RoleServer>,
    ) -> Option<Arc<dyn ElicitationSession>> {
        let snap = self.core.reloader.current();
        let chain_ids = snap
            .config
            .agents
            .get(agent)
            .and_then(|a| a.prompter_chain.as_deref())
            .unwrap_or(&snap.config.prompters.default_chain);
        let allowed = chain_ids.iter().any(|id| {
            matches!(
                snap.config.prompters.adapters.get(id),
                Some(crate::config::PrompterAdapterConfig::McpElicitation)
            )
        });
        if !allowed {
            return None;
        }
        let client_supports = context
            .client_capabilities()
            .is_some_and(|c| c.elicitation.is_some());
        if !client_supports {
            return None;
        }
        Some(Arc::new(PeerElicitation {
            peer: context.peer.clone(),
        }))
    }
}

struct PeerElicitation {
    peer: rmcp::service::Peer<RoleServer>,
}

impl ElicitationSession for PeerElicitation {
    fn elicit<'a>(
        &'a self,
        req: &'a ApprovalRequest,
        cancel: CancellationToken,
    ) -> crate::kernel::BoxFuture<'a, PromptResult> {
        let msg = crate::prompt::format_approval_summary(req, false);
        Box::pin(async move {
            let schema = rmcp::model::ElicitationSchema::builder()
                .required_property(
                    "decision",
                    rmcp::model::PrimitiveSchemaDefinition::Enum(
                        rmcp::model::EnumSchema::builder(vec![
                            "deny".to_string(),
                            "allow_once".to_string(),
                            "allow_ttl_15m".to_string(),
                        ])
                        .build(),
                    ),
                )
                .build();
            let Ok(schema) = schema else {
                return PromptResult::Unavailable;
            };
            let params = rmcp::model::ElicitRequestParams::FormElicitationParams {
                meta: None,
                message: msg,
                requested_schema: schema,
            };
            let res = tokio::select! {
                _ = cancel.cancelled() => return PromptResult::Cancelled,
                r = self.peer.create_elicitation(params) => r,
            };
            match res {
                Ok(elicit) => match elicit.action {
                    rmcp::model::ElicitationAction::Accept => {
                        let d = elicit
                            .content
                            .as_ref()
                            .and_then(|v| v.get("decision"))
                            .and_then(|v| v.as_str());
                        match d {
                            Some("allow_once") => PromptResult::AllowOnce,
                            Some("allow_ttl_15m") => PromptResult::AllowTtl(900),
                            _ => PromptResult::Deny,
                        }
                    }
                    rmcp::model::ElicitationAction::Decline
                    | rmcp::model::ElicitationAction::Cancel
                    | _ => PromptResult::Deny,
                },
                Err(_) => PromptResult::Unavailable,
            }
        })
    }
}

impl rmcp::ServerHandler for KKeeperMcpServer {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2025_06_18, ProtocolVersion::V_2025_03_26])
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("kkeeper", env!("CARGO_PKG_VERSION")))
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        std::future::ready(Ok(ListToolsResult::with_all_items(all_tool_definitions())))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let (caller, cancel) = if let Some(fixed) = &self.fixed_caller {
            (fixed.clone(), self.cancel.clone())
        } else if let Some(http_ctx) = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<HttpAuthContext>())
            .or_else(|| context.extensions.get::<HttpAuthContext>())
        {
            let mut verified = http_ctx.explicit_project.clone();
            if verified.is_none()
                && context
                    .client_capabilities()
                    .is_some_and(|c| c.roots.is_some())
            {
                #[allow(deprecated)]
                if let Ok(roots_res) = context.peer.list_roots().await {
                    let snap = self.core.reloader.current();
                    let allowed = snap
                        .config
                        .agents
                        .get(&http_ctx.agent)
                        .map(|a| a.allowed_projects.as_slice())
                        .unwrap_or(&[]);
                    verified = reconcile_http_roots(&roots_res.roots, allowed);
                }
            }
            (
                CallerIdentity {
                    agent: http_ctx.agent.clone(),
                    verified_project: verified,
                    transport: "http".into(),
                    session_id: http_ctx.session_id.clone(),
                    token_id: Some(http_ctx.token_id.clone()),
                    pid: None,
                    uid: None,
                },
                http_ctx.cancel.clone(),
            )
        } else {
            let err =
                json!({"code": "PolicyDenied", "message": "missing authenticated caller context"});
            return Ok(CallToolResult::error(vec![ContentBlock::text(err.to_string())]).into());
        };

        let elicitation_handle = self.make_elicitation_handle(&caller.agent, &context);
        let ctx = McpContext {
            core: Arc::clone(&self.core),
            leases: Arc::clone(&self.leases),
            caller,
            cancel,
            elicitation_handle,
        };
        let args = Value::Object(request.arguments.unwrap_or_default());
        let res = match dispatch_tool(&ctx, &request.name, args).await {
            Ok(val) => CallToolResult::success(vec![ContentBlock::text(val.to_string())]),
            Err(err) => {
                let payload = json!({
                    "code": err.code(),
                    "message": err.to_string(),
                });
                CallToolResult::error(vec![ContentBlock::text(payload.to_string())])
            }
        };
        Ok(res.into())
    }
}

#[allow(deprecated)]
pub fn reconcile_http_roots(
    roots: &[rmcp::model::Root],
    allowed_projects: &[PathBuf],
) -> Option<PathBuf> {
    if allowed_projects.is_empty() {
        return None;
    }
    let mut matched = Vec::new();
    for root in roots {
        let raw = root.uri.strip_prefix("file://").unwrap_or(&root.uri);
        let norm = crate::config::normalize_project_path(raw);
        for allowed in allowed_projects {
            if norm == *allowed || norm.starts_with(allowed) {
                if !matched.contains(&norm) {
                    matched.push(norm.clone());
                }
                break;
            }
        }
    }
    if matched.len() == 1 {
        Some(matched.remove(0))
    } else {
        None
    }
}

#[derive(Debug, Serialize)]
pub struct ToolErrorBody {
    pub code: &'static str,
    pub message: String,
}
