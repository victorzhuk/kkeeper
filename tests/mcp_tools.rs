use std::fs;
use std::sync::Arc;

use kkeeper::config::KeepassxcConfig;
use kkeeper::daemon::{DaemonCore, SdNotify};
use kkeeper::engine::keepassxc::KeePassXcEngine;
use kkeeper::engine::secret_service::FakeSecretServiceTransport;
use kkeeper::kernel::{CallerIdentity, EngineError, Factories};
use kkeeper::lease::LeaseManager;
use kkeeper::transport::mcp_tools::{McpContext, all_tool_definitions, dispatch_tool};
use serde_json::json;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn all_eight_mcp_tools_enforce_policy_field_auth_and_sensitive_metadata() {
    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let cfg_path = dir.path().join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"

[engines.keepassxc]
type = "keepassxc"

[prompters]
default_chain = []

[agents.codex]

[[policy.rules]]
id = "allow-list-dev"
effect = "allow"
actions = ["list"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "deny-list-prod"
effect = "deny"
actions = ["list"]
keys = ["proj/prod/*"]

[[policy.rules]]
id = "allow-create-dev"
effect = "allow"
actions = ["create"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "allow-lease-dev"
effect = "allow"
actions = ["lease"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "allow-read-notes-only"
effect = "allow"
actions = ["read_raw"]
fields = ["notes"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "allow-read-username"
effect = "allow"
actions = ["read_raw"]
fields = ["username"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "allow-update-username"
effect = "allow"
actions = ["update"]
fields = ["username"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "deny-update-secret"
effect = "deny"
actions = ["update"]
fields = ["secret"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "field-delete-allow"
effect = "allow"
actions = ["delete"]
fields = ["username"]
keys = ["proj/dev/*"]
"#,
            runtime_dir.display(),
            state_dir.display()
        ),
    )
    .unwrap();

    let fake = Arc::new(FakeSecretServiceTransport::default());
    let mut seeded = std::collections::BTreeMap::new();
    seeded.insert("kkeeper_path".into(), "proj/dev/note-entry".into());
    seeded.insert("Notes".into(), "secret-note-val".into());
    seeded.insert("TOTP".into(), "123456".into());
    fake.seed_item("default", "note-entry", seeded, "pw-raw");

    let mut prod = std::collections::BTreeMap::new();
    prod.insert("kkeeper_path".into(), "proj/prod/top-secret".into());
    fake.seed_item("default", "prod", prod, "prod-pw");

    let fake_c = Arc::clone(&fake);
    let mut factories = Factories::default();
    factories
        .register_engine(
            "keepassxc",
            Arc::new(move |id, _| {
                Ok(Arc::new(KeePassXcEngine::new(
                    id.to_string(),
                    KeepassxcConfig {
                        collection: "default".into(),
                        strip_group_prefix: None,
                        recycle_bin_prefix: "/Recycle Bin/".into(),
                        unlock_timeout_secs: 5,
                    },
                    fake_c.clone(),
                )))
            }),
        )
        .unwrap();

    let core =
        Arc::new(DaemonCore::start(&cfg_path, &factories, SdNotify::from_raw(None, None)).unwrap());
    let leases = LeaseManager::open_and_sweep(&runtime_dir, true, 300, 3600).unwrap();
    let ctx = McpContext {
        core: Arc::clone(&core),
        leases: Arc::clone(&leases),
        caller: CallerIdentity {
            agent: "codex".into(),
            verified_project: Some(dir.path().to_path_buf()),
            transport: "uds".into(),
            session_id: Some("s1".into()),
            token_id: None,
            pid: None,
            uid: None,
        },
        cancel: CancellationToken::new(),
        elicitation_handle: None,
    };

    // Mutation schemas exclude notes/totp.
    let tools = all_tool_definitions();
    assert_eq!(tools.len(), 8);
    for name in ["create_secret", "update_secret"] {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        let props = tool
            .input_schema
            .get("properties")
            .unwrap()
            .as_object()
            .unwrap();
        assert!(!props.contains_key("notes"));
        assert!(!props.contains_key("totp"));
    }

    // Rejects notes/totp/reserved attribute in mutations.
    assert!(matches!(
        dispatch_tool(
            &ctx,
            "create_secret",
            json!({"ref": "kk://keepassxc/proj/dev/bad", "value": "x", "notes": "secret"})
        )
        .await,
        Err(EngineError::InvalidInput(_))
    ));
    assert!(matches!(
        dispatch_tool(
            &ctx,
            "create_secret",
            json!({"ref": "kk://keepassxc/proj/dev/bad", "value": "x", "attributes": {"kkeeper_path": "evil"}})
        )
        .await,
        Err(EngineError::InvalidInput(_))
    ));

    // generate_secret returns ref only, never secret bytes.
    let gen_out = dispatch_tool(
        &ctx,
        "generate_secret",
        json!({"ref": "kk://keepassxc/proj/dev/gen", "length": 32, "charset": "base64url"}),
    )
    .await
    .unwrap();
    assert_eq!(gen_out["ref"], "kk://keepassxc/proj/dev/gen");
    assert!(gen_out.get("value").is_none());

    // create_secret collision -> AlreadyExists.
    assert!(matches!(
        dispatch_tool(
            &ctx,
            "create_secret",
            json!({"ref": "kk://keepassxc/proj/dev/gen", "value": "dup"})
        )
        .await,
        Err(EngineError::AlreadyExists(_))
    ));

    // list_keys omits prod denied key silently.
    let listed = dispatch_tool(
        &ctx,
        "list_keys",
        json!({"engine": "keepassxc", "pattern": "proj/**", "prompt": false}),
    )
    .await
    .unwrap();
    let txt = listed.to_string();
    assert!(txt.contains("proj/dev/gen"));
    assert!(!txt.contains("proj/prod/top-secret"));

    // materialize_lease + revoke_lease.
    let lease = dispatch_tool(
        &ctx,
        "materialize_lease",
        json!({"entries": [{"var": "GEN", "ref": "kk://keepassxc/proj/dev/gen"}]}),
    )
    .await
    .unwrap();
    let lease_id = lease["lease_id"].as_str().unwrap().to_string();
    let lease_path = lease["path"].as_str().unwrap().to_string();
    assert!(std::path::Path::new(&lease_path).exists());
    dispatch_tool(&ctx, "revoke_lease", json!({"lease_id": lease_id}))
        .await
        .unwrap();
    assert!(!std::path::Path::new(&lease_path).exists());

    // Notes permission succeeds for notes, denies totp.
    let note = dispatch_tool(
        &ctx,
        "get_secret",
        json!({"ref": "kk://keepassxc/proj/dev/note-entry#notes"}),
    )
    .await
    .unwrap();
    assert_eq!(note["value"], "secret-note-val");
    assert!(matches!(
        dispatch_tool(
            &ctx,
            "get_secret",
            json!({"ref": "kk://keepassxc/proj/dev/note-entry#totp"}),
        )
        .await,
        Err(EngineError::PolicyDenied(_))
    ));

    // Mixed update patch with denied secret rejects entire patch.
    assert!(matches!(
        dispatch_tool(
            &ctx,
            "update_secret",
            json!({"ref": "kk://keepassxc/proj/dev/gen", "username": "newu", "value": "nope"})
        )
        .await,
        Err(EngineError::PolicyDenied(_))
    ));

    // Field-specific allow cannot delete whole entry.
    assert!(matches!(
        dispatch_tool(
            &ctx,
            "delete_secret",
            json!({"ref": "kk://keepassxc/proj/dev/gen"})
        )
        .await,
        Err(EngineError::PolicyDenied(_))
    ));
    assert!(
        core.registry
            .engine("keepassxc")
            .unwrap()
            .get("proj/dev/gen", &kkeeper::kernel::FieldSelector::Secret)
            .await
            .is_ok()
    );

    let audit_path = state_dir.join("audit.jsonl");
    assert!(audit_path.exists());
    let audit_text = fs::read_to_string(&audit_path).unwrap();
    assert!(!audit_text.trim().is_empty());
    for sentinel in ["pw-raw", "secret-note-val", "123456", "prod-pw"] {
        assert!(!audit_text.contains(sentinel));
    }
}

struct CountingPrompter {
    calls: Arc<std::sync::atomic::AtomicUsize>,
    block: Arc<std::sync::atomic::AtomicBool>,
}

impl kkeeper::kernel::Prompter for CountingPrompter {
    fn id(&self) -> &str {
        "mock"
    }

    fn is_modal(&self) -> bool {
        false
    }

    fn prompt(
        &self,
        _req: &kkeeper::kernel::ApprovalRequest,
        cancel: CancellationToken,
    ) -> kkeeper::kernel::BoxFuture<'_, kkeeper::kernel::PromptResult> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let should_block = self.block.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if should_block {
                cancel.cancelled().await;
                kkeeper::kernel::PromptResult::Cancelled
            } else {
                kkeeper::kernel::PromptResult::AllowOnce
            }
        })
    }
}

#[tokio::test]
async fn mcp_tools_mixed_list_lease_partial_patch_and_rate_limit() {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let cfg_path = dir.path().join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"
approval_timeout_secs = 30

[engines.keepassxc]
type = "keepassxc"

[prompters]
default_chain = ["mock"]
max_pending_approvals = 1

[prompters.adapters.mock]
type = "dbus-notify"

[agents.codex]

[[policy.rules]]
id = "allow-list-dev"
effect = "allow"
actions = ["list"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "ask-list-staging"
effect = "ask"
actions = ["list"]
keys = ["proj/staging/*"]

[[policy.rules]]
id = "deny-list-prod"
effect = "deny"
actions = ["list"]
keys = ["proj/prod/*"]

[[policy.rules]]
id = "allow-lease-dev"
effect = "allow"
actions = ["lease"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "ask-lease-staging"
effect = "ask"
actions = ["lease"]
keys = ["proj/staging/*"]

[[policy.rules]]
id = "deny-lease-prod"
effect = "deny"
actions = ["lease"]
keys = ["proj/prod/*"]

[[policy.rules]]
id = "allow-update-dev"
effect = "allow"
actions = ["update"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "allow-read-dev"
effect = "allow"
actions = ["read_raw"]
keys = ["proj/dev/*"]
"#,
            runtime_dir.display(),
            state_dir.display()
        ),
    )
    .unwrap();

    let fake = Arc::new(FakeSecretServiceTransport::default());
    let mut dev = BTreeMap::new();
    dev.insert("kkeeper_path".into(), "proj/dev/a".into());
    dev.insert("UserName".into(), "alice".into());
    dev.insert("env".into(), "dev".into());
    fake.seed_item("default", "dev-a", dev, "dev-secret");

    for name in ["s1", "s2", "s3"] {
        let mut st = BTreeMap::new();
        st.insert("kkeeper_path".into(), format!("proj/staging/{name}"));
        fake.seed_item("default", name, st, format!("staging-{name}-secret"));
    }

    let mut prod = BTreeMap::new();
    prod.insert("kkeeper_path".into(), "proj/prod/c".into());
    fake.seed_item("default", "prod-c", prod, "prod-secret");

    let prompt_calls = Arc::new(AtomicUsize::new(0));
    let prompt_block = Arc::new(AtomicBool::new(false));

    let fake_c = Arc::clone(&fake);
    let calls_c = Arc::clone(&prompt_calls);
    let block_c = Arc::clone(&prompt_block);
    let mut factories = Factories::default();
    factories
        .register_engine(
            "keepassxc",
            Arc::new(move |id, _| {
                Ok(Arc::new(KeePassXcEngine::new(
                    id.to_string(),
                    KeepassxcConfig {
                        collection: "default".into(),
                        strip_group_prefix: None,
                        recycle_bin_prefix: "/Recycle Bin/".into(),
                        unlock_timeout_secs: 5,
                    },
                    fake_c.clone(),
                )))
            }),
        )
        .unwrap();
    factories
        .register_prompter(
            "dbus-notify",
            Arc::new(move |_, _| {
                Ok(Arc::new(CountingPrompter {
                    calls: Arc::clone(&calls_c),
                    block: Arc::clone(&block_c),
                }))
            }),
        )
        .unwrap();

    let core =
        Arc::new(DaemonCore::start(&cfg_path, &factories, SdNotify::from_raw(None, None)).unwrap());
    let leases = LeaseManager::open_and_sweep(&runtime_dir, true, 300, 3600).unwrap();
    let ctx = McpContext {
        core: Arc::clone(&core),
        leases: Arc::clone(&leases),
        caller: CallerIdentity {
            agent: "codex".into(),
            verified_project: Some(dir.path().to_path_buf()),
            transport: "uds".into(),
            session_id: Some("s-mixed".into()),
            token_id: None,
            pid: None,
            uid: None,
        },
        cancel: CancellationToken::new(),
        elicitation_handle: None,
    };

    // Mixed list_keys with prompt=false skips prompter and returns only allow key.
    let no_prompt = dispatch_tool(
        &ctx,
        "list_keys",
        json!({"engine": "keepassxc", "pattern": "proj/**", "prompt": false}),
    )
    .await
    .unwrap();
    let no_prompt_txt = no_prompt.to_string();
    assert!(no_prompt_txt.contains("proj/dev/a"));
    assert!(!no_prompt_txt.contains("proj/staging/s1"));
    assert!(!no_prompt_txt.contains("proj/prod/c"));
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 0);

    // Mixed list_keys with prompt=true omits deny silently and prompts once.
    let with_prompt = dispatch_tool(
        &ctx,
        "list_keys",
        json!({"engine": "keepassxc", "pattern": "proj/**", "prompt": true}),
    )
    .await
    .unwrap();
    let with_prompt_txt = with_prompt.to_string();
    assert!(with_prompt_txt.contains("proj/dev/a"));
    assert!(with_prompt_txt.contains("proj/staging/s1"));
    assert!(!with_prompt_txt.contains("proj/prod/c"));
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);

    // materialize_lease with any deny aborts without prompt or files.
    prompt_calls.store(0, Ordering::SeqCst);
    let err = dispatch_tool(
        &ctx,
        "materialize_lease",
        json!({
            "entries": [
                {"var": "A", "ref": "kk://keepassxc/proj/dev/a"},
                {"var": "B", "ref": "kk://keepassxc/proj/staging/s1"},
                {"var": "C", "ref": "kk://keepassxc/proj/prod/c"}
            ]
        }),
    )
    .await;
    assert!(matches!(err, Err(EngineError::PolicyDenied(_))));
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(leases.active_count(), 0);

    // materialize_lease with three ask keys triggers exactly one batch prompt.
    let lease = dispatch_tool(
        &ctx,
        "materialize_lease",
        json!({
            "entries": [
                {"var": "S1", "ref": "kk://keepassxc/proj/staging/s1"},
                {"var": "S2", "ref": "kk://keepassxc/proj/staging/s2"},
                {"var": "S3", "ref": "kk://keepassxc/proj/staging/s3"}
            ]
        }),
    )
    .await
    .unwrap();
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);
    dispatch_tool(
        &ctx,
        "revoke_lease",
        json!({"lease_id": lease["lease_id"].as_str().unwrap()}),
    )
    .await
    .unwrap();

    // update_secret partial patch preserves omitted custom attributes and username.
    dispatch_tool(
        &ctx,
        "update_secret",
        json!({"ref": "kk://keepassxc/proj/dev/a", "url": "https://example.test"}),
    )
    .await
    .unwrap();
    let user = dispatch_tool(
        &ctx,
        "get_secret",
        json!({"ref": "kk://keepassxc/proj/dev/a#username"}),
    )
    .await
    .unwrap();
    assert_eq!(user["value"], "alice");
    let attr = dispatch_tool(
        &ctx,
        "get_secret",
        json!({"ref": "kk://keepassxc/proj/dev/a#attr:env"}),
    )
    .await
    .unwrap();
    assert_eq!(attr["value"], "dev");

    // Exhausted max_pending_approvals=1 returns RateLimited.
    prompt_block.store(true, Ordering::SeqCst);
    let q = Arc::clone(&core.approvals);
    let snap = core.reloader.current();
    let chain = kkeeper::prompt::PrompterChain::resolve(&snap.config, &core.registry, "codex");
    let blocker_cancel = CancellationToken::new();
    let bc = blocker_cancel.clone();
    let blocker = tokio::spawn(async move {
        let _ = q
            .ask(
                CallerIdentity {
                    agent: "codex".into(),
                    verified_project: None,
                    transport: "uds".into(),
                    session_id: None,
                    token_id: None,
                    pid: None,
                    uid: None,
                },
                kkeeper::kernel::ApprovalRequest {
                    approval_id: String::new(),
                    agent: "codex".into(),
                    project: None,
                    action: kkeeper::kernel::Action::Lease,
                    targets: vec![kkeeper::kernel::ApprovalTarget {
                        engine: "keepassxc".into(),
                        key_path: "proj/staging/s1".into(),
                        field: Some(kkeeper::kernel::FieldSelector::Secret),
                    }],
                    pattern: None,
                    reason: "occupy slot".into(),
                    timeout_secs: 30,
                    session_id: None,
                    elicitation_handle: None,
                },
                chain,
                bc,
            )
            .await;
    });
    while core.approvals.list_pending().is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let rl = dispatch_tool(
        &ctx,
        "materialize_lease",
        json!({"entries": [{"var": "S1", "ref": "kk://keepassxc/proj/staging/s1"}]}),
    )
    .await;
    assert!(matches!(rl, Err(EngineError::RateLimited(_))));
    blocker_cancel.cancel();
    let _ = blocker.await;

    let audit_text = fs::read_to_string(state_dir.join("audit.jsonl")).unwrap();
    assert!(!audit_text.trim().is_empty());
    for sentinel in [
        "dev-secret",
        "staging-s1-secret",
        "staging-s2-secret",
        "staging-s3-secret",
        "prod-secret",
    ] {
        assert!(!audit_text.contains(sentinel));
    }
}
