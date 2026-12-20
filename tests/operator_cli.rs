use std::fs;
use std::sync::Arc;
use std::time::Duration;

use kkeeper::cli::operator::{
    cmd_approve, cmd_grants_list, cmd_grants_revoke, cmd_policy_test, cmd_reload, cmd_status,
};
use kkeeper::config::load_config_from_str;
use kkeeper::control::{AdminHooks, bind_private_uds, serve_admin_socket};
use kkeeper::daemon::{DaemonCore, SdNotify};
use kkeeper::engine::register_builtin_engine_factories;
use kkeeper::kernel::{
    Action, ApprovalRequest, ApprovalTarget, CallerIdentity, Factories, FieldSelector, GrantKey,
    GrantKind, PolicyEvaluator,
};
use kkeeper::prompt::{PrompterChain, register_builtin_prompter_factories};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn operator_cli_end_to_end_over_admin_sock() {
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
max_grant_ttl_secs = 600

[engines.keepassxc]
type = "keepassxc"

[prompters]
default_chain = ["cli"]
allow_non_tty_approve = false

[[policy.rules]]
id = "deny-prod"
effect = "deny"
keys = ["app/prod/*"]
"#,
            runtime_dir.display(),
            state_dir.display()
        ),
    )
    .unwrap();

    let mut factories = Factories::default();
    register_builtin_engine_factories(&mut factories).unwrap();
    register_builtin_prompter_factories(&mut factories).unwrap();

    let core =
        Arc::new(DaemonCore::start(&cfg_path, &factories, SdNotify::from_raw(None, None)).unwrap());
    let admin_sock = runtime_dir.join("admin.sock");
    let listener = bind_private_uds(&admin_sock).unwrap();
    let cancel = CancellationToken::new();
    let srv = tokio::spawn(serve_admin_socket(
        listener,
        Arc::clone(&core),
        AdminHooks::default(),
        cancel.clone(),
    ));

    let status = cmd_status(&admin_sock).await.unwrap();
    assert!(status.contains("config_revision: 1"));
    assert!(status.contains("engine.keepassxc:"));

    let trace = cmd_policy_test(
        &admin_sock,
        "codex".into(),
        dir.path().display().to_string(),
        "keepassxc".into(),
        "inject".into(),
        "app/prod/db".into(),
        Some("secret".into()),
    )
    .await
    .unwrap();
    assert!(trace.contains("decision: deny"));
    assert!(trace.contains("field: secret"));
    assert!(trace.contains("deny-prod"));

    // Queue pending approval and test non-TTY refusal vs TTY approval with TTL clamping.
    let approvals = Arc::clone(&core.approvals);
    let project_str = dir.path().display().to_string();
    let project_path = dir.path().to_path_buf();
    let ask_task = tokio::spawn(async move {
        approvals
            .ask(
                CallerIdentity {
                    agent: "codex".into(),
                    verified_project: Some(project_path),
                    transport: "uds".into(),
                    session_id: None,
                    token_id: None,
                    pid: None,
                    uid: None,
                },
                ApprovalRequest {
                    approval_id: String::new(),
                    agent: "codex".into(),
                    project: Some(project_str),
                    action: Action::Inject,
                    targets: vec![ApprovalTarget {
                        engine: "keepassxc".into(),
                        key_path: "app/dev/tok".into(),
                        field: Some(FieldSelector::Secret),
                    }],
                    pattern: None,
                    reason: "ask".into(),
                    timeout_secs: 30,
                    session_id: None,
                    elicitation_handle: None,
                },
                PrompterChain::new(vec![], true),
                CancellationToken::new(),
            )
            .await
            .unwrap()
    });

    while core.approvals.list_pending().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let id = core.approvals.list_pending()[0].id.clone();

    let list_out = cmd_approve(&admin_sock, None, None, None, false)
        .await
        .unwrap();
    assert!(list_out.contains(&id));

    let refused = cmd_approve(
        &admin_sock,
        Some(id.clone()),
        Some("once".into()),
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(refused.contains("interactive TTY required"));

    let ok = cmd_approve(
        &admin_sock,
        Some(id.clone()),
        Some("ttl".into()),
        Some("30m".into()),
        true,
    )
    .await
    .unwrap();
    assert!(ok.contains("effective_ttl=600s"));
    let _ = ask_task.await.unwrap();

    assert!(
        cmd_approve(
            &admin_sock,
            Some("missing".into()),
            Some("deny".into()),
            None,
            true,
        )
        .await
        .is_err()
    );

    let grants_out = cmd_grants_list(&admin_sock).await.unwrap();
    assert!(grants_out.contains("app/dev/tok"));
    cmd_grants_revoke(&admin_sock, None, true).await.unwrap();
    assert!(
        cmd_grants_list(&admin_sock)
            .await
            .unwrap()
            .contains("no active grants")
    );

    // Reload restart-only key reports restart_required; invalid reload returns error.
    core.policy.insert_grant(
        GrantKey::Target {
            agent: "codex".into(),
            project: dir.path().to_path_buf(),
            engine: "keepassxc".into(),
            action: Action::Inject,
            key_path: "app/dev/x".into(),
            field: Some(FieldSelector::Secret),
        },
        GrantKind::Ttl(Duration::from_secs(60)),
    );
    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"

[transport.http]
listen = "127.0.0.1:9999"
"#,
            runtime_dir.display(),
            state_dir.display()
        ),
    )
    .unwrap();
    let restart_out = cmd_reload(&admin_sock).await.unwrap();
    assert!(restart_out.contains("restart_required"));
    assert_eq!(core.policy.list_grants().len(), 1);

    fs::write(&cfg_path, "invalid_key = true\n").unwrap();
    assert!(cmd_reload(&admin_sock).await.is_err());

    cancel.cancel();
    srv.await.unwrap();
}

#[test]
fn docs_approvals_toml_parses_strictly() {
    let doc = fs::read_to_string("docs/approvals.md").unwrap();
    let mut in_toml = false;
    let mut snippet = String::new();
    for line in doc.lines() {
        if line.trim() == "```toml" {
            in_toml = true;
        } else if in_toml && line.trim() == "```" {
            break;
        } else if in_toml {
            snippet.push_str(line);
            snippet.push('\n');
        }
    }
    assert!(!snippet.is_empty());
    let cfg = load_config_from_str(&snippet, &[]).unwrap();
    assert!(cfg.prompters.adapters.contains_key("command-tern"));
    assert!(cfg.prompters.adapters.contains_key("http-ask"));
}

#[test]
fn version_flag_prints_package_version_without_daemon() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kkeeper"))
        .arg("--version")
        .env("XDG_RUNTIME_DIR", "/nonexistent")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("kkeeper {}", env!("CARGO_PKG_VERSION"))
    );
}
