use std::fs;
use std::sync::Arc;
use std::time::Duration;

use kkeeper::config::KeepassxcConfig;
use kkeeper::control::{AdminHooks, bind_private_uds, serve_admin_socket};
use kkeeper::daemon::{DaemonCore, SdNotify};
use kkeeper::engine::keepassxc::KeePassXcEngine;
use kkeeper::engine::secret_service::FakeSecretServiceTransport;
use kkeeper::kernel::{
    Action, ApprovalRequest, ApprovalTarget, CallerIdentity, CreateSecretInput, Factories,
    FieldSelector, SecretValue,
};
use kkeeper::lease::{LeaseFormat, LeaseManager};
use kkeeper::prompt::PrompterChain;
use kkeeper::transport::http::{HttpSessionRegistry, HttpTransportState, build_http_router};
use kkeeper::transport::tokens::{LiveTokenStore, create_token_in_file, revoke_token_in_file};
use kkeeper::transport::uds::{bind_agent_sockets, serve_agent_socket};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn e2e_bdd_revocation_cancels_approval_and_cleans_lease_and_audit_has_no_secret() {
    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let proj_dir = dir.path().join("proj");
    fs::create_dir_all(&proj_dir).unwrap();
    let cfg_path = dir.path().join("config.toml");
    let tokens_path = dir.path().join("tokens.toml");
    let sentinel = "e2e-sentinel-never-audit-554433";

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
default_chain = ["cli"]

[transport.http]
enabled = true
listen = "127.0.0.1:0"

[agents.chatgpt]
allowed_projects = ["{}"]

[agents.codex]

[[policy.rules]]
id = "allow-dev"
effect = "allow"
agents = ["codex"]
keys = ["dev/*"]
"#,
            runtime_dir.display(),
            state_dir.display(),
            proj_dir.display()
        ),
    )
    .unwrap();

    let (tok, _plain, _) =
        create_token_in_file(&tokens_path, "chatgpt", Some("bdd".into())).unwrap();

    let fake = Arc::new(FakeSecretServiceTransport::default());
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
    core.registry
        .engine("keepassxc")
        .unwrap()
        .create(CreateSecretInput {
            key_path: "dev/key".into(),
            secret: SecretValue::new(sentinel),
            username: None,
            url: None,
            attributes: Default::default(),
        })
        .await
        .unwrap();

    let leases = LeaseManager::open_and_sweep(&runtime_dir, true, 300, 3600).unwrap();
    let tokens = LiveTokenStore::load(tokens_path.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let http_state = Arc::new(HttpTransportState {
        core: Arc::clone(&core),
        leases: Arc::clone(&leases),
        tokens: Arc::clone(&tokens),
        sessions: Arc::new(HttpSessionRegistry::default()),
        session_manager: Arc::new(LocalSessionManager::default()),
        bound_port: addr.port(),
        allow_non_loopback: false,
    });
    let cancel = CancellationToken::new();
    let http_for_srv = Arc::clone(&http_state);
    let cancel_for_srv = cancel.clone();
    let _http_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_http_router(http_for_srv, cancel_for_srv)).await;
    });
    let (daemon_l, _) = bind_agent_sockets(&runtime_dir, &[]).unwrap();
    let _uds_srv = tokio::spawn(serve_agent_socket(
        daemon_l,
        None,
        Arc::clone(&core),
        Arc::clone(&leases),
        cancel.clone(),
    ));

    let mut hooks = AdminHooks::default();
    let sync_tokens = Arc::clone(&tokens);
    let sync_http = Arc::clone(&http_state);
    hooks.token_sync = Some(Arc::new(move |expected| {
        let t = Arc::clone(&sync_tokens);
        let h = Arc::clone(&sync_http);
        Box::pin(async move {
            let (rev, revoked) = t.reload()?;
            if rev < expected {
                return Err("stale revision".into());
            }
            for tid in revoked {
                h.revoke_token_sessions(&tid).await;
            }
            Ok(rev)
        })
    }));
    let admin_sock = runtime_dir.join("admin.sock");
    let admin_l = bind_private_uds(&admin_sock).unwrap();
    let _admin_srv = tokio::spawn(serve_admin_socket(
        admin_l,
        Arc::clone(&core),
        hooks,
        cancel.clone(),
    ));

    // Create lease and pending approval bound to token.
    let lease = leases
        .materialize(
            "chatgpt",
            Some("sess-bdd".into()),
            Some(tok.id.clone()),
            &[("K".into(), "dev/key".into(), SecretValue::new(sentinel))],
            LeaseFormat::Env,
            Some(300),
        )
        .unwrap();
    http_state
        .sessions
        .bind("sess-bdd".into(), tok.id.clone(), "chatgpt".into());

    let q = Arc::clone(&core.approvals);
    let tid_clone = tok.id.clone();
    let proj_clone = proj_dir.clone();
    let ask_task = tokio::spawn(async move {
        q.ask(
            CallerIdentity {
                agent: "chatgpt".into(),
                verified_project: Some(proj_clone.clone()),
                transport: "http".into(),
                session_id: Some("sess-bdd".into()),
                token_id: Some(tid_clone),
                pid: None,
                uid: None,
            },
            ApprovalRequest {
                approval_id: String::new(),
                agent: "chatgpt".into(),
                project: Some(proj_clone.display().to_string()),
                action: Action::Inject,
                targets: vec![ApprovalTarget {
                    engine: "keepassxc".into(),
                    key_path: "ask/key".into(),
                    field: Some(FieldSelector::Secret),
                }],
                pattern: None,
                reason: "ask".into(),
                timeout_secs: 30,
                session_id: Some("sess-bdd".into()),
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

    // Revoke token online via admin.sock; approval must cancel and lease must vanish before ack.
    let rev = revoke_token_in_file(&tokens_path, &tok.id).unwrap();
    let ack = kkeeper::control::send_control_request(
        &admin_sock,
        &kkeeper::control::ControlRequest::TokenSync {
            expected_revision: rev,
        },
    )
    .await
    .unwrap();
    assert!(matches!(ack, kkeeper::control::ControlResponse::Ok { .. }));
    assert!(!lease.path.exists());
    assert!(matches!(
        ask_task.await.unwrap(),
        kkeeper::prompt::ApprovalOutcome::Cancelled { .. }
    ));

    // Online token create sync failure returns error without printing plaintext token.
    let fail_sock = dir.path().join("fail-admin.sock");
    let fail_listener = bind_private_uds(&fail_sock).unwrap();
    let fail_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = fail_listener.accept().await {
            let _ = kkeeper::control::read_frame(&mut s).await;
            let resp = kkeeper::control::ControlResponse::Err {
                code: "Unavailable".into(),
                message: "simulated sync failure".into(),
            };
            let _ =
                kkeeper::control::write_frame(&mut s, &serde_json::to_vec(&resp).unwrap()).await;
        }
    });
    let sync_err = kkeeper::cli::token::cmd_token_create(
        &tokens_path,
        &fail_sock,
        "chatgpt".into(),
        Some("fail-sync".into()),
    )
    .await
    .unwrap_err();
    assert!(!sync_err.contains("kk_tok_"));
    let _ = fail_srv.await;

    // UDS inject on daemon.sock succeeds for codex and writes audit entry without secret.
    let mut c = tokio::net::UnixStream::connect(runtime_dir.join("daemon.sock"))
        .await
        .unwrap();
    let req = serde_json::to_vec(&kkeeper::transport::uds::AgentFrame::Inject {
        agent: "codex".into(),
        project: None,
        items: vec![kkeeper::transport::uds::InjectItemRequest {
            var: "K".into(),
            reference: "kk://keepassxc/dev/key".into(),
        }],
    })
    .unwrap();
    kkeeper::control::write_frame(&mut c, &req).await.unwrap();
    let inj: kkeeper::transport::uds::InjectResponse =
        serde_json::from_slice(&kkeeper::control::read_frame(&mut c).await.unwrap()).unwrap();
    assert!(
        matches!(inj, kkeeper::transport::uds::InjectResponse::Ok { values } if values.get("K").map(String::as_str) == Some(sentinel))
    );

    // Reload: policy edit applies live; transport edit reports RestartRequired.
    let orig_cfg = fs::read_to_string(&cfg_path).unwrap();
    let policy_cfg = orig_cfg.replace("keys = [\"dev/*\"]", "keys = [\"dev/**\"]");
    fs::write(&cfg_path, &policy_cfg).unwrap();
    assert!(matches!(
        core.reload_and_audit().unwrap(),
        kkeeper::config::ReloadOutcome::Reloaded { .. }
    ));
    let transport_cfg = policy_cfg.replace("listen = \"127.0.0.1:0\"", "listen = \"127.0.0.1:1\"");
    fs::write(&cfg_path, transport_cfg).unwrap();
    assert!(matches!(
        core.reload_and_audit().unwrap(),
        kkeeper::config::ReloadOutcome::RestartRequired { .. }
    ));

    // Audit log exists, is non-empty JSONL, and contains zero secret bytes.
    let audit_path = state_dir.join("audit.jsonl");
    assert!(audit_path.exists());
    let audit_text = fs::read_to_string(&audit_path).unwrap();
    assert!(!audit_text.trim().is_empty());
    assert!(!audit_text.contains(sentinel));

    cancel.cancel();
}
