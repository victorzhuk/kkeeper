use std::fs;
use std::sync::Arc;
use std::time::Duration;

use kkeeper::config::KeepassxcConfig;
use kkeeper::daemon::{DaemonCore, SdNotify};
use kkeeper::engine::keepassxc::KeePassXcEngine;
use kkeeper::engine::secret_service::FakeSecretServiceTransport;
use kkeeper::kernel::{CreateSecretInput, Factories, SecretValue};
use kkeeper::lease::LeaseManager;
use kkeeper::transport::http::{HttpSessionRegistry, HttpTransportState, build_http_router};
use kkeeper::transport::tokens::{LiveTokenStore, create_token_in_file, revoke_token_in_file};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn http_enforces_host_origin_auth_project_body_limit_and_session_ownership() {
    let dir = tempdir().unwrap();
    let runtime_dir = dir.path().join("run");
    let state_dir = dir.path().join("state");
    let allowed_proj = dir.path().join("chat-sandbox");
    let prod_proj = dir.path().join("prod");
    fs::create_dir_all(&allowed_proj).unwrap();
    fs::create_dir_all(&prod_proj).unwrap();
    let cfg_path = dir.path().join("config.toml");
    let tokens_path = dir.path().join("tokens.toml");

    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"

[engines.keepassxc]
type = "keepassxc"

[transport.http]
enabled = true
listen = "127.0.0.1:0"
max_body_bytes = 512

[agents.chatgpt]
allowed_projects = ["{}"]

[[policy.rules]]
id = "allow-lease"
effect = "allow"
agents = ["chatgpt"]
actions = ["lease"]
keys = ["chat/*"]
"#,
            runtime_dir.display(),
            state_dir.display(),
            allowed_proj.display()
        ),
    )
    .unwrap();

    let (t1, p1, _) = create_token_in_file(&tokens_path, "chatgpt", Some("s1".into())).unwrap();
    let (_t2, p2, _) = create_token_in_file(&tokens_path, "chatgpt", Some("s2".into())).unwrap();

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
            key_path: "chat/api".into(),
            secret: SecretValue::new("chat-secret-xyz"),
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
    let state = Arc::new(HttpTransportState {
        core: Arc::clone(&core),
        leases: Arc::clone(&leases),
        tokens: Arc::clone(&tokens),
        sessions: Arc::new(HttpSessionRegistry::default()),
        session_manager: Arc::new(LocalSessionManager::default()),
        bound_port: addr.port(),
        allow_non_loopback: false,
    });
    let cancel = CancellationToken::new();
    let router = build_http_router(Arc::clone(&state), cancel.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/mcp");
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;

    // Missing auth -> 401.
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .body(init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Bad Host -> 403.
    let r = client
        .post(&url)
        .header("Host", "evil.attacker.example")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Content-Type", "application/json")
        .body(init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // Unauthorized Origin -> 403.
    let r = client
        .post(&url)
        .header("Origin", "https://evil.example")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Content-Type", "application/json")
        .body(init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // Out-of-scope project -> 403.
    let r = client
        .post(&url)
        .header("X-KKeeper-Project", prod_proj.display().to_string())
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Content-Type", "application/json")
        .body(init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // Oversized body -> 413.
    let big = "a".repeat(2048);
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Content-Type", "application/json")
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);

    // Valid stateful session init with token 1.
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("X-KKeeper-Project", allowed_proj.display().to_string())
        .header("Content-Type", "application/json")
        .body(init_body)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "init status {}", r.status());
    let sid = r
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Send notifications/initialized for stateful session.
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Mcp-Session-Id", &sid)
        .header("X-KKeeper-Project", allowed_proj.display().to_string())
        .header("Content-Type", "application/json")
        .body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "initialized status {}", r.status());

    // Materialize a lease over stateful HTTP and confirm it survives response completion.
    let lease_call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"materialize_lease","arguments":{"entries":[{"var":"API","ref":"kk://keepassxc/chat/api"}]}}}"#;
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Mcp-Session-Id", &sid)
        .header("X-KKeeper-Project", allowed_proj.display().to_string())
        .header("Content-Type", "application/json")
        .body(lease_call)
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_success(),
        "materialize_lease status {}",
        r.status()
    );
    let lease_body = r.text().await.unwrap();
    let lease_msg = parse_mcp_json_payload(&lease_body);
    assert_ne!(
        lease_msg["result"]["isError"], true,
        "materialize_lease returned error: {lease_msg}"
    );
    let lease_text = lease_msg["result"]["content"][0]["text"].as_str().unwrap();
    let lease_val: serde_json::Value = serde_json::from_str(lease_text).unwrap();
    let lease_path = lease_val["path"].as_str().unwrap().to_string();
    assert!(
        std::path::Path::new(&lease_path).exists(),
        "lease must survive HTTP response completion"
    );

    // Follow-up request on same session succeeds and keeps lease intact.
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Mcp-Session-Id", &sid)
        .header("Content-Type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(std::path::Path::new(&lease_path).exists());

    // Token 2 (same agent!) reusing token 1's session -> 403.
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {}", p2.expose()))
        .header("Mcp-Session-Id", &sid)
        .header("Content-Type", "application/json")
        .body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // DELETE /mcp ends session and removes session-bound lease.
    let r = client
        .delete(&url)
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Mcp-Session-Id", &sid)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "DELETE /mcp status {}", r.status());
    assert!(
        !std::path::Path::new(&lease_path).exists(),
        "lease must be removed on DELETE /mcp"
    );

    // Immediate revocation blocks token 1 without daemon reload.
    revoke_token_in_file(&tokens_path, &t1.id).unwrap();
    let (_, revoked) = tokens.reload().unwrap();
    for tid in revoked {
        state.revoke_token_sessions(&tid).await;
    }
    let r = client
        .post(&url)
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {}", p1.expose()))
        .header("Content-Type", "application/json")
        .body(init_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}

fn parse_mcp_json_payload(body: &str) -> serde_json::Value {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).unwrap();
    }
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            let data = rest.trim();
            if !data.is_empty() {
                return serde_json::from_str(data).unwrap();
            }
        }
    }
    panic!("no JSON payload found in MCP response: {body}");
}

#[test]
#[allow(deprecated)]
fn reconcile_http_roots_handles_single_match_and_ambiguity() {
    use kkeeper::transport::mcp_tools::reconcile_http_roots;
    use rmcp::model::Root;
    use std::path::PathBuf;

    let a = PathBuf::from("/work/alpha");
    let b = PathBuf::from("/work/beta");
    let allowed = vec![a.clone(), b.clone()];

    let single = vec![
        Root::new("file:///work/alpha/pkg"),
        Root::new("file:///work/unrelated"),
    ];
    assert_eq!(
        reconcile_http_roots(&single, &allowed),
        Some(PathBuf::from("/work/alpha/pkg"))
    );

    let ambiguous = vec![
        Root::new("file:///work/alpha"),
        Root::new("file:///work/beta"),
    ];
    assert_eq!(reconcile_http_roots(&ambiguous, &allowed), None);
}
