use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::session::{SessionId, SessionManager};
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::config::normalize_project_path;
use crate::daemon::DaemonCore;
use crate::lease::LeaseManager;
use crate::transport::mcp_tools::{HttpAuthContext, KKeeperMcpServer};
use crate::transport::tokens::LiveTokenStore;

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const PROJECT_HEADER: &str = "x-kkeeper-project";

struct BoundSession {
    token_id: String,
    agent: String,
    cancel: CancellationToken,
}

#[derive(Default)]
pub struct HttpSessionRegistry {
    sessions: Mutex<HashMap<String, BoundSession>>,
}

impl HttpSessionRegistry {
    pub fn bind(&self, session_id: String, token_id: String, agent: String) -> CancellationToken {
        let cancel = CancellationToken::new();
        self.sessions.lock().unwrap().insert(
            session_id,
            BoundSession {
                token_id,
                agent,
                cancel: cancel.clone(),
            },
        );
        cancel
    }

    pub fn verify_owner(
        &self,
        session_id: &str,
        token_id: &str,
        agent: &str,
    ) -> Option<CancellationToken> {
        let guard = self.sessions.lock().unwrap();
        let entry = guard.get(session_id)?;
        if entry.token_id == token_id && entry.agent == agent {
            Some(entry.cancel.clone())
        } else {
            None
        }
    }

    pub fn remove(&self, session_id: &str) -> Option<CancellationToken> {
        self.sessions
            .lock()
            .unwrap()
            .remove(session_id)
            .map(|b| b.cancel)
    }

    pub fn drain_for_token(&self, token_id: &str) -> Vec<(String, CancellationToken)> {
        let mut guard = self.sessions.lock().unwrap();
        let ids: Vec<String> = guard
            .iter()
            .filter(|(_, b)| b.token_id == token_id)
            .map(|(k, _)| k.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| guard.remove(&id).map(|b| (id, b.cancel)))
            .collect()
    }
}

pub struct HttpTransportState {
    pub core: Arc<DaemonCore>,
    pub leases: Arc<LeaseManager>,
    pub tokens: Arc<LiveTokenStore>,
    pub sessions: Arc<HttpSessionRegistry>,
    pub session_manager: Arc<LocalSessionManager>,
    pub bound_port: u16,
    pub allow_non_loopback: bool,
}

impl HttpTransportState {
    pub async fn revoke_token_sessions(&self, token_id: &str) {
        let drained = self.sessions.drain_for_token(token_id);
        for (sid, cancel) in drained {
            cancel.cancel();
            self.core.approvals.cancel_by_session(&sid);
            self.leases.revoke_by_session(&sid);
            let _ = self
                .session_manager
                .close_session(&SessionId::from(sid))
                .await;
        }
        self.core.approvals.cancel_by_token(token_id);
        self.leases.revoke_by_token(token_id);
    }
}

fn allowed_host_header(host: &str, port: u16, allow_non_loopback: bool) -> bool {
    if allow_non_loopback {
        return !host.is_empty();
    }
    let port_str = port.to_string();
    host == format!("127.0.0.1:{port_str}")
        || host == format!("localhost:{port_str}")
        || host == format!("[::1]:{port_str}")
        || host == "127.0.0.1"
        || host == "localhost"
        || host == "[::1]"
}

fn resolve_explicit_project(
    headers: &HeaderMap,
    allowed_projects: &[PathBuf],
) -> Result<Option<PathBuf>, StatusCode> {
    let Some(raw_val) = headers.get(PROJECT_HEADER) else {
        return Ok(None);
    };
    let raw = raw_val.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
    if allowed_projects.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    let norm = normalize_project_path(raw);
    if allowed_projects
        .iter()
        .any(|allowed| norm == *allowed || norm.starts_with(allowed))
    {
        Ok(Some(norm))
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

async fn auth_and_guard_middleware(
    State(state): State<Arc<HttpTransportState>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| allowed_host_header(h, state.bound_port, state.allow_non_loopback));
    if !host_ok {
        return (StatusCode::FORBIDDEN, "invalid Host header").into_response();
    }

    let snap = state.core.reloader.current();
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let Ok(origin_str) = origin.to_str() else {
            return (StatusCode::FORBIDDEN, "invalid Origin header").into_response();
        };
        if !snap
            .config
            .transport
            .http
            .allowed_origins
            .iter()
            .any(|o| o == origin_str)
        {
            return (StatusCode::FORBIDDEN, "Origin not allowed").into_response();
        }
    }

    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .and_then(|tok| state.tokens.authenticate(tok));
    let Some(authed) = token else {
        return (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response();
    };

    let allowed_projects = snap
        .config
        .agents
        .get(&authed.agent)
        .map(|a| a.allowed_projects.as_slice())
        .unwrap_or(&[]);
    let explicit_project = match resolve_explicit_project(req.headers(), allowed_projects) {
        Ok(p) => p,
        Err(status) => {
            return (status, "project outside allowed_projects").into_response();
        }
    };

    let inbound_sid = req
        .headers()
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let session_cancel = if let Some(ref sid) = inbound_sid {
        let Some(cancel) = state
            .sessions
            .verify_owner(sid, &authed.token_id, &authed.agent)
        else {
            return (StatusCode::FORBIDDEN, "session ownership mismatch").into_response();
        };
        cancel
    } else {
        CancellationToken::new()
    };

    let is_delete = *req.method() == Method::DELETE;
    req.extensions_mut().insert(HttpAuthContext {
        agent: authed.agent.clone(),
        token_id: authed.token_id.clone(),
        session_id: inbound_sid.clone(),
        explicit_project,
        cancel: session_cancel.clone(),
    });

    let req_timeout = Duration::from_secs(snap.config.transport.http.request_timeout_secs);
    let mut resp = match tokio::time::timeout(req_timeout, next.run(req)).await {
        Ok(r) => r,
        Err(_) => return (StatusCode::REQUEST_TIMEOUT, "request timed out").into_response(),
    };

    if is_delete && let Some(sid) = inbound_sid {
        if let Some(c) = state.sessions.remove(&sid) {
            c.cancel();
        }
        state.core.approvals.cancel_by_session(&sid);
        state.leases.revoke_by_session(&sid);
    } else if inbound_sid.is_none()
        && let Some(new_sid) = resp
            .headers()
            .get(MCP_SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    {
        state.sessions.bind(new_sid, authed.token_id, authed.agent);
    }

    if resp.headers().get(header::CACHE_CONTROL).is_none() {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

pub fn build_http_router(state: Arc<HttpTransportState>, cancel: CancellationToken) -> Router {
    let snap = state.core.reloader.current();
    let max_body = snap.config.transport.http.max_body_bytes;
    let max_concurrency = snap.config.transport.http.max_concurrent_requests;

    let mut cfg = StreamableHttpServerConfig::default();
    cfg.legacy_session_mode = true;
    cfg.max_request_body_bytes = max_body;
    cfg.cancellation_token = cancel;
    cfg.allowed_hosts = if state.allow_non_loopback {
        vec![]
    } else {
        vec![
            "127.0.0.1".into(),
            "localhost".into(),
            "::1".into(),
            format!("127.0.0.1:{}", state.bound_port),
            format!("localhost:{}", state.bound_port),
            format!("[::1]:{}", state.bound_port),
        ]
    };

    let core_factory = Arc::clone(&state.core);
    let lease_factory = Arc::clone(&state.leases);
    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(KKeeperMcpServer {
                core: Arc::clone(&core_factory),
                leases: Arc::clone(&lease_factory),
                fixed_caller: None,
                cancel: CancellationToken::new(),
            })
        },
        Arc::clone(&state.session_manager),
        cfg,
    );

    Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_and_guard_middleware,
        ))
        .layer(tower::limit::ConcurrencyLimitLayer::new(max_concurrency))
}

pub async fn serve_http(
    addr: SocketAddr,
    state: Arc<HttpTransportState>,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let router = build_http_router(state, cancel.clone());
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            cancel.cancelled().await;
        })
        .await
}
