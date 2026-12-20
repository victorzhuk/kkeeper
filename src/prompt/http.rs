use std::time::Duration;

use reqwest::redirect::Policy;
use tokio_util::sync::CancellationToken;

use crate::config::{HttpAdapterConfig, is_loopback_or_unix_url};
use crate::kernel::{ApprovalRequest, BoxFuture, PromptResult, Prompter};
use crate::prompt::{WireApprovalRequest, parse_wire_response};

const MAX_BODY_BYTES: usize = 16 * 1024;

pub struct HttpPrompter {
    id: String,
    cfg: HttpAdapterConfig,
    client: reqwest::Client,
}

impl HttpPrompter {
    pub fn new(id: String, cfg: HttpAdapterConfig) -> Result<Self, String> {
        if !cfg.allow_remote && !is_loopback_or_unix_url(&cfg.url) {
            return Err(format!(
                "http prompter '{}' URL '{}' must target loopback unless allow_remote = true",
                id, cfg.url
            ));
        }
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .build()
            .map_err(|e| format!("failed to construct http client: {e}"))?;
        Ok(Self { id, cfg, client })
    }
}

impl Prompter for HttpPrompter {
    fn id(&self) -> &str {
        &self.id
    }

    fn is_modal(&self) -> bool {
        false
    }

    fn fallthrough_on_error(&self) -> bool {
        self.cfg.fallthrough_on_error
    }

    fn prompt(
        &self,
        req: &ApprovalRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, PromptResult> {
        let req = req.clone();
        Box::pin(async move {
            let payload = WireApprovalRequest::from(&req);
            let call = async {
                let mut res = self
                    .client
                    .post(&self.cfg.url)
                    .json(&payload)
                    .send()
                    .await
                    .map_err(|e| format!("http request failed: {e}"))?;
                if !res.status().is_success() {
                    return Err(format!("http prompter returned {}", res.status()));
                }
                let mut buf = Vec::new();
                while let Some(chunk) = res
                    .chunk()
                    .await
                    .map_err(|e| format!("http body error: {e}"))?
                {
                    if buf.len() + chunk.len() > MAX_BODY_BYTES {
                        return Err("http response exceeded 16 KiB limit".to_string());
                    }
                    buf.extend_from_slice(&chunk);
                }
                parse_wire_response(&buf)
            };

            tokio::select! {
                _ = cancel.cancelled() => PromptResult::Cancelled,
                res = call => match res {
                    Ok(out) => out,
                    Err(msg) => PromptResult::Error(msg),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use super::HttpPrompter;
    use crate::config::HttpAdapterConfig;
    use crate::kernel::{Action, ApprovalRequest, PromptResult, Prompter};

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            approval_id: "apr-http".into(),
            agent: "omp".into(),
            project: Some("/work".into()),
            action: Action::Inject,
            targets: vec![],
            pattern: None,
            reason: "ask".into(),
            timeout_secs: 5,
            session_id: None,
            elicitation_handle: None,
        }
    }

    #[tokio::test]
    async fn rejects_remote_url_and_accepts_loopback_response() {
        let remote = HttpPrompter::new(
            "hook".into(),
            HttpAdapterConfig {
                url: "https://example.com/ask".into(),
                timeout_secs: 5,
                allow_remote: false,
                fallthrough_on_error: false,
            },
        );
        assert!(remote.is_err());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"version":1,"decision":"allow_once"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let p = HttpPrompter::new(
            "local".into(),
            HttpAdapterConfig {
                url: format!("http://{addr}/ask"),
                timeout_secs: 5,
                allow_remote: false,
                fallthrough_on_error: false,
            },
        )
        .unwrap();
        assert_eq!(
            p.prompt(&req(), CancellationToken::new()).await,
            PromptResult::AllowOnce
        );
        srv.await.unwrap();
    }
}
