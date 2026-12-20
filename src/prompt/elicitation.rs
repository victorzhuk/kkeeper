use tokio_util::sync::CancellationToken;

use crate::kernel::{ApprovalRequest, BoxFuture, PromptResult, Prompter};

pub struct McpElicitationPrompter {
    id: String,
}

impl McpElicitationPrompter {
    pub fn new(id: String) -> Self {
        Self { id }
    }
}

impl Prompter for McpElicitationPrompter {
    fn id(&self) -> &str {
        &self.id
    }

    fn is_modal(&self) -> bool {
        false
    }

    fn prompt(
        &self,
        req: &ApprovalRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, PromptResult> {
        let handle = req.elicitation_handle.clone();
        let req = req.clone();
        Box::pin(async move {
            let Some(session) = handle else {
                return PromptResult::Unavailable;
            };
            match session.elicit(&req, cancel).await {
                PromptResult::Deny => PromptResult::Deny,
                other => other,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio_util::sync::CancellationToken;

    use super::McpElicitationPrompter;
    use crate::kernel::{
        Action, ApprovalRequest, BoxFuture, ElicitationSession, PromptResult, Prompter,
    };

    struct DeclineSession;
    impl ElicitationSession for DeclineSession {
        fn elicit<'a>(
            &'a self,
            _req: &'a ApprovalRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, PromptResult> {
            Box::pin(async { PromptResult::Deny })
        }
    }

    #[tokio::test]
    async fn unavailable_without_handle_and_stops_on_decline() {
        let p = McpElicitationPrompter::new("mcp-elicitation".into());
        let mut req = ApprovalRequest {
            approval_id: "1".into(),
            agent: "omp".into(),
            project: None,
            action: Action::Inject,
            targets: vec![],
            pattern: None,
            reason: "ask".into(),
            timeout_secs: 10,
            session_id: None,
            elicitation_handle: None,
        };
        assert_eq!(
            p.prompt(&req, CancellationToken::new()).await,
            PromptResult::Unavailable
        );
        req.elicitation_handle = Some(Arc::new(DeclineSession));
        assert_eq!(
            p.prompt(&req, CancellationToken::new()).await,
            PromptResult::Deny
        );
    }
}
