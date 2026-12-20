use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use crate::config::ResolvedConfig;
use crate::kernel::{ApprovalRequest, PromptResult, Prompter, Registry};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainOutcome {
    Approved {
        invocation_id: u64,
        result: PromptResult,
    },
    Denied {
        invocation_id: u64,
    },
    WaitForCli,
    Exhausted,
    FailedClosed {
        reason: String,
    },
    Cancelled,
}

pub struct PrompterChain {
    adapters: Vec<Arc<dyn Prompter>>,
    has_cli: bool,
}

impl PrompterChain {
    pub fn new(adapters: Vec<Arc<dyn Prompter>>, has_cli: bool) -> Self {
        Self { adapters, has_cli }
    }

    pub fn resolve(config: &ResolvedConfig, registry: &Registry, agent: &str) -> Self {
        let chain_ids = config
            .agents
            .get(agent)
            .and_then(|a| a.prompter_chain.as_deref())
            .unwrap_or(&config.prompters.default_chain);

        let mut adapters = Vec::new();
        let mut has_cli = false;
        for id in chain_ids {
            if id == "cli" {
                has_cli = true;
            } else if let Some(p) = registry.prompter(id) {
                adapters.push(Arc::clone(p));
            }
        }
        Self { adapters, has_cli }
    }

    pub fn has_cli(&self) -> bool {
        self.has_cli
    }

    pub async fn run<F>(
        &self,
        req: &ApprovalRequest,
        cancel: CancellationToken,
        mut next_invocation: F,
    ) -> ChainOutcome
    where
        F: FnMut() -> u64,
    {
        for adapter in &self.adapters {
            if cancel.is_cancelled() {
                return ChainOutcome::Cancelled;
            }
            let invocation_id = next_invocation();
            let attempt_cancel = cancel.child_token();
            let result = tokio::select! {
                _ = cancel.cancelled() => {
                    attempt_cancel.cancel();
                    return ChainOutcome::Cancelled;
                }
                res = adapter.prompt(req, attempt_cancel.clone()) => res,
            };

            match result {
                PromptResult::AllowOnce | PromptResult::AllowTtl(_) => {
                    return ChainOutcome::Approved {
                        invocation_id,
                        result,
                    };
                }
                PromptResult::Deny => {
                    return ChainOutcome::Denied { invocation_id };
                }
                PromptResult::Cancelled => {
                    return ChainOutcome::Cancelled;
                }
                PromptResult::Unavailable => continue,
                PromptResult::Error(msg) => {
                    if adapter.fallthrough_on_error() {
                        continue;
                    }
                    return ChainOutcome::FailedClosed { reason: msg };
                }
            }
        }

        if self.has_cli {
            ChainOutcome::WaitForCli
        } else {
            ChainOutcome::Exhausted
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio_util::sync::CancellationToken;

    use super::{ChainOutcome, PrompterChain};
    use crate::kernel::{Action, ApprovalRequest, BoxFuture, PromptResult, Prompter};

    struct StaticPrompter {
        id: &'static str,
        result: PromptResult,
        fallthrough: bool,
        calls: Arc<AtomicUsize>,
    }

    impl Prompter for StaticPrompter {
        fn id(&self) -> &str {
            self.id
        }
        fn is_modal(&self) -> bool {
            false
        }
        fn fallthrough_on_error(&self) -> bool {
            self.fallthrough
        }
        fn prompt(
            &self,
            _req: &ApprovalRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'_, PromptResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let res = self.result.clone();
            Box::pin(async move { res })
        }
    }

    fn req() -> ApprovalRequest {
        ApprovalRequest {
            approval_id: "id-1".into(),
            agent: "omp".into(),
            project: Some("/work".into()),
            action: Action::Inject,
            targets: vec![],
            pattern: None,
            reason: "ask".into(),
            timeout_secs: 60,
            session_id: None,
            elicitation_handle: None,
        }
    }

    #[tokio::test]
    async fn unavailable_falls_through_and_explicit_deny_stops() {
        let c1 = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::new(AtomicUsize::new(0));
        let c3 = Arc::new(AtomicUsize::new(0));
        let chain = PrompterChain::new(
            vec![
                Arc::new(StaticPrompter {
                    id: "p1",
                    result: PromptResult::Unavailable,
                    fallthrough: false,
                    calls: Arc::clone(&c1),
                }),
                Arc::new(StaticPrompter {
                    id: "p2",
                    result: PromptResult::Deny,
                    fallthrough: false,
                    calls: Arc::clone(&c2),
                }),
                Arc::new(StaticPrompter {
                    id: "p3",
                    result: PromptResult::AllowOnce,
                    fallthrough: false,
                    calls: Arc::clone(&c3),
                }),
            ],
            true,
        );
        let mut next = 0u64;
        let out = chain
            .run(&req(), CancellationToken::new(), || {
                next += 1;
                next
            })
            .await;
        assert_eq!(out, ChainOutcome::Denied { invocation_id: 2 });
        assert_eq!(c1.load(Ordering::SeqCst), 1);
        assert_eq!(c2.load(Ordering::SeqCst), 1);
        assert_eq!(c3.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn error_stops_unless_fallthrough_and_cli_waits() {
        let c = Arc::new(AtomicUsize::new(0));
        let strict = PrompterChain::new(
            vec![
                Arc::new(StaticPrompter {
                    id: "err",
                    result: PromptResult::Error("boom".into()),
                    fallthrough: false,
                    calls: Arc::clone(&c),
                }),
                Arc::new(StaticPrompter {
                    id: "ok",
                    result: PromptResult::AllowOnce,
                    fallthrough: false,
                    calls: Arc::clone(&c),
                }),
            ],
            true,
        );
        let mut next = 0u64;
        let out = strict
            .run(&req(), CancellationToken::new(), || {
                next += 1;
                next
            })
            .await;
        assert!(matches!(out, ChainOutcome::FailedClosed { .. }));
        assert_eq!(c.load(Ordering::SeqCst), 1);

        let fallback = PrompterChain::new(
            vec![Arc::new(StaticPrompter {
                id: "err",
                result: PromptResult::Error("boom".into()),
                fallthrough: true,
                calls: Arc::clone(&c),
            })],
            true,
        );
        let out = fallback
            .run(&req(), CancellationToken::new(), || {
                next += 1;
                next
            })
            .await;
        assert_eq!(out, ChainOutcome::WaitForCli);

        let exhausted = PrompterChain::new(vec![], false);
        let out = exhausted
            .run(&req(), CancellationToken::new(), || {
                next += 1;
                next
            })
            .await;
        assert_eq!(out, ChainOutcome::Exhausted);
    }
}
