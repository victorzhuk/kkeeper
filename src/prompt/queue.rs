use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::audit::make_event;
use crate::kernel::{
    Action, ApprovalRequest, ApprovalTarget, AuditSink, CallerIdentity, EngineError, GrantKey,
    GrantKind, PolicyEvaluator, PolicyTarget, PromptResult,
};
use crate::policy::PolicyEngine;
use crate::prompt::chain::{ChainOutcome, PrompterChain};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalSummary {
    pub id: String,
    pub age_secs: u64,
    pub remaining_secs: u64,
    pub agent: String,
    pub project: Option<String>,
    pub action: Action,
    pub pattern: Option<String>,
    pub targets: Vec<ApprovalTarget>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveDecision {
    Deny,
    AllowOnce,
    AllowTtl(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    NotFound,
    StaleInvocation,
    Expired,
    DeniedByPolicy,
    InvalidDecision(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved {
        approval_id: String,
        effective_ttl_secs: Option<u64>,
        one_shot_only: bool,
    },
    Denied {
        approval_id: String,
        reason: String,
    },
    Timeout {
        approval_id: String,
    },
    Cancelled {
        approval_id: String,
    },
}

struct PendingEntry {
    caller: CallerIdentity,
    request: ApprovalRequest,
    created_at: Instant,
    deadline: Instant,
    cancel: CancellationToken,
    active_invocation_id: u64,
    waiter: Option<oneshot::Sender<ApprovalOutcome>>,
    terminal_audited: bool,
}

struct QueueState {
    next_invocation_id: u64,
    entries: HashMap<String, PendingEntry>,
}

pub struct ApprovalQueue {
    policy: Arc<PolicyEngine>,
    audit: Arc<dyn AuditSink>,
    state: Mutex<QueueState>,
}

impl ApprovalQueue {
    pub fn new(policy: Arc<PolicyEngine>, audit: Arc<dyn AuditSink>) -> Self {
        Self {
            policy,
            audit,
            state: Mutex::new(QueueState {
                next_invocation_id: 1,
                entries: HashMap::new(),
            }),
        }
    }

    pub fn list_pending(&self) -> Vec<PendingApprovalSummary> {
        let now = Instant::now();
        let guard = self.state.lock().unwrap();
        let mut out: Vec<PendingApprovalSummary> = guard
            .entries
            .values()
            .map(|e| PendingApprovalSummary {
                id: e.request.approval_id.clone(),
                age_secs: now.saturating_duration_since(e.created_at).as_secs(),
                remaining_secs: e.deadline.saturating_duration_since(now).as_secs(),
                agent: e.request.agent.clone(),
                project: e.request.project.clone(),
                action: e.request.action,
                pattern: e.request.pattern.clone(),
                targets: e.request.targets.clone(),
                reason: e.request.reason.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub async fn ask(
        self: &Arc<Self>,
        caller: CallerIdentity,
        mut req: ApprovalRequest,
        chain: PrompterChain,
        caller_cancel: CancellationToken,
    ) -> Result<ApprovalOutcome, EngineError> {
        let snap = self.policy.snapshot();
        let max_total = snap.config.prompters.max_pending_approvals;
        let max_per_agent = snap.config.prompters.max_pending_per_agent;
        let timeout_secs = if req.timeout_secs > 0 {
            req.timeout_secs
        } else {
            snap.config.daemon.approval_timeout_secs
        };
        req.timeout_secs = timeout_secs;

        let approval_id = random_approval_id()?;
        req.approval_id = approval_id.clone();

        let (tx, rx) = oneshot::channel();
        let entry_cancel = CancellationToken::new();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(timeout_secs);

        {
            let mut guard = self.state.lock().unwrap();
            if guard.entries.len() >= max_total {
                return Err(EngineError::RateLimited(
                    "global pending approval limit reached".into(),
                ));
            }
            let agent_count = guard
                .entries
                .values()
                .filter(|e| e.caller.agent == caller.agent)
                .count();
            if agent_count >= max_per_agent {
                return Err(EngineError::RateLimited(
                    "per-agent pending approval limit reached".into(),
                ));
            }
            guard.entries.insert(
                approval_id.clone(),
                PendingEntry {
                    caller,
                    request: req.clone(),
                    created_at: now,
                    deadline,
                    cancel: entry_cancel.clone(),
                    active_invocation_id: 0,
                    waiter: Some(tx),
                    terminal_audited: false,
                },
            );
        }

        let queue_for_chain = Arc::clone(self);
        let id_for_chain = approval_id.clone();
        let chain_cancel = entry_cancel.clone();
        let chain_task = tokio::spawn(async move {
            let outcome = chain
                .run(&req, chain_cancel, || {
                    queue_for_chain.bump_invocation(&id_for_chain)
                })
                .await;
            match outcome {
                ChainOutcome::Approved {
                    invocation_id,
                    result,
                } => {
                    let decision = match result {
                        PromptResult::AllowOnce => ResolveDecision::AllowOnce,
                        PromptResult::AllowTtl(ttl) => ResolveDecision::AllowTtl(ttl),
                        _ => unreachable!(),
                    };
                    let _ = queue_for_chain.resolve(&id_for_chain, decision, Some(invocation_id));
                }
                ChainOutcome::Denied { invocation_id } => {
                    let _ = queue_for_chain.resolve(
                        &id_for_chain,
                        ResolveDecision::Deny,
                        Some(invocation_id),
                    );
                }
                ChainOutcome::Exhausted => {
                    queue_for_chain.finish_terminal(
                        &id_for_chain,
                        "ask_denied",
                        "denied",
                        ApprovalOutcome::Denied {
                            approval_id: id_for_chain.clone(),
                            reason: "no approval prompters available".into(),
                        },
                    );
                }
                ChainOutcome::FailedClosed { reason } => {
                    queue_for_chain.finish_terminal(
                        &id_for_chain,
                        "ask_denied",
                        "denied",
                        ApprovalOutcome::Denied {
                            approval_id: id_for_chain.clone(),
                            reason,
                        },
                    );
                }
                ChainOutcome::WaitForCli | ChainOutcome::Cancelled => {}
            }
        });

        let outcome = tokio::select! {
            res = rx => res.unwrap_or(ApprovalOutcome::Cancelled { approval_id: approval_id.clone() }),
            _ = tokio::time::sleep_until(deadline) => {
                self.finish_terminal(
                    &approval_id,
                    "ask_timeout",
                    "timeout",
                    ApprovalOutcome::Timeout { approval_id: approval_id.clone() },
                )
            }
            _ = caller_cancel.cancelled() => {
                self.finish_terminal(
                    &approval_id,
                    "ask_cancelled",
                    "cancelled",
                    ApprovalOutcome::Cancelled { approval_id: approval_id.clone() },
                )
            }
        };

        entry_cancel.cancel();
        let _ = chain_task.await;
        Ok(outcome)
    }

    fn bump_invocation(&self, id: &str) -> u64 {
        let mut guard = self.state.lock().unwrap();
        let next = guard.next_invocation_id;
        guard.next_invocation_id += 1;
        if let Some(entry) = guard.entries.get_mut(id) {
            entry.active_invocation_id = next;
        }
        next
    }

    pub fn resolve(
        &self,
        id: &str,
        decision: ResolveDecision,
        invocation_id: Option<u64>,
    ) -> Result<ApprovalOutcome, ResolveError> {
        if let ResolveDecision::AllowTtl(0) = decision {
            return Err(ResolveError::InvalidDecision(
                "allow_ttl requires positive duration".into(),
            ));
        }

        let now = Instant::now();
        let (mut entry, audit_event, outcome) = {
            let mut guard = self.state.lock().unwrap();
            let Some(entry) = guard.entries.get(id) else {
                return Err(ResolveError::NotFound);
            };
            if let Some(inv) = invocation_id
                && inv != entry.active_invocation_id
            {
                return Err(ResolveError::StaleInvocation);
            }
            let mut entry = guard.entries.remove(id).unwrap();
            entry.cancel.cancel();

            if now >= entry.deadline {
                let ev = self.build_audit_event(&entry, "ask_timeout", "timeout", Some("deny"));
                let out = ApprovalOutcome::Timeout {
                    approval_id: id.to_string(),
                };
                if let Some(tx) = entry.waiter.take() {
                    let _ = tx.send(out.clone());
                }
                self.audit.record(ev);
                return Err(ResolveError::Expired);
            }

            match decision {
                ResolveDecision::Deny => {
                    let ev = self.build_audit_event(&entry, "ask_denied", "denied", Some("deny"));
                    let out = ApprovalOutcome::Denied {
                        approval_id: id.to_string(),
                        reason: "denied by approver".into(),
                    };
                    (entry, ev, out)
                }
                ResolveDecision::AllowOnce => {
                    let policy_targets: Vec<PolicyTarget> = entry
                        .request
                        .targets
                        .iter()
                        .map(|t| PolicyTarget {
                            engine: t.engine.clone(),
                            key_path: t.key_path.clone(),
                            field: t.field.clone(),
                        })
                        .collect();
                    if !policy_targets.is_empty()
                        && !self.policy.recheck_targets_not_denied(
                            &entry.caller,
                            entry.request.action,
                            &policy_targets,
                        )
                    {
                        let ev =
                            self.build_audit_event(&entry, "ask_denied", "denied", Some("deny"));
                        let out = ApprovalOutcome::Denied {
                            approval_id: id.to_string(),
                            reason: "policy changed to deny during approval".into(),
                        };
                        if let Some(tx) = entry.waiter.take() {
                            let _ = tx.send(out);
                        }
                        self.audit.record(ev);
                        return Err(ResolveError::DeniedByPolicy);
                    }
                    let ev =
                        self.build_audit_event(&entry, "ask_approved", "approved", Some("allow"));
                    // One-shot approvals go straight to the waiting request and never enter GrantCache.
                    let out = ApprovalOutcome::Approved {
                        approval_id: id.to_string(),
                        effective_ttl_secs: None,
                        one_shot_only: true,
                    };
                    (entry, ev, out)
                }
                ResolveDecision::AllowTtl(requested_secs) => {
                    let policy_targets: Vec<PolicyTarget> = entry
                        .request
                        .targets
                        .iter()
                        .map(|t| PolicyTarget {
                            engine: t.engine.clone(),
                            key_path: t.key_path.clone(),
                            field: t.field.clone(),
                        })
                        .collect();
                    if !policy_targets.is_empty()
                        && !self.policy.recheck_targets_not_denied(
                            &entry.caller,
                            entry.request.action,
                            &policy_targets,
                        )
                    {
                        let ev =
                            self.build_audit_event(&entry, "ask_denied", "denied", Some("deny"));
                        let out = ApprovalOutcome::Denied {
                            approval_id: id.to_string(),
                            reason: "policy changed to deny during approval".into(),
                        };
                        if let Some(tx) = entry.waiter.take() {
                            let _ = tx.send(out);
                        }
                        self.audit.record(ev);
                        return Err(ResolveError::DeniedByPolicy);
                    }

                    let max_ttl = self.policy.max_grant_ttl();
                    let clamped_secs = requested_secs.min(max_ttl.as_secs());
                    let (effective_ttl_secs, one_shot_only) =
                        if let Some(project) = entry.caller.verified_project.clone() {
                            if entry.request.action == Action::List
                                && let Some(pattern) = &entry.request.pattern
                                && let Some(first) = entry.request.targets.first()
                            {
                                self.policy.insert_grant(
                                    GrantKey::ListScope {
                                        agent: entry.caller.agent.clone(),
                                        project,
                                        engine: first.engine.clone(),
                                        pattern: pattern.clone(),
                                    },
                                    GrantKind::Ttl(Duration::from_secs(clamped_secs)),
                                );
                            } else {
                                for target in &entry.request.targets {
                                    self.policy.insert_grant(
                                        GrantKey::Target {
                                            agent: entry.caller.agent.clone(),
                                            project: project.clone(),
                                            engine: target.engine.clone(),
                                            action: entry.request.action,
                                            key_path: target.key_path.clone(),
                                            field: target.field.clone(),
                                        },
                                        GrantKind::Ttl(Duration::from_secs(clamped_secs)),
                                    );
                                }
                            }
                            (Some(clamped_secs), false)
                        } else {
                            // Unverified projects receive at most one-shot approval for this request.
                            (None, true)
                        };

                    let ev =
                        self.build_audit_event(&entry, "ask_approved", "approved", Some("allow"));
                    let out = ApprovalOutcome::Approved {
                        approval_id: id.to_string(),
                        effective_ttl_secs,
                        one_shot_only,
                    };
                    (entry, ev, out)
                }
            }
        };

        entry.terminal_audited = true;
        self.audit.record(audit_event);
        if let Some(tx) = entry.waiter.take() {
            let _ = tx.send(outcome.clone());
        }
        Ok(outcome)
    }

    fn finish_terminal(
        &self,
        id: &str,
        event_name: &str,
        outcome_label: &str,
        fallback: ApprovalOutcome,
    ) -> ApprovalOutcome {
        let removed = {
            let mut guard = self.state.lock().unwrap();
            guard.entries.remove(id)
        };
        if let Some(mut entry) = removed {
            entry.cancel.cancel();
            if !entry.terminal_audited {
                let ev = self.build_audit_event(&entry, event_name, outcome_label, Some("deny"));
                self.audit.record(ev);
                entry.terminal_audited = true;
            }
            if let Some(tx) = entry.waiter.take() {
                let _ = tx.send(fallback.clone());
            }
        }
        fallback
    }

    pub fn cancel_all(&self) {
        let entries: Vec<PendingEntry> = {
            let mut guard = self.state.lock().unwrap();
            guard.entries.drain().map(|(_, v)| v).collect()
        };
        for mut entry in entries {
            entry.cancel.cancel();
            let ev = self.build_audit_event(&entry, "ask_cancelled", "cancelled", Some("deny"));
            self.audit.record(ev);
            if let Some(tx) = entry.waiter.take() {
                let _ = tx.send(ApprovalOutcome::Cancelled {
                    approval_id: entry.request.approval_id.clone(),
                });
            }
        }
    }

    pub fn cancel_by_session(&self, session_id: &str) {
        let matched = self.drain_matching(|e| e.caller.session_id.as_deref() == Some(session_id));
        self.finalize_cancelled(matched);
    }

    pub fn cancel_by_token(&self, token_id: &str) {
        let matched = self.drain_matching(|e| e.caller.token_id.as_deref() == Some(token_id));
        self.finalize_cancelled(matched);
    }

    fn drain_matching<F>(&self, pred: F) -> Vec<PendingEntry>
    where
        F: Fn(&PendingEntry) -> bool,
    {
        let mut guard = self.state.lock().unwrap();
        let keys: Vec<String> = guard
            .entries
            .iter()
            .filter(|(_, e)| pred(e))
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter()
            .filter_map(|k| guard.entries.remove(&k))
            .collect()
    }

    fn finalize_cancelled(&self, entries: Vec<PendingEntry>) {
        for mut entry in entries {
            entry.cancel.cancel();
            let ev = self.build_audit_event(&entry, "ask_cancelled", "cancelled", Some("deny"));
            self.audit.record(ev);
            if let Some(tx) = entry.waiter.take() {
                let _ = tx.send(ApprovalOutcome::Cancelled {
                    approval_id: entry.request.approval_id.clone(),
                });
            }
        }
    }

    fn build_audit_event(
        &self,
        entry: &PendingEntry,
        event: &str,
        outcome: &str,
        decision: Option<&str>,
    ) -> crate::kernel::AuditEvent {
        let mut ev = make_event(event, outcome);
        ev.request_id = Some(entry.request.approval_id.clone());
        ev.agent = Some(entry.caller.agent.clone());
        ev.project = entry.request.project.clone();
        ev.transport = Some(entry.caller.transport.clone());
        ev.engine = entry.request.targets.first().map(|t| t.engine.clone());
        ev.action = Some(entry.request.action.to_string());
        ev.key_path = entry
            .request
            .pattern
            .clone()
            .or_else(|| entry.request.targets.first().map(|t| t.key_path.clone()));
        ev.decision = decision.map(str::to_string);
        ev.latency_ms = Some(entry.created_at.elapsed().as_millis() as u64);
        ev
    }
}

fn random_approval_id() -> Result<String, EngineError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| EngineError::Internal(format!("rng error: {e}")))?;
    let mut out = String::with_capacity(20);
    out.push_str("apr_");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use tokio_util::sync::CancellationToken;

    use super::{ApprovalOutcome, ApprovalQueue, ResolveDecision, ResolveError};
    use crate::config::{RuntimeSnapshot, load_config_from_str};
    use crate::kernel::{
        Action, ApprovalRequest, ApprovalTarget, AuditEvent, AuditSink, BoxFuture, CallerIdentity,
        EngineError, FieldSelector, PolicyEvaluator, PromptResult, Prompter,
    };
    use crate::policy::PolicyEngine;
    use crate::prompt::chain::PrompterChain;

    #[derive(Default)]
    struct CaptureAudit {
        events: Mutex<Vec<AuditEvent>>,
    }

    impl AuditSink for CaptureAudit {
        fn record(&self, event: AuditEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    struct BlockingPrompter {
        started: Arc<tokio::sync::Notify>,
        cancelled: Arc<std::sync::atomic::AtomicBool>,
    }

    struct CancelObserve {
        token: CancellationToken,
        flag: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for CancelObserve {
        fn drop(&mut self) {
            if self.token.is_cancelled() {
                self.flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    impl Prompter for BlockingPrompter {
        fn id(&self) -> &str {
            "block"
        }
        fn is_modal(&self) -> bool {
            false
        }
        fn prompt(
            &self,
            _req: &ApprovalRequest,
            cancel: CancellationToken,
        ) -> BoxFuture<'_, PromptResult> {
            let started = Arc::clone(&self.started);
            let flag = Arc::clone(&self.cancelled);
            Box::pin(async move {
                let _obs = CancelObserve {
                    token: cancel.clone(),
                    flag: Arc::clone(&flag),
                };
                started.notify_one();
                cancel.cancelled().await;
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                PromptResult::Cancelled
            })
        }
    }

    fn setup(
        cfg_toml: &str,
    ) -> (
        Arc<ApprovalQueue>,
        Arc<PolicyEngine>,
        Arc<CaptureAudit>,
        Arc<ArcSwap<RuntimeSnapshot>>,
    ) {
        let cfg = load_config_from_str(cfg_toml, &[]).unwrap();
        let snap = Arc::new(ArcSwap::from_pointee(RuntimeSnapshot::new(1, cfg).unwrap()));
        let policy = Arc::new(PolicyEngine::new(Arc::clone(&snap)));
        let audit = Arc::new(CaptureAudit::default());
        let queue = Arc::new(ApprovalQueue::new(Arc::clone(&policy), audit.clone()));
        (queue, policy, audit, snap)
    }

    fn caller(agent: &str, project: Option<&str>) -> CallerIdentity {
        CallerIdentity {
            agent: agent.into(),
            verified_project: project.map(PathBuf::from),
            transport: "uds".into(),
            session_id: None,
            token_id: None,
            pid: None,
            uid: None,
        }
    }

    fn req(agent: &str, targets: Vec<ApprovalTarget>, timeout_secs: u64) -> ApprovalRequest {
        ApprovalRequest {
            approval_id: String::new(),
            agent: agent.into(),
            project: Some("/work/app".into()),
            action: Action::Inject,
            targets,
            pattern: None,
            reason: "ask".into(),
            timeout_secs,
            session_id: None,
            elicitation_handle: None,
        }
    }

    #[tokio::test]
    async fn cli_wins_cancels_prompter_clamps_ttl_and_rejects_duplicate_resolve() {
        let (queue, policy, audit, _) = setup(
            r#"
[daemon]
approval_timeout_secs = 30
max_grant_ttl_secs = 120
"#,
        );
        let started = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let chain = PrompterChain::new(
            vec![Arc::new(BlockingPrompter {
                started: Arc::clone(&started),
                cancelled: Arc::clone(&cancelled),
            })],
            true,
        );
        let q = Arc::clone(&queue);
        let targets = vec![
            ApprovalTarget {
                engine: "keepassxc".into(),
                key_path: "a".into(),
                field: Some(FieldSelector::Secret),
            },
            ApprovalTarget {
                engine: "gnome".into(),
                key_path: "b".into(),
                field: Some(FieldSelector::Username),
            },
        ];
        let handle = tokio::spawn(async move {
            q.ask(
                caller("codex", Some("/work/app")),
                req("codex", targets, 30),
                chain,
                CancellationToken::new(),
            )
            .await
            .unwrap()
        });

        let pending_id = loop {
            let list = queue.list_pending();
            if !list.is_empty() {
                break list[0].id.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        started.notified().await;

        let resolved = queue
            .resolve(&pending_id, ResolveDecision::AllowTtl(9999), None)
            .unwrap();
        assert_eq!(
            resolved,
            ApprovalOutcome::Approved {
                approval_id: pending_id.clone(),
                effective_ttl_secs: Some(120),
                one_shot_only: false,
            }
        );
        assert_eq!(
            queue.resolve(&pending_id, ResolveDecision::Deny, None),
            Err(ResolveError::NotFound)
        );
        assert_eq!(handle.await.unwrap(), resolved);
        assert!(cancelled.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(policy.list_grants().len(), 2);
        assert_eq!(audit.events.lock().unwrap().len(), 1);
        assert_eq!(audit.events.lock().unwrap()[0].event, "ask_approved");
    }

    #[tokio::test]
    async fn rate_limits_and_timeout_and_reload_cancel_and_one_shot_isolation() {
        let (queue, policy, audit, snap) = setup(
            r#"
[prompters]
max_pending_approvals = 2
max_pending_per_agent = 1
"#,
        );
        let q1 = Arc::clone(&queue);
        let c1 = CancellationToken::new();
        let h1 = tokio::spawn(async move {
            q1.ask(
                caller("codex", Some("/work/app")),
                req(
                    "codex",
                    vec![ApprovalTarget {
                        engine: "keepassxc".into(),
                        key_path: "k1".into(),
                        field: Some(FieldSelector::Secret),
                    }],
                    30,
                ),
                PrompterChain::new(vec![], true),
                c1,
            )
            .await
        });
        while queue.list_pending().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let err = queue
            .ask(
                caller("codex", Some("/work/app")),
                req("codex", vec![], 30),
                PrompterChain::new(vec![], true),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, EngineError::RateLimited(_)));

        let id1 = queue.list_pending()[0].id.clone();
        // Reload introducing deny cancels / rejects late approval.
        let new_cfg = load_config_from_str(
            r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "deny-k1"
effect = "deny"
keys = ["k1"]
"#,
            &[],
        )
        .unwrap();
        snap.store(Arc::new(RuntimeSnapshot::new(2, new_cfg).unwrap()));
        assert_eq!(
            queue.resolve(&id1, ResolveDecision::AllowOnce, None),
            Err(ResolveError::DeniedByPolicy)
        );
        assert!(matches!(
            h1.await.unwrap().unwrap(),
            ApprovalOutcome::Denied { .. }
        ));
        assert!(policy.list_grants().is_empty());

        // Concurrent callers on identical targets: AllowOnce grants strictly the first caller.
        let q2 = Arc::clone(&queue);
        let q3 = Arc::clone(&queue);
        let t = vec![ApprovalTarget {
            engine: "keepassxc".into(),
            key_path: "shared".into(),
            field: Some(FieldSelector::Secret),
        }];
        let t2 = t.clone();
        let h2 = tokio::spawn(async move {
            q2.ask(
                caller("omp", Some("/work/app")),
                req("omp", t, 30),
                PrompterChain::new(vec![], true),
                CancellationToken::new(),
            )
            .await
            .unwrap()
        });
        let h3 = tokio::spawn(async move {
            q3.ask(
                caller("pi", Some("/work/app")),
                req("pi", t2, 30),
                PrompterChain::new(vec![], true),
                CancellationToken::new(),
            )
            .await
            .unwrap()
        });
        while queue.list_pending().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let ids: Vec<String> = queue.list_pending().into_iter().map(|p| p.id).collect();
        queue
            .resolve(&ids[0], ResolveDecision::AllowOnce, None)
            .unwrap();
        assert!(policy.list_grants().is_empty());
        queue.cancel_all();
        let _ = h2.await.unwrap();
        let _ = h3.await.unwrap();
        assert_eq!(audit.events.lock().unwrap().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn resolution_at_deadline_records_single_timeout() {
        let (queue, policy, audit, _) = setup("");
        let q = Arc::clone(&queue);
        let h = tokio::spawn(async move {
            q.ask(
                caller("codex", Some("/work/app")),
                req(
                    "codex",
                    vec![ApprovalTarget {
                        engine: "keepassxc".into(),
                        key_path: "t".into(),
                        field: Some(FieldSelector::Secret),
                    }],
                    5,
                ),
                PrompterChain::new(vec![], true),
                CancellationToken::new(),
            )
            .await
            .unwrap()
        });
        tokio::task::yield_now().await;
        let id = queue.list_pending()[0].id.clone();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            queue.resolve(&id, ResolveDecision::AllowTtl(60), None),
            Err(ResolveError::Expired)
        );
        assert!(matches!(h.await.unwrap(), ApprovalOutcome::Timeout { .. }));
        assert!(policy.list_grants().is_empty());
        assert_eq!(audit.events.lock().unwrap().len(), 1);
        assert_eq!(audit.events.lock().unwrap()[0].event, "ask_timeout");
    }

    #[tokio::test]
    async fn ignores_stale_invocation_from_prior_adapter() {
        let (queue, policy, audit, _) = setup("");
        let q = Arc::clone(&queue);
        let h = tokio::spawn(async move {
            q.ask(
                caller("omp", Some("/work/app")),
                req(
                    "omp",
                    vec![ApprovalTarget {
                        engine: "keepassxc".into(),
                        key_path: "k".into(),
                        field: Some(FieldSelector::Secret),
                    }],
                    30,
                ),
                PrompterChain::new(vec![], true),
                CancellationToken::new(),
            )
            .await
            .unwrap()
        });
        while queue.list_pending().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let id = queue.list_pending()[0].id.clone();
        let inv1 = queue.bump_invocation(&id);
        let inv2 = queue.bump_invocation(&id);
        assert_eq!(
            queue.resolve(&id, ResolveDecision::AllowTtl(60), Some(inv1)),
            Err(ResolveError::StaleInvocation)
        );
        assert!(policy.list_grants().is_empty());
        assert!(
            queue
                .resolve(&id, ResolveDecision::AllowTtl(60), Some(inv2))
                .is_ok()
        );
        let _ = h.await.unwrap();
        assert_eq!(audit.events.lock().unwrap().len(), 1);
    }
}
