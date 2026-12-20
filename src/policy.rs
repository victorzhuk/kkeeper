use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::config::RuntimeSnapshot;
use crate::kernel::{
    Action, BatchDecision, CallerIdentity, Decision, DryRunTrace, FieldSelector, GrantKey,
    GrantKind, GrantSummary, KeyMetadata, ListFilterResult, PolicyDecision, PolicyEvaluator,
    PolicyTarget,
};

pub use eval::{CompiledPolicy, default_action_decision};
pub use grants::GrantCache;

pub mod grants {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use tokio::time::Instant;

    use crate::kernel::{Action, GrantKey, GrantKind, GrantSummary};

    struct GrantEntry {
        id: String,
        key: GrantKey,
        once: bool,
        expires_at: Option<Instant>,
    }

    impl GrantEntry {
        fn is_expired(&self, now: Instant) -> bool {
            self.expires_at.is_some_and(|exp| now >= exp)
        }

        fn to_summary(&self, now: Instant) -> GrantSummary {
            let remaining_secs = self
                .expires_at
                .map(|exp| exp.saturating_duration_since(now).as_secs());
            match &self.key {
                GrantKey::Target {
                    agent,
                    project,
                    engine,
                    action,
                    key_path,
                    field,
                } => GrantSummary {
                    id: self.id.clone(),
                    agent: agent.clone(),
                    project: project.display().to_string(),
                    engine: engine.clone(),
                    action: *action,
                    key_path: Some(key_path.clone()),
                    field: field.clone(),
                    pattern: None,
                    once: self.once,
                    remaining_secs,
                },
                GrantKey::ListScope {
                    agent,
                    project,
                    engine,
                    pattern,
                } => GrantSummary {
                    id: self.id.clone(),
                    agent: agent.clone(),
                    project: project.display().to_string(),
                    engine: engine.clone(),
                    action: Action::List,
                    key_path: None,
                    field: None,
                    pattern: Some(pattern.clone()),
                    once: self.once,
                    remaining_secs,
                },
            }
        }
    }

    pub struct GrantCache {
        next_id: AtomicU64,
        entries: Mutex<BTreeMap<GrantKey, GrantEntry>>,
    }

    impl Default for GrantCache {
        fn default() -> Self {
            Self {
                next_id: AtomicU64::new(1),
                entries: Mutex::new(BTreeMap::new()),
            }
        }
    }

    impl GrantCache {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn insert(&self, key: GrantKey, kind: GrantKind, max_ttl: Duration) -> GrantSummary {
            let now = Instant::now();
            let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
            let id = format!("gr-{id_num:08x}");
            let (once, expires_at) = match kind {
                GrantKind::Once => (true, None),
                GrantKind::Ttl(requested) => {
                    let clamped = requested.min(max_ttl);
                    (false, Some(now + clamped))
                }
            };
            let entry = GrantEntry {
                id,
                key: key.clone(),
                once,
                expires_at,
            };
            let summary = entry.to_summary(now);
            let mut guard = self.entries.lock().unwrap();
            guard.retain(|_, v| !v.is_expired(now));
            guard.insert(key, entry);
            summary
        }

        pub fn peek(&self, key: &GrantKey) -> Option<String> {
            let now = Instant::now();
            let mut guard = self.entries.lock().unwrap();
            guard.retain(|_, v| !v.is_expired(now));
            guard.get(key).map(|e| e.id.clone())
        }

        pub fn consume(&self, key: &GrantKey) -> Option<String> {
            let now = Instant::now();
            let mut guard = self.entries.lock().unwrap();
            guard.retain(|_, v| !v.is_expired(now));
            let entry = guard.get(key)?;
            let id = entry.id.clone();
            if entry.once {
                guard.remove(key);
            }
            Some(id)
        }

        pub fn consume_all(&self, keys: &[GrantKey]) -> Option<Vec<String>> {
            let now = Instant::now();
            let mut guard = self.entries.lock().unwrap();
            guard.retain(|_, v| !v.is_expired(now));
            let mut ids = Vec::with_capacity(keys.len());
            for key in keys {
                let entry = guard.get(key)?;
                ids.push(entry.id.clone());
            }
            for key in keys {
                if guard.get(key).is_some_and(|e| e.once) {
                    guard.remove(key);
                }
            }
            Some(ids)
        }

        pub fn list(&self) -> Vec<GrantSummary> {
            let now = Instant::now();
            let mut guard = self.entries.lock().unwrap();
            guard.retain(|_, v| !v.is_expired(now));
            guard.values().map(|e| e.to_summary(now)).collect()
        }

        pub fn revoke(&self, id: &str) -> bool {
            let now = Instant::now();
            let mut guard = self.entries.lock().unwrap();
            guard.retain(|_, v| !v.is_expired(now));
            let key = guard
                .iter()
                .find(|(_, v)| v.id == id)
                .map(|(k, _)| k.clone());
            if let Some(key) = key {
                guard.remove(&key);
                true
            } else {
                false
            }
        }

        pub fn clear(&self) {
            self.entries.lock().unwrap().clear();
        }
    }

    #[cfg(test)]
    mod tests {
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::sync::Barrier;

        use super::GrantCache;
        use crate::kernel::{Action, FieldSelector, GrantKey, GrantKind};

        fn sample_key() -> GrantKey {
            GrantKey::Target {
                agent: "codex".into(),
                project: PathBuf::from("/work/app"),
                engine: "keepassxc".into(),
                action: Action::Inject,
                key_path: "app/dev/token".into(),
                field: Some(FieldSelector::Secret),
            }
        }

        #[tokio::test]
        async fn allow_once_permits_strictly_one_concurrent_caller() {
            let cache = Arc::new(GrantCache::new());
            let key = sample_key();
            cache.insert(key.clone(), GrantKind::Once, Duration::from_secs(60));

            let waiters = 8;
            let barrier = Arc::new(Barrier::new(waiters));
            let mut handles = Vec::new();
            for _ in 0..waiters {
                let c = Arc::clone(&cache);
                let b = Arc::clone(&barrier);
                let k = key.clone();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    c.consume(&k).is_some()
                }));
            }

            let mut winners = 0;
            for h in handles {
                if h.await.unwrap() {
                    winners += 1;
                }
            }
            assert_eq!(winners, 1);
            assert!(cache.peek(&key).is_none());
        }

        #[test]
        fn ttl_exceeding_max_is_clamped() {
            let cache = GrantCache::new();
            let key = sample_key();
            let summary = cache.insert(
                key,
                GrantKind::Ttl(Duration::from_secs(7200)),
                Duration::from_secs(300),
            );
            assert!(summary.remaining_secs.unwrap() <= 300);
        }

        #[test]
        fn clear_and_revoke_remove_grants() {
            let cache = GrantCache::new();
            let key = sample_key();
            let g = cache.insert(
                key.clone(),
                GrantKind::Ttl(Duration::from_secs(60)),
                Duration::from_secs(300),
            );
            assert!(cache.revoke(&g.id));
            assert!(cache.peek(&key).is_none());
            assert!(!cache.revoke(&g.id));

            cache.insert(
                key.clone(),
                GrantKind::Ttl(Duration::from_secs(60)),
                Duration::from_secs(300),
            );
            cache.clear();
            assert!(cache.list().is_empty());
        }

        #[test]
        fn consume_all_preserves_grants_when_any_key_missing() {
            let cache = GrantCache::new();
            let k1 = sample_key();
            let k2 = GrantKey::Target {
                agent: "codex".into(),
                project: PathBuf::from("/work/app"),
                engine: "keepassxc".into(),
                action: Action::Inject,
                key_path: "app/dev/other".into(),
                field: Some(FieldSelector::Secret),
            };
            cache.insert(k1.clone(), GrantKind::Once, Duration::from_secs(60));
            assert!(cache.consume_all(&[k1.clone(), k2]).is_none());
            assert!(cache.peek(&k1).is_some());
        }
    }
}

pub mod eval {
    use std::path::Path;

    use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

    use crate::config::{ConfigError, PolicyRuleConfig};
    use crate::kernel::{Action, CallerIdentity, Decision, FieldSelector};

    #[derive(Debug, Clone)]
    struct CompiledRule {
        id: String,
        effect: Decision,
        agents: Option<Vec<String>>,
        projects: Option<Vec<String>>,
        engines: Option<Vec<String>>,
        actions: Option<Vec<Action>>,
        fields: Option<Vec<FieldSelector>>,
        keys: Option<GlobSet>,
    }

    #[derive(Debug, Clone, Default)]
    pub struct CompiledPolicy {
        rules: Vec<CompiledRule>,
    }

    pub fn default_action_decision(action: Action) -> Decision {
        match action {
            Action::List | Action::Inject | Action::Lease | Action::Create => Decision::Ask,
            Action::ReadRaw | Action::Update | Action::Delete => Decision::Deny,
        }
    }

    #[derive(Debug, Clone)]
    pub struct RuleEvalResult {
        pub decision: Decision,
        pub matched_rules: Vec<String>,
        pub default_reason: Option<String>,
    }

    impl CompiledPolicy {
        pub fn compile(rules: &[PolicyRuleConfig]) -> Result<Self, ConfigError> {
            let mut compiled = Vec::with_capacity(rules.len());
            for rule in rules {
                let keys = if let Some(patterns) = &rule.keys {
                    let mut builder = GlobSetBuilder::new();
                    for pat in patterns {
                        let glob = GlobBuilder::new(pat)
                            .literal_separator(true)
                            .build()
                            .map_err(|e| ConfigError::Validation {
                                file: "policy".to_string(),
                                message: format!("rule '{}' invalid glob '{}': {e}", rule.id, pat),
                            })?;
                        builder.add(glob);
                    }
                    Some(builder.build().map_err(|e| ConfigError::Validation {
                        file: "policy".to_string(),
                        message: format!("rule '{}' globset build failed: {e}", rule.id),
                    })?)
                } else {
                    None
                };

                compiled.push(CompiledRule {
                    id: rule.id.clone(),
                    effect: rule.effect,
                    agents: rule.agents.clone(),
                    projects: rule.projects.clone(),
                    engines: rule.engines.clone(),
                    actions: rule.actions.clone(),
                    fields: rule.fields.clone(),
                    keys,
                });
            }
            Ok(Self { rules: compiled })
        }

        pub fn evaluate_rules(
            &self,
            caller: &CallerIdentity,
            engine: &str,
            action: Action,
            key_path: &str,
            field: Option<&FieldSelector>,
        ) -> RuleEvalResult {
            let mut matched_rules = Vec::new();
            let mut winning: Option<Decision> = None;

            for rule in &self.rules {
                if !rule_matches(rule, caller, engine, action, key_path, field) {
                    continue;
                }
                matched_rules.push(rule.id.clone());
                winning = Some(match winning {
                    Some(prev) => prev.more_restrictive(rule.effect),
                    None => rule.effect,
                });
            }

            let (mut decision, default_reason) = match winning {
                Some(effect) => (effect, None),
                None => {
                    let def = default_action_decision(action);
                    (
                        def,
                        Some(format!("default for action '{}' is '{}'", action, def)),
                    )
                }
            };

            if caller.verified_project.is_none() && decision == Decision::Allow {
                decision = Decision::Ask;
            }

            RuleEvalResult {
                decision,
                matched_rules,
                default_reason,
            }
        }
    }

    fn rule_matches(
        rule: &CompiledRule,
        caller: &CallerIdentity,
        engine: &str,
        action: Action,
        key_path: &str,
        field: Option<&FieldSelector>,
    ) -> bool {
        if action == Action::Delete && rule.fields.is_some() && rule.effect != Decision::Deny {
            return false;
        }
        if let Some(agents) = &rule.agents
            && !agents.iter().any(|a| a == &caller.agent)
        {
            return false;
        }
        if let Some(projects) = &rule.projects {
            let Some(verified) = caller.verified_project.as_deref() else {
                return false;
            };
            if !projects
                .iter()
                .any(|p| project_matches(Path::new(p), verified))
            {
                return false;
            }
        }
        if let Some(engines) = &rule.engines
            && !engines.iter().any(|e| e == engine)
        {
            return false;
        }
        if let Some(actions) = &rule.actions
            && !actions.contains(&action)
        {
            return false;
        }
        if let Some(fields) = &rule.fields {
            match field {
                Some(f) if fields.contains(f) => {}
                None if action == Action::Delete && rule.effect == Decision::Deny => {}
                _ => return false,
            }
        }
        if let Some(keys) = &rule.keys
            && !keys.is_match(key_path)
        {
            return false;
        }
        true
    }

    fn project_matches(rule_project: &Path, verified_project: &Path) -> bool {
        verified_project == rule_project || verified_project.starts_with(rule_project)
    }

    #[cfg(test)]
    mod tests {
        use std::path::PathBuf;
        use std::sync::Arc;

        use arc_swap::ArcSwap;

        use crate::config::{RuntimeSnapshot, load_config_from_str};
        use crate::kernel::{
            Action, BatchDecision, CallerIdentity, Decision, FieldSelector, GrantKey, GrantKind,
            KeyMetadata, PolicyEvaluator, PolicyTarget,
        };
        use crate::policy::PolicyEngine;

        fn caller(agent: &str, project: Option<&str>) -> CallerIdentity {
            CallerIdentity {
                agent: agent.to_string(),
                verified_project: project.map(PathBuf::from),
                transport: "uds".to_string(),
                session_id: None,
                token_id: None,
                pid: None,
                uid: None,
            }
        }

        fn engine_from(base: &str, drop_ins: &[(&str, &str)]) -> PolicyEngine {
            let cfg = load_config_from_str(base, drop_ins).unwrap();
            let snap = Arc::new(ArcSwap::from_pointee(RuntimeSnapshot::new(1, cfg).unwrap()));
            PolicyEngine::new(snap)
        }

        #[test]
        fn single_star_does_not_cross_slashes_and_double_star_spans() {
            let pe = engine_from(
                r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "single"
effect = "allow"
keys = ["proj/*"]

[[policy.rules]]
id = "nested"
effect = "allow"
keys = ["deep/**"]
"#,
                &[],
            );
            let c = caller("codex", Some("/work/app"));
            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::Inject,
                    "proj/api_key",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Allow
            );
            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::Inject,
                    "proj/prod/api_key",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Ask
            );
            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::Inject,
                    "deep/staging/db/pass",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Allow
            );
        }

        #[test]
        fn order_independent_deny_gt_ask_gt_allow() {
            let r1 = (
                "10-dev.toml",
                "[[rules]]\nid = \"allow-all\"\neffect = \"allow\"\nkeys = [\"proj/**\"]\n",
            );
            let r2 = (
                "20-guard.toml",
                "[[rules]]\nid = \"deny-prod\"\neffect = \"deny\"\nkeys = [\"proj/prod/**\"]\n",
            );
            let r3 = (
                "15-bill.toml",
                "[[rules]]\nid = \"ask-bill\"\neffect = \"ask\"\nkeys = [\"proj/billing/*\"]\n",
            );
            let base = "[engines.keepassxc]\ntype = \"keepassxc\"\n";

            for order in [[r1, r2, r3], [r2, r3, r1], [r3, r1, r2]] {
                let pe = engine_from(base, &order);
                let c = caller("codex", Some("/work/app"));
                assert_eq!(
                    pe.evaluate(
                        &c,
                        "keepassxc",
                        Action::Inject,
                        "proj/prod/token",
                        Some(&FieldSelector::Secret)
                    )
                    .decision,
                    Decision::Deny
                );
                assert_eq!(
                    pe.evaluate(
                        &c,
                        "keepassxc",
                        Action::Inject,
                        "proj/billing/stripe",
                        Some(&FieldSelector::Secret)
                    )
                    .decision,
                    Decision::Ask
                );
                assert_eq!(
                    pe.evaluate(
                        &c,
                        "keepassxc",
                        Action::Inject,
                        "proj/dev/token",
                        Some(&FieldSelector::Secret)
                    )
                    .decision,
                    Decision::Allow
                );
            }
        }

        #[test]
        fn defaults_and_field_isolation_and_delete_rule() {
            let pe = engine_from(
                r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "allow-username"
effect = "allow"
actions = ["read_raw"]
fields = ["username"]
keys = ["proj/**"]

[[policy.rules]]
id = "field-delete-allow"
effect = "allow"
actions = ["delete"]
fields = ["username"]
keys = ["proj/**"]
"#,
                &[],
            );
            let c = caller("codex", Some("/work/app"));

            for act in [Action::List, Action::Inject, Action::Lease, Action::Create] {
                assert_eq!(
                    pe.evaluate(
                        &c,
                        "keepassxc",
                        act,
                        "unmatched/key",
                        Some(&FieldSelector::Secret)
                    )
                    .decision,
                    Decision::Ask
                );
            }
            for act in [Action::ReadRaw, Action::Update, Action::Delete] {
                assert_eq!(
                    pe.evaluate(
                        &c,
                        "keepassxc",
                        act,
                        "unmatched/key",
                        Some(&FieldSelector::Secret)
                    )
                    .decision,
                    Decision::Deny
                );
            }

            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::ReadRaw,
                    "proj/api",
                    Some(&FieldSelector::Username)
                )
                .decision,
                Decision::Allow
            );
            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::ReadRaw,
                    "proj/api",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Deny
            );
            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::ReadRaw,
                    "proj/api",
                    Some(&FieldSelector::Totp)
                )
                .decision,
                Decision::Deny
            );
            assert_eq!(
                pe.evaluate(&c, "keepassxc", Action::Delete, "proj/api", None)
                    .decision,
                Decision::Deny
            );
            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::Delete,
                    "proj/api",
                    Some(&FieldSelector::Username)
                )
                .decision,
                Decision::Deny
            );
        }

        #[test]
        fn unverified_project_cannot_inherit_unscoped_allow_or_grants() {
            let pe = engine_from(
                r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "unscoped-allow"
effect = "allow"
agents = ["codex"]
actions = ["inject"]

[[policy.rules]]
id = "deny-prod"
effect = "deny"
keys = ["prod/**"]
"#,
                &[],
            );
            let unverified = caller("codex", None);
            assert_eq!(
                pe.evaluate(
                    &unverified,
                    "keepassxc",
                    Action::Inject,
                    "dev/tok",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Ask
            );
            assert_eq!(
                pe.evaluate(
                    &unverified,
                    "keepassxc",
                    Action::Inject,
                    "prod/tok",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Deny
            );
            assert_eq!(
                pe.evaluate(
                    &unverified,
                    "keepassxc",
                    Action::ReadRaw,
                    "dev/tok",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Deny
            );
        }

        #[test]
        fn filter_list_omits_deny_and_enforces_exact_scope_grant() {
            let pe = engine_from(
                r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "allow-dev"
effect = "allow"
actions = ["list"]
keys = ["proj/dev/*"]

[[policy.rules]]
id = "deny-prod"
effect = "deny"
actions = ["list"]
keys = ["proj/prod/*"]
"#,
                &[],
            );
            let c = caller("codex", Some("/work/app"));
            let meta = |p: &str| KeyMetadata {
                key_path: p.into(),
                reference: format!("kk://keepassxc/{p}"),
                label: None,
                username: None,
                url: None,
                uuid: None,
                attr_names: vec![],
            };
            let candidates = vec![
                meta("proj/dev/a"),
                meta("proj/staging/b"),
                meta("proj/prod/c"),
            ];

            let res = pe.filter_list(&c, "keepassxc", "proj/**", candidates.clone());
            assert_eq!(res.allowed.len(), 1);
            assert_eq!(res.allowed[0].key_path, "proj/dev/a");
            assert_eq!(res.ask.len(), 1);
            assert_eq!(res.ask[0].key_path, "proj/staging/b");

            pe.insert_grant(
                GrantKey::ListScope {
                    agent: "codex".into(),
                    project: PathBuf::from("/work/app"),
                    engine: "keepassxc".into(),
                    pattern: "proj/dev/*".into(),
                },
                GrantKind::Ttl(std::time::Duration::from_secs(60)),
            );
            let broader = pe.filter_list(&c, "keepassxc", "proj/**", candidates);
            assert_eq!(broader.allowed.len(), 1);
            assert_eq!(broader.ask.len(), 1);
        }

        #[test]
        fn batch_deny_preserves_existing_one_shot_grant_and_dry_run_has_no_side_effects() {
            let pe = engine_from(
                r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "allow-b"
effect = "allow"
keys = ["proj/dev/b"]

[[policy.rules]]
id = "deny-c"
effect = "deny"
keys = ["proj/prod/c"]
"#,
                &[],
            );
            let c = caller("codex", Some("/work/app"));
            pe.insert_grant(
                GrantKey::Target {
                    agent: "codex".into(),
                    project: PathBuf::from("/work/app"),
                    engine: "keepassxc".into(),
                    action: Action::Inject,
                    key_path: "proj/dev/a".into(),
                    field: Some(FieldSelector::Secret),
                },
                GrantKind::Once,
            );

            let trace = pe.dry_run(
                &c,
                "keepassxc",
                Action::Inject,
                "proj/dev/a",
                Some(&FieldSelector::Secret),
            );
            assert_eq!(trace.decision, Decision::Allow);
            assert!(trace.active_grant_id.is_some());

            let targets = vec![
                PolicyTarget {
                    engine: "keepassxc".into(),
                    key_path: "proj/dev/a".into(),
                    field: Some(FieldSelector::Secret),
                },
                PolicyTarget {
                    engine: "keepassxc".into(),
                    key_path: "proj/dev/b".into(),
                    field: Some(FieldSelector::Secret),
                },
                PolicyTarget {
                    engine: "keepassxc".into(),
                    key_path: "proj/prod/c".into(),
                    field: Some(FieldSelector::Secret),
                },
            ];
            let batch = pe.evaluate_batch(&c, Action::Inject, &targets);
            assert!(matches!(batch, BatchDecision::Deny { .. }));

            let trace_after = pe.dry_run(
                &c,
                "keepassxc",
                Action::Inject,
                "proj/dev/a",
                Some(&FieldSelector::Secret),
            );
            assert!(trace_after.active_grant_id.is_some());
        }

        #[test]
        fn reloaded_deny_overrides_active_ttl_grant() {
            let cfg = load_config_from_str(
                r#"
[engines.keepassxc]
type = "keepassxc"
"#,
                &[],
            )
            .unwrap();
            let snap = Arc::new(ArcSwap::from_pointee(RuntimeSnapshot::new(1, cfg).unwrap()));
            let pe = PolicyEngine::new(Arc::clone(&snap));
            let c = caller("codex", Some("/work/app"));
            pe.insert_grant(
                GrantKey::Target {
                    agent: "codex".into(),
                    project: PathBuf::from("/work/app"),
                    engine: "keepassxc".into(),
                    action: Action::Inject,
                    key_path: "proj/prod/token".into(),
                    field: Some(FieldSelector::Secret),
                },
                GrantKind::Ttl(std::time::Duration::from_secs(600)),
            );
            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::Inject,
                    "proj/prod/token",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Allow
            );

            let new_cfg = load_config_from_str(
                r#"
[engines.keepassxc]
type = "keepassxc"

[[policy.rules]]
id = "deny-prod"
effect = "deny"
keys = ["proj/prod/**"]
"#,
                &[],
            )
            .unwrap();
            snap.store(Arc::new(RuntimeSnapshot::new(2, new_cfg).unwrap()));

            assert_eq!(
                pe.evaluate(
                    &c,
                    "keepassxc",
                    Action::Inject,
                    "proj/prod/token",
                    Some(&FieldSelector::Secret)
                )
                .decision,
                Decision::Deny
            );
        }
    }
}

pub struct PolicyEngine {
    snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    grants: Arc<GrantCache>,
}

impl PolicyEngine {
    pub fn new(snapshot: Arc<ArcSwap<RuntimeSnapshot>>) -> Self {
        Self {
            snapshot,
            grants: Arc::new(GrantCache::new()),
        }
    }

    pub fn grants(&self) -> Arc<GrantCache> {
        Arc::clone(&self.grants)
    }

    pub fn snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.snapshot.load_full()
    }

    pub fn max_grant_ttl(&self) -> Duration {
        Duration::from_secs(self.snapshot.load().config.daemon.max_grant_ttl_secs)
    }

    pub fn evaluate_batch_against_snapshot(
        &self,
        snap: &RuntimeSnapshot,
        caller: &CallerIdentity,
        action: Action,
        targets: &[PolicyTarget],
        consume: bool,
    ) -> BatchDecision {
        let mut unresolved = Vec::new();
        let mut grant_keys_needed = Vec::new();

        for target in targets {
            let rule_eval = snap.compiled_policy.evaluate_rules(
                caller,
                &target.engine,
                action,
                &target.key_path,
                target.field.as_ref(),
            );
            match rule_eval.decision {
                Decision::Deny => {
                    return BatchDecision::Deny {
                        target: target.clone(),
                        reason: rule_eval
                            .default_reason
                            .unwrap_or_else(|| format!("matched {:?}", rule_eval.matched_rules)),
                    };
                }
                Decision::Allow => {}
                Decision::Ask => {
                    let grant_key = target_grant_key(caller, action, target);
                    let has_grant = grant_key
                        .as_ref()
                        .and_then(|k| self.grants.peek(k))
                        .is_some();
                    if has_grant {
                        grant_keys_needed.push(grant_key.unwrap());
                    } else {
                        unresolved.push(target.clone());
                    }
                }
            }
        }

        if !unresolved.is_empty() {
            return BatchDecision::Ask {
                unresolved,
                reason: "one or more targets require approval".to_string(),
            };
        }

        if !consume || grant_keys_needed.is_empty() {
            return BatchDecision::Allow {
                consumed_grants: Vec::new(),
            };
        }

        match self.grants.consume_all(&grant_keys_needed) {
            Some(consumed_grants) => BatchDecision::Allow { consumed_grants },
            None => BatchDecision::Ask {
                unresolved: targets
                    .iter()
                    .filter(|t| {
                        snap.compiled_policy
                            .evaluate_rules(
                                caller,
                                &t.engine,
                                action,
                                &t.key_path,
                                t.field.as_ref(),
                            )
                            .decision
                            == Decision::Ask
                    })
                    .filter(|t| {
                        target_grant_key(caller, action, t)
                            .and_then(|k| self.grants.peek(&k))
                            .is_none()
                    })
                    .cloned()
                    .collect(),
                reason: "grant expired or consumed concurrently".to_string(),
            },
        }
    }

    pub fn recheck_targets_not_denied(
        &self,
        caller: &CallerIdentity,
        action: Action,
        targets: &[PolicyTarget],
    ) -> bool {
        let snap = self.snapshot.load_full();
        for target in targets {
            let res = snap.compiled_policy.evaluate_rules(
                caller,
                &target.engine,
                action,
                &target.key_path,
                target.field.as_ref(),
            );
            if res.decision == Decision::Deny {
                return false;
            }
        }
        true
    }
}

impl PolicyEvaluator for PolicyEngine {
    fn evaluate(
        &self,
        caller: &CallerIdentity,
        engine: &str,
        action: Action,
        key_path: &str,
        field: Option<&FieldSelector>,
    ) -> PolicyDecision {
        let snap = self.snapshot.load_full();
        let rule_eval = snap
            .compiled_policy
            .evaluate_rules(caller, engine, action, key_path, field);

        if rule_eval.decision == Decision::Deny {
            return PolicyDecision {
                decision: Decision::Deny,
                matched_rules: rule_eval.matched_rules,
                grant_id: None,
                reason: rule_eval
                    .default_reason
                    .unwrap_or_else(|| "denied by policy".to_string()),
            };
        }

        if rule_eval.decision == Decision::Allow {
            return PolicyDecision {
                decision: Decision::Allow,
                matched_rules: rule_eval.matched_rules,
                grant_id: None,
                reason: "allowed by policy".to_string(),
            };
        }

        let target = PolicyTarget {
            engine: engine.to_string(),
            key_path: key_path.to_string(),
            field: field.cloned(),
        };
        if let Some(grant_key) = target_grant_key(caller, action, &target)
            && let Some(grant_id) = self.grants.consume(&grant_key)
        {
            return PolicyDecision {
                decision: Decision::Allow,
                matched_rules: rule_eval.matched_rules,
                grant_id: Some(grant_id),
                reason: "allowed by ephemeral grant".to_string(),
            };
        }

        PolicyDecision {
            decision: Decision::Ask,
            matched_rules: rule_eval.matched_rules,
            grant_id: None,
            reason: rule_eval
                .default_reason
                .unwrap_or_else(|| "approval required by policy".to_string()),
        }
    }

    fn evaluate_batch(
        &self,
        caller: &CallerIdentity,
        action: Action,
        targets: &[PolicyTarget],
    ) -> BatchDecision {
        let snap = self.snapshot.load_full();
        self.evaluate_batch_against_snapshot(&snap, caller, action, targets, true)
    }

    fn filter_list(
        &self,
        caller: &CallerIdentity,
        engine: &str,
        pattern: &str,
        candidates: Vec<KeyMetadata>,
    ) -> ListFilterResult {
        let snap = self.snapshot.load_full();
        let scope_granted = caller
            .verified_project
            .as_ref()
            .and_then(|project| {
                self.grants.peek(&GrantKey::ListScope {
                    agent: caller.agent.clone(),
                    project: project.clone(),
                    engine: engine.to_string(),
                    pattern: pattern.to_string(),
                })
            })
            .is_some();

        let mut allowed = Vec::new();
        let mut ask = Vec::new();
        let mut reason = None;

        for meta in candidates {
            let rule_eval = snap.compiled_policy.evaluate_rules(
                caller,
                engine,
                Action::List,
                &meta.key_path,
                None,
            );
            match rule_eval.decision {
                Decision::Deny => {}
                Decision::Allow => allowed.push(meta),
                Decision::Ask => {
                    let item_granted = caller
                        .verified_project
                        .as_ref()
                        .and_then(|project| {
                            self.grants.peek(&GrantKey::Target {
                                agent: caller.agent.clone(),
                                project: project.clone(),
                                engine: engine.to_string(),
                                action: Action::List,
                                key_path: meta.key_path.clone(),
                                field: None,
                            })
                        })
                        .is_some();
                    if scope_granted || item_granted {
                        allowed.push(meta);
                    } else {
                        if reason.is_none() {
                            reason = Some(
                                rule_eval
                                    .default_reason
                                    .unwrap_or_else(|| "list scope requires approval".to_string()),
                            );
                        }
                        ask.push(meta);
                    }
                }
            }
        }

        ListFilterResult {
            allowed,
            ask,
            reason,
        }
    }

    fn dry_run(
        &self,
        caller: &CallerIdentity,
        engine: &str,
        action: Action,
        key_path: &str,
        field: Option<&FieldSelector>,
    ) -> DryRunTrace {
        let snap = self.snapshot.load_full();
        let rule_eval = snap
            .compiled_policy
            .evaluate_rules(caller, engine, action, key_path, field);

        if rule_eval.decision == Decision::Deny {
            return DryRunTrace {
                decision: Decision::Deny,
                field: field.cloned(),
                matched_rules: rule_eval.matched_rules,
                active_grant_id: None,
                reason: rule_eval
                    .default_reason
                    .clone()
                    .unwrap_or_else(|| "denied by policy".to_string()),
                default_reason: rule_eval.default_reason,
            };
        }

        let target = PolicyTarget {
            engine: engine.to_string(),
            key_path: key_path.to_string(),
            field: field.cloned(),
        };
        let active_grant_id = if action == Action::List {
            caller.verified_project.as_ref().and_then(|project| {
                self.grants
                    .peek(&GrantKey::ListScope {
                        agent: caller.agent.clone(),
                        project: project.clone(),
                        engine: engine.to_string(),
                        pattern: key_path.to_string(),
                    })
                    .or_else(|| {
                        self.grants.peek(&GrantKey::Target {
                            agent: caller.agent.clone(),
                            project: project.clone(),
                            engine: engine.to_string(),
                            action: Action::List,
                            key_path: key_path.to_string(),
                            field: None,
                        })
                    })
            })
        } else {
            target_grant_key(caller, action, &target).and_then(|k| self.grants.peek(&k))
        };

        let decision = if rule_eval.decision == Decision::Allow || active_grant_id.is_some() {
            Decision::Allow
        } else {
            Decision::Ask
        };

        let reason = if active_grant_id.is_some() && rule_eval.decision == Decision::Ask {
            "allowed by ephemeral grant".to_string()
        } else if let Some(def) = &rule_eval.default_reason {
            def.clone()
        } else {
            format!("matched rules: {}", rule_eval.matched_rules.join(", "))
        };

        DryRunTrace {
            decision,
            field: field.cloned(),
            matched_rules: rule_eval.matched_rules,
            active_grant_id,
            default_reason: rule_eval.default_reason,
            reason,
        }
    }

    fn insert_grant(&self, key: GrantKey, kind: GrantKind) -> Option<GrantSummary> {
        let max_ttl = Duration::from_secs(self.snapshot.load().config.daemon.max_grant_ttl_secs);
        Some(self.grants.insert(key, kind, max_ttl))
    }

    fn list_grants(&self) -> Vec<GrantSummary> {
        self.grants.list()
    }

    fn revoke_grant(&self, id: &str) -> bool {
        self.grants.revoke(id)
    }

    fn clear_grants(&self) {
        self.grants.clear();
    }
}

pub fn target_grant_key(
    caller: &CallerIdentity,
    action: Action,
    target: &PolicyTarget,
) -> Option<GrantKey> {
    let project: PathBuf = caller.verified_project.clone()?;
    Some(GrantKey::Target {
        agent: caller.agent.clone(),
        project,
        engine: target.engine.clone(),
        action,
        key_path: target.key_path.clone(),
        field: target.field.clone(),
    })
}

pub fn compile_single_globset(pattern: &str) -> Result<GlobSet, String> {
    let glob = GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()
        .map_err(|e| e.to_string())?;
    let mut b = GlobSetBuilder::new();
    b.add(glob);
    b.build().map_err(|e| e.to_string())
}
