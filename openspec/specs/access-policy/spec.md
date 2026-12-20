# access-policy Specification

## Purpose

Defines canonical secret reference parsing, multi-dimensional segment-aware policy matching, most-restrictive-wins evaluation with safe built-in defaults, RAM-only ephemeral grants, and deterministic dry-run decision traces for `kkeeper`.

## Requirements

### Requirement: Secret reference URI validation
The system SHALL parse and normalize secret references matching `kk://<engine>/<key_path>[#<field>]`, defaulting `<field>` to `secret`. Allowed fields MUST be `secret`, `username`, `url`, `notes`, `totp`, or `attr:<name>`. Invalid schemes, empty segments, leading or trailing slashes, `.` or `..` segments, control characters, or invalid field syntax MUST be rejected with `InvalidReference`.

#### Scenario: Valid secret reference with default and explicit field
- **WHEN** `kk://keepassxc/work/api/github` and `kk://keepassxc/work/api/github#username` are parsed
- **THEN** the first resolves to engine `keepassxc`, path `work/api/github`, field `secret`, and the second resolves to field `username`

#### Scenario: Adversarial path traversal or control characters are rejected
- **WHEN** `kk://keepassxc/work/../prod/db`, `kk://keepassxc//root`, `kk://keepassxc/a/b/`, or a URI containing `\n` or `\0` is parsed
- **THEN** parsing fails with `InvalidReference`

#### Scenario: Unsupported field selector is rejected
- **WHEN** `kk://keepassxc/work/token#password` or `kk://keepassxc/work/token#attr:` is parsed
- **THEN** parsing fails with `InvalidReference`

### Requirement: Multi-dimensional segment-aware rule matching
Each policy rule SHALL declare an effect (`allow`, `ask`, or `deny`) and optional filters for `agents`, `projects`, `engines`, `actions`, `fields`, and `keys`. Specified filters MUST match (logical AND). Omitted filters match any value. For deletion, field-specific allows cannot authorize the entry. Field-specific denies still apply. Projects normalize canonically with `~` expansion. Key globs treat `/` as literal separator (`*` single segment, `**` nested).

#### Scenario: Single-segment wildcard does not cross slashes
- **WHEN** a rule matches `keys = ["proj/*"]` and requests arrive for `proj/api_key` and `proj/prod/api_key`
- **THEN** the rule matches `proj/api_key` and does not match `proj/prod/api_key`

#### Scenario: Double-star wildcard spans nested segments
- **WHEN** a rule matches `keys = ["proj/**"]` and a request arrives for `proj/staging/db/pass`
- **THEN** the rule matches the request

#### Scenario: Omitted dimensions act as wildcards while specified dimensions AND
- **WHEN** a rule specifies `agents = ["codex"]`, `projects = ["~/work/app"]`, `actions = ["create"]`, and omits `engines`
- **THEN** it matches `codex` in `/home/<user>/work/app` performing `create` on any engine, and does not match `omp` or action `inject`

#### Scenario: Field filter isolates non-secret metadata from secret values
- **WHEN** a rule sets `allow` for `actions = ["read_raw"]`, `fields = ["username"]` on `proj/**`
- **THEN** `proj/api#username` evaluates to `allow`, while `proj/api#secret` and `proj/api#totp` remain `deny`

#### Scenario: Whole-entry deletion ignores field-specific permissions
- **WHEN** deletion has a field-specific allow and no broader matching rule
- **THEN** the evaluator applies the default deny because deletion affects the whole entry

### Requirement: Most-restrictive-wins evaluation order
Policy evaluation SHALL be order-independent across `config.toml` and `policy.d/*.toml` and MUST choose the most restrictive matching rule effect using precedence `deny > ask > allow`. When multiple rules match, a single matching `deny` overrides every `allow` and `ask`, and a single matching `ask` overrides every `allow`.

#### Scenario: Narrow deny overrides broad allow regardless of file order
- **WHEN** `10-dev.toml` grants `allow` on `keys = ["proj/**"]` and `20-guard.toml` sets `deny` on `keys = ["proj/prod/**"]` (or files are swapped)
- **THEN** requests for `proj/prod/token` evaluate to `deny` and requests for `proj/dev/token` evaluate to `allow`

#### Scenario: Narrow ask overrides broad allow
- **WHEN** one rule sets `allow` for `agents = ["codex"]` on `proj/**` and another sets `ask` for `keys = ["proj/billing/*"]`
- **THEN** requests for `proj/billing/stripe` evaluate to `ask`

### Requirement: Safe built-in action defaults
When no policy rule matches a request, the evaluator SHALL apply built-in action defaults. Actions `list`, `inject`, `lease`, and `create` MUST default to `ask`. Actions `read_raw`, `update`, and `delete` MUST default to `deny`.

#### Scenario: Unmatched inject request defaults to ask
- **WHEN** no rule matches an agent requesting `inject` on `kk://keepassxc/unconfigured/key`
- **THEN** the effective decision is `ask` with reason indicating the action default

#### Scenario: Unmatched destructive or raw-read request defaults to deny
- **WHEN** no rule matches requests for `read_raw`, `update`, or `delete`
- **THEN** each evaluates to `deny` without invoking any interactive prompter

### Requirement: Per-key metadata list filtering without leaking denied keys
When evaluating `list` over candidate keys for a requested pattern, the policy evaluator SHALL silently omit every `deny` key (never exposing denied names or counts), include `allow` and granted keys immediately, and group any remaining unmatched `ask` keys under at most one scope-level approval request.

#### Scenario: Mixed allow ask and deny candidates filter cleanly
- **WHEN** candidates `proj/dev/a` (`allow`), `proj/staging/b` (`ask`), and `proj/prod/c` (`deny`) match `proj/**`
- **THEN** `proj/prod/c` is silently omitted, `proj/dev/a` is included, and at most one scope-level `ask` prompt covers `proj/staging/b`

### Requirement: Atomic multi-key batch evaluation
When evaluating a multi-key batch (`inject` or `lease`), the evaluator SHALL evaluate every requested `(key_path, field)` first. If any target evaluates to `deny`, the entire batch MUST resolve to `deny` without prompting; otherwise all unmatched `ask` targets MUST collect into one batch approval set.

#### Scenario: Single denied key aborts batch without prompting
- **WHEN** a batch requests `proj/dev/a` (`ask`), `proj/dev/b` (`allow`), and `proj/prod/c` (`deny`)
- **THEN** the batch evaluates to `deny` immediately and triggers zero approval prompts

### Requirement: RAM-only ephemeral grants overridden by deny
The policy engine SHALL hold RAM-only `allow_once` and `allow_ttl` grants scoped by `(agent, project, engine, action, key_path, field)` (or pattern scope for `list`). Grants MUST never touch disk, MUST cap at `max_grant_ttl_secs`, MUST consume `allow_once` atomically, and MUST always be overridden by any matching `deny` rule including after reload.

#### Scenario: Allow-once grant permits exactly one concurrent request
- **WHEN** an `allow_once` grant exists for `(agent, project, engine, action, key_path, field)` and two identical requests arrive concurrently
- **THEN** exactly one request proceeds under the grant and the second evaluates as `ask`

#### Scenario: Hot-reloaded deny invalidates active TTL grant
- **WHEN** an `allow_ttl` grant is active for `proj/prod/token` and a policy reload introduces a matching `deny` rule
- **THEN** the next request for `proj/prod/token` evaluates to `deny`

#### Scenario: TTL exceeding configured maximum is clamped
- **WHEN** an approval requests a TTL longer than the configured maximum TTL
- **THEN** the stored grant expires no later than `now + max_ttl`

### Requirement: Deterministic dry-run policy trace
The policy evaluator SHALL expose a dry-run evaluation mode that performs zero side effects (no grant consumption, no prompting, no keystore calls) and returns the effective decision (`allow`, `ask`, or `deny`), all matched rule identifiers, any active grant identifier that would apply, and the fallback default reason when no rule matches.

#### Scenario: Dry-run reports effective decision and winning rules without side effects
- **WHEN** dry-run evaluation runs against a request covered by an `allow_once` grant and two matching rules
- **THEN** it returns the effective decision, matched rule IDs, and active grant ID while leaving the `allow_once` grant unconsumed

### Requirement: Authorization across waits and batches
The evaluator SHALL bind each target to its engine, canonical path and field.
It MUST check current policy and grant validity before dispatch and before releasing results after a wait.
It MUST consume one-shot grants together only when the entire request passes.
A successful policy or identity change MUST cancel pending approvals and invalidate grants.

#### Scenario: Denied batch preserves existing one-shot grants
- **WHEN** a batch includes one target with a valid one-shot grant and one denied target
- **THEN** the evaluator rejects the batch without consuming the grant or contacting either engine

#### Scenario: Reload wins during approval
- **WHEN** a new deny takes effect while a batch waits for approval
- **THEN** a late approval cannot authorize dispatch or create any grant

### Requirement: Unverified project
An unverified project MUST NOT use grants or obtain automatic access through an unscoped allow.
Preserve applicable denies and default denials. Otherwise require fresh approval.

#### Scenario: Unverified project cannot inherit broad access
- **WHEN** a caller lacks a verified project and an unscoped rule allows injection
- **THEN** the caller needs fresh approval and cannot reuse any prior approval

### Requirement: Exact list scope
List grants SHALL match the same agent, verified project, engine and canonical pattern.
The evaluator MUST reapply per-key denials on every listing.

#### Scenario: List grant cannot broaden a pattern
- **WHEN** a caller with a grant for `proj/dev/*` requests `proj/**` with prompting disabled
- **THEN** the grant exposes no additional candidates
