# approval-queue Specification

## Purpose

Defines the daemon pending-approval queue that manages policy `ask` decisions with fail-closed timeouts, atomic first-response-wins resolution across active prompters and the CLI, cancellation fan-out, RAM-only grant minting, and audit recording.

## Requirements

### Requirement: Pending approval registration and fail-closed timeout
The queue SHALL register each admitted interactive request with unresolved `ask` targets under a unique ID.
Store agent, project, action, exact targets, optional pattern, reason and deadline (default 60 seconds).
Deny on timeout, cancellation or chain exhaustion without a configured `cli` wait.

#### Scenario: Unanswered prompt times out and denies
- **WHEN** a policy `ask` request receives no decision before `approval_timeout_secs` elapses
- **THEN** the queue cancels active prompters, resolves the request as `deny`, and records an `ask_timeout` audit event

#### Scenario: All prompters unavailable fails closed
- **WHEN** every prompter in the agent's chain reports unavailable or errors
- **THEN** the request resolves to `deny` without hanging past its deadline

### Requirement: First-response-wins concurrent resolution
The queue SHALL accept decisions from either the active prompter chain or the local operator CLI (`kkeeper approve`). The first valid decision MUST win atomically, immediately cancel all remaining prompters for that approval ID, and cause subsequent late decisions for the same ID to return `NotFound` or `AlreadyResolved`.

#### Scenario: CLI approval wins and cancels modal prompter
- **WHEN** a prompter dialog is open for approval ID `abc` and the user runs `kkeeper approve --id abc --decision once`
- **THEN** the request proceeds immediately, the active prompter receives cancellation, and a later click in the dialog is rejected as already resolved

### Requirement: RAM-only grant minting and audit outcomes
The queue SHALL consume `allow_once` only for the waiting request.
Cache `allow_ttl` only for verified projects, capped at `max_grant_ttl_secs`.
Otherwise grant one use. Report the effective duration.
Each admission MUST produce one terminal event (`ask_approved`, `ask_denied`, `ask_timeout` or `ask_cancelled`).
Never modify policy files.

#### Scenario: Approved TTL grant is clamped and recorded without touching disk
- **WHEN** a prompter returns `allow_ttl` with `ttl_secs` above `max_grant_ttl_secs`
- **THEN** the grant is stored in RAM capped at `max_grant_ttl_secs`, `ask_approved` is audited, and `config.toml` and `policy.d/*.toml` remain unchanged

### Requirement: Single batch approval for multi-key requests
The queue SHALL display all unresolved (engine, path, field) targets or one list scope in a single prompt.
Commit the approved set atomically or reject the entire batch.

#### Scenario: Multi-key request emits one prompt instead of N popups
- **WHEN** a batch request requires `ask` for five distinct keys
- **THEN** the queue opens exactly one pending approval containing all five targets and mints grants for all five on a single approval

### Requirement: Caller cancellation tears down active prompts
When an originating request is cancelled or its client disconnects, the queue MUST immediately cancel all active prompters for that approval, remove the pending entry, and record an audit cancellation event.

#### Scenario: Client disconnect closes open approval prompt
- **WHEN** an MCP client disconnects while its approval request is pending in a prompter
- **THEN** the queue cancels the active prompter, drops the pending entry, and logs the cancellation event

### Requirement: Bounded pending approval capacity
The queue SHALL enforce configurable `max_pending_approvals` (default 16) and `max_pending_per_agent` (default 4). Requests arriving when either limit is full MUST fail closed immediately with `RateLimited` without spawning any prompter.

#### Scenario: Fifth concurrent ask from one agent is rate-limited
- **WHEN** `max_pending_per_agent` is 4 and agent `codex` already has 4 pending approvals when a 5th `ask` arrives
- **THEN** the 5th request fails closed immediately with `RateLimited` and no additional prompter is spawned

#### Scenario: Global capacity protects other agents
- **WHEN** all global slots are occupied and another agent submits its first request
- **THEN** the queue returns `RateLimited` without creating a pending entry

### Requirement: Resolution at the deadline
Resolution SHALL check cancellation, the monotonic deadline and current authorization atomically before committing any grant.

#### Scenario: Timer delivery lags behind the deadline
- **WHEN** an approval arrives at or after its deadline before the timer task runs
- **THEN** the queue records one timeout, issues no grant and rejects subsequent decisions

#### Scenario: Concurrent caller cannot take a one-shot approval
- **WHEN** two requests await identical targets and the operator approves only the first once
- **THEN** only the first proceeds and no reusable grant remains
