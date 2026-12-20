# streamable-http-transport Specification

## Purpose

Defines the opt-in localhost Streamable HTTP MCP endpoint with hashed per-agent bearer token authentication, strict `Host` and `Origin` validation, per-agent `allowed_projects` enforcement, and bounded request handling.

## Requirements

### Requirement: Loopback-only HTTP bind by default
When HTTP transport is enabled, the daemon SHALL listen at `/mcp` on a loopback address (`127.0.0.1:<port>` or `[::1]:<port>`). Startup MUST reject non-loopback bind addresses unless an explicit override flag is enabled in configuration.

#### Scenario: Non-loopback bind fails closed by default
- **WHEN** configuration sets HTTP listen address to `0.0.0.0:8787` without explicit override
- **THEN** daemon startup fails with a configuration error refusing to bind publicly

### Requirement: Constant-time hashed per-agent bearer authentication
Every request to `/mcp` SHALL include `Authorization: Bearer <token>` matching a stored per-agent token hash using constant-time comparison. Plaintext bearer tokens MUST never be persisted in config, token stores, or audit logs. Missing, malformed, unknown, or revoked tokens MUST return HTTP `401`.

#### Scenario: Valid per-agent token binds agent identity
- **WHEN** a client sends a valid bearer token issued for agent `chatgpt`
- **THEN** the request authenticates as agent `chatgpt` regardless of any client-supplied agent header

#### Scenario: Missing or revoked token returns 401
- **WHEN** a client sends no token or a previously revoked token to `/mcp`
- **THEN** the daemon responds with HTTP `401` and does not invoke policy evaluation or any keystore engine

### Requirement: Strict Host and Origin CSRF protection
The HTTP transport SHALL validate the `Host` header against the configured loopback listener host/port variants (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`) and validate any present `Origin` header against an explicit allowlist (empty by default, rejecting browser cross-origin requests). Requests failing either check MUST return HTTP `403`.

#### Scenario: DNS rebinding Host header is rejected
- **WHEN** an HTTP request arrives with `Host: evil.attacker.example`
- **THEN** the daemon responds with HTTP `403`

#### Scenario: Unauthorized browser Origin header is rejected
- **WHEN** an HTTP request includes `Origin: https://evil.example` not listed in `allowed_origins`
- **THEN** the daemon responds with HTTP `403`

### Requirement: Per-agent allowed_projects enforcement
HTTP project resolution SHALL prioritize explicit `X-KKeeper-Project` (returning HTTP `403` if outside `allowed_projects`). Otherwise, if MCP `roots` yields exactly one root matching `allowed_projects`, use it. If zero or multiple distinct roots match ambiguously, the project MUST be marked unverified so project-scoped `allow` rules do not match.

#### Scenario: Out-of-scope HTTP project claim is rejected
- **WHEN** agent `chatgpt` has `allowed_projects = ["~/work/chat-sandbox"]` and sends `X-KKeeper-Project: ~/work/prod`
- **THEN** the daemon responds with HTTP `403`

#### Scenario: Ambiguous multi-root MCP workspace marks project unverified
- **WHEN** no `X-KKeeper-Project` header is sent and MCP `roots` contains two distinct roots both listed in `allowed_projects`
- **THEN** the daemon marks the project unverified so project-scoped `allow` rules do not match

### Requirement: Request body timeout and concurrency bounds
The HTTP transport SHALL enforce configured maximum request body size, header/request timeouts, and a maximum concurrent request cap, rejecting excess load cleanly without exhausting memory.

#### Scenario: Oversized HTTP request body is rejected
- **WHEN** a client posts a payload larger than the configured `max_body_bytes` limit
- **THEN** the daemon responds with HTTP `413` without buffering the full payload

### Requirement: Authenticated session ownership
For stateful HTTP, the daemon SHALL bind the session to its token and agent and reauthenticate each request.
Normal response completion MUST preserve the session.
Termination, expiry and token revocation MUST cancel pending approvals and clean session leases.
A late result MUST NOT release secrets after revocation.

#### Scenario: Response completion preserves a lease
- **WHEN** a successful lease response ends and the same session continues on another connection
- **THEN** the lease remains available until revocation, session termination or expiry

#### Scenario: Token substitution across sessions
- **WHEN** a different valid token for the same agent presents another session's ID
- **THEN** the daemon rejects the request before using that session

#### Scenario: Revocation during a pending approval
- **WHEN** a session with an active lease and a pending approval loses its token through online revocation
- **THEN** the daemon cancels the approval and removes the lease before acknowledging revocation
