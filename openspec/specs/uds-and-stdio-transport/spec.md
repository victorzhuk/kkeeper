# uds-and-stdio-transport Specification

## Purpose

Defines the private Unix Domain Socket transport with kernel peer-credential verification, `/proc/<pid>` caller project derivation, and the stateless `kkeeper stdio` MCP bridge connecting local stdio agents to the shared daemon.

## Requirements

### Requirement: Private Unix Domain Socket with peer UID verification
The daemon SHALL bind `$XDG_RUNTIME_DIR/kkeeper/daemon.sock` (`0600`) for agent traffic (`mcp-stdio`, `inject`) and a separate `admin.sock` (`0600`) for operator control, replacing stale sockets only after `ECONNREFUSED`. Both MUST verify `SO_PEERCRED` UID equals the daemon UID. `daemon.sock` MUST reject every admin/control frame.

#### Scenario: Matching UID connects successfully
- **WHEN** a local process owned by the same user connects to `daemon.sock` with an agent frame
- **THEN** the daemon accepts the connection and records the verified UID and PID

#### Scenario: Control frame on daemon.sock is rejected
- **WHEN** a client sends an `approve`, `reload`, or `token_sync` frame to `daemon.sock`
- **THEN** the daemon rejects the request and closes the connection without executing the control action

#### Scenario: Mismatched UID is rejected
- **WHEN** a connection reports a peer UID different from the daemon process UID
- **THEN** the daemon closes the socket without processing any request

### Requirement: Optional per-agent sockets and peer executable allowlist
The daemon SHALL support optional per-agent sockets (`$XDG_RUNTIME_DIR/kkeeper/agents/<agent>.sock`, `0600`) that pin caller agent identity from the socket path and ignore client-supplied `--agent` flags. When an agent configures `allowed_executables`, the daemon MUST verify `/proc/<pid>/exe` (or parent ancestry) matches the allowlist and fail closed on mismatch.

#### Scenario: Per-agent socket pins agent identity
- **WHEN** a client connects to `agents/codex.sock` and claims agent `omp`
- **THEN** the daemon attributes the request to `codex`

#### Scenario: Disallowed peer executable is rejected
- **WHEN** agent `omp` configures `allowed_executables = ["/usr/bin/omp"]` and `/tmp/rogue` connects claiming `omp`
- **THEN** the daemon rejects the request before evaluating allow rules

### Requirement: Caller project derivation from peer process
For UDS connections, the daemon SHALL inspect `/proc/<pid>` to record the peer executable path and derive its canonical CWD, resolving the nearest enclosing `.git` root when project git-root resolution is enabled. If `/proc/<pid>` is unreadable, the caller project MUST be marked unverified so trust rules requiring a project do not match.

#### Scenario: Verified caller CWD resolves to enclosing git root
- **WHEN** a peer process connects from `/home/user/proj/sub/dir` and `/home/user/proj/.git` exists
- **THEN** the derived verified project path is `/home/user/proj`

#### Scenario: Unreadable procfs metadata marks project unverified
- **WHEN** `/proc/<pid>/cwd` cannot be read for a peer connection
- **THEN** the daemon treats the project as unverified and policy rules scoped to specific projects do not allow access

### Requirement: Stateless stdio MCP bridge and project claim validation
The `kkeeper stdio --agent <name> [--project <path>]` bridge SHALL relay MCP frames over the selected agent socket without credentials.
The daemon MUST verify that the canonical project equals or lies within the verified CWD or git root.
Otherwise mark the project unverified and require approval or deny access.

#### Scenario: Valid subdirectory project claim is accepted
- **WHEN** `kkeeper stdio --agent codex --project /home/user/proj/pkg` runs from `/home/user/proj`
- **THEN** the daemon accepts `/home/user/proj/pkg` as the verified project identity

#### Scenario: Spoofed unrelated project claim cannot gain trust
- **WHEN** `kkeeper stdio --agent codex --project /home/user/trusted-app` runs from `/tmp/untrusted`
- **THEN** the daemon marks the project unverified and denies or prompts rather than matching trusted-app `allow` rules

### Requirement: Shared socket identity
The shared socket SHALL reject unknown agents and claims for identities restricted to per-agent sockets.
The bridge and wrapper MUST use the configured dedicated socket for pinned identities.
A shared socket label alone MUST NOT count as proof of executable identity.
Apply executable restrictions before policy evaluation. Reject unavailable executable evidence when an allowlist applies.
Canonicalize project claims before comparing path components. Never trust a symlink escape.

#### Scenario: Shared socket cannot bypass pinning
- **WHEN** a peer claims a pinned identity through `daemon.sock`
- **THEN** the daemon rejects the claim before policy evaluation

#### Scenario: Project claim traverses a symlink
- **WHEN** a path inside the verified root resolves outside that root
- **THEN** the daemon marks the project unverified and grants no automatic access
