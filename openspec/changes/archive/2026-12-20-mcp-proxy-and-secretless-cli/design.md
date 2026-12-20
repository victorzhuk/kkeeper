# Design: mcp-proxy-and-secretless-cli

## Context

See `proposal.md` for motivation. This change integrates the kernel, config, policy, and audit modules from `kkeeper-core-daemon`, the `keepassxc` and `gnome` adapters from `keystore-secret-service`, and the `ApprovalQueue` / `PrompterChain` / control RPC contract from `interactive-approval-prompters` into the complete `kkeeper` executable.

## Goals / Non-Goals

**Goals:**
- Single shared daemon serving all seven target agents (`chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, `dsh`) over `0600` UDS (`kkeeper stdio` shim) and opt-in localhost Streamable HTTP (`/mcp`).
- Reference-based MCP responses by default (`kk://` references, ref-only `generate_secret`, `kkeeper run` with redaction, and `tmpfs`-verified `0600` leases).
- Strict caller identity verification on every boundary (`SO_PEERCRED` + `/proc/<pid>` on UDS; hashed bearer tokens + `Host`/`Origin` + `allowed_projects` on HTTP).
- Complete headless BDD acceptance coverage with zero live desktop windows or real keyring access.

**Non-Goals:**
- Full OAuth 2.1 authorization server / dynamic client registration (users connecting cloud ChatGPT place their own TLS/OAuth proxy in front of `127.0.0.1:<port>/mcp` if required).
- Daemon-side arbitrary command execution (commands always spawn inside caller's own process via `kkeeper run`).
- Outbound HTTP credential-substitution egress proxy (deferred future capability if HTTP-only placeholder injection is later needed).

## Decisions

### Official Rust MCP SDK (`rmcp`) + `axum` Streamable HTTP
- **Choice:** Use `rmcp` (`server`, `transport-streamable-http-server`, `elicitation`) mounted on `axum` + `tower` limits for `/mcp`, and frame-relay `stdio` MCP traffic over the local `0600` UDS socket (`daemon.sock`).
- **Rationale:** Matches current MCP specification (including Streamable HTTP and elicitation hooks) without hand-rolling JSON-RPC framing or SSE/HTTP state machines.

### Split Unix Domain Sockets (`src/transport/uds.rs`) and trust boundary
- **`$XDG_RUNTIME_DIR/kkeeper/daemon.sock` (`0600`):** Agent-only socket accepting `mcp-stdio` and `inject` frames. Strictly rejects any `control` / `admin` frame.
- **`$XDG_RUNTIME_DIR/kkeeper/admin.sock` (`0600`):** Dedicated operator control socket accepting `control::{status, approvals_list, approve, policy_test, reload, grants_list, grants_revoke, token_sync}`. `kkeeper approve` additionally requires `/dev/tty` unless `allow_non_tty_approve = true`.
- **Optional `$XDG_RUNTIME_DIR/kkeeper/agents/<agent>.sock` (`0600`):** Pins caller agent identity strictly from the socket filename, ignoring client-supplied `--agent` flags.
- Every socket verifies `SO_PEERCRED` UID == daemon UID before reading frames and checks `/proc/<pid>/exe` (and parent ancestry) against optional `allowed_executables`.
- `/proc/<pid>/cwd` is read immediately on accept (walking up for `.git` when `resolve_git_root = true`) to build `CallerIdentity.verified_project`.
- **Threat-model note:** Unsandboxed processes running as the same OS UID share the OS trust boundary; strong isolation between agent and operator sockets requires running agents inside a sandbox (`bwrap`/container) that mounts only `daemon.sock` or `agents/<agent>.sock`.

Both local clients select the pinned socket when configured. Reject pinned labels on the shared socket.
Shared labels are caller assertions. Restrict socket visibility outside the daemon when isolating untrusted agents.
An `inject` client and a lease reader receive plaintext. Redaction cannot enforce secrecy against those clients.
Only enable elicitation for clients trusted to collect operator decisions. Capability advertisement alone cannot establish that trust.

### Hashed bearer token store (`src/transport/tokens.rs`)
- Stored in `$XDG_CONFIG_HOME/kkeeper/tokens.toml` (`0600`).
- Tokens generated with 256 bits from `getrandom` (prefix `kk_tok_`), stored as SHA-256 hex digest, verified with `subtle::ConstantTimeEq`. Plaintext token is printed once on `kkeeper token create` and zeroized on drop.
- `kkeeper token create` and `kkeeper token revoke` write `tokens.toml` atomically and send `control::token_sync` over `admin.sock` so the running HTTP listener applies changes immediately without manual reload (allowing file-only updates only after confirming the daemon is stopped).

Serialize token changes with startup and other token writers. Require acknowledgement of the committed revision before reporting online success.
On sync failure, report the uncertain active state and retry synchronization before claiming revocation.
Revocation cancels work and removes leases bound to that credential. Recheck identity before releasing pending results.

### Sensitive metadata

Exclude notes and TOTP from mutation schemas. Reject reserved aliases before approval.
Only non-secret metadata belongs in lookup attributes. Enforce exact field policy for existing notes and TOTP reads.

### HTTP session lifetime

The session-based profile requires a negotiated revision supporting stateful HTTP.
Bind each session to the authenticated token and agent. Validate every request independently.
Normal response completion does not terminate a session. End it on explicit termination, expiry or credential revocation.
Never infer ownership from the TCP connection or accept another token for an existing session.
Select and verify the supported protocol revision before enabling HTTP. Do not infer session semantics for stateless clients.

### Multi-root HTTP project precedence
- `X-KKeeper-Project` header takes precedence (HTTP `403` if outside `allowed_projects`).
- Otherwise, reconcile MCP `roots` against `allowed_projects`: exactly one matching root sets `verified_project`; zero or multiple distinct matches mark `verified_project = None` (unverified).

### `ephemeral-secret-leases` manager (`src/lease/mod.rs`)
- `tmpfs` can swap. The explicit filesystem override permits disk storage. Neither mode guarantees physical erasure or recalls copied bytes.
- Calls `statfs` on `$XDG_RUNTIME_DIR/kkeeper/leases/` checking `TMPFS_MAGIC` (`0x01021994`); fails closed unless `allow_non_tmpfs_leases = true`.
- Opens files using `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0o600` and random 128-bit hex filenames.
- Tracks active leases `{ lease_id, path, owner_agent, owner_session, expires_at }` in memory with per-lease expiry timer task and session-termination hook.
- Destruction overwrites exact file length with zeros, flushes/syncs best-effort, and unlinks the path. After obtaining exclusive runtime ownership, sweep only stale lease files matching the creation rules. Reject unsafe entries without modifying them.

### `kkeeper run` and streaming redactor (`src/cli/run.rs`, `src/cli/redact.rs`)
- `kkeeper run` resolves `--env`, `--env-file`, and `--file-env` refs via the selected agent socket using batch `inject` RPC so any `deny` aborts before prompting or spawning `<cmd>`, and multiple `ask` refs fire one batch prompt.
- `--file-env` defaults to an exclusive `0600` `tmpfs` file under `$XDG_RUNTIME_DIR/kkeeper/run/<pid>-<rand>` (`O_NOFOLLOW | O_CREAT | O_EXCL`, zeroed and unlinked on child exit or termination signal) so child-spawning runners (`go test`, `python3` `close_fds=True`, `npm`) can read the file; `--file-env-mode=memfd` provides opt-in Linux `memfd_create` (`/proc/self/fd/<fd>`) injection for single-process tools.
- Redactor builds an `aho_corasick::AhoCorasick` automaton containing exact value, standard base64, base64url (with and without `=`), and percent-encoded variants for every injected secret with length `>= min_redact_len` (default `6`, skipping `--no-redact VAR`).
- Rather than holding back a fixed `max_pattern_len - 1` window (which would stall stdout for 4 KiB when a PEM cert is loaded), the redactor walks automaton trie states tracking only the longest active partial-match prefix length at the end of each read chunk and flushes all earlier non-prefix bytes immediately. Remainder drains on EOF, replacing matches with `[REDACTED:<VAR>]`.
- **Explicit defense-in-depth caveat:** Output redaction stops accidental log/debug leaks and naive `printenv`, not an adversarial child deliberately transforming/encrypting/exfiltrating the secret over its own network socket. The real security boundary remains per-project/per-pattern policy + least-privilege credentials.

### Seven-agent integration matrix

| Agent | Default Transport | Project Attribution | Recommended Approval Chain |
|---|---|---|---|
| `codex` | `kkeeper stdio --agent codex` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `omp` | `kkeeper stdio --agent omp` | `SO_PEERCRED` + CWD/git-root | `["mcp-elicitation", "command-tern", "rofi", "cli"]` |
| `pi` | `kkeeper stdio --agent pi` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `fx` | `kkeeper stdio --agent fx` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `dsh` | `kkeeper stdio --agent dsh` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `antigravity` | `kkeeper stdio --agent antigravity` (or HTTP) | `SO_PEERCRED` + CWD/git-root (or `allowed_projects`) | `["mcp-elicitation", "rofi", "dbus-notify", "cli"]` |
| `chatgpt` | Streamable HTTP (`127.0.0.1:<port>/mcp` + bearer token) | `allowed_projects` / MCP `roots` | `["rofi", "dbus-notify", "cli"]` |

## Risks / Trade-offs

- **Risk:** Local agent with filesystem read access reads a materialized lease file -> **Mitigation:** Leases are `0600` tmpfs TTL files destroyed on revoke/disconnect/expiry; `config-snippet` and `docs/agents.md` document agent-side read-deny rules for `$XDG_RUNTIME_DIR/kkeeper/leases/`; `kkeeper run` remains the preferred mechanism for direct environment injection.
- **Risk:** `rmcp` API changes across minor releases -> **Mitigation:** Pin exact tested version in `Cargo.toml` and `Cargo.lock` and keep MCP tool handlers thin over kernel structs.
- **Risk:** Child stdout secret split across two reads or base64-encoded -> **Mitigation:** active-prefix buffering in `aho-corasick` redactor covering raw, base64, base64url, and percent-encoded forms.
- **Risk:** Stale `daemon.sock` left after crash blocks restart -> **Mitigation:** Attempt non-blocking connect on startup; unlink and rebind only if connection is refused (`ECONNREFUSED`).
- **Risk:** `tmpfs` unavailable in exotic container/CI environments -> **Mitigation:** Fail closed by default; test suites set explicit `allow_non_tmpfs_leases = true` only inside isolated temp dirs (or use real `tmpfs` mount).

## Migration Plan

Final integration change completing `kkeeper` v1.
1. Build release binary (`systemd-run --user --scope --slice=agents.slice -p MemoryHigh=10G -p MemorySwapMax=2G cargo build --release`).
2. Install binary + `contrib/systemd/kkeeper.service`, create `~/.config/kkeeper/config.toml` (`0600`), enable `kkeeper.service`.
3. Mint HTTP bearer tokens via `kkeeper token create chatgpt` (only if HTTP transport is enabled).
4. Wire each agent using `kkeeper config-snippet <agent>`.
5. Rollback: stop/disable `kkeeper.service` and remove MCP server entries from agent configs (stopping the service cannot undo prior keystore mutations).
