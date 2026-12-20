# Design: kkeeper-core-daemon

## Context

See `proposal.md` for motivation and scope. `kkeeper` is a greenfield single-user Linux daemon targeting low RSS (~3-8 MB), sub-millisecond local policy evaluation, and modular extension seams for keystore engines, approval prompters, and MCP transports.

The target host runs `rustc 1.100.1`, Cargo, and `systemd` user sessions. Existing repository `.gitignore` already targets Rust/Cargo.

## Goals / Non-Goals

**Goals:**
- Single static-friendly Rust binary (`kkeeper`, Edition 2024, MSRV `1.88`) with strict internal module boundaries.
- Atomic, lock-free read-path policy evaluation with order-independent `deny > ask > allow` semantics.
- Zero plaintext secret leakage in debug output, errors, audit logs, or persisted grants.
- Clean `systemd --user` integration with zero C library dependencies (`libsystemd` not required).

**Non-Goals:**
- Keystore D-Bus backend implementations (`keystore-secret-service`).
- Interactive approval UIs or prompt queue orchestration (`interactive-approval-prompters`).
- UDS, Streamable HTTP, MCP tool handlers, lease manager, or `kkeeper run` (`mcp-proxy-and-secretless-cli`).
- Multi-user or root-privileged daemon execution.

## Decisions

### Single Rust crate with internal module seams (not a multi-crate workspace)
- **Choice:** One Cargo package (`src/kernel.rs`, `src/config.rs`, `src/policy.rs`, `src/audit.rs`, `src/daemon.rs`, plus future `src/engine/`, `src/prompt/`, `src/transport/`, `src/lease/`, `src/cli/`).
- **Rationale:** Zero cross-crate version skew, faster incremental builds, simpler single-binary packaging, and clean trait boundaries without premature workspace overhead.
- **Alternative:** Multi-crate Cargo workspace (`kkeeper-core`, `kkeeper-policy`, etc.) — rejected as unnecessary indirection until an external consumer needs a library crate.

### Core kernel traits and zeroizing secret container
- **`SecretValue`:** Wrapper around `zeroize::Zeroizing<String>` (with custom `Debug` emitting `[REDACTED]` and no `Display` or `Serialize` impls) so secrets cannot accidentally enter logs, JSON payloads, or `tracing` spans.
- **Traits in `src/kernel.rs`:**
  - `KeystoreEngine` (`id`, `kind`, `health` returning `ready | locked | unavailable`, `list`, `get`, `create`, `generate`, `update`, `delete`) — engines connect lazily so startup never fails when KeePassXC is closed at login.
  - `Prompter` (`id`, `is_modal`, `prompt(req, cancel)`)
  - `PolicyEvaluator` (`evaluate`, `evaluate_batch`, `filter_list`, `dry_run`, `insert_grant`, `list_grants`, `revoke_grant`, `clear_grants`)
  - `AuditSink` (`record(event)`)
- **Why:** Allows `keystore-secret-service`, `interactive-approval-prompters`, and `mcp-proxy-and-secretless-cli` to compose via explicit constructor wiring at startup without circular imports or runtime DI containers.

### Tiny Tokio runtime
- **Choice:** `#[tokio::main(flavor = "multi_thread", worker_threads = 2)]`.
- **Rationale:** Keeps thread stacks and RSS minimal while still isolating blocking I/O or signal handling from concurrent local IPC.

### Strict TOML config + `ArcSwap` hot-reload
- **Choice:** `serde` + `toml` with `#[serde(deny_unknown_fields)]` on every config struct, merging `$XDG_CONFIG_HOME/kkeeper/config.toml` and lexically sorted `$XDG_CONFIG_HOME/kkeeper/policy.d/*.toml`. Compiled policy snapshots live behind `arc_swap::ArcSwap<RuntimeSnapshot>`.
- **Rationale:** Wait-free reads on every request, zero partial-reload states, and fail-closed rejection of typos or unrecognized keys.
- **Alternative:** `notify` inotify watcher — deferred; explicit `SIGHUP` / `kkeeper reload` prevents half-written file races and keeps binary smaller.

### Unified configuration schema and reload boundary
The example assumes all four changes are installed. Only `cli` is implicit in approval chains.
Core tests register substitutes for future factories. A missing configured factory fails startup.
All four changes share one strict schema parsed with `#[serde(deny_unknown_fields)]`:
```toml
[daemon]
runtime_dir = "$XDG_RUNTIME_DIR/kkeeper"
state_dir = "$XDG_STATE_HOME/kkeeper"
approval_timeout_secs = 60
max_grant_ttl_secs = 3600

[audit]
max_bytes = 10485760
max_backups = 5

[engines.keepassxc]
type = "keepassxc"
collection = "default"
strip_group_prefix = "Agents"
recycle_bin_prefix = "/Recycle Bin/"
unlock_timeout_secs = 30

[engines.gnome]
type = "gnome"
collection = "default"
schema = "org.kkeeper.Secret"
unlock_timeout_secs = 30

[prompters]
default_chain = ["rofi", "dbus-notify", "cli"]
max_pending_approvals = 16
max_pending_per_agent = 4
allow_non_tty_approve = false

[prompters.adapters.rofi]
type = "rofi"
binary = "rofi"

[prompters.adapters.dbus-notify]
type = "dbus-notify"

[prompters.adapters.mcp-elicitation]
type = "mcp-elicitation"

[prompters.adapters.command-tern]
type = "command"
exec = ["/path/to/tern-ask-bridge"]
timeout_secs = 55
fallthrough_on_error = true

[transport.uds]
resolve_git_root = true
per_agent_sockets = []

[transport.http]
enabled = false
listen = "127.0.0.1:8787"
allow_non_loopback = false
allowed_origins = []
max_body_bytes = 1048576
max_concurrent_requests = 32
header_timeout_secs = 10
request_timeout_secs = 120

[leases]
default_ttl_secs = 300
max_lease_ttl_secs = 3600
allow_non_tmpfs_leases = false

[agents.omp]
prompter_chain = ["mcp-elicitation", "command-tern", "rofi", "cli"]
allowed_projects = []
allowed_executables = []

[[policy.rules]]
id = "allow-myproj-dev-inject"
effect = "allow"
agents = ["codex", "omp"]
projects = ["~/Projects/own/myproj"]
engines = ["keepassxc"]
actions = ["list", "inject"]
fields = ["secret", "username"]
keys = ["myproj/dev/*"]

[[policy.rules]]
id = "deny-myproj-prod"
effect = "deny"
keys = ["**/prod/**"]
```
Resolve the displayed XDG variables once at startup. All runtime paths below the configured directory follow `daemon.runtime_dir`.
HTTP header and request deadlines are positive seconds. The request deadline bounds approval and unlock waits.
Drop-in files in `policy.d/*.toml` contain `[[rules]]` arrays (with `#[serde(deny_unknown_fields)]`).

| Category | Settings | Reload Behavior |
|---|---|---|
| Dynamic | `policy.rules`, `policy.d/*.toml`, `daemon.approval_timeout_secs`, `daemon.max_grant_ttl_secs`, `prompters.*`, `agents.*`, `leases.default_ttl_secs`, `leases.max_lease_ttl_secs`, `transport.http.allowed_origins` | Swapped atomically via `ArcSwap` |
| Restart-only | `daemon.runtime_dir`, `daemon.state_dir`, `audit.*`, `engines.*`, `transport.uds.*`, `transport.http.{enabled,listen,allow_non_loopback,max_body_bytes,max_concurrent_requests,header_timeout_secs,request_timeout_secs}`, `leases.allow_non_tmpfs_leases` | Reported as `restart_required`; active state unchanged |

`GrantKey` scopes RAM-only grants by `(agent, project, engine, action, key_path, field)` plus a dedicated `ListScope(agent, project, engine, pattern)` variant for approved `list` scopes.

Each request uses one policy snapshot. Recheck authorization after waits and before dispatch or disclosure.
Commit all required grants together. Consume one-shot approvals for the originating request in that same step.
Use a monotonic clock for deadlines. Invalidate pending approvals and grants on successful policy or identity changes.
A failed reload or a restart-only change preserves the active snapshot and grants.

### Segment-aware glob matching with `globset`
- **Choice:** Build `globset::GlobBuilder::new(pat).literal_separator(true)` for key patterns so `*` stays within one path segment and `**` spans nested segments. Project paths normalize via `~` expansion + `fs::canonicalize` when existing (or lexical normalization without symlink traversal) before matching.
- **Rationale:** Prevents accidental `proj/*` matching `proj/prod/root_key`.

### Pure-Rust `systemd` notification (`NOTIFY_SOCKET`) and user unit
- **Choice:** Direct `std::os::unix::net::UnixDatagram` sender supporting both filesystem paths and Linux abstract sockets (`@name`), sending `READY=1`, `WATCHDOG=1` at `WATCHDOG_USEC / 2`, and `STOPPING=1`.
- **Unit ordering & hardening:** `contrib/systemd/kkeeper.service` uses `After=graphical-session.target` and `PartOf=graphical-session.target` with display variables supplied separately by the session manager, alongside `UMask=0077`, `NoNewPrivileges=yes`, `LimitCORE=0`, `MemoryHigh`, `MemoryMax`, and standard user-session write access to runtime, state, and config dirs (avoiding `ProtectSystem=strict`, which breaks user-manager writes when unprivileged).
- **Rationale:** Avoids pulling `libsystemd` C bindings or extra crates for ~30 lines of stdlib code and permits headless startup.

### Audit sink (`src/audit.rs`)
- **Choice:** Dedicated serialized writer guarded by an async/sync mutex opening `audit.jsonl` with `OpenOptionsExt::mode(0o600)` and verifying parent dir `0o700`. Checks file length after append and rotates `.1`..`.N` atomically with `0o600`.
- **Diagnostic logging:** `tracing` + `tracing-subscriber` (`fmt`, JSON or compact text to stderr/journald) with strict ban on logging `SecretValue` or raw request bodies.

## Risks / Trade-offs

- **Risk:** `policy.d` rule typo disables reload -> **Mitigation:** Validate entire merged snapshot before swapping `ArcSwap`; retain last-good snapshot and record `config_reload` error audit event.
- **Risk:** Concurrent `allow_once` race lets two requests pass -> **Mitigation:** Grant lookup and atomic removal happen under a single short `Mutex` critical section in `GrantCache`, tested with concurrent tokio tasks.
- **Risk:** Memory swap or core dumps leak `SecretValue` -> **Mitigation:** `zeroize` on drop, `LimitCORE=0` in `contrib/systemd/kkeeper.service`, documented swap caveat.
- **Risk:** Unreadable `$XDG_STATE_HOME` stalls daemon -> **Mitigation:** Audit write failures report a non-secret stderr error without panicking or dropping policy enforcement.

## Migration Plan

Greenfield foundation. Install steps:
1. Build release binary (`systemd-run --user --scope --slice=agents.slice -p MemoryHigh=10G -p MemorySwapMax=2G cargo build --release`).
2. Place `kkeeper` in `~/.local/bin/kkeeper` and `contrib/systemd/kkeeper.service` in `~/.config/systemd/user/kkeeper.service`.
3. Create `~/.config/kkeeper/config.toml` (`0600`) and run `systemctl --user daemon-reload && systemctl --user enable --now kkeeper.service`.
4. Rollback: `systemctl --user disable --now kkeeper.service` and remove the unit/binary (no persistent DB or secret store mutation occurs in this change).
