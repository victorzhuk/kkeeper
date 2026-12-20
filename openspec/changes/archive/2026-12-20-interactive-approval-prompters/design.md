# Design: interactive-approval-prompters

## Context

See `proposal.md` for motivation and `kkeeper-core-daemon` for the `Prompter`, `PolicyEvaluator`, `AuditSink`, and runtime directory contracts. Desktop users run Wayland (`niri` with `rofi`, `zenity`, `notify-send` present on the target host) alongside terminal/SSH sessions and `omp` (+ TSP tern Ask).

## Goals / Non-Goals

**Goals:**
- Keep the daemon lightweight and GUI-toolkit-free (zero GTK4/Qt dependencies).
- Guarantee fail-closed behavior on every timeout, error, malformed payload, or missing display.
- Support `omp` (+ TSP tern Ask) cleanly through generic versioned `command`, loopback `http`, and `mcp-elicitation` adapters rather than hardcoded third-party internals.
- Ensure every test runs completely headless without opening windows on the user's live desktop session.

**Non-Goals:**
- Persisting `"Always allow"` clicks into TOML config files (permanent trust remains explicit in `config.toml` / `policy.d/*.toml`).
- Hardcoding a proprietary TSP tern Ask wire schema inside `kkeeper`.
- Sending remote push notifications directly from `kkeeper` (users bridge via `command` or loopback `http` if desired).

## Decisions

### `ApprovalQueue` concurrency model (`src/prompt/queue.rs`)
- Each pending approval stores `{ id, request, deadline, cancel: CancellationToken, waiter: Option<oneshot::Sender<ApprovalOutcome>> }` in a `Mutex<HashMap<ApprovalId, PendingEntry>>`.
- Admission enforces `max_pending_approvals` (default `16`) and `max_pending_per_agent` (default `4`), returning `RateLimited` immediately when full.
- `ask()` accepts single, multi-key batch, or `list`-scope requests, races the agent's `PrompterChain` against `tokio::time::sleep_until(deadline)`, `entry.cancel`, and caller disconnect/cancellation tokens.
- `resolve(id, outcome)` removes the entry under lock, fires `entry.cancel.cancel()` to tear down losing prompters immediately, checks the deadline, cancellation and current authorization before committing grants for approved targets, records the audit event, and sends the result on the `oneshot`.
- Commit one-shot grants directly to the waiting request. Cache only reusable TTL grants for verified projects.
- Bind each response to its active invocation. Ignore late results from previous adapters.
- **Why:** Guarantees exactly-once resolution, avoids N-popup storms, prevents prompt flooding, and closes orphaned dialogs on client disconnect.

### Versioned JSON wire contract (`v1`) for `command` and `http` adapters
Request payload:
```json
{
  "version": 1,
  "approval_id": "01JQ...",
  "agent": "omp",
  "project": "/home/user/Projects/own/app",
  "action": "inject",
  "targets": [
    {"engine":"keepassxc","key_path":"app/staging/api_key","field":"secret"},
    {"engine":"gnome","key_path":"app/staging/db_pass","field":"username"}
  ],
  "pattern": null,
  "reason": "matched rule ask-staging",
  "timeout_secs": 60
}
```
Response payload:
```json
{
  "version": 1,
  "decision": "allow_ttl",
  "ttl_secs": 900
}
```
For `list`-scope prompts, `pattern` carries the requested glob and `targets` contains only candidates requiring confirmation, with a null field for list scope. Valid `decision` values: `"deny"`, `"allow_once"`, `"allow_ttl"`. Unknown `version`, invalid JSON, negative/zero `ttl_secs` on `allow_ttl`, or unknown fields fail closed (never grant).

### Prompter config schema
```toml
[prompters]
default_chain = ["rofi", "dbus-notify", "cli"]
max_pending_approvals = 16
max_pending_per_agent = 4
allow_non_tty_approve = false

[prompters.adapters.rofi]
type = "rofi"
binary = "rofi"

[prompters.adapters.zenity]
type = "zenity"
binary = "zenity"

[prompters.adapters.dbus-notify]
type = "dbus-notify"

[prompters.adapters.command-tern]
type = "command"
exec = ["/path/to/tern-ask-bridge"]
timeout_secs = 55
fallthrough_on_error = true

[prompters.adapters.http-ask]
type = "http"
url = "http://127.0.0.1:18421/ask"
timeout_secs = 55
allow_remote = false

[prompters.adapters.mcp-elicitation]
type = "mcp-elicitation"

[agents.omp]
prompter_chain = ["mcp-elicitation", "command-tern", "rofi", "cli"]
```
Note: `"cli"` is always implicitly satisfied by the concurrent `ApprovalQueue` + `kkeeper approve` UDS listener; it does not block the chain from ending in fail-closed timeout while waiting for `kkeeper approve`.

### Subprocess, HTTP client, and modal safety
- `rofi`, `zenity`, and `command` spawn with `tokio::process::Command::kill_on_drop(true)` and minimal env (`PATH`, `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS` only; no caller secret env inheritance).
- Modal adapters (`rofi`, `zenity`) acquire a shared `tokio::sync::Mutex<()>` so concurrent `ask` requests queue cleanly without fighting over Wayland keyboard grab; non-modal adapters remain concurrent.
- `http` adapter uses `reqwest` (rustls, zero OpenSSL, redirects and environment proxies disabled, small response body cap 16 KiB, loopback-only URL check during config validation unless `allow_remote = true`).
- `dbus-notify` declares `zbus` directly in `Cargo.toml` (not relying transitively on `keystore-secret-service`) for `org.freedesktop.Notifications`, listening for `ActionInvoked`/`NotificationClosed` and calling `CloseNotification` on cancel.

### Dedicated `admin.sock` control protocol seam
- Defines a length-prefixed JSON control RPC (`control::{status, approvals_list, approve, policy_test, reload, grants_list, grants_revoke, token_sync}`) mounted exclusively on the dedicated `0600` `$XDG_RUNTIME_DIR/kkeeper/admin.sock` listener (never on agent-facing `daemon.sock`).
- `kkeeper approve` verifies an interactive controlling TTY (`/dev/tty`) before sending the approval RPC unless `allow_non_tty_approve = true`.

## Risks / Trade-offs

- **Risk:** `rofi` or `zenity` steals window focus during background agent work -> **Mitigation:** Users can set `default_chain = ["dbus-notify", "cli"]` or agent-specific chains (`omp` -> `command-tern`/`mcp-elicitation`).
- **Risk:** External `command` script hangs or leaves zombie children -> **Mitigation:** Bounded per-adapter timeout, `kill_on_drop(true)`, explicit SIGTERM/SIGKILL on cancellation.
- **Risk:** Malicious remote URL configured for `http` prompter leaks key paths -> **Mitigation:** Reject non-loopback URLs unless `allow_remote = true` is explicitly set.
- **Risk:** `cli` fallback waiting until full timeout feels slow when no prompt exists -> **Mitigation:** Only keep waiting until `approval_timeout_secs` when `cli` is explicitly in the chain; otherwise fail closed immediately when all active prompters return `Unavailable`.

## Migration Plan

Additive change on top of `kkeeper-core-daemon`.
1. Add `[prompters]` and optional `prompter_chain` under `[agents.<name>]` entries to `config.toml`.
2. Reload via `kkeeper reload` (or `SIGHUP`) and verify `kkeeper status` lists configured adapters.
3. Rollback: remove custom adapters or set `default_chain = ["cli"]`; all unanswered prompts fail closed.
