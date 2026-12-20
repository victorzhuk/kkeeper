# Proposal: interactive-approval-prompters

## Why

When policy evaluates to `ask`, `kkeeper` needs a reliable, fail-closed, interactive approval path that works across Wayland desktops, headless terminals, and agent-native ask flows (including `omp` and TSP tern Ask) without pulling heavy GUI toolkits into the daemon or silently persisting permanent policy rules.

## What Changes

- Add an in-daemon pending-approval queue with fail-closed timeout (default 60 seconds), single batch approval for multi-key or `list`-scope requests, caller-disconnect cancellation, bounded queue limits (`max_pending_approvals` / `max_pending_per_agent`), first-response-wins resolution, RAM-only grant minting (`allow_once` or clamped `allow_ttl`), and audit event recording.
- Add pluggable prompter adapters with per-agent ordered fallback chains and modal serialization (`rofi`/`zenity`): `rofi` (default), `zenity`, `dbus-notify` (`org.freedesktop.Notifications` via explicit `zbus` dep), `command` (versioned JSON stdin/stdout for external scripts including `omp`/TSP tern Ask wrappers), local loopback `http` webhook, and `mcp-elicitation`.
- Add the operator CLI (`kkeeper approve`, `kkeeper status`, `kkeeper policy test`, `kkeeper reload`, `kkeeper grants list`, `kkeeper grants revoke`) routed exclusively over a dedicated `admin.sock` (`0600`, `SO_PEERCRED` UID check) with an interactive `/dev/tty` requirement on `kkeeper approve` by default.

## Capabilities

### New Capabilities

- `approval-queue`: Pending approval tracking, fail-closed timeouts, atomic first-response-wins resolution across prompters and CLI, cancellation fan-out, RAM-only grant minting, and approval audit events.
- `prompter-adapters`: Per-agent ordered fallback chains and concrete adapters (`rofi`, `zenity`, `dbus-notify`, `command`, loopback `http`, and `mcp-elicitation`) with clean unavailability fallthrough and bounded timeouts.
- `operator-cli`: Local UID-authenticated daemon control subcommands for reviewing/resolving approvals, checking daemon health, dry-running policy traces, triggering hot-reloads, and inspecting or revoking RAM-only grants.

### Modified Capabilities

<!-- None. Depends on kkeeper-core-daemon kernel interfaces. -->

## Impact

- Adds `src/prompt/` modules, daemon control-socket handlers, and `clap` CLI subcommands.
- Keeps the daemon free of GTK/Qt GUI dependencies; external prompt processes are killed cleanly on cancellation or timeout.
- Enables seamless reuse of `omp` and TSP tern Ask via generic `command`, loopback `http`, and `mcp-elicitation` contracts without hardcoding external internals into `kkeeper`.
