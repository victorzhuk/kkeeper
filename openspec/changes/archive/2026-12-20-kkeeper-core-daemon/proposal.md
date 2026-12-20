# Proposal: kkeeper-core-daemon

## Why

Local coding agents (`chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, `dsh`) need a single, low-memory, low-latency user service to broker access to desktop keystores without duplicating credentials or embedding raw secrets in agent configs. Before keystore backends, approval prompters, or MCP transports can exist, `kkeeper` needs its modular kernel, fail-closed policy engine, RAM-only ephemeral grants, non-secret audit log, and `systemd --user` daemon lifecycle.

## What Changes

- Introduce the `kkeeper` single-user daemon binary foundation with a modular kernel that registers and routes named keystore engines, prompters, policy evaluation, and audit sinks.
- Add strict TOML configuration loading (`~/.config/kkeeper/config.toml` and drop-in `~/.config/kkeeper/policy.d/*.toml`) declaring the full unified schema across all modules under `deny_unknown_fields`, with atomic hot-reload (`SIGHUP` or explicit reload trigger) distinguishing dynamic from restart-only fields and retaining the last valid configuration on error.
- Add lazy non-fatal keystore initialization so cold-boot startup succeeds before KeePassXC or GNOME Keyring is available, tracking per-engine health (`ready`, `locked`, `unavailable`).
- Add canonical secret reference URI parsing (`kk://<engine>/<key_path>[#<field>]`) with strict validation against traversal, empty segments, control characters, and malformed field selectors.
- Add the most-restrictive-wins policy evaluator (`deny > ask > allow`) matching `agents`, `projects`, `engines`, `actions`, `fields`, and segment-aware `keys` globs, safe built-in defaults (`list`/`inject`/`lease`/`create` -> `ask`; `read_raw`/`update`/`delete` -> `deny`), non-leaking per-key `list` filtering, and atomic multi-key batch evaluation.
- Add a RAM-only ephemeral grant cache (`allow_once` and bounded `allow_ttl`) that is never written to disk, clears on restart, and is always overridden by matching `deny` rules including after hot-reload.
- Add a structured JSONL audit sink (`$XDG_STATE_HOME/kkeeper/audit.jsonl`, `0600`) with rotation and a strict guarantee that secret values, notes, TOTP codes, and bearer tokens are never logged.
- Add `systemd --user` lifecycle integration (`NOTIFY_SOCKET` readiness and watchdog heartbeats, graceful `SIGTERM`/`SIGINT` shutdown, and a user unit ordered after `graphical-session.target`).

## Capabilities

### New Capabilities

- `daemon-lifecycle`: Single-user daemon startup, runtime directory ownership, modular component registry, strict TOML config loading with atomic hot-reload, graceful shutdown, and `systemd --user` readiness and hardening.
- `access-policy`: Secret reference URI validation, multi-dimensional segment-aware glob policy matching, most-restrictive-wins evaluation with built-in action defaults, RAM-only ephemeral grants, and deterministic dry-run decision traces.
- `audit-logging`: Redacted `0600` JSONL audit trail recording policy decisions, keystore outcomes, reload events, and failures with size-bounded rotation and zero secret leakage.

### Modified Capabilities

<!-- None. This is a greenfield project with no existing specs. -->

## Impact

- Creates the initial project manifest, kernel interfaces, configuration schema, policy engine, audit sink, daemon runner, and `contrib/systemd/kkeeper.service` unit file.
- Establishes the foundational contracts consumed by `keystore-secret-service`, `interactive-approval-prompters`, and `mcp-proxy-and-secretless-cli`.
- Adds no external network dependencies or live desktop requirements; all core logic runs headless and keeps resident memory in the single-digit megabyte range.
