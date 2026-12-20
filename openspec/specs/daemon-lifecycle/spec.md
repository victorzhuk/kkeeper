# daemon-lifecycle Specification

## Purpose

Defines the single-user daemon lifecycle, runtime directory ownership, modular component registry, strict TOML configuration loading with atomic hot-reload, graceful shutdown, and `systemd --user` service integration for `kkeeper`.

## Requirements

### Requirement: Single-user runtime directory ownership
The daemon SHALL ensure its runtime directory (`$XDG_RUNTIME_DIR/kkeeper`) exists with mode `0700` owned by the daemon process UID before accepting requests. Startup MUST fail if the directory is owned by another UID, is a symlink, or cannot be tightened to `0700`.

#### Scenario: Missing runtime directory is created privately
- **WHEN** the daemon starts and `$XDG_RUNTIME_DIR/kkeeper` does not exist
- **THEN** the daemon creates the directory with mode `0700` owned by the current UID and proceeds with startup

#### Scenario: Foreign-owned or symlinked runtime directory is rejected
- **WHEN** `$XDG_RUNTIME_DIR/kkeeper` is a symlink or owned by a different UID
- **THEN** the daemon exits non-zero with a diagnostic naming the path without modifying permissions on the target

### Requirement: Modular kernel component registry
The daemon kernel SHALL register configured keystore engines, approval prompters, the policy evaluator, and the audit sink by unique string identifier and route requests exclusively through registered IDs. Startup MUST fail on duplicate IDs or references to unregistered engines or prompters.

#### Scenario: Valid engine and prompter wiring starts cleanly
- **WHEN** configuration declares unique engine IDs and prompter IDs and all policy or agent references resolve to registered IDs
- **THEN** the daemon completes initialization and routes each request to the matching engine and prompter ID

#### Scenario: Duplicate ID or dangling reference fails startup
- **WHEN** configuration declares two engines with the same ID or references an unknown prompter ID in an agent chain
- **THEN** the daemon refuses to start and reports the conflicting or missing identifier

### Requirement: Strict TOML configuration loading
The daemon SHALL load base configuration from `$XDG_CONFIG_HOME/kkeeper/config.toml` (default `~/.config/kkeeper/config.toml`) and merge drop-in policy files from `$XDG_CONFIG_HOME/kkeeper/policy.d/*.toml` in lexical order. Any unknown field, invalid duration, invalid glob pattern, or schema violation MUST fail loading.

#### Scenario: Unknown configuration key fails closed
- **WHEN** `config.toml` or a file in `policy.d/*.toml` contains an unrecognized field such as `allow_all_keys = true`
- **THEN** configuration loading fails with an error identifying the file and unknown field

#### Scenario: Drop-in policy files merge cleanly
- **WHEN** `config.toml` is valid and `policy.d/` contains `10-dev.toml` and `20-prod.toml`
- **THEN** rules from both drop-in files are compiled alongside base rules into one active snapshot

### Requirement: Atomic hot-reload with last-good fallback
On `SIGHUP` or explicit reload, the daemon SHALL validate the full config and `policy.d/*.toml` set and swap dynamic settings atomically (policy rules, prompters, agents). Changes to restart-only settings (`runtime_dir`, `state_dir`, `transport.http.listen`, engine definitions) MUST be reported as `restart_required` without partial swap. Invalid configs MUST preserve the last-good snapshot and audit reload failure.

#### Scenario: Valid reload swaps configuration without restart
- **WHEN** a new valid rule is added to `policy.d/project.toml` and `SIGHUP` is sent to the running daemon
- **THEN** subsequent requests evaluate against the updated rules and an audit reload success event is recorded

#### Scenario: Invalid reload preserves last-good configuration
- **WHEN** a syntax error or unknown field is introduced into `config.toml` and reload is triggered
- **THEN** the daemon keeps enforcing the prior valid rules, logs a reload failure audit event, and continues serving requests

#### Scenario: Restart-only setting change reports restart_required
- **WHEN** reload runs after `transport.http.listen` or an engine definition changed in `config.toml`
- **THEN** the daemon keeps the active listener and engines, returns `restart_required` listing the changed keys, and does not apply partial state

### Requirement: Lazy non-fatal keystore initialization
The daemon SHALL start and signal readiness even when configured keystore providers (such as KeePassXC) are absent or locked at boot. It MUST track per-engine health (`ready`, `locked`, `unavailable`) and connect lazily on first request.

#### Scenario: Daemon starts cleanly before KeePassXC launches
- **WHEN** the daemon starts at login before KeePassXC is running
- **THEN** startup succeeds, `READY=1` is sent, and the `keepassxc` engine reports `unavailable` until the provider appears

### Requirement: Graceful shutdown clears ephemeral state
Upon receiving `SIGTERM` or `SIGINT`, the daemon SHALL stop accepting new requests, cancel in-flight waits within a bounded shutdown deadline, clear all in-memory ephemeral grants, zeroize in-memory secret buffers, emit a shutdown notification, and exit cleanly with status `0`.

#### Scenario: Signal shutdown clears grants and stops cleanly
- **WHEN** the daemon holds active RAM-only grants and receives `SIGTERM`
- **THEN** all active grants are cleared, listeners close cleanly, and the process exits with status `0` before the shutdown deadline

### Requirement: Systemd user service readiness and hardening
The daemon SHALL emit `READY=1` to `NOTIFY_SOCKET` when initialized, send `WATCHDOG=1` heartbeats when `WATCHDOG_USEC` is configured, and emit `STOPPING=1` on shutdown. Missing `NOTIFY_SOCKET` MUST be ignored without error. The user unit MUST order after `graphical-session.target` and tolerate absent display variables.

#### Scenario: Startup signals readiness under systemd
- **WHEN** `NOTIFY_SOCKET` points to a listening Unix datagram socket and initialization succeeds
- **THEN** the daemon sends `READY=1` after runtime directories and configuration are ready

#### Scenario: Missing NOTIFY_SOCKET is ignored safely
- **WHEN** the daemon runs outside systemd without `NOTIFY_SOCKET` set
- **THEN** the daemon starts normally without failing or logging an error

#### Scenario: Provided user unit orders after graphical session with least privilege
- **WHEN** `contrib/systemd/kkeeper.service` is inspected or verified with `systemd-analyze verify`
- **THEN** it specifies `After=graphical-session.target`, `PartOf=graphical-session.target`, `UMask=0077`, `NoNewPrivileges=yes`, `LimitCORE=0`, memory bounds, and valid user-session write access to runtime, state, and config directories

### Requirement: Exclusive startup
The daemon SHALL acquire exclusive ownership of its runtime directory before replacing sockets or sweeping leases.
It MUST retain ownership through shutdown cleanup.

#### Scenario: Second instance cannot invalidate live state
- **WHEN** another daemon starts against an occupied runtime directory
- **THEN** it exits non-zero without changing any socket, grant or lease
