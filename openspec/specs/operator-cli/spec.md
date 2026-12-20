# operator-cli Specification

## Purpose

Defines the local UID-authenticated operator CLI subcommands for listing and resolving pending approvals, checking daemon status, running dry-run policy evaluations, reloading configuration, and managing RAM-only grants.

## Requirements

### Requirement: Dedicated admin socket and interactive TTY approval guard
Operator CLI commands (`approve`, `status`, `policy test`, `reload`, `grants`) SHALL connect exclusively to `$XDG_RUNTIME_DIR/kkeeper/admin.sock` (`0600`, `SO_PEERCRED` UID check), separate from agent-facing `daemon.sock`. `kkeeper approve` MUST require an interactive controlling TTY (`/dev/tty`) unless `allow_non_tty_approve = true` is explicitly configured.

#### Scenario: Operator command routes via admin.sock
- **WHEN** the user runs `kkeeper status` or `kkeeper approve`
- **THEN** the CLI connects to `$XDG_RUNTIME_DIR/kkeeper/admin.sock` and never sends control RPCs to `daemon.sock`

#### Scenario: Non-TTY approve invocation fails closed by default
- **WHEN** `allow_non_tty_approve` is `false` and `kkeeper approve --id req-1 --decision once` runs without a controlling TTY
- **THEN** the command exits non-zero refusing headless self-approval

### Requirement: Pending approval inspection and resolution via CLI
The `kkeeper approve` command SHALL list pending IDs, ages, remaining times, agents, projects, actions, patterns and engine/path/field targets.
Resolve a request with `--id <id> --decision deny|once|ttl [--ttl <duration>]`.
Exit non-zero for unknown or resolved IDs.

#### Scenario: Operator approves pending request via CLI
- **WHEN** an approval request `req-42` is pending and the user runs `kkeeper approve --id req-42 --decision ttl --ttl 15m`
- **THEN** the command exits `0`, prints the effective grant duration after clamping, and unblocks the waiting request immediately

### Requirement: Daemon status inspection command
The `kkeeper status` command SHALL query the daemon over the local UDS control channel and display uptime, loaded engine IDs and health states, active lease count, pending approval count, active grant count, and configuration revision without exposing secret values or bearer tokens.

#### Scenario: Status prints non-secret daemon summary
- **WHEN** the daemon is running with `keepassxc` configured and two active grants
- **THEN** `kkeeper status` exits `0` and displays engine health, uptime, grant count, lease count, pending count, configured adapter IDs and config revision

### Requirement: Policy dry-run CLI command
The `kkeeper policy test` command SHALL accept `--agent`, `--project`, `--engine`, `--action`, `--key`, and optional `--field` (default `secret`), execute a side-effect-free dry-run evaluation inside the daemon, and print the effective decision (`allow`, `ask`, or `deny`), matched rule IDs, active grant ID, field, and default reason when unmatched.

#### Scenario: Dry-run explains why a request is denied
- **WHEN** the user runs `kkeeper policy test --agent codex --project ~/work/app --engine keepassxc --action inject --key app/prod/db --field secret`
- **THEN** the CLI prints `decision: deny` alongside `field: secret` and the matching `deny` rule ID without triggering any prompt or consuming any grant

### Requirement: Reload and grant management commands
The CLI SHALL provide `kkeeper reload` (triggering atomic config reload, reporting any `restart_required` keys, and exiting non-zero on validation error), `kkeeper grants list` (showing grant ID, scope, and expiry), and `kkeeper grants revoke` (`--id <id>` or `--all`).

#### Scenario: Revoking grants clears active TTL permissions immediately
- **WHEN** an `allow_ttl` grant is active and the user runs `kkeeper grants revoke --all`
- **THEN** the grant list is empty and the next matching request re-evaluates policy without the revoked grant

#### Scenario: Reload reports validation failure without stopping daemon
- **WHEN** `config.toml` has an invalid key and the user runs `kkeeper reload`
- **THEN** `kkeeper reload` exits non-zero displaying the validation error while the daemon stays running on its last-good configuration

#### Scenario: Reload lists restart-only settings without partial swap
- **WHEN** `transport.http.listen` changes in `config.toml` and the user runs `kkeeper reload`
- **THEN** the CLI prints the `restart_required` keys while keeping the daemon on its active listener
