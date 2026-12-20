# audit-logging Specification

## Purpose

Defines the structured, non-secret, `0600` JSONL audit log for recording policy evaluations, keystore operation outcomes, configuration reloads, and errors with size-bounded rotation in `kkeeper`.

## Requirements

### Requirement: Private structured JSONL audit log
The sink SHALL append JSONL to `audit.jsonl` (0600) under `daemon.state_dir` (0700).
Default to `$XDG_STATE_HOME/kkeeper` or `~/.local/state/kkeeper`.
Include `timestamp`, `event`, `request_id`, `agent`, `project`, `transport`, `engine`, `action`, `key_path`, `decision`, `matched_rule`, `outcome` and `latency_ms`.
Use null for absent fields. Correlate related events by request ID.
Record list patterns without denied candidates or counts.

#### Scenario: Policy decision and outcome write a valid private JSONL record
- **WHEN** an access request completes policy evaluation and engine execution
- **THEN** one completion line per single-target request containing all required fields is appended to `audit.jsonl` with file permissions `0600` and directory permissions `0700`

#### Scenario: Reload failure records structured lifecycle event
- **WHEN** a configuration reload fails validation
- **THEN** an audit line with `event = "config_reload"` and `outcome = "error"` is appended without terminating the daemon

### Requirement: Strict zero-secret logging invariant
The audit sink and daemon diagnostic logs MUST never emit raw secret values, passwords, notes, TOTP codes, generated secrets, lease file contents, or bearer tokens, even inside error messages, debug formatting, or failure paths.

#### Scenario: Secret value never appears in audit or error output
- **WHEN** a keystore operation succeeds, fails, or is denied for a secret carrying a known sentinel value
- **THEN** neither `audit.jsonl` nor diagnostic log output contains the sentinel string

#### Scenario: Sensitive struct formatting redacts secret content
- **WHEN** a secret container is formatted with debug output during error handling
- **THEN** the formatted output renders `[REDACTED]` and never exposes the underlying bytes

### Requirement: Size-bounded audit rotation
The audit sink SHALL rotate `audit.jsonl` when it exceeds the configured maximum file size, keeping at most the configured number of rotated backup files with mode `0600`.

#### Scenario: Oversized audit log rotates with preserved permissions
- **WHEN** appending a record causes `audit.jsonl` to exceed `max_bytes`
- **THEN** the current file rotates to `audit.jsonl.1` (pruning backups beyond `max_backups`), a new `0600` `audit.jsonl` is created, and both files remain readable only by the owner

### Requirement: Resilient audit write error handling
If writing to `audit.jsonl` fails due to disk pressure or permission failure, the audit sink SHALL report a non-secret diagnostic to standard error without crashing the daemon or exposing secret values.

#### Scenario: Unwritable audit path does not leak secrets or panic
- **WHEN** the audit directory becomes read-only while a request is processed
- **THEN** the daemon records a non-secret error diagnostic on stderr and does not panic or emit secret values

#### Scenario: Unsafe audit destination
- **WHEN** the audit file is a symlink, a foreign file or a file with multiple hard links
- **THEN** the sink refuses to append, rotate or change its permissions and emits a non-secret diagnostic
