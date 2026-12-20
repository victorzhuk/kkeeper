# prompter-adapters Specification

## Purpose

Defines per-agent ordered prompter fallback chains and concrete interactive approval adapters (`rofi`, `zenity`, `dbus-notify`, `command`, loopback `http`, and `mcp-elicitation`) with clean unavailability fallthrough and cancellation handling.

## Requirements

### Requirement: Per-agent ordered prompter fallback chain
Each agent configuration MAY specify an ordered `prompter_chain`, falling back to `prompters.default_chain`. The runner SHALL invoke adapters in order, skipping any adapter that reports `Unavailable` and stopping immediately on a valid decision (`deny`, `allow_once`, or `allow_ttl`) or cancellation.

#### Scenario: Unavailable first adapter falls through cleanly
- **WHEN** agent `omp` configures `["mcp-elicitation", "command-tern", "rofi"]` and `mcp-elicitation` reports `Unavailable`
- **THEN** the runner immediately invokes `command-tern` without returning an error

#### Scenario: Explicit deny stops chain immediately
- **WHEN** the first available adapter returns `deny`
- **THEN** the runner returns `deny` and does not invoke subsequent adapters in the chain

### Requirement: Desktop modal adapters rofi and zenity
The `rofi` and `zenity` adapters SHALL present `agent`, `project`, `engine`, `action`, `key_path` (or target list), and optional field/reason with choices `Deny`, `Allow once`, `Allow 15m`, and `Allow 1h`. Both MUST report `Unavailable` without display or binary, kill child processes on cancel, and serialize concurrent modal prompts so dialogs never fight over Wayland grab.

#### Scenario: Missing display environment reports Unavailable
- **WHEN** `WAYLAND_DISPLAY` and `DISPLAY` are both unset when `rofi` or `zenity` is invoked
- **THEN** the adapter returns `Unavailable` without spawning the binary

#### Scenario: Cancellation kills active dialog process
- **WHEN** an active `rofi` or `zenity` approval dialog is cancelled by a competing CLI resolution or timeout
- **THEN** the daemon terminates the child process promptly

#### Scenario: Concurrent modal prompts run sequentially
- **WHEN** two separate `ask` requests hit `rofi` concurrently
- **THEN** the second dialog waits until the first exits or is cancelled while non-modal adapters remain concurrent

### Requirement: D-Bus notification action adapter
The `dbus-notify` adapter SHALL send an `org.freedesktop.Notifications` message containing request context and action buttons (`deny`, `once`, `ttl_15m`, `ttl_1h`), await `ActionInvoked` or `NotificationClosed` signals, and invoke `CloseNotification` upon cancellation or timeout.

#### Scenario: Notification dismissal resolves as deny
- **WHEN** the user closes or ignores the notification until it fires `NotificationClosed`
- **THEN** the adapter resolves the prompt as `deny`

#### Scenario: Cancellation closes open notification
- **WHEN** the approval queue cancels an active `dbus-notify` prompt
- **THEN** the adapter invokes `CloseNotification` for the active notification ID

### Requirement: Generic command adapter with versioned JSON contract
The `command` adapter SHALL run a configured program with a deadline and send one v1 JSON request through stdin.
Read one v1 JSON decision from stdout. Require positive integer `ttl_secs` for `allow_ttl`.
Kill the process on cancellation or timeout. Apply the fallback limits to malformed output and non-zero exits.

#### Scenario: Valid command script returns structured allow_ttl
- **WHEN** the configured command reads the `v1` JSON request on `stdin` and prints `{"version":1,"decision":"allow_ttl","ttl_secs":300}` on `stdout`
- **THEN** the adapter returns `allow_ttl` with 300 seconds

#### Scenario: Malformed JSON or timeout never approves
- **WHEN** the command prints invalid JSON or exceeds its timeout
- **THEN** the daemon terminates the process and never treats the failed invocation as approval

### Requirement: Loopback-restricted HTTP webhook adapter
The `http` adapter SHALL POST a `version = 1` JSON approval request to a configured loopback (`127.0.0.1` or `[::1]`) or Unix socket URL and parse the JSON decision response. Startup validation MUST reject non-loopback HTTP URLs unless an explicit opt-in flag is set. In-flight requests MUST abort on cancellation or timeout.

#### Scenario: Non-loopback webhook URL is rejected by default
- **WHEN** configuration sets an `http` adapter URL to `https://example.com/ask` without explicit remote opt-in
- **THEN** configuration validation fails before starting the daemon

#### Scenario: Loopback ask service returns decision
- **WHEN** a local `127.0.0.1` webhook receives the `v1` JSON request and responds with `{"version":1,"decision":"allow_once"}`
- **THEN** the adapter returns `allow_once`

### Requirement: MCP elicitation session adapter
The `mcp-elicitation` adapter SHALL invoke MCP elicitation against the requesting client's active session only when that client advertises elicitation support and the request carries an active session handle. Otherwise it MUST return `Unavailable` immediately so the chain falls through.

#### Scenario: Client without elicitation capability triggers fallthrough
- **WHEN** an agent session has not advertised MCP elicitation support
- **THEN** `mcp-elicitation` returns `Unavailable` immediately and the next prompter runs

### Requirement: Consistent approval context and fallback
All adapters SHALL present the exact approval scope without secret values. Escape control characters and markup in display text.
A batch MUST retain each engine, key path and field. A list MUST include its pattern and only unresolved candidates.
Adapters unable to present the complete scope MUST report `Unavailable` before requesting a decision.

#### Scenario: Distinct targets share a path
- **WHEN** a command receives a batch with the same path on two engines and different fields
- **THEN** the v1 request contains two distinct target objects and no secret values

### Requirement: Fallback limits
Only explicit `fallthrough_on_error = true` permits another attempt after a command error.
A user denial or dismissal MUST terminate the chain. No fallback may extend the original deadline.

#### Scenario: CLI remains available after fallback
- **WHEN** all active adapters report unavailable and the chain includes `cli`
- **THEN** the pending request remains available for operator resolution until cancellation or the original deadline

#### Scenario: Elicitation is declined
- **WHEN** the requesting MCP client declines or cancels elicitation
- **THEN** the adapter grants nothing and the chain stops
