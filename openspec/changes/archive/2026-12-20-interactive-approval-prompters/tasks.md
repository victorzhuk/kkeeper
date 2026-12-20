# Tasks: interactive-approval-prompters

## 1. Approval Queue and Fallback Chain Runner

- [x] 1.1 Implement `ApprovalQueue` in `src/prompt/queue.rs` with pending entry tracking, unique approval IDs, single batch/`list`-scope prompts, caller-disconnect cancellation, `max_pending_approvals`/`max_pending_per_agent` caps returning `RateLimited`, fail-closed timeout, atomic first-response-wins resolution, `CancellationToken` fan-out, RAM grant minting (clamped to `max_grant_ttl_secs`), and audit events (`ask_approved`, `ask_denied`, `ask_timeout`, `ask_cancelled`); verify deterministic `tokio::time` tests cover batch minting, caller disconnect, `RateLimited`, timeout, CLI-beats-prompter cancellation, duplicate resolution rejection, and TTL clamping via `timeout 120s cargo test --jobs 2 --lib prompt::queue -- --test-threads=2`.
- [x] 1.2 Implement `PrompterChain` runner in `src/prompt/chain.rs` resolving per-agent `prompter_chain` -> `default_chain`, skipping `Unavailable` adapters, stopping on explicit `deny` or approval, and honoring implicit `cli` wait behavior; verify unit tests cover fallthrough, early deny, and all-unavailable fail-closed outcomes via `timeout 120s cargo test --jobs 2 --lib prompt::chain -- --test-threads=2`.

## 2. Generic `command` and Loopback `http` Adapters

- [x] 2.1 Implement the `command` adapter (`src/prompt/command.rs`) writing `v1` JSON on `stdin`, parsing strict `v1` JSON on `stdout`, stripping secret env inheritance, enforcing per-adapter timeout, and killing child processes on cancellation; verify tests using a temporary mock script cover `allow_ttl`, `deny`, malformed JSON, timeout kill, and cancellation via `timeout 120s cargo test --jobs 2 --lib prompt::command -- --test-threads=2`.
- [x] 2.2 Add `reqwest` (rustls, no OpenSSL, redirects disabled) and implement the `http` webhook adapter (`src/prompt/http.rs`) with loopback-only config validation (unless `allow_remote = true`), 16 KiB response cap, and request abort on cancellation; verify config rejection of remote URLs and loopback mock server responses via `timeout 120s cargo test --jobs 2 --lib prompt::http -- --test-threads=2`.

## 3. Desktop and MCP Elicitation Adapters

- [x] 3.1 Implement `rofi` and `zenity` adapters (`src/prompt/desktop.rs`) returning `Unavailable` when `WAYLAND_DISPLAY`/`DISPLAY` or binary is absent, building safe prompt arguments, parsing `Deny`/`Allow once`/`Allow 15m`/`Allow 1h`, serializing concurrent modal invocations behind a shared mutex, and killing subprocesses on cancel; verify headless unit tests (argument formatting, output parsing, modal serialization, missing-display fallthrough, mock script kill-on-cancel -- never launching real GUI dialogs) pass via `timeout 120s cargo test --jobs 2 --lib prompt::desktop -- --test-threads=2`.
- [x] 3.2 Add explicit `zbus` dependency to `Cargo.toml` and implement `dbus-notify` (`org.freedesktop.Notifications` with `ActionInvoked`/`NotificationClosed`/`CloseNotification`) and the `mcp-elicitation` hook trait adapter returning `Unavailable` when no capable session handle exists; verify headless unit tests and mock notification logic pass via `timeout 120s cargo test --jobs 2 --lib prompt::notify -- --test-threads=2` and `timeout 120s cargo test --jobs 2 --lib prompt::elicitation -- --test-threads=2`.

## 4. Control RPC Protocol and Operator CLI

- [x] 4.1 Add `clap` dependency and implement the dedicated `admin.sock` control RPC handler plus CLI subcommands (`approve` with `/dev/tty` guard respecting `allow_non_tty_approve`, `status`, `policy test` with `--field`, `reload` printing `restart_required` keys, `grants list`, `grants revoke`) in `src/cli/` enforcing non-secret output and exit codes on unknown IDs, non-TTY approve, or invalid reloads; verify end-to-end CLI tests against an in-process temp `admin.sock` daemon pass via `timeout 120s cargo test --jobs 2 --test operator_cli -- --test-threads=2`.

## 5. Documentation

- [x] 5.1 Write `docs/approvals.md` documenting default chains, `rofi`/`zenity`/`dbus-notify` trade-offs, `kkeeper approve`, and example `command`/`http`/`mcp-elicitation` integrations for `omp` and TSP tern Ask; verify every TOML snippet in `docs/approvals.md` validates against the strict config loader test.

- [x] 5.2 Exercise mixed-engine approvals, late responses, CLI fallback, elapsed deadlines, reload cancellation and one-shot races. Assert one terminal audit event per admission.

## Workflow follow-up

- Verify `cargo clippy --all-targets -- -D warnings` passes with zero live desktop windows opened during tests before proceeding to `mcp-proxy-and-secretless-cli`.
- Archive this change after review and implementation complete.
