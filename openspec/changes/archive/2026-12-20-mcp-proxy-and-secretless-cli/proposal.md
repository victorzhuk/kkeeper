# Proposal: mcp-proxy-and-secretless-cli

## Why

With the kernel, Secret Service engines, and approval prompters in place, all seven target agents (`chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, `dsh`) need authenticated MCP transports, reference-based MCP responses, ephemeral RAM-only lease files, and a secretless command wrapper so credentials never enter repository files or LLM contexts by default.

## What Changes

- Add separated `0600` Unix Domain Sockets (`daemon.sock` for agent `mcp-stdio`/`inject` only, `admin.sock` for operator control, plus optional per-agent sockets under `agents/<agent>.sock`) verifying `SO_PEERCRED` UID, `/proc/<pid>` project derivation, and optional `allowed_executables`, plus the stateless `kkeeper stdio --agent <name> [--project <path>]` MCP bridge.
- Add the opt-in localhost Streamable HTTP MCP endpoint (`127.0.0.1:<port>/mcp`) with constant-time per-agent bearer token auth (hashed token store synced immediately via `admin.sock` on `kkeeper token create|revoke`), strict `Host`/`Origin` validation, deterministic `allowed_projects` / MCP `roots` precedence, and request bounds.
- Add the 8 MCP keystore tools (`list_keys` with non-leaking per-key filtering and single scope prompt, `create_secret` (non-secret metadata only), `generate_secret`, `materialize_lease` with single batch prompt, `revoke_lease`, `get_secret`, `update_secret` with partial-patch semantics, `delete_secret`) enforcing structured non-secret error codes including `RateLimited`.
- Add the ephemeral RAM-only lease manager writing `0600` `tmpfs` files under `$XDG_RUNTIME_DIR/kkeeper/leases/` with safe open flags, TTL caps, caller ownership, and zero-fill plus unlink cleanup on revoke, session termination, expiry, shutdown, and startup sweep.
- Add `kkeeper run` (`--env`, `--env-file`, `--file-env` defaulting to RAM-only `0600` `tmpfs` with `--file-env-mode=memfd` opt-in) spawning commands in the caller's own process environment and scrubbing secret values (`min_redact_len`, `--no-redact`, active-prefix flush) from child `stdout` and `stderr`.
- Add `kkeeper config-snippet <agent>` and integration docs covering `chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, and `dsh`.

## Capabilities

### New Capabilities

- `uds-and-stdio-transport`: `0600` Unix Domain Socket listener with `SO_PEERCRED` UID verification, `/proc/<pid>` project derivation, and stateless `kkeeper stdio` MCP bridge.
- `streamable-http-transport`: Opt-in loopback Streamable HTTP MCP endpoint with hashed per-agent bearer tokens, strict `Host`/`Origin` guards, `allowed_projects` enforcement, and request limits.
- `mcp-keystore-tools`: Eight policy-gated MCP tools operating on `kk://` references with reference-based defaults, create-only collision protection, ref-only CSPRNG generation, lease management, and structured non-secret error codes.
- `ephemeral-secret-leases`: `tmpfs`-verified `0600` TTL lease files under `$XDG_RUNTIME_DIR/kkeeper/leases/` with `O_NOFOLLOW` creation, owner-bound revocation, and zero-fill plus unlink cleanup on expiry, disconnect, shutdown, and restart sweep.
- `secretless-exec-cli`: `kkeeper run` process wrapper injecting `kk://` references via env vars or `memfd_create` descriptors in the caller's process and streaming child `stdout`/`stderr` through a chunk-boundary-safe redactor.
- `agent-integration-profiles`: Token management commands (`kkeeper token create|list|revoke`) and config-snippet generation covering `chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, and `dsh`.

### Modified Capabilities

<!-- None. Depends on kkeeper-core-daemon, keystore-secret-service, and interactive-approval-prompters. -->

## Impact

- Adds `src/transport/`, `src/lease/`, and `src/cli/run.rs` / `src/cli/stdio.rs` / `src/cli/token.rs` / `src/cli/snippet.rs`, completing the runnable end-to-end `kkeeper` binary.
- Adds `rmcp`, `axum`, `tower`, `subtle`, `sha2`, `aho-corasick`, `base64`, and `nix`/`rustix` dependencies.
- Provides a complete headless BDD acceptance suite verifying daemon, mock Secret Service, mock prompter, `stdio`, Streamable HTTP, `kkeeper run`, and ephemeral leases.
