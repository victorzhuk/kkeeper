# Tasks: mcp-proxy-and-secretless-cli

## 1. UDS Server and Stateless `stdio` Bridge

- [x] 1.1 Implement `src/transport/uds.rs` binding separate `0600` sockets (`daemon.sock` for `mcp-stdio`/`inject` only, rejecting control frames; `admin.sock` for operator control; optional `agents/<agent>.sock` pinning agent identity), stale `ECONNREFUSED` cleanup, `SO_PEERCRED` UID check, `/proc/<pid>/exe` allowlist check, `/proc/<pid>/cwd` with enclosing `.git` root resolution, and `--project` validation; verify integration tests cover matching UID, control-on-`daemon.sock` rejection, per-agent socket pinning, exe allowlist mismatch, git-root resolution, unreadable procfs fallback, and spoofed `--project` rejection via `timeout 120s cargo test --jobs 2 --test uds_transport -- --test-threads=2`.
- [x] 1.2 Implement `kkeeper stdio --agent <name> [--project <path>]` in `src/cli/stdio.rs` bridging newline-delimited MCP frames to the selected agent socket without keystore dependencies; verify frame relay and disconnect cleanup tests pass via `timeout 120s cargo test --jobs 2 --test stdio_bridge -- --test-threads=2`.

## 2. Streamable HTTP MCP Transport and Bearer Token Store

- [x] 2.1 Add `rmcp`, `axum`, `tower`, `sha2`, and `subtle` to `Cargo.toml` and implement `src/transport/tokens.rs` (`0600` `tokens.toml`, 256-bit `kk_tok_` tokens, SHA-256 hash storage, constant-time compare, immediate `admin.sock` `token_sync` with offline fallback) plus `kkeeper token create|list|revoke` CLI commands; verify token lifecycle tests confirm plaintext prints once and revoked tokens fail HTTP auth immediately without manual reload via `timeout 120s cargo test --jobs 2 --lib transport::tokens -- --test-threads=2`.
- [x] 2.2 Implement `src/transport/http.rs` serving `/mcp` on loopback by default (rejecting non-loopback bind without override), enforcing bearer auth (`401`), strict `Host`/`Origin` anti-DNS-rebinding/CSRF guards (`403`), deterministic `X-KKeeper-Project` / multi-root MCP `roots` precedence (`403` out-of-scope, unverified on multi-root ambiguity), body size cap (`413`), timeouts, and bounded concurrency; verify HTTP security contract tests pass via `timeout 120s cargo test --jobs 2 --test http_transport -- --test-threads=2`.

## 3. Ephemeral RAM-Only Lease Manager

- [x] 3.1 Implement `src/lease/mod.rs` enforcing `0700` dir, `statfs` `TMPFS_MAGIC` check (fail-closed unless explicitly overridden), `O_NOFOLLOW | O_CREAT | O_EXCL` `0600` file creation, `env` (shell-safe quoting) and `raw` formats, default/max TTL clamping, owner binding, zero-fill + unlink cleanup on expiry/revoke/session-termination/shutdown, and stale startup sweep; verify lease lifecycle and ownership tests pass via `timeout 120s cargo test --jobs 2 --lib lease -- --test-threads=2`.

## 4. MCP Keystore Tools and Elicitation Bridge

- [x] 4.1 Implement `src/transport/mcp_tools.rs` registering `list_keys` (non-leaking per-key filter, single scope prompt, `prompt = false`), `create_secret` (non-secret metadata only), `generate_secret`, `materialize_lease` (any `deny` aborts without prompt, single batch `ask`), `revoke_lease`, `get_secret`, `update_secret` (partial-patch preserving omitted attrs), and `delete_secret` routed through `PolicyEvaluator` -> `ApprovalQueue` -> `KeystoreEngine` -> `AuditSink`, returning structured non-secret error codes (including `RateLimited`) and wiring active MCP elicitation + disconnect-cancel hooks into `PrompterChain`; verify tool contract tests pass via `timeout 120s cargo test --jobs 2 --test mcp_tools -- --test-threads=2`.

## 5. `kkeeper run` and Streaming Output Redactor

- [x] 5.1 Add `aho-corasick`, `base64`, and `rustix` (or `nix`) deps and implement `src/cli/redact.rs` with trie-prefix active-match flushing (preventing 4 KiB PEM stalls), `min_redact_len` (default 6), and `--no-redact VAR`, masking exact, base64, base64url, and percent-encoded secret variants as `[REDACTED:<VAR>]` across `stdout`/`stderr`; verify unit tests cover split-chunk boundaries, short-value skip, immediate non-prefix flush on large secrets, EOF flush, and encoded leaks via `timeout 120s cargo test --jobs 2 --lib cli::redact -- --test-threads=2`.
- [x] 5.2 Implement `kkeeper run` (`--env`, `--env-file`, `--file-env` defaulting to `0600` `tmpfs` under `$XDG_RUNTIME_DIR/kkeeper/run/` zeroed+unlinked on exit/signal, plus `--file-env-mode=memfd` opt-in, `--agent`, `--no-redact`) authenticating over the selected agent socket with batch `inject` RPC, aborting before prompt/spawn on any denied ref, firing one batch prompt for multiple `ask` refs, forwarding signals/exit codes, and piping `stdout`/`stderr` through the redactor; verify integration tests cover denied-ref no-prompt/no-spawn, nested-child `tmpfs` readability + cleanup, opt-in `memfd`, exit-code forwarding, and live split-chunk redaction via `timeout 120s cargo test --jobs 2 --test run_cli -- --test-threads=2`.

## 6. Agent Profiles, Docs, and Full Headless BDD Suite

- [x] 6.1 Implement `kkeeper config-snippet <agent>` covering `chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, and `dsh` (plus unknown-agent error listing all seven) and write `docs/agents.md` documenting each agent's transport, project attribution, prompter chain, and lease-path deny rules; verify snippet tests cover all 7 agents and assert zero embedded secrets/tokens via `timeout 120s cargo test --jobs 2 --lib cli::snippet -- --test-threads=2`.
- [x] 6.2 Add a full headless BDD acceptance test suite (`tests/e2e_bdd.rs`) exercising daemon (lazy startup before mock Secret Service appears) + mock prompters across `daemon.sock`/`admin.sock`/`agents/*.sock`, `stdio`, Streamable HTTP (immediate `token revoke`), all 8 MCP tools (mixed `list_keys`, partial-patch `update_secret`, `RateLimited`), ephemeral leases, `kkeeper run` (`tmpfs` default + `memfd` opt-in + redaction), `SIGHUP` reload (`deny` override + `restart_required`), and `audit.jsonl` zero-secret assertions (never touching host desktop session or live KeePassXC); verify `timeout 180s cargo test --jobs 2 --test e2e_bdd -- --test-threads=2`, `timeout 180s cargo clippy --all-targets -- -D warnings`, and release build under `systemd-run --user --scope --slice=agents.slice -p MemoryHigh=10G -p MemorySwapMax=2G cargo build --release` succeed and report measured idle RSS.

- [x] 6.3 Verify forbidden metadata rejection and separate notes and TOTP permissions. Verify negotiated session lifetime, cross-token rejection, revocation during approval, shared-socket rejection for pinned identities, field authorization, token sync failure, unsafe lease cleanup, partial preparation and overlapping redaction through the headless suite.

## Workflow follow-up

- Verify all 4 OpenSpec changes are archived cleanly after review and final release build pass.
