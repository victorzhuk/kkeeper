# Tasks: kkeeper-core-daemon

## 1. Crate Scaffolding and Secret Container

- [x] 1.1 Create `Cargo.toml` (Edition 2024, `rust-version = "1.88"`, deps: `tokio`, `tokio-util`, `serde`, `toml`, `arc-swap`, `globset`, `zeroize`, `thiserror`, `tracing`, `tracing-subscriber`, `serde_json`) and initial module tree (`src/main.rs`, `src/lib.rs`, `src/kernel.rs`, `src/config.rs`, `src/policy.rs`, `src/audit.rs`, `src/daemon.rs`); verify `timeout 120s cargo check --jobs 2` succeeds.
- [x] 1.2 Implement `SecretValue` wrapping `zeroize::Zeroizing<String>` with redacted `Debug` (`[REDACTED]`) and no `Display`/`Serialize` impls, plus unit tests verifying redacted formatting and zeroization API usage; verify `timeout 120s cargo test --jobs 2 --lib kernel::secret -- --test-threads=2` passes.

## 2. Kernel Traits and Secret Reference URI Parser

- [x] 2.1 Define `Action`, `Decision`, `EngineHealth` (`ready`, `locked`, `unavailable`), `CallerIdentity`, `KeyMetadata`, `GenerateSpec`, `EngineError`, `KeystoreEngine`, `Prompter` (including `is_modal`), `PolicyEvaluator` (including `evaluate_batch` and `filter_list`), `AuditSink`, and `Registry` (rejecting duplicate IDs and dangling references) in `src/kernel.rs` with unit tests for registry validation; verify `timeout 120s cargo test --jobs 2 --lib kernel::registry -- --test-threads=2` passes.
- [x] 2.2 Implement `SecretRef` parser/normalizer for `kk://<engine>/<key_path>[#<field>]` rejecting invalid schemes, empty segments, leading/trailing slashes, `.`/`..`, control characters, and invalid fields (`secret`, `username`, `url`, `notes`, `totp`, `attr:<name>`) with table tests covering valid and adversarial inputs; verify `timeout 120s cargo test --jobs 2 --lib kernel::secret_ref -- --test-threads=2` passes.

## 3. Configuration Loader and Atomic Hot-Reload

- [x] 3.1 Implement `config::load_config` reading the complete unified schema (`[daemon]`, `[audit]`, `[engines.*]`, `[prompters]`, `[transport.*]`, `[leases]`, `[agents.*]`, `[[policy.rules]]`) and lexically sorted `policy.d/*.toml` with `#[serde(deny_unknown_fields)]`, `~` expansion, canonical project path normalization, duration/glob validation, and duplicate rule ID rejection; verify unit tests cover valid merge, unknown fields, invalid globs, and malformed drop-ins via `timeout 120s cargo test --jobs 2 --lib config -- --test-threads=2`.
- [x] 3.2 Implement `ArcSwap`-backed config reloader swapping dynamic fields atomically, reporting `restart_required` without partial swap when restart-only keys change, retaining the last valid snapshot on error, and emitting structured reload outcomes; verify reload success, restart-only detection, and last-good preservation tests pass via `timeout 120s cargo test --jobs 2 --lib config::reload -- --test-threads=2`.

## 4. Policy Evaluator and RAM-Only Grant Cache

- [x] 4.1 Implement segment-aware `globset` matcher (`literal_separator(true)`), multi-dimensional rule filter AND logic (including `fields`), order-independent `deny > ask > allow` precedence, built-in action defaults (`list`/`inject`/`lease`/`create` -> `ask`; `read_raw`/`update`/`delete` -> `deny`), non-leaking per-key `filter_list` (dropping `deny`, single scope `ask` for remaining), atomic `evaluate_batch` (any `deny` aborts without prompting), and side-effect-free `dry_run` traces; verify exhaustive matrix tests pass via `timeout 120s cargo test --jobs 2 --lib policy::eval -- --test-threads=2`.
- [x] 4.2 Implement in-memory `GrantCache` scoped by `(agent, project, engine, action, key_path, field)` plus `list` scope pattern (`allow_once` atomic consumption, `allow_ttl` bounded by `max_grant_ttl_secs`, `deny` override including after hot-reload, full clear on shutdown) with concurrent `tokio` tests proving `allow_once` permits strictly one caller; verify `timeout 120s cargo test --jobs 2 --lib policy::grants -- --test-threads=2` passes.

## 5. Redacting JSONL Audit Sink

- [x] 5.1 Implement `JsonlAuditSink` enforcing `0700` parent directory and `0600` file permissions, required structured event fields, size-bounded rotation (`.1`..`.N` keeping `0600`), and resilient stderr error reporting on unwritable paths; verify unit and filesystem tests (including sentinel zero-secret assertion) pass via `timeout 120s cargo test --jobs 2 --lib audit -- --test-threads=2`.

## 6. Daemon Lifecycle, Systemd Unit, and Docs

- [x] 6.1 Implement runtime directory ownership/symlink validation (`0700`, current UID), lazy non-fatal engine startup tracking `EngineHealth`, pure-Rust `NOTIFY_SOCKET` helper (`READY=1`, `WATCHDOG=1`, `STOPPING=1`, abstract and path sockets), and signal loop (`SIGHUP` reload, `SIGTERM`/`SIGINT` bounded shutdown clearing grants) in `src/daemon.rs`; verify tests using temp runtime dir, unavailable mock engine, and mock Unix datagram `NOTIFY_SOCKET` pass via `timeout 120s cargo test --jobs 2 --test daemon_lifecycle -- --test-threads=2`.
- [x] 6.2 Add `contrib/systemd/kkeeper.service` (`After=graphical-session.target`, `PartOf=graphical-session.target`, `UMask=0077`, `NoNewPrivileges=yes`, `LimitCORE=0`, `MemoryHigh`, `MemoryMax`, `WatchdogSec`, without `ProtectSystem=strict`) and `docs/configuration.md` covering the unified `config.toml`, `policy.d/*.toml`, reloadable vs restart-only keys, action defaults, and `fields` filtering; verify `systemd-analyze verify contrib/systemd/kkeeper.service` reports zero errors (or note exact host limit if offline user-bus verify requires manual invocation) and `docs/configuration.md` examples parse with the loader test.

- [x] 6.3 Verify exclusive startup, grant consumption across batches, reload during approval, unverified projects and unsafe audit destinations. Parse the full example with substitute factories.

## Workflow follow-up

- Verify all tests and `cargo clippy --all-targets -- -D warnings` pass before starting `keystore-secret-service`.
- Archive this change after review and implementation complete.
