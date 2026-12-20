# Tasks: keystore-secret-service

## 1. Dependencies and Transport Seam

- [x] 1.1 Add `oo7` (with `dbus` pure-Rust crypto features, no OpenSSL) and `getrandom` to `Cargo.toml`, define the internal `SecretServiceTransport` trait and an in-memory `FakeSecretServiceTransport` under `src/engine/secret_service.rs`; verify `timeout 120s cargo check --jobs 2` succeeds and `cargo tree` shows no `openssl-sys` dependency.
- [x] 1.2 Add unit tests exercising `FakeSecretServiceTransport` for collection lookup, locked state, adapter collision checks with a provider that permits duplicates, and write serialization; verify `timeout 120s cargo test --jobs 2 --lib engine::secret_service -- --test-threads=2` passes.

## 2. Encrypted D-Bus Secret Service Client

- [x] 2.1 Implement the real `oo7`/`zbus` transport with lazy non-fatal startup and `EngineHealth` (`ready`, `locked`, `unavailable`), enforcing DH-encrypted sessions (refusing plaintext downgrade), alias/label/path collection discovery, bounded unlock prompting returning `KeystoreLocked` on cancel/timeout, and single-attempt session reconnect after provider restart; verify lazy boot, error-mapping, and timeout logic against an isolated `dbus-run-session` mock `org.freedesktop.secrets` server (reporting verification as blocked if `dbus-run-session` is absent) via `timeout 120s cargo test --jobs 2 --test secret_service_dbus -- --test-threads=2`.

## 3. OS CSPRNG Secret Generator

- [x] 3.1 Implement `src/engine/generator.rs` using `getrandom` with rejection sampling for `alphanumeric`, `ascii_symbols`, `hex`, and `base64url` presets (default `base64url` length `32`), returning `SecretValue` and rejecting configs below 128 bits of entropy; verify unit tests cover charset bounds, entropy rejection, and uniqueness via `timeout 120s cargo test --jobs 2 --lib engine::generator -- --test-threads=2`.

## 4. KeePassXC Engine Adapter

- [x] 4.1 Implement `src/engine/keepassxc.rs` mapping `kkeeper_path` -> `Path` (with `strip_group_prefix`) -> single-segment-only `Title` fallback, reading `UserName`, `URL`, `Notes`, `TOTP`, `Uuid`, and non-protected custom attrs, excluding `recycle_bin_prefix` entries, and enforcing metadata-only `list`, zeroized `get`, locked create-only `create` (`replace = false`), ref-only `generate`, and exact-match partial-patch `update` (preserving `kkeeper_path` and omitted attrs) / `delete` (rejecting missing or ambiguous targets); verify adapter contract tests pass via `timeout 120s cargo test --jobs 2 --lib engine::keepassxc -- --test-threads=2`.

## 5. GNOME Keyring Engine Adapter

- [x] 5.1 Implement `src/engine/gnome.rs` using `xdg:schema = org.kkeeper.Secret` (configurable override) and `kkeeper_path`, enforcing the same metadata-only `list`, zeroized `get`, locked create-only `create`, ref-only `generate`, and exact-match partial-patch `update` (preserving `xdg:schema`, `kkeeper_path`, and omitted attrs) / `delete` contracts; verify adapter contract tests pass via `timeout 120s cargo test --jobs 2 --lib engine::gnome -- --test-threads=2`.

## 6. Kernel Registration and Operator Documentation

- [x] 6.1 Register `keepassxc` and `gnome` engine factories in daemon startup composition with lazy health reporting, add `docs/engines.md` covering KeePassXC 2.7/2.8 Secret Service group setup (`strip_group_prefix`), GNOME Keyring collection options, and D-Bus owner conflict checks; verify startup wiring tests reject unknown engine types and accept both configured engines even when D-Bus is absent via `timeout 120s cargo test --jobs 2 --test engine_wiring -- --test-threads=2`.

- [x] 6.2 Inspect both adapters' private bus calls for forbidden attributes, password-only updates and unsafe replacement rejection. Verify owner changes, shared collection aliases, ambiguous reads, schema isolation and lost mutation replies on the private bus. Require one mutation at most.

## Workflow follow-up

- Verify `cargo clippy --all-targets -- -D warnings` passes with zero live desktop keyring access before integrating transports in `mcp-proxy-and-secretless-cli`.
- Archive this change after review and implementation complete.
