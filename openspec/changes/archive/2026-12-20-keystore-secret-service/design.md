# Design: keystore-secret-service

## Context

See `proposal.md` for motivation and `kkeeper-core-daemon` for the `KeystoreEngine`, `SecretRef`, `SecretValue`, and `Registry` contracts. Both KeePassXC (2.7/2.8) and GNOME Keyring expose `org.freedesktop.secrets` over the user's session D-Bus.

## Goals / Non-Goals

**Goals:**
- Pure-Rust encrypted Secret Service transport with zero OpenSSL or `libsecret` C dependencies.
- Clean separation between the low-level Secret Service transport and engine attribute-mapping logic (`keepassxc`, `gnome`) so contracts are testable offline.
- Strict create-only isolation protecting existing keys against overwrites even under concurrent requests.
- Zero plaintext storage of master passwords inside `kkeeper`.

**Non-Goals:**
- Direct `.kdbx` file parsing or `keepassxc-cli` invocation (deferred to a future optional engine behind `KeystoreEngine`).
- KeePassXC Browser socket protocol (`keepassxc-proxy`).
- Reading KeePassXC protected custom attributes that KeePassXC intentionally withholds from Secret Service listings.
- Managing keyring lifecycle or creating OS user login keyrings automatically.

## Decisions

### Pure-Rust `oo7` / `zbus` client behind internal `SecretServiceTransport` trait
- **Choice:** Use `oo7` (`dbus` feature with pure-Rust crypto backend, built on `zbus`) wrapped behind an internal `SecretServiceTransport` trait in `src/engine/secret_service.rs`.
- **Rationale:** Async-first, Tokio-compatible, DH-encrypted transport by default, zero OpenSSL C dependency, and allows an in-memory fake transport to contract-test every engine edge case without touching the user's live desktop session or real keyring.
- **Alternative:** `secret-service` crate — viable, also `zbus`-based, but `oo7` aligns directly with modern Tokio-only Linux stacks and avoids maintaining unused sync APIs.

### KeePassXC 2.7/2.8 attribute conventions
- KeePassXC exposes entries under one user-selected group ("Database Settings -> Secret Service Integration -> Expose entries under this group").
- Exposed attributes observed in KeePassXC 2.7/2.8: `Title`, `UserName`, `URL`, `Path` (relative `/group/title`), `Notes`, `TOTP`, `Uuid`, plus non-protected custom attributes.
- Because `CreateItem` over Secret Service places newly created items directly under the exposed group without automatically creating nested KeePassXC subfolders, `kkeeper` writes `kkeeper_path = "<normalized_key_path>"` and `Title = "<last_segment_or_path>"`. Lookups check `kkeeper_path` first, then `Path` with optional `strip_group_prefix` removed, and fall back to `Title` strictly for single-segment keys that lack both `kkeeper_path` and `Path`.
- `update` validates the complete patch before writing (only changed properties, with `SetSecret` only for a password change) so password-only updates never wipe `kkeeper_path`, `UserName`, `URL`, or omitted custom attributes.
- Client initialization is lazy (`EngineHealth::{Ready, Locked, Unavailable}`) so daemon startup never fails when KeePassXC is closed at login.
- Recycle Bin exclusion filters any entry whose `Path` matches `/Recycle Bin/` (or configured `recycle_bin_prefix`).

### Attribute confidentiality

Secret Service session encryption protects the secret payload. Lookup attributes may be stored in plaintext.
Treat paths, labels, usernames, URLs and custom lookup metadata as public to the provider.
Never place passwords, TOTP seeds or codes in lookup attributes. Reject reserved aliases before merging a patch.
Existing notes and TOTP reads require explicit field authorization. Exclude their values from lists, prompts and logs.
Reject notes and TOTP writes, including custom aliases. Never copy those values into a replacement attribute map.
If a provider cannot preserve existing sensitive fields without resending them, reject the metadata patch before any mutation.
Password-only updates use the secret payload alone. Verify provider mappings against isolated version-specific fixtures.
Callers must supply only public metadata. Arbitrary strings cannot reliably be classified by content.

### GNOME Keyring attribute conventions
- Tags items created by `kkeeper` with `xdg:schema = org.kkeeper.Secret` and `kkeeper_path = "<normalized_key_path>"`.
- `update` performs partial-patch attribute merge preserving `xdg:schema`, `kkeeper_path`, and omitted attributes.
- Also allows optional schema override via configured `schema` in `config.toml` if the user wants to scope all operations to a custom schema, defaulting strictly to `org.kkeeper.Secret`.

### Strict create-only concurrency guard
- Engine instances resolving to the same provider owner and collection share a `tokio::sync::Mutex<()>` write lock covering the check-then-create sequence (`search` -> fail with `AlreadyExists` if any match -> `create_item(..., replace = false)`).
- **Rationale:** Eliminates TOCTOU races between concurrent MCP/CLI callers across aliases for the same collection. Note that external mutations made directly in KeePassXC GUI simultaneously cannot be locked cross-process; `replace = false` prevents replacement but permits duplicates. Refuse ambiguous reads and mutations.

Resolve the collection again after each owner change. Reject missing, ambiguous or mismatched providers before accessing items.
Never replay a dispatched mutation after a lost reply. Report uncertain completion and require inspection before retry.
Verify the selected client can enforce encrypted-only sessions against a private bus before accepting the dependency.

### OS CSPRNG secret generator (`src/engine/generator.rs`)
- Uses `getrandom` with rejection sampling (no modulo bias) for presets:
  - `alphanumeric` (62 chars, ~5.95 bits/char)
  - `ascii_symbols` (90 chars, ~6.49 bits/char)
  - `hex` (16 chars, 4 bits/char)
  - `base64url` (64 chars, 6 bits/char)
- Default: `base64url`, length `32` (192 bits). Rejects any `(charset, length)` yielding `< 128` bits of entropy. Outputs directly into `SecretValue` (`Zeroizing<String>`).

### Headless testing strategy
- Unit and contract tests run against an in-memory `FakeSecretServiceTransport`.
- Required D-Bus wire integration test spawns a private `dbus-run-session` with a tiny mock `org.freedesktop.secrets` server; tests never attach to the host desktop D-Bus, never open KeePassXC GUI windows, and never read real user credentials.

## Risks / Trade-offs

- **Risk:** KeePassXC Secret Service only exposes one configured group -> **Mitigation:** Document setup clearly in `docs/engines.md` (users put agent-accessible entries under a dedicated group like `AI-Agents`).
- **Risk:** Conflicting `gnome-keyring-daemon` and KeePassXC both claiming `org.freedesktop.secrets` -> **Mitigation:** Document checking the active D-Bus owner and allow configuring a `collection` label/path per engine; report clear error if target collection is missing.
- **Risk:** Unlock prompt hangs when desktop is locked -> **Mitigation:** Bounded unlock timeout (default 30s) returning `KeystoreLocked`.
- **Risk:** `notes` or `totp` leaked via `list` metadata -> **Mitigation:** Explicit allowlist of safe metadata fields (`label`, `username`, `url`, `uuid`, `attr_names`) in `KeyMetadata`.

## Migration Plan

Additive change on top of `kkeeper-core-daemon`.
1. Enable `[engines.keepassxc]` and/or `[engines.gnome]` in `~/.config/kkeeper/config.toml`.
2. In KeePassXC: Database Settings -> Secret Service Integration -> enable and choose a dedicated group (e.g., `Agents`) with Searching enabled.
3. Rollback: remove engine block from `config.toml` and dependent policy references, then restart `kkeeper`; existing KeePassXC/GNOME items remain untouched.
