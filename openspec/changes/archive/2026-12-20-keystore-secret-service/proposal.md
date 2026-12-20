# Proposal: keystore-secret-service

## Why

`kkeeper` needs real local keystore engines behind its modular kernel without storing a master password or adding C/OpenSSL dependencies. Freedesktop Secret Service (`org.freedesktop.secrets`) covers both KeePassXC (primary system keystore) and GNOME Keyring over encrypted D-Bus sessions while letting the desktop keyring retain master-key ownership and native unlock prompts.

## What Changes

- Add an encrypted Secret Service D-Bus client (`org.freedesktop.secrets` using DH session encryption, never plaintext) with lazy non-fatal startup, health reporting (`ready`, `locked`, `unavailable`), collection discovery, locked-collection unlock prompting with timeout, provider-restart recovery, and per-collection write serialization.
- Add the `keepassxc` engine adapter (primary target) mapping KeePassXC 2.7/2.8 Secret Service attributes (`Path` with configurable `strip_group_prefix`, single-segment-only `Title` fallback, `UserName`, `URL`, `Notes`, `TOTP`, `Uuid`, non-protected custom attributes, and `kkeeper_path` for nested entries), excluding Recycle Bin entries, and enforcing partial-patch updates.
- Add the `gnome` engine adapter storing entries under `xdg:schema = org.kkeeper.Secret` with normalized `kkeeper_path` attributes in the default or configured named collection and partial-patch updates preserving schema and omitted fields.
- Restrict lookup writes to non-secret metadata. Existing notes and TOTP codes remain available only through authorized field reads.
- Add an OS CSPRNG secret generator with configurable charset presets and minimum-entropy bounds powering create-only `generate` operations that never return raw secret values.
- Register both engine factories in the daemon kernel registry so policy rules and `kk://<engine>/...` references route cleanly to either engine.

## Capabilities

### New Capabilities

- `secret-service-client`: Encrypted `org.freedesktop.secrets` D-Bus session management, collection discovery, native unlock prompting with bounded timeout, reconnect recovery, and serialized write locking.
- `keepassxc-engine`: KeePassXC Secret Service adapter with attribute/path mapping, Recycle Bin exclusion, metadata-only listing, zeroized field retrieval, strict create-only collision protection, CSPRNG generation, and explicit update/delete.
- `gnome-keyring-engine`: GNOME Keyring Secret Service adapter using `org.kkeeper.Secret` schema and `kkeeper_path` attributes with the same metadata, create-only, CSPRNG generation, and update/delete contracts.

### Modified Capabilities

<!-- None. Depends on kkeeper-core-daemon kernel interfaces. -->

## Impact

- Adds `src/engine/` modules implementing the kernel engine contract from `kkeeper-core-daemon` and wires factory registration in startup composition.
- Adds pure-Rust D-Bus Secret Service and OS CSPRNG dependencies without requiring OpenSSL or `libsecret` C libraries.
- Requires KeePassXC users to expose a dedicated database group under Secret Service Integration settings; automated tests run strictly headless against mocks or an isolated `dbus-run-session`.
