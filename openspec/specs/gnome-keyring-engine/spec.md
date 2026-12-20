# gnome-keyring-engine Specification

## Purpose

Defines the GNOME Keyring Secret Service adapter storing and resolving entries via `xdg:schema = org.kkeeper.Secret` and normalized `kkeeper_path` attributes with the same metadata-only listing, create-only, CSPRNG generation, and explicit update or delete contracts as the KeePassXC engine.

## Requirements

### Requirement: GNOME Keyring schema and collection scoping
The engine SHALL restrict operations to the configured collection (default alias `default`) and schema (default `org.kkeeper.Secret`).
Tag new entries with `xdg:schema` and normalized `kkeeper_path`. Accept only non-secret metadata such as username, URL and public custom attributes.

#### Scenario: Created entry carries schema and normalized path
- **WHEN** a caller creates `kk://gnome/app/dev/token` with username `bot`
- **THEN** the stored item in the target collection carries `xdg:schema = org.kkeeper.Secret`, `kkeeper_path = app/dev/token`, and `username = bot`

### Requirement: Metadata-only listing and zeroized field retrieval
The engine SHALL list only normalized paths, references and non-secret metadata.
Read `secret`, `username`, `url`, existing `notes` or custom fields into zeroized memory after field authorization.
Return `NotFound` for absent entries or fields. Return `Unsupported` if the provider cannot supply a current TOTP code.
Never expose a TOTP seed.

#### Scenario: List hides secret value while returning metadata
- **WHEN** a caller lists entries under `app/**`
- **THEN** matching entries return their `kk://gnome/...` reference, `username`, `url`, and attribute names without exposing secret values or notes

### Requirement: Strict create-only semantics and CSPRNG generation
The engine SHALL serialize `create` and `generate` under the collection lock.
Check the path within the selected schema before creation. Return `AlreadyExists` on collision and use `replace = false` otherwise.
Generation MUST use the OS CSPRNG with at least 128 bits of entropy. Return only metadata and the reference.

#### Scenario: Collision returns AlreadyExists without modifying entry
- **WHEN** `create` or `generate` targets an existing `kkeeper_path` in the GNOME collection
- **THEN** the engine returns `AlreadyExists` and leaves the stored item intact

### Requirement: Explicit targeted update and delete
The engine `update` and `delete` operations SHALL modify or remove only the single exact `kkeeper_path` match, returning `NotFound` if absent and refusing ambiguous multi-entry matches. `update` MUST perform partial-patch updates preserving `xdg:schema`, `kkeeper_path`, and all omitted attributes.

#### Scenario: Partial update preserves schema and omitted attributes
- **WHEN** `update` supplies only a new secret value for `app/dev/token`
- **THEN** the secret changes while `xdg:schema`, `kkeeper_path`, and omitted attributes remain intact

#### Scenario: Delete removes matching entry cleanly
- **WHEN** `delete` targets an existing unique key path
- **THEN** the corresponding Secret Service item is deleted and subsequent `get` returns `NotFound`

#### Scenario: Another schema shares the path
- **WHEN** only a different schema contains the requested path in the selected collection
- **THEN** lookup and deletion return `NotFound` and leave that item unchanged
