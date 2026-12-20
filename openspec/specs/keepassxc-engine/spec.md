# keepassxc-engine Specification

## Purpose

Defines the KeePassXC Secret Service keystore engine adapter, including path and attribute mapping, Recycle Bin exclusion, metadata-only listing, zeroized field retrieval, strict create-only semantics, CSPRNG secret generation, and explicit update or delete operations.

## Requirements

### Requirement: KeePassXC path mapping and Recycle Bin exclusion
The engine SHALL resolve entries using `kkeeper_path` first, then `Path` with any configured `strip_group_prefix` removed, falling back to `Title` strictly for single-segment keys lacking both `kkeeper_path` and `Path`. Exclude Recycle Bin paths before applying overrides.
Preserve omitted metadata and provider-managed fields. Treat existing `Notes` and current `TOTP` codes as read-only.
Never return a TOTP seed.

#### Scenario: Existing nested KeePassXC entry resolves by Path
- **WHEN** KeePassXC exposes an entry with `Path = "/Agents/work/github/token"`, `strip_group_prefix = "Agents"`, and `UserName = "ci"`
- **THEN** lookups for `work/github/token` match that entry and `#username` returns `ci`

#### Scenario: Title fallback does not collide across nested subgroups
- **WHEN** two entries share `Title = "token"` under different nested `Path` values without `kkeeper_path`
- **THEN** a lookup for `work/other/token` does not match either entry via `Title` fallback

#### Scenario: Recycle Bin entry is excluded
- **WHEN** KeePassXC exposes an entry whose `Path` starts with `/Recycle Bin/`
- **THEN** neither `list` nor `get` returns that entry

### Requirement: Metadata-only listing without secret exposure
The engine `list` operation SHALL return normalized key paths, canonical `kk://` references, and non-secret metadata (label, username, URL, UUID, attribute names) matching an optional prefix or glob filter. It MUST never return secret values, `Notes` contents, or `TOTP` values.

#### Scenario: List omits passwords notes and TOTP values
- **WHEN** a caller lists entries matching `work/**`
- **THEN** the result includes matching paths and safe metadata while omitting password bytes, notes contents, and TOTP codes

### Requirement: Field retrieval into zeroized memory
The engine `get` operation SHALL resolve fields `secret`, `username`, `url`, `notes`, `totp`, and `attr:<name>` into a zeroizing secret container and return `NotFound` when the key or requested field does not exist.

#### Scenario: Missing key or custom attribute returns NotFound
- **WHEN** a caller requests `kk://keepassxc/work/api#attr:missing` and that attribute is absent
- **THEN** the engine returns `NotFound` without leaking other entry fields

### Requirement: Strict create-only collision protection
The engine `create` operation SHALL hold the per-collection write lock, verify no entry matches the target key path, and create the item with `replace = false` carrying `kkeeper_path` and `Title`. On any collision it MUST return `AlreadyExists` without modifying the existing entry.

#### Scenario: Creating an existing key fails without overwrite
- **WHEN** `create` targets a key path that already exists in KeePassXC (whether matched by `kkeeper_path` or `Path`)
- **THEN** the engine returns `AlreadyExists` and leaves the existing secret and attributes unchanged

### Requirement: OS CSPRNG create-only secret generation
The engine `generate` operation SHALL generate a secret using the OS cryptographic RNG (default length 32, configurable charset presets `alphanumeric`, `ascii_symbols`, `hex`, `base64url`, rejecting weak lengths yielding under 128 bits of entropy), store it using strict create-only semantics, and return only metadata plus the `kk://` reference without returning the generated secret value.

#### Scenario: Generate stores secret and returns reference only
- **WHEN** `generate` is called for a new key path with preset `base64url` and length `32`
- **THEN** a 32-character CSPRNG secret is stored create-only and the response contains only the `kk://` reference, length, and charset

#### Scenario: Weak generation length is rejected
- **WHEN** `generate` is called with a length and charset yielding less than 128 bits of entropy
- **THEN** the engine rejects the request before creating any item

### Requirement: Explicit targeted update and delete
The engine `update` and `delete` operations SHALL operate strictly on the exact matched key path, refusing ambiguous multi-entry matches and returning `NotFound` if absent. `update` MUST perform partial-patch updates modifying only supplied fields while preserving `kkeeper_path` and all omitted attributes.

#### Scenario: Password-only update preserves existing attributes
- **WHEN** `update` supplies only a new secret value for `work/api/key`
- **THEN** the secret updates while `kkeeper_path`, `UserName`, `URL`, and omitted custom attributes remain unchanged

#### Scenario: Ambiguous or missing target fails safely
- **WHEN** `delete` targets a missing key path or a path matching two distinct entries
- **THEN** the engine returns `NotFound` or an ambiguity error without deleting any entry

#### Scenario: Duplicate paths cannot select an arbitrary entry
- **WHEN** distinct visible entries resolve to the same key through different path attributes
- **THEN** reads, updates and deletes return `Ambiguous` without releasing a value or modifying either entry

#### Scenario: A recycled item carries a live path override
- **WHEN** an entry under the configured recycle bin has a valid `kkeeper_path`
- **THEN** no operation resolves that entry through the override
