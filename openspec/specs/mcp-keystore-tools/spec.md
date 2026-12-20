# mcp-keystore-tools Specification

## Purpose

Defines the eight policy-gated MCP keystore tools operating on canonical `kk://` references, enforcing zero-exposure defaults, create-only collision protection, ref-only secret generation, ephemeral lease management, and structured non-secret error codes.

## Requirements

### Requirement: Metadata-only listing tool
The `list_keys` MCP tool SHALL evaluate `list` per candidate key returned by the engine for the requested pattern, silently omitting every `deny` key (names and counts) and including `allow`/granted keys immediately. If unmatched `ask` keys remain and `prompt` is not `false`, it MUST trigger at most one scope-level `ask` prompt for `(engine, list, pattern)` while never returning secret, notes, or TOTP values.

#### Scenario: Permitted list_keys returns references and safe metadata only
- **WHEN** an allowed agent invokes `list_keys` for `engine = "keepassxc"` and `pattern = "proj/**"`
- **THEN** the response lists matching `kk://keepassxc/...` references and non-secret metadata with zero secret values

#### Scenario: Mixed allow ask and deny keys trigger at most one prompt
- **WHEN** `list_keys` matches `proj/dev/a` (`allow`), `proj/staging/b` (`ask`), and `proj/prod/c` (`deny`)
- **THEN** `proj/prod/c` is omitted silently and at most one scope-level `ask` prompt requests approval for `proj/staging/b`

#### Scenario: prompt false skips interactive ask on list_keys
- **WHEN** an agent invokes `list_keys` with `prompt = false` and candidates include `allow`, `ask`, and `deny` keys
- **THEN** only allowed and already granted keys are returned immediately and no prompter is invoked

### Requirement: Create-only and ref-only generate tools
Both tools SHALL evaluate `create`. `create_secret` accepts optional non-secret `username`, `url` and custom `attributes`.
Reject collisions with `AlreadyExists`. `generate_secret` MUST use the OS CSPRNG and store the result create-only.
Return only `{ref, engine, key_path, length, charset}` for generation.

#### Scenario: generate_secret never exposes generated value over MCP
- **WHEN** an allowed agent calls `generate_secret` for `kk://keepassxc/proj/dev/api_token`
- **THEN** the secret is created in the engine and the MCP response contains only `ref`, `engine`, `key_path`, `length`, and `charset`

#### Scenario: create_secret fails on existing key without overwrite
- **WHEN** an allowed agent calls `create_secret` for an already existing key path
- **THEN** the tool returns error code `AlreadyExists` and leaves the existing entry unchanged

### Requirement: Lease materialization and revocation tools
The `materialize_lease` MCP tool SHALL evaluate action `lease` for all requested `kk://` references first; any `deny` MUST fail immediately without prompting or writing files. Multiple `ask` refs MUST trigger one batch approval prompt, cancelled on client disconnect. On success it returns `{lease_id, path, expires_at, keys}` without values. `revoke_lease` destroys a caller-owned lease immediately.

#### Scenario: Partial denial creates no lease file without prompting
- **WHEN** `materialize_lease` requests `proj/dev/a` (`ask`), `proj/dev/b` (`allow`), and `proj/prod/c` (`deny`)
- **THEN** the tool returns `PolicyDenied`, triggers zero prompts, and creates zero files in the lease directory

#### Scenario: Multi-key ask triggers one batch prompt
- **WHEN** `materialize_lease` requests three `ask` keys with zero `deny` keys
- **THEN** the daemon issues one batch approval prompt covering all three keys

#### Scenario: Caller revokes its own lease immediately
- **WHEN** the owning session calls `revoke_lease` with its `lease_id`
- **THEN** the lease file is zeroed and unlinked and subsequent revocations by another agent fail with `NotFound` or `PolicyDenied`

### Requirement: Default-denied raw read update and delete tools
The `get_secret`, `update_secret`, and `delete_secret` MCP tools SHALL evaluate actions `read_raw`, `update`, and `delete` (all default `deny`), executing only on `allow` or approved `ask`. `update_secret` MUST perform partial-patch updates preserving omitted fields and existing attributes.

#### Scenario: Unconfigured get_secret returns PolicyDenied
- **WHEN** no policy rule grants `read_raw` and an agent calls `get_secret` on `kk://keepassxc/proj/token`
- **THEN** the tool returns `PolicyDenied` without calling the keystore engine or prompting the user

#### Scenario: Explicitly allowed get_secret returns requested field
- **WHEN** policy explicitly allows `read_raw` for `kk://keepassxc/proj/dev/token#username`
- **THEN** `get_secret` returns the requested field value and audits the `read_raw` access without logging the value

### Requirement: Structured non-secret MCP error codes
Every MCP tool failure SHALL return a structured error containing a stable code from `{PolicyDenied, ApprovalTimeout, RateLimited, AlreadyExists, NotFound, KeystoreLocked, InvalidReference, InvalidInput, Unsupported, Ambiguous, OutcomeUnknown, Unavailable}` and a concise non-secret message. Raw secret values, bearer tokens, or internal stack traces MUST never appear in error messages.

#### Scenario: Locked keystore returns structured KeystoreLocked error
- **WHEN** an approved tool call hits a locked KeePassXC collection whose unlock prompt times out
- **THEN** the MCP tool returns error code `KeystoreLocked` with no secret content

#### Scenario: Exhausted approval queue returns RateLimited
- **WHEN** a tool call requires `ask` while the pending approval queue limit is reached
- **THEN** the MCP tool returns error code `RateLimited` without opening another prompt

### Requirement: Field authorization and reserved attributes
Create and update MUST authorize all supplied fields together before any engine call.
Generation requires `create` for `secret`. Delete requires a rule without a field restriction.
Reject field fragments on whole-entry operations and empty updates with `InvalidInput`.
Reject custom names that alias built-in fields, schema, identity, path or provider-managed attributes, including `attr:` reads across transports.
Never return omitted values.

#### Scenario: Mixed patch includes a denied field
- **WHEN** an agent may update the username but submits both a username and a denied secret
- **THEN** the entire patch returns `PolicyDenied` without a prompt or a provider write

#### Scenario: An attribute attempts to move an entry
- **WHEN** a caller supplies `kkeeper_path` in a custom attribute map
- **THEN** the tool returns `InvalidInput` before contacting the provider

#### Scenario: A field grant cannot delete the entry
- **WHEN** a caller has only a username-specific allow rule for deletion
- **THEN** deletion returns `PolicyDenied` without modifying the entry

### Requirement: Read-only sensitive metadata
Mutation schemas MUST exclude notes and TOTP fields. Reject them even when nested under custom attributes.
Check provider aliases and case variants before prompting. Never echo rejected values.
Existing notes and current TOTP codes require authorization for the requested action and exact field.

#### Scenario: Sensitive metadata supplied to a mutation
- **WHEN** a caller supplies `notes`, `totp`, `attributes.Notes` or `attributes.TOTP` on create or update
- **THEN** the tool returns `InvalidInput` without prompting, writing, logging or returning the value

#### Scenario: Notes permission excludes TOTP
- **WHEN** a caller with only a notes read grant requests existing notes and then a current TOTP code
- **THEN** only the notes read succeeds and neither value appears in logs or listings
