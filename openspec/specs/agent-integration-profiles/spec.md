# agent-integration-profiles Specification

## Purpose

Defines per-agent bearer token management and MCP integration snippet generation across all seven target agents (`chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, and `dsh`), including recommended agent-side deny rules for lease paths.

## Requirements

### Requirement: Per-agent bearer token lifecycle management
The CLI SHALL provide `kkeeper token create <agent> [--label <name>]`, `kkeeper token list`, and `kkeeper token revoke <token_id>`. Creation MUST print a high-entropy plaintext token once and store only its hash in `0600` `tokens.toml`. `create` and `revoke` MUST sync the running daemon immediately via `admin.sock`, falling back to offline file update when stopped.

#### Scenario: Created token is printed once and stored hashed
- **WHEN** the user runs `kkeeper token create chatgpt --label desktop`
- **THEN** stdout prints the plaintext bearer token once and `tokens.toml` (`0600`) stores only the token metadata and hash

#### Scenario: Token revocation blocks HTTP auth immediately without reload
- **WHEN** the user runs `kkeeper token revoke <id>` while the daemon is running and the client retries `/mcp` with that token
- **THEN** `kkeeper token list` omits it as active and `/mcp` immediately rejects the token with HTTP `401` without running `kkeeper reload`

#### Scenario: Online synchronization fails
- **WHEN** the token file changes but a running daemon fails to acknowledge the new revision
- **THEN** the CLI exits non-zero and reports unconfirmed synchronization without printing a token

### Requirement: Integration snippets for all seven target agents
The `kkeeper config-snippet <agent>` command SHALL emit configuration snippets for `chatgpt`, `antigravity`, `omp`, `pi`, `codex`, `fx`, and `dsh` using `kkeeper stdio --agent <name>` for stdio agents or Streamable HTTP with token placeholders for HTTP clients. Snippets MUST omit plaintext secrets and include deny-rule guidance for `$XDG_RUNTIME_DIR/kkeeper/leases/`.

#### Scenario: Snippet generated for stdio agent
- **WHEN** the user runs `kkeeper config-snippet codex`
- **THEN** stdout emits a valid `codex` MCP snippet invoking `kkeeper stdio --agent codex` with zero embedded secret values and includes lease-path protection guidance

#### Scenario: Snippet generated for HTTP agent
- **WHEN** the user runs `kkeeper config-snippet chatgpt`
- **THEN** stdout emits a Streamable HTTP `/mcp` configuration referencing an environment/header placeholder rather than a hardcoded bearer token

#### Scenario: Unknown agent name fails cleanly
- **WHEN** the user runs `kkeeper config-snippet unknown-agent`
- **THEN** the command exits non-zero listing the seven supported agent names
