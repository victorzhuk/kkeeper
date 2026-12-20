# Proposal

## Why

The KeePassXC engine never becomes ready against a real KeePassXC. KeePassXC marks its process non-dumpable, so the kernel denies `readlink(/proc/<pid>/exe)` to other processes of the same user. Provider verification needs that link and fails closed on every session, so every keystore request returns `unavailable`. Separately, the `kkeeper stdio` bridge exits on stdin EOF before it relays replies that are still in flight. Piped or batch MCP clients receive no output.

## What Changes

- Provider verification keeps the executable check as the primary proof. When the kernel denies the executable link with a permission error, verification falls back to two checks: the provider runs under the daemon's real UID, and its kernel task name matches an allowed provider name truncated to the kernel limit of 15 bytes.
- The `kkeeper stdio` bridge half-closes its socket on stdin EOF and keeps relaying daemon replies until the daemon closes the connection.
- The MCP server reports `kkeeper` and the package version in its `serverInfo`, instead of the MCP library defaults.
- The CLI accepts `--version`.
- `docs/engines.md` documents the non-dumpable provider fallback.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-service-client`: adds verification of non-dumpable providers by same-UID and task-name evidence.
- `uds-and-stdio-transport`: adds draining of in-flight replies after stdin EOF in the stdio bridge.
- `mcp-keystore-tools`: adds the server identity that MCP clients see during initialization.
- `operator-cli`: adds the `--version` flag.

## Impact

- Code: `src/engine/secret_service.rs`, `src/cli/stdio.rs`, `src/transport/mcp_tools.rs`, `src/main.rs`.
- Tests: `tests/secret_service_dbus.rs` (non-dumpable provider in a separate process on a private bus), `tests/stdio_bridge.rs` (stdin closed before replies), unit tests for the fallback.
- Docs: `docs/engines.md`.
- No new dependencies. No config or wire-format changes.
