# Agent Integration Profiles

`kkeeper` supports seven coding agents through one shared local daemon. Use `kkeeper config-snippet <agent>` to emit a secret-free snippet.

| Agent | Default Transport | Project Attribution | Recommended Approval Chain |
|---|---|---|---|
| `codex` | `kkeeper stdio --agent codex` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `omp` | `kkeeper stdio --agent omp` | `SO_PEERCRED` + CWD/git-root | `["mcp-elicitation", "command-tern", "rofi", "cli"]` |
| `pi` | `kkeeper stdio --agent pi` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `fx` | `kkeeper stdio --agent fx` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `dsh` | `kkeeper stdio --agent dsh` | `SO_PEERCRED` + CWD/git-root | `["rofi", "dbus-notify", "cli"]` |
| `antigravity` | `kkeeper stdio --agent antigravity` (or HTTP) | `SO_PEERCRED` + CWD/git-root (or `allowed_projects`) | `["mcp-elicitation", "rofi", "dbus-notify", "cli"]` |
| `chatgpt` | Streamable HTTP (`http://127.0.0.1:8787/mcp` + bearer token) | `allowed_projects` / MCP `roots` | `["rofi", "dbus-notify", "cli"]` |

## Bearer tokens for Streamable HTTP

Enable `[transport.http]` in `config.toml`, then manage per-agent tokens:

```bash
kkeeper token create chatgpt --label desktop
kkeeper token list
kkeeper token revoke <token_id>
```

Plaintext tokens print once on creation and are stored only as SHA-256 digests in `$XDG_CONFIG_HOME/kkeeper/tokens.toml` (`0600`). Revoking a token syncs the running daemon over `admin.sock`, cancels pending approvals, removes session leases, and rejects further `/mcp` calls with HTTP `401`.

## Lease path protection

Configure agent-side file-read deny rules for `$XDG_RUNTIME_DIR/kkeeper/leases/` so agents cannot read materialized lease files back into context. Prefer `kkeeper run` for direct environment injection with output redaction.

## Socket isolation

For stronger isolation between untrusted agents and the operator CLI, configure `transport.uds.per_agent_sockets = ["codex", "omp"]` and mount only `$XDG_RUNTIME_DIR/kkeeper/agents/<agent>.sock` inside each agent sandbox (never `admin.sock`).
