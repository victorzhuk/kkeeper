# Interactive Approvals

When policy evaluates to `ask`, `kkeeper` queues a single pending approval (covering one target, a multi-key batch, or one `list` scope) and runs the agent's ordered fallback chain. Unanswered, errored, or cancelled requests always fail closed.

## Default and per-agent chains

```toml
[prompters]
default_chain = ["rofi", "dbus-notify", "cli"]
max_pending_approvals = 16
max_pending_per_agent = 4
allow_non_tty_approve = false

[prompters.adapters.rofi]
type = "rofi"
binary = "rofi"

[prompters.adapters.zenity]
type = "zenity"
binary = "zenity"

[prompters.adapters.dbus-notify]
type = "dbus-notify"

[prompters.adapters.command-tern]
type = "command"
exec = ["/path/to/tern-ask-bridge"]
timeout_secs = 55
fallthrough_on_error = true

[prompters.adapters.http-ask]
type = "http"
url = "http://127.0.0.1:18421/ask"
timeout_secs = 55
allow_remote = false

[prompters.adapters.mcp-elicitation]
type = "mcp-elicitation"

[agents.omp]
prompter_chain = ["mcp-elicitation", "command-tern", "rofi", "cli"]
```

- `rofi` and `zenity` are modal and serialized across concurrent requests so dialogs do not contend over Wayland keyboard grab.
- `dbus-notify` uses `org.freedesktop.Notifications` action buttons and closes open notifications on timeout or cancellation.
- `cli` is implicitly handled by `kkeeper approve` over `$XDG_RUNTIME_DIR/kkeeper/admin.sock` (`0600`). It keeps waiting until `approval_timeout_secs` elapses only when `"cli"` appears in the chain.

## `command` and `http` v1 JSON contract

Request:

```json
{
  "version": 1,
  "approval_id": "apr_0123456789abcdef",
  "agent": "omp",
  "project": "/home/user/Projects/own/app",
  "action": "inject",
  "targets": [
    {"engine": "keepassxc", "key_path": "app/staging/api_key", "field": "secret"}
  ],
  "pattern": null,
  "reason": "matched rule ask-staging",
  "timeout_secs": 60
}
```

Response:

```json
{
  "version": 1,
  "decision": "allow_ttl",
  "ttl_secs": 900
}
```

Valid decisions are `"deny"`, `"allow_once"`, and `"allow_ttl"` (which requires a positive integer `ttl_secs`).

## Operator CLI (`admin.sock`)

```bash
kkeeper approve
kkeeper approve --id apr_0123456789abcdef --decision ttl --ttl 15m
kkeeper status
kkeeper policy test --agent codex --project ~/work/app --engine keepassxc --action inject --key app/prod/db --field secret
kkeeper reload
kkeeper grants list
kkeeper grants revoke --all
```

`kkeeper approve` requires an interactive controlling TTY (`/dev/tty`) unless `allow_non_tty_approve = true` is explicitly configured.
