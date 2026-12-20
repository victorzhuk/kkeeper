# Configuration

`kkeeper` loads its base configuration from `$XDG_CONFIG_HOME/kkeeper/config.toml` (default `~/.config/kkeeper/config.toml`) and merges lexically sorted drop-in policy files from `$XDG_CONFIG_HOME/kkeeper/policy.d/*.toml`.

Every table rejects unknown keys (`deny_unknown_fields`). A typo or unrecognized key fails startup and causes hot-reload to keep the previous valid snapshot.

## Unified `config.toml` example

```toml
[daemon]
runtime_dir = "$XDG_RUNTIME_DIR/kkeeper"
state_dir = "$XDG_STATE_HOME/kkeeper"
approval_timeout_secs = 60
max_grant_ttl_secs = 3600

[audit]
max_bytes = 10485760
max_backups = 5

[engines.keepassxc]
type = "keepassxc"
collection = "default"
strip_group_prefix = "Agents"
recycle_bin_prefix = "/Recycle Bin/"
unlock_timeout_secs = 30

[engines.gnome]
type = "gnome"
collection = "default"
schema = "org.kkeeper.Secret"
unlock_timeout_secs = 30

[prompters]
default_chain = ["rofi", "dbus-notify", "cli"]
max_pending_approvals = 16
max_pending_per_agent = 4
allow_non_tty_approve = false

[prompters.adapters.rofi]
type = "rofi"
binary = "rofi"

[prompters.adapters.dbus-notify]
type = "dbus-notify"

[prompters.adapters.mcp-elicitation]
type = "mcp-elicitation"

[prompters.adapters.command-tern]
type = "command"
exec = ["/path/to/tern-ask-bridge"]
timeout_secs = 55
fallthrough_on_error = true

[transport.uds]
resolve_git_root = true
per_agent_sockets = []

[transport.http]
enabled = false
listen = "127.0.0.1:8787"
allow_non_loopback = false
allowed_origins = []
max_body_bytes = 1048576
max_concurrent_requests = 32
header_timeout_secs = 10
request_timeout_secs = 120

[leases]
default_ttl_secs = 300
max_lease_ttl_secs = 3600
allow_non_tmpfs_leases = false

[agents.omp]
prompter_chain = ["mcp-elicitation", "command-tern", "rofi", "cli"]
allowed_projects = []
allowed_executables = []

[[policy.rules]]
id = "allow-myproj-dev-inject"
effect = "allow"
agents = ["codex", "omp"]
projects = ["~/Projects/own/myproj"]
engines = ["keepassxc"]
actions = ["list", "inject"]
fields = ["secret", "username"]
keys = ["myproj/dev/*"]

[[policy.rules]]
id = "deny-myproj-prod"
effect = "deny"
keys = ["**/prod/**"]
```

## Drop-in policy files (`policy.d/*.toml`)

Drop-in files contain `[[rules]]` tables with the same fields as `[[policy.rules]]`:

```toml
[[rules]]
id = "deny-billing-raw"
effect = "deny"
actions = ["read_raw"]
keys = ["billing/**"]
```

Rule evaluation is order-independent across all files: `deny > ask > allow`. Rule IDs must be unique across `config.toml` and all drop-in files.

## Reloadable vs restart-only keys

Send `SIGHUP` or run `kkeeper reload` to validate and apply changes atomically.

| Category | Keys | Reload behavior |
|---|---|---|
| Dynamic | `policy.rules`, `policy.d/*.toml`, `daemon.approval_timeout_secs`, `daemon.max_grant_ttl_secs`, `prompters.*`, `agents.*`, `leases.default_ttl_secs`, `leases.max_lease_ttl_secs`, `transport.http.allowed_origins` | Swapped atomically; policy/agent changes clear RAM grants and cancel pending approvals |
| Restart-only | `daemon.runtime_dir`, `daemon.state_dir`, `audit.*`, `engines.*`, `transport.uds.*`, `transport.http.{enabled,listen,allow_non_loopback,max_body_bytes,max_concurrent_requests,header_timeout_secs,request_timeout_secs}`, `leases.allow_non_tmpfs_leases` | Reports `restart_required` without applying partial changes |

## Built-in action defaults

When no rule matches a request:

| Actions | Default |
|---|---|
| `list`, `inject`, `lease`, `create` | `ask` |
| `read_raw`, `update`, `delete` | `deny` |

## Field filtering

Rules may restrict `fields` to any subset of `secret`, `username`, `url`, `notes`, `totp`, or `attr:<name>`.

- For `delete`, field-specific `allow` or `ask` rules do not authorize deleting the whole entry. Field-specific `deny` rules still block deletion.
- Unverified callers without a verified project cannot reuse grants or match unscoped `allow` rules; applicable denies still apply, and everything else falls back to `ask`.
