# Keystore Engines

`kkeeper` accesses desktop keystores exclusively through encrypted Freedesktop Secret Service (`org.freedesktop.secrets`) Diffie-Hellman sessions. Plaintext downgrade is refused, and master passwords are never stored by `kkeeper`.

## KeePassXC (`type = "keepassxc"`)

1. Open KeePassXC -> **Database Settings** -> **Secret Service Integration**.
2. Enable Secret Service integration and expose a dedicated group (for example `Agents`) with searching enabled.
3. Configure `strip_group_prefix` so paths resolve relative to that group:

```toml
[engines.keepassxc]
type = "keepassxc"
collection = "default"
strip_group_prefix = "Agents"
recycle_bin_prefix = "/Recycle Bin/"
unlock_timeout_secs = 30
```

Notes:
- Lookup precedence: `kkeeper_path` -> `Path` (stripping `strip_group_prefix`) -> single-segment `Title` fallback only when both `kkeeper_path` and `Path` are absent.
- Recycle Bin entries are excluded before checking `kkeeper_path`.
- Lookup attributes (`UserName`, `URL`, custom attributes) must contain only non-secret metadata. `Notes` and `TOTP` are read-only; TOTP seeds (`otpauth://...`) are never returned.
- Password-only updates send only `SetSecret`. Combined metadata updates on items that already carry `Notes` or `TOTP` fail with `Unsupported` to avoid rewriting sensitive fields in plaintext attribute maps.

## GNOME Keyring (`type = "gnome"`)

```toml
[engines.gnome]
type = "gnome"
collection = "default"
schema = "org.kkeeper.Secret"
unlock_timeout_secs = 30
```

Notes:
- Every lookup, create, update, and delete filters strictly to the configured `xdg:schema` value. Items from other schemas in the same collection are ignored.
- `collection` accepts `"default"`, a collection label, or an explicit D-Bus object path starting with `/`.
- GNOME Keyring does not compute current TOTP codes, so `#totp` returns `Unsupported`.

## Checking D-Bus owner conflicts

Only one daemon can own `org.freedesktop.secrets` on a session bus at a time. To check the current owner:

```bash
busctl --user status org.freedesktop.secrets
```

If `gnome-keyring-daemon` holds `org.freedesktop.secrets` when you expect KeePassXC, disable the Secret Service component in GNOME Keyring or configure a dedicated `collection` label/path. `kkeeper` checks the owning process executable before reading or writing items and reports `unavailable` on provider mismatch.

KeePassXC marks its process non-dumpable, so the kernel denies other processes access to `/proc/<pid>/exe`. In that case only, `kkeeper` accepts the provider when its real UID equals the daemon's UID and its task name (`/proc/<pid>/comm`) equals an allowed name (`keepassxc`, `keepassxc-app` or `gnome-keyring-daemon`) cut to the kernel limit of 15 bytes. A provider run by another user, or with any other task name, stays `unavailable`.
