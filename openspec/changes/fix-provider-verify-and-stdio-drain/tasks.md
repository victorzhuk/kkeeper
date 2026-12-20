# Tasks

## 1. Non-dumpable provider verification

- [x] 1.1 Add a pure helper in `src/engine/secret_service.rs` that accepts a provider by same real UID (`/proc/<pid>/status`) and task name (`/proc/<pid>/comm`) against allowed names cut to 15 bytes. Verify with unit tests for match, foreign task name, foreign UID, unreadable files and `gnome-keyring-daemon` truncation via `timeout 120s cargo test --locked -j 6 --lib engine::secret_service -- --test-threads=4`.
- [x] 1.2 Call the helper from `ProviderMatcher::ExeBasenames` only when `readlink(/proc/<pid>/exe)` fails with `PermissionDenied`. Verify with a `tests/secret_service_dbus.rs` case. In it, a child mock provider sets `PR_SET_DUMPABLE=0` on a private `dbus-run-session` bus. The engine reports `ready` for a matching task name and `unavailable` for a foreign one. Run `timeout 120s cargo test --locked -j 6 --test secret_service_dbus -- --test-threads=4`.
- [x] 1.3 Document the non-dumpable fallback in `docs/engines.md`, and verify the text matches the allowlist and the 15-byte rule.

## 2. Stdio bridge drain

- [x] 2.1 On stdin EOF in `src/cli/stdio.rs`, half-close the socket and keep relaying replies until the daemon closes. Verify with a `tests/stdio_bridge.rs` case. In it, `initialize` and `tools/list` are written and stdin is closed at once, then both replies are read and the exit status is 0. Run `timeout 120s cargo test --locked -j 6 --test stdio_bridge -- --test-threads=4`.

## 3. Identity

- [x] 3.1 Report `serverInfo` as `kkeeper` plus the package version in `src/transport/mcp_tools.rs`. Verify by asserting `"name":"kkeeper"` in the stdio bridge test's `initialize` reply.
- [x] 3.2 Add `--version` to the CLI in `src/main.rs`. Verify with an `operator_cli` test that expects `kkeeper 0.1.0` and exit status 0.

## 4. Integration

- [x] 4.1 Run `make lint test` with host `DISPLAY`, `WAYLAND_DISPLAY` and `DBUS_SESSION_BUS_ADDRESS` unset, and verify zero failures.
- [x] 4.2 Run `make install` and verify `kkeeper status` reports `engine.keepassxc: ready` or `locked` against the live KeePassXC. Also verify that piped `kkeeper stdio --agent fx` returns `initialize` and `tools/list` replies without held-open stdin. Trigger no approval prompt.

## Workflow follow-up

- Archive the change after review.
