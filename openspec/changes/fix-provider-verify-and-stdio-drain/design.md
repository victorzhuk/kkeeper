# Design

## Context

See `proposal.md` for motivation. Provider verification reads `/proc/<pid>/exe` for the bus owner of `org.freedesktop.secrets` and compares its basename to an allowlist (`keepassxc`, `keepassxc-app`, `gnome-keyring-daemon`). For a non-dumpable process, the kernel makes `/proc/<pid>/{exe,environ,...}` root-owned and denies `readlink` on `exe` to other processes without `CAP_SYS_PTRACE`. `/proc/<pid>/status` (0444) and `/proc/<pid>/comm` (0644) stay readable. KeePassXC 2.7+ sets non-dumpable at startup.

## Goals / Non-Goals

**Goals:**
- Accept a real non-dumpable KeePassXC owned by the daemon's user.
- Keep catching the wrong provider on the bus, for example gnome-keyring when KeePassXC is expected.

**Non-Goals:**
- Defense against a malicious process of the same user. That process can already run `/usr/bin/keepassxc` with `LD_PRELOAD` and pass the executable check.
- New config keys or a verification opt-out.

## Decisions

- **Fallback only on `PermissionDenied`.** Any other `readlink` error (process exited, no procfs) stays `unavailable`. A dumpable provider keeps the stronger executable check.
- **Same real UID from `status`.** Parse the first field of the `Uid:` line and compare it to `getuid()`. This rejects providers of other users that a shared bus could expose.
- **Task name from `comm`, compared to allowed names cut to 15 bytes.** The kernel stores at most 15 bytes (`TASK_COMM_LEN - 1`), so `gnome-keyring-daemon` appears as `gnome-keyring-d`. Alternative `cmdline` argv[0] is equally forgeable and has more format variance.
- **Pure helper over a `/proc/<pid>` directory path and UID.** Unit tests feed a temp directory with `status` and `comm` files. A separate integration test proves the real kernel path. The test binary runs itself again as a child mock provider, sets `PR_SET_DUMPABLE=0`, and serves on a private `dbus-run-session` bus. A process can always read its own `/proc/self/exe`, so the provider must be a separate process.
- **Stdio bridge half-close.** On stdin EOF, call `shutdown()` on the socket write half and continue the read loop until the daemon closes. No extra timeout: the approval timeout already bounds any pending request, and MCP clients kill the bridge on their own shutdown.
- **Server identity.** Set `serverInfo` with `Implementation::new("kkeeper", env!("CARGO_PKG_VERSION"))`. `Implementation::from_build_env()` captures the library's own crate name.
- **`--version`.** Use clap's `#[command(version)]`.

## Risks / Trade-offs

- [A same-user process can set its task name to `keepassxc` and make itself non-dumpable] → This is accepted per Non-Goals. The fallback applies only when the stronger check is impossible, and it still rejects the other expected provider type.
- [PID reuse between the D-Bus PID lookup and the `/proc` reads] → The risk is unchanged from the current check. Both reads happen right after the lookup.
- [The daemon never closes after the half-close] → The bridge waits until the daemon's own request timeout ends. The client can kill the bridge.

## Migration Plan

Rebuild and reinstall with `make install`. No config change. To roll back, reinstall the previous binary.
