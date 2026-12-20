# ephemeral-secret-leases Specification

## Purpose

Defines Ephemeral secret lease files stored under `$XDG_RUNTIME_DIR/kkeeper/leases/` with `tmpfs` enforcement, safe atomic creation, bounded TTLs, caller ownership, and zero-overwrite plus unlink cleanup on termination or recovery.

## Requirements

### Requirement: tmpfs-verified private lease directory
The lease manager SHALL store lease files inside `$XDG_RUNTIME_DIR/kkeeper/leases/` with directory mode `0700` owned by the daemon UID. It MUST verify that the directory resides on `tmpfs` and fail closed on non-`tmpfs` filesystems unless an explicit configuration override is set.

#### Scenario: Non-tmpfs lease directory is rejected by default
- **WHEN** the configured lease directory resides on a disk-backed filesystem and no override is enabled
- **THEN** lease creation fails without writing any secret bytes to disk

### Requirement: Safe exclusive lease file creation and formats
Each lease file SHALL be created exclusively with `O_NOFOLLOW`, `O_CREAT`, `O_EXCL`, and mode `0600` using a random unpredictable filename. It MUST support `env` format (shell-safe quoted `KEY=VALUE` lines) and `raw` format (single secret payload bytes).

#### Scenario: Env lease writes shell-safe 0600 file without following symlinks
- **WHEN** a caller materializes an `env` lease for two permitted keys containing quotes and spaces
- **THEN** a `0600` regular file is created exclusively with properly quoted `KEY=VALUE` entries and no symlink traversal

### Requirement: Bounded TTL and caller ownership
Every lease SHALL bind to the creating agent and session.
Require positive TTLs, default to 300 seconds and clamp to the configured maximum (default 3600 seconds).
Only the owning session may call `revoke_lease`. Operators can end leases through shutdown or token revocation.

#### Scenario: Excess TTL is clamped to configured maximum
- **WHEN** a lease request specifies a TTL larger than `max_lease_ttl_secs`
- **THEN** the returned `expires_at` is no later than `now + max_lease_ttl_secs`

#### Scenario: Different agent cannot revoke another caller's lease
- **WHEN** agent `pi` attempts to revoke a lease created by agent `codex`
- **THEN** revocation fails without removing the lease file

### Requirement: Zero-overwrite and unlink cleanup across all lifecycles
The manager SHALL overwrite lease bytes with zeros before unlinking each file.
Clean leases on expiry, revocation, session termination, shutdown and startup recovery.

#### Scenario: Expired lease is zeroed and unlinked automatically
- **WHEN** an active lease reaches its expiration deadline
- **THEN** the daemon overwrites the file contents with zeros and removes the path from the lease directory

#### Scenario: Startup sweep removes stale leases left after crash
- **WHEN** the daemon starts and finds leftover files inside `$XDG_RUNTIME_DIR/kkeeper/leases/`
- **THEN** it zeroes and unlinks only validated stale lease files before serving requests

#### Scenario: Session termination revokes session-owned leases
- **WHEN** a stdio client disconnects or a stateful HTTP session ends
- **THEN** its lease file is zeroed and unlinked promptly

### Requirement: Safe cleanup and materialization failure
The manager SHALL use a verified directory descriptor and reject symlinks, foreign owners, multiple links and unexpected names.
Validate regular files against the 128-bit hexadecimal filename format and private mode before overwriting them.
For live leases, verify file identity against the original descriptor before cleanup.
On partial failure, remove any private output and return no usable lease. Report cleanup failures without secret data.

#### Scenario: Startup encounters a hard link
- **WHEN** a file with a valid lease name links to an unrelated file
- **THEN** startup leaves both paths and their contents intact and refuses to serve leases

#### Scenario: File write fails after a partial write
- **WHEN** the filesystem rejects the remaining bytes of an env lease
- **THEN** the daemon cleans the partial file, registers no lease and returns no path
