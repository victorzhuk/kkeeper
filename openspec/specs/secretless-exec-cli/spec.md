# secretless-exec-cli Specification

## Purpose

Defines the `kkeeper run` secretless execution wrapper that resolves `kk://` references through the daemon over UDS, injects secrets into a caller-owned child process via environment variables or memory-backed file descriptors, and redacts secret values from child `stdout` and `stderr`.

## Requirements

### Requirement: Reference resolution and fail-closed authorization before spawn
The `kkeeper run` command SHALL accept `--env VAR=kk://...`, `--env-file <path>`, `--file-env VAR=kk://...` and optional `--agent <name>`.
Request batch `inject` through the selected agent socket. Any denial MUST prevent prompts and child execution.
Group all unresolved targets in one approval.

#### Scenario: Denied reference prevents prompt and command execution
- **WHEN** `kkeeper run --env A=kk://keepassxc/proj/ask --env B=kk://keepassxc/proj/prod -- env` runs and `B` evaluates to `deny`
- **THEN** `kkeeper run` exits non-zero with a non-secret error, opens zero prompts, and never spawns the child command

### Requirement: Caller-owned child execution and file-descriptor injection
The `kkeeper run` command SHALL spawn the target command in the caller's own process and working directory, inject `--env`/`--env-file` vars, and default `--file-env` to an exclusive `0600` `tmpfs` file under `$XDG_RUNTIME_DIR/kkeeper/run/` (zeroed and unlinked on exit or signal) so child-spawning runners can read it. `--file-env-mode=memfd` MUST provide opt-in `/proc/self/fd/N` injection. It MUST forward signals and exit codes.

#### Scenario: Nested child reads tmpfs file secret and cleans up on exit
- **WHEN** `kkeeper run --env TOKEN=kk://keepassxc/app/tok --file-env CERT=kk://keepassxc/app/cert -- sh -c 'test -n "$TOKEN" && sh -c "test -r \"$CERT\"" && exit 7'` runs
- **THEN** both values are readable inside the nested subprocess, the temporary file is zeroed and unlinked after exit, and `kkeeper run` exits with status `7`

#### Scenario: Opt-in memfd mode passes secret descriptor without filesystem path
- **WHEN** `kkeeper run --file-env-mode=memfd --file-env CERT=kk://keepassxc/app/cert -- sh -c 'test -r "$CERT"'` runs
- **THEN** `$CERT` resolves to a readable `/proc/self/fd/` descriptor and no file is written under `$XDG_RUNTIME_DIR/kkeeper/run/`

### Requirement: Chunk-boundary-safe stdout and stderr redaction
The `kkeeper run` command SHALL stream child `stdout` and `stderr` through a redactor masking exact, base64, base64url, and percent-encoded secret values as `[REDACTED:<VAR>]`, even across chunk boundaries. It MUST skip values shorter than `min_redact_len` (default 6 bytes) or listed via `--no-redact VAR`, and MUST flush non-prefix bytes immediately without stalling live output on large secrets.

#### Scenario: Secret split across stream chunks is fully redacted
- **WHEN** a child writes the first half of a secret, flushes, and then writes the second half to `stdout`
- **THEN** the emitted `stdout` contains `[REDACTED:<VAR>]` and neither half appears unredacted when joined

#### Scenario: Short value is skipped and non-matching output flushes immediately
- **WHEN** a 2-character secret value is injected alongside a 4 KiB PEM secret and the child prints the 2-char token followed by an unrelated log line
- **THEN** the 2-char value is left untouched and the unrelated log line flushes without waiting for 4 KiB of subsequent output

#### Scenario: Encoded secret leaks are redacted
- **WHEN** a child prints the base64, base64url, or URL-encoded form of an injected secret to `stderr`
- **THEN** `kkeeper run` replaces the encoded string with `[REDACTED:<VAR>]`

#### Scenario: Overlapping secrets span chunks
- **WHEN** a longer secret begins with a complete shorter secret and the first chunk ends after the shorter match
- **THEN** the redactor waits for disambiguation and masks the entire longer match without exposing its suffix

### Requirement: Atomic input preparation
The wrapper SHALL accept literal `NAME=kk://...` lines in `--env-file` without shell expansion.
Reject duplicate destinations across all inputs and malformed variable names before requesting secrets.
If any lookup or file preparation fails, clean all prepared files and buffers without starting the child.

#### Scenario: Later lookup fails
- **WHEN** an approved batch contains a missing second reference
- **THEN** the command exits non-zero, starts no child and leaves no prepared files

#### Scenario: Duplicate destination across options
- **WHEN** the same variable appears in both `--env` and `--file-env`
- **THEN** the wrapper fails before contacting the daemon
