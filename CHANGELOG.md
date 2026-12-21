# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-21

### Added

- Core single-user secret broker daemon with strict TOML configuration, atomic hot-reload, a secret-free audit log, and a hardened systemd user unit.
- Encrypted Freedesktop Secret Service client negotiating Diffie-Hellman sessions; plaintext downgrade is refused.
- KeePassXC and GNOME Keyring engines with locked-collection unlock prompting and provider identity verification, including non-dumpable providers.
- Policy engine with ordered allow/ask/deny rules scoped by agent, project, engine, action, field, and key pattern, with fail-closed defaults.
- Interactive approval queue with rofi, zenity, D-Bus notification, command, HTTP, MCP elicitation, and CLI prompters.
- Operator CLI: `approve`, `status`, `policy test`, `reload`, `grants`, `token`, `run`, and `config-snippet`.
- MCP server with eight keystore tools over stdio, Unix domain sockets, and Streamable HTTP with per-agent bearer tokens.
- Ephemeral RAM-only secret leases with TTL bounds, caller ownership, and zero-overwrite cleanup.
- Secretless `kkeeper run` wrapper injecting secrets through environment variables or memory-backed file descriptors, with child output redaction.
- `--version` flag.

[unreleased]: https://github.com/victorzhuk/kkeeper/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/victorzhuk/kkeeper/releases/tag/v0.1.0
