## ADDED Requirements

### Requirement: Non-dumpable provider verification
When the kernel denies reading the provider executable link with a permission error, the client SHALL accept the provider only if its real UID equals the daemon's real UID and its kernel task name equals an allowed provider name truncated to 15 bytes. Any other read failure or mismatch MUST report `unavailable` without reading or writing items.

#### Scenario: Non-dumpable KeePassXC is accepted
- **WHEN** a provider owned by the daemon's user marks itself non-dumpable and its task name is `keepassxc`
- **THEN** the engine opens an encrypted session and reports `ready`

#### Scenario: Non-dumpable provider with a foreign task name is rejected
- **WHEN** a non-dumpable provider owned by the daemon's user has a task name that matches no allowed provider name
- **THEN** the engine reports `unavailable` without reading or writing items

#### Scenario: Non-dumpable provider under another user is rejected
- **WHEN** the provider executable link is unreadable and the provider's real UID differs from the daemon's real UID
- **THEN** the engine reports `unavailable` without reading or writing items

#### Scenario: Long provider names compare at the kernel limit
- **WHEN** the allowed provider name is `gnome-keyring-daemon` and the non-dumpable provider task name is `gnome-keyring-d`
- **THEN** the task name matches the allowed provider name
