# secret-service-client Specification

## Purpose

Defines the encrypted Freedesktop Secret Service D-Bus client behavior, including collection discovery, locked-collection unlock prompting, session recovery after provider restarts, and serialized write access shared by keystore engine adapters.

## Requirements

### Requirement: Lazy connection and non-fatal startup
The client SHALL initialize without failing when `org.freedesktop.secrets` is absent or locked at startup, report current health as `ready`, `locked`, or `unavailable`, and negotiate the encrypted session lazily on the first keystore request.

#### Scenario: Daemon boots before KeePassXC and connects lazily
- **WHEN** the client initializes with no Secret Service owner on D-Bus and KeePassXC launches later
- **THEN** initialization succeeds reporting `unavailable`, and the next request after KeePassXC starts establishes an encrypted session and reports `ready`

### Requirement: Encrypted Secret Service D-Bus sessions
The client SHALL open every `org.freedesktop.secrets` session using Diffie-Hellman encrypted transport and MUST reject or fail initialization rather than downgrading to a plaintext D-Bus session.

#### Scenario: Encrypted session established on connect
- **WHEN** the client connects to a compliant Secret Service provider
- **THEN** it negotiates a DH-encrypted session before reading, creating, or updating any secret item

#### Scenario: Plaintext downgrade is refused
- **WHEN** the Secret Service provider rejects DH session negotiation
- **THEN** connection fails with an explicit transport error and no secret payload is transmitted in plaintext

### Requirement: Collection discovery and bounded unlock prompting
The client SHALL locate collections by alias (`default`), configured label or object path.
For locked collections, bound the native unlock prompt by the configured deadline.
Return `KeystoreLocked` on cancellation or timeout and `Unavailable` for a missing provider.

#### Scenario: Locked collection triggers native unlock and succeeds
- **WHEN** an operation targets a locked collection and the user completes unlock before the timeout
- **THEN** the client retries the operation once against the unlocked collection and succeeds

#### Scenario: Dismissed or timed-out unlock returns KeystoreLocked
- **WHEN** the user dismisses the native unlock prompt or the unlock timeout expires
- **THEN** the client returns `KeystoreLocked` without retrying indefinitely or exposing secret data

### Requirement: Session recovery after provider restart
After a provider restart or session loss, the client SHALL attempt one encrypted reconnection.
Retry only reads or operations known to be undispatched. Return `Unavailable` if reconnection fails.

#### Scenario: Provider restart recovers cleanly on next request
- **WHEN** a Secret Service provider restarts and invalidates the cached session handle
- **THEN** the client opens a new DH-encrypted session once and completes the subsequent lookup

### Requirement: Per-engine write serialization
The client SHALL serialize `create`, `generate`, `update` and `delete` across engines sharing a provider owner and collection.
Hold the lock from lookup through completion.

#### Scenario: Concurrent create calls serialize on the collection lock
- **WHEN** two concurrent `create` calls target the same engine and key path
- **THEN** the first creates the entry and the second observes the existing entry and fails with `AlreadyExists`

#### Scenario: Two aliases resolve to one collection
- **WHEN** two engine IDs concurrently create the same logical key under the same schema in one collection
- **THEN** one succeeds and the other receives `AlreadyExists` without a second create call

### Requirement: Provider identity and uncertain writes
The client SHALL verify the configured provider and unique collection before each new session.
It MUST invalidate cached object paths on owner change.
It MUST NOT replay a dispatched mutation after a lost reply or report success for a partial update.
It MUST return `OutcomeUnknown` when a write may have taken effect without confirmed completion.

#### Scenario: Another provider takes the default alias
- **WHEN** the bus owner changes and the new provider does not match the engine
- **THEN** the engine reports `unavailable` without reading or writing items

#### Scenario: Provider commits then disconnects
- **WHEN** the provider creates an item but disconnects before acknowledging it
- **THEN** the caller receives `OutcomeUnknown` and the client sends no second create request

### Requirement: Non-secret lookup attributes
Both engines SHALL accept only non-secret metadata in lookup attributes.
Reject notes, TOTP seeds, codes and equivalent provider aliases with `InvalidInput` before mutation.
Never send existing sensitive fields in replacement maps. Preserve them without rewriting them.
If a provider cannot preserve them safely, reject the entire patch with `Unsupported` before writing.

#### Scenario: Password change on an item with notes
- **WHEN** an authorized caller changes only the password of an item with notes
- **THEN** the provider receives only the encrypted secret update and existing notes remain unchanged

#### Scenario: Replacement would expose existing notes
- **WHEN** a combined password and metadata patch requires resending existing notes to preserve them
- **THEN** the engine returns `Unsupported` and sends neither update
