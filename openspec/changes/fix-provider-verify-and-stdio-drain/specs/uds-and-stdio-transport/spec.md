## ADDED Requirements

### Requirement: Stdio bridge drains replies after input EOF
When stdin reaches EOF, the `kkeeper stdio` bridge SHALL stop sending to the daemon and keep relaying daemon replies to stdout until the daemon closes the connection. It MUST NOT drop a reply to a request that it relayed before EOF.

#### Scenario: Piped requests receive replies
- **WHEN** a client writes `initialize` and `tools/list` requests to the bridge and closes stdin at once
- **THEN** the bridge writes both replies to stdout before it exits with status 0
