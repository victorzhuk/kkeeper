## ADDED Requirements

### Requirement: Server identity
The MCP server SHALL report `kkeeper` as its implementation name and the running package version in the `initialize` result on every transport.

#### Scenario: Client reads server identity
- **WHEN** an MCP client sends `initialize` through `kkeeper stdio`
- **THEN** the `serverInfo` in the reply has name `kkeeper` and the package version of the running binary
