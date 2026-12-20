## ADDED Requirements

### Requirement: Version flag
The `kkeeper` CLI SHALL print its name and package version and exit with status 0 when it receives `--version`, without connecting to the daemon.

#### Scenario: Operator checks the installed version
- **WHEN** the operator runs `kkeeper --version`
- **THEN** stdout shows `kkeeper <package version>` and the exit status is 0
