# Policy catalog

| ID     | Policy                                               | Severity | Deterministic / Semantic | Status      |
| ------ | ---------------------------------------------------- | -------- | ------------------------ | ----------- |
| GHA001 | Actions pinned to commit SHA                         | High     | Deterministic            | Implemented |
| GHA002 | Explicit and minimal `permissions:`                  | High     | Deterministic            | Implemented |
| GHA003 | Script injection (`${{ github.event.* }}` in `run:`) | Critical | Mixed                    | Implemented     |
| GHA004 | `pull_request_target` with PR checkout               | Critical | Mixed                    | Implemented     |
| GHA005 | Unnecessary `secrets: inherit`                       | Medium   | Deterministic            | Implemented     |
| GHA006 | Self-hosted runners in public repositories           | Medium   | Deterministic            | Implemented     |

## Template per policy

- **Risk:** …
- **Vulnerable example:** …
- **Fixed example:** …
- **References:** …
