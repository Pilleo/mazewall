# Test ownership

| Location | Coverage |
|---|---|
| Module `src/test` | Host-safe unit tests |
| Module `src/integrationTest`, `src/freshJvmTest`, `src/confinedIntegrationTest`, `src/rootfulContainerTest` | Physical kernel and container integration suites |
| `test-support/` (`:test-support:containers`, `:test-support:shared`, `:test-support:native-fixtures`, `:test-support:enforcer-fixtures`) | Shared fixture, mock native/runtime, and process/container harness modules |
| [Repository suites](repository/src/) | Cross-module architecture and consumer verification harnesses |
| [Packaged consumers](consumers/README.md) | Independent Gradle builds against staged or published Maven artifacts |

Repository suites run through the root Gradle build. The consumer builds use their
own settings and dependency locks.

Use `./gradlew unitCheck` for host tests and `./gradlew kernelCheck` for
kernel tests on a capable host. Use `./gradlew build` for the complete gate.
See the [testing strategy](../docs/internals/designs/core/testing-strategy.md)
for task selection and cache policy.
