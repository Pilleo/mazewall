# Test ownership

| Location | Coverage |
|---|---|
| Each module's `src/test` and `src/integrationTest` | Module behavior and kernel integration |
| [Repository suites](repository/src/) | Cross-module architecture, fixtures, process and container support, and verification task orchestration |
| [Packaged consumers](consumers/README.md) | Independent Gradle builds against staged or published Maven artifacts |
| [Integration-boundary benchmark](../benchmarks/integration-boundaries/README.md) | Manual cross-module measurements and evidence checks |

Repository suites run through the root Gradle build. Shared fixtures retain their
original source sets so module tests can select the same classes and JUnit
listener. The consumer builds use their own settings and dependency locks.

Use `./gradlew unitCheck` for host tests and `./gradlew kernelCheck` for
kernel tests on a capable host. Use `./gradlew build` for the complete gate.
See the [testing strategy](../docs/internals/designs/core/testing-strategy.md)
for task selection and cache policy.
