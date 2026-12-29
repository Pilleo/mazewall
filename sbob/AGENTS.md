# SBoB module guidance

The `:sbob:*` modules implement static Software Bill of Behavior (SBoB) analysis, dependency X-Ray scanning, AOT/GraalVM sealing, and runtime enforcement integration.

## Modules

- `:sbob:annotations` — Zero-dependency CLASS-retention annotations for static reachability binding.
- `:sbob:schema` — Shared SBOB schema and profile models.
- `:sbob:core` — Core static analysis, JDK OS-boundary sink derivation, and X-Ray scanning.
- `:sbob:graalvm-feature` — GraalVM native-image feature integration.
- `:sbob:cli` — Command-line interface for SBoB analysis, `sbob xray` (multi-output), and `sbob xray-diff` (`--github-summary`, `--update-baseline`).
- `:sbob:gradle-plugin` — `io.mazewall.sbob` Gradle plugin (incl. Configuration-Cache-safe `xraySbob` / `xrayDiffSbob` via `sbob.xray { ... }`).
- `:sbob:runtime` — Runtime SBoB policy enforcement backed by `:enforcer`.
- `:sbob:agent` — Self-contained `-javaagent` bundle for HotSpot `premain` injection.
- `:sbob:spring-boot` — Spring Boot 4.2 AOT live kernel E2E integration and tests.
- `:sbob:adapters` — Live kernel E2E parity tests for Micronaut, Quarkus fast-jar, Helidon 4 SE, and GraalVM native.
- `:sbob:micronaut` — Zero-reflection compile-time Micronaut DI bridge for Stage K1 ratchet and `@SbobScope` interception.

## Architecture specs (`read_if`)

- Spring Boot guide: [docs/guides/sbob-spring-boot.md](../docs/guides/sbob-spring-boot.md)
- Static generator: [docs/architecture/proposal-sbob-static-generator.md](../docs/architecture/proposal-sbob-static-generator.md)
- Dependency X-Ray (`sbob xray` / `xraySbob`): [docs/architecture/proposal-sbob-dependency-xray.md](../docs/architecture/proposal-sbob-dependency-xray.md)
- X-Ray diff & escalation guard (`sbob xray-diff` / `xrayDiffSbob`): [docs/architecture/proposal-sbob-xray-diff.md](../docs/architecture/proposal-sbob-xray-diff.md)
- Scoped SBoB profiling: [docs/architecture/scoped-sbob-profiling.md](../docs/architecture/scoped-sbob-profiling.md)

## Verification

- Focused module tests: `./gradlew :sbob:<module>:test`
- Example: `./gradlew :sbob:core:test :sbob:runtime:test`
