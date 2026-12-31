# SBoB module guidance

The `:sbob:*` modules implement static Software Bill of Behavior (SBoB) analysis, dependency X-Ray scanning, AOT/GraalVM sealing, and runtime enforcement integration.

## Modules

- `:sbob:annotations` — Zero-dependency CLASS-retention annotations for static reachability binding.
- `:sbob:schema` — Shared SBOB schema and profile models.
- `:sbob:core` — Core static analysis, JDK OS-boundary sink derivation (`SinkCatalogTable` + union-only extra sinks), X-Ray scanning (app-reachable tracing), advisory `XrayPolicy` / `BoundedYamlConfigLoader` + suggested policy snippet generation, `XrayReportAggregator`, pre-build manifest parsers (`pom.xml`, `gradle.lockfile`, CycloneDX), CycloneDX 1.5 export, and `XrayLibraryComparator`.
- `:sbob:graalvm-feature` — GraalVM native-image feature integration.
- `:sbob:cli` — Command-line interface for SBoB analysis, `sbob xray` (`--entry-class`, `--app-package`, `--extra-sinks`, `--sarif-out`, `--format sarif`, `--cyclonedx-out`, `--format cyclonedx`, `--classpath-file`, `--pom`, `--gradle-lockfile`, `--sbom`, multi-output), `sbob xray-diff` (`--policy`, `--github-summary` incl. suggested policy snippet, `--update-baseline`, `--classpath-file`, `--pom`, `--gradle-lockfile`, `--sbom`), `sbob xray-compare` (side-by-side matrix), and `sbob xray-aggregate`.
- `:sbob:gradle-plugin` — `dev.mazewall.sbob` Gradle plugin (incl. Configuration-Cache-safe `xraySbob`, `xrayDiffSbob`, `xrayCompareSbob`, and root `xrayAggregate` delegating to `XrayReportAggregator`).
- `:sbob:maven-plugin` — JDK 17+ `dev.mazewall.sbob:sbob-maven-plugin` Maven plugin (`xray`, `xray-diff`, `xray-compare`, aggregator `xray-aggregate`, `cycloneDxReportFile`) with deterministic `META-INF/maven/plugin.xml` and 3-tier fail-closed `sbob-cli` runtime resolver (`cliExecutable`/`cliJar` override, JDK 25+ Maven artifact resolution, SHA-256-verified `jlink` archive download).
- Composite CI action: [`.github/actions/sbob-xray/action.yml`](../.github/actions/sbob-xray/action.yml) (`scan`/`xray`/`diff`/`auto-diff`/`compare`, dogfooded in `.github/workflows/ci.yml`, `env:`-hardened, auto-download with mandatory SHA-256 verification or `cli-jar` override, `html-out`, SHA-pinned `upload-sarif`, sticky PR comments, `$GITHUB_STEP_SUMMARY`).
- `:sbob:runtime` — Runtime SBoB policy enforcement backed by `:enforcer`.
- `:sbob:agent` — Self-contained `-javaagent` bundle for HotSpot `premain` injection.
- `:sbob:spring-boot` — Spring Boot 4.2 AOT live kernel E2E integration and tests.
- `:sbob:adapters` — Live kernel E2E parity tests for Micronaut, Quarkus fast-jar, Helidon 4 SE, and GraalVM native.
- `:sbob:micronaut` — Zero-reflection compile-time Micronaut DI bridge for Stage K1 ratchet and `@SbobScope` interception.

## Architecture specs (`read_if`)

- Dependency X-Ray guide: [docs/guides/sbob-xray.md](../docs/guides/sbob-xray.md)
- X-Ray showcase: [docs/showcase/index.md](../docs/showcase/index.md)
- Spring Boot guide: [docs/guides/sbob-spring-boot.md](../docs/guides/sbob-spring-boot.md)
- Static generator: [docs/architecture/proposal-sbob-static-generator.md](../docs/architecture/proposal-sbob-static-generator.md)
- Dependency X-Ray (`sbob xray` / `xraySbob`): [docs/architecture/proposal-sbob-dependency-xray.md](../docs/architecture/proposal-sbob-dependency-xray.md)
- X-Ray diff & escalation guard (`sbob xray-diff` / `xrayDiffSbob`): [docs/architecture/proposal-sbob-xray-diff.md](../docs/architecture/proposal-sbob-xray-diff.md)
- Scoped SBoB profiling: [docs/architecture/scoped-sbob-profiling.md](../docs/architecture/scoped-sbob-profiling.md)

## Verification

- Focused module tests: `./gradlew :sbob:<module>:test`
- Example: `./gradlew :sbob:core:test :sbob:runtime:test`
