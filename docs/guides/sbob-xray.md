# SBoB Dependency & Container Image X-Ray

`sbob xray`, `sbob xray-compare`, `sbob xray-diff`, and `sbob xray-aggregate` generate offline, zero-code-change capability nutrition labels for JVM JARs, class directories, container rootfs trees, OCI/Docker image archives, and Maven coordinates on **macOS, Linux, and Windows** (no Linux kernel features or `-javaagent` required).

For architecture internals and schemas, see [proposal-sbob-dependency-xray.md](../architecture/proposal-sbob-dependency-xray.md), [proposal-sbob-xray-diff.md](../architecture/proposal-sbob-xray-diff.md), [proposal-sbob-static-generator.md](../architecture/proposal-sbob-static-generator.md), and [ADR-007 (Library Capability Summaries)](../decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md).

## 60-Second Quickstart (CLI)

> **Release availability:** Prebuilt release archives, the GHCR container image, and the JBang catalog ship with tagged releases (`v*`). From a source checkout, build the self-contained image locally with `./gradlew :sbob:cli:cliJlinkImage` (`sbob/cli/build/jlink/sbob/bin/sbob`) or the executable JAR with `./gradlew :sbob:cli:cliBundleJar`.

| Distribution | Runtime requirement | Command |
| --- | --- | --- |
| Self-contained `jlink` archive (`sbob-cli-<version>-<os>-<arch>.tar.gz` / `.zip`) | None (works on JDK 17, JDK 21, or zero-JDK machines) | `./bin/sbob ...` |
| JBang catalog | JDK 25+ | `jbang sbob@Pilleo/mazewall ...` |
| Container image | Docker / Podman | `docker run --rm -v "$PWD:/work" ghcr.io/pilleo/mazewall/sbob ...` |
| Executable fat JAR (`sbob-cli-<version>-all.jar`) | JDK 25+ | `java -jar sbob-cli-<version>-all.jar ...` |

> **Read-only container note:** When running the container image with `--read-only`, mount a writable `/tmp` (for example, `--tmpfs /tmp`) so `zstd-jni` can extract its native library when scanning `.tar.zst` layers.

Run the three core workflows:

```bash
# 1. Scan a JAR, class dir, or OCI/Docker archive (incl. .tar.zst / zstd:chunked layers)
#    Spring Boot fat JARs and Quarkus fast-jar layouts auto-decompose and auto-trace reachability.
sbob xray build/libs/app.jar --html-out xray.html --sarif-out xray.sarif

# 2. Compare Maven Central candidates side by side (transitive compile + runtime closure)
sbob xray-compare \
  --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 \
  --gav com.google.code.gson:gson:2.11.0 \
  --html-out compare.html

# 3. Diff two versions or reports and fail CI (exit 14) on capability escalation
sbob xray-diff before.jar after.jar --fail-on-escalation --html-out diff.html
```

Inspect CLI version and command-specific flags at any time:

```bash
sbob --version            # or -V
sbob --help               # or -h
sbob xray --help          # per-command options and examples
sbob xray-compare --help
sbob xray-diff --help
sbob xray-aggregate --help
```

Positional target shorthand infers `.jar`/`.war` archives, `pom.xml` and `*.lockfile` (for `xray` and `xray-diff` only), container archives (`.tar`, `.tar.gz`, `.tgz`, `.tar.zst`, `.tar.zstd`), OCI layout directories (`oci-layout` + `index.json`), plain class directories, and JSON reports (for `xray-diff`, `xray-compare`, and `xray-aggregate`). Use explicit flags (`--jar`, `--dir`, `--classpath-file`, `--image`, `--rootfs-dir`, `--gav`, `--pom`, `--gradle-lockfile`, `--sbom`, `--baseline`, `--candidate`, `--report`) to disambiguate non-standard filenames, scan a UTF-8 classpath list file (`# subject=<name>` supported), or mark a directory as a container rootfs. `sbob xray` and `sbob xray-aggregate` also support `--format sarif`/`--sarif-out <file>` and `--format cyclonedx`/`--cyclonedx-out <file>` (timestamp-free CycloneDX 1.5 JSON enriched with `mazewall:sbob:*` capability properties).

For real-world capability labels generated directly from Maven Central (`jackson` vs `gson`, `okhttp` vs `httpclient5`, `logback` vs `log4j-core`, and `sbob-cli` self-scan), see the [SBoB Dependency X-Ray Showcase](../showcase/index.md).

## Reading the Capability Nutrition Label & Guarantee Banner

Every report opens with **`WHAT THIS X-RAY CANNOT GUARANTEE`** (expanded by default, even when no JARs are found) paired with a completeness status:

- **`COMPLETE_WITH_STATIC_LIMITATIONS`** — all discovered JVM artifacts and image layers were parsed; static blind spots still apply (reflection/dynamic dispatch, native `.so`/`.so.<ver>`/platform-suffixed `.so_<os>_<arch>`/`.dylib`/`.jnilib`/`.dll` and ELF/Mach-O/PE shared-library code, unresolved env vars or system properties, and non-JVM container binaries).
- **`PARTIAL_UNVERIFIED`** — one or more artifacts, symlinks, or classfiles could not be analyzed. Outputs are still written so every gap is visible, and the CLI exits **`21`** unless `--allow-partial` is passed.

### OS Effect Domains & Supply-Chain Risk Flags

| Domain | Effects |
| --- | --- |
| Process execution | `JVM_EFFECT_PROCESS_EXEC` |
| Networking | `JVM_EFFECT_NET_CONNECT_TCP`, `JVM_EFFECT_NET_BIND_LISTEN`, `JVM_EFFECT_NET_ACCEPT`, `JVM_EFFECT_NET_DATAGRAM`, `JVM_EFFECT_NET_UNIX_SOCKET` |
| Filesystem | `JVM_EFFECT_FS_READ`, `JVM_EFFECT_FS_WRITE_MUTATE` |
| Native & kernel hooks | `JVM_EFFECT_NATIVE_LIB_LOAD`, `JVM_EFFECT_FFI_DOWNCALL`, `JVM_EFFECT_JVM_ATTACH_JMX`, `JVM_EFFECT_IO_URING` |

High-signal supply-chain risk flags highlight risky patterns per artifact:

- **`CLINIT_OS_SINK`** — a static initializer (`<clinit>`) reaches an OS sink simply by loading the class.
- **`ENV_AND_NET_EXFIL_PAIR`** — reads environment variables and reaches an outbound network sink (`JVM_EFFECT_NET_CONNECT_TCP`, `JVM_EFFECT_NET_DATAGRAM`, or `JVM_EFFECT_NET_UNIX_SOCKET`) in the same artifact.
- **`ENV_AND_EXEC_PAIR`** — reads environment variables and reaches a local process execution sink (`JVM_EFFECT_PROCESS_EXEC`) in the same artifact.
- **`BUILD_OR_AGENT_OS_HOOK`** — a JVM agent, annotation processor, Gradle plugin, or Maven plugin invokes OS sinks.
- **`NATIVE_OR_FFI_CODE`** and **`DYNAMIC_CLASS_DEFINE`** — bundled native libraries/FFM calls or runtime bytecode class definition.

### App-Reachable vs Dormant JAR Effects

When entrypoints are auto-detected (Spring Boot / Quarkus `fast-jar`) or passed via `--entry-class <fqcn>` and repeatable `--app-package <prefix>`, witnesses are tagged as:

- **`APP_REACHABLE` (`[app-reachable]`)** — reachable along an approximate static call chain from application code or entrypoints.
- **`PRESENT_IN_JAR_ONLY` (`[jar-only]`)** — present in a bundled JAR but unreached from traced application entrypoints (still review `<clinit>` and `SERVICE_PROVIDER` hits).

### Clickable HTML Readiness Filter Pills (`R0`–`R6`)

The self-contained HTML report (`--html-out`, zero external CDNs or network requests) summarizes enforcement readiness across four controls (`NO_EXEC`, `NO_NETWORK`, `READ_ONLY_FS`, `NO_NATIVE_FFI`) as clickable filter pills with `appReachable` / `jarOnly` breakdowns, plus an advisory `runsAsRoot=true` warning badge when container metadata runs as root:

| Tier | Name | Meaning |
| --- | --- | --- |
| `R0` | `STATICALLY_CLEAN` | Zero blockers and zero static caveats (static triage only, not runtime proof). |
| `R1` | `CANDIDATE_WITH_STATIC_CAVEATS` | No blockers, but static analysis caveats remain. |
| `R2` | `OPAQUE_NATIVE_UNVERIFIED` | Unverified JNI/FFM/native library or native agent obscures this control. |
| `R3` | `LIBRARY_ONLY_BLOCKED` | Blocked solely by identified third-party libraries. |
| `R4` | `SHADED_OR_UNATTRIBUTED_BLOCKED` | Blocked by a shaded, multi-POM, or unidentified non-app artifact. |
| `R5` | `APP_OR_POSTURE_BLOCKED` | Blocked directly by application code or container/JVM posture (e.g., shell `ENTRYPOINT`). |
| `R6` | `INCOMPLETE_SCAN` | Scan is incomplete or contains unresolved required artifacts/classfiles. |

## Comparing Maven Central Libraries & Pre-Build Manifests (`--gav`, `--pom`, `--gradle-lockfile`, `--sbom`)

Pass `--gav group:artifact:version[:classifier]` to `xray`, `xray-compare`, or the candidate slot of `xray-diff` to inspect published artifacts directly — or scan a repository **before compiling** via `--pom pom.xml`, `--gradle-lockfile gradle.lockfile`, or `--sbom bom.cdx.json`:

```bash
sbob xray --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 --html-out jackson.html

sbob xray --pom pom.xml --cyclonedx-out target/sbob.cdx.json
sbob xray --gradle-lockfile gradle.lockfile --json-out xray.json
sbob xray --sbom bom.cdx.json --html-out sbom-xray.html

sbob xray-compare \
  --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 \
  --gav com.google.code.gson:gson:2.11.0 \
  --no-transitive \
  --markdown-out compare.md
```

- **Transitive `compile` + `runtime` effective-POM closure:** Walks `<parent>` chains (including local `<relativePath>` parents for `--pom`), `<properties>` interpolation, `<dependencyManagement>`, and `<scope>import</scope>` BOMs using nearest-wins mediation. Skips `provided`, `test`, `system`, and `optional=true` dependencies and honors `<exclusions>`. Lockfile and CycloneDX scans default to `--no-transitive` since they already list resolved coordinates.
- **Local caching (`~/.m2/repository` / `--m2-cache`):** Reuses cached artifacts when present and writes newly fetched `.pom`/`.jar` files plus `.sha256` sidecars under `~/.m2/repository` (or `--m2-cache <dir>`).
- **Mandatory SHA-256 / SHA-1 verification:** Every remote `.pom` and `.jar` must pass `.sha256` verification (falling back to `.sha1`). Existing cache sidecars are also verified. Missing or mismatched checksums fail closed with exit **`21`**.
- **Default mirror & `--maven-repo` privacy:** Maven Central (`https://repo.maven.apache.org/maven2/`) is used **only** when `--maven-repo` is omitted. Passing `--maven-repo <url-or-dir>` replaces defaults completely so private coordinates never leak to public Maven Central. Plaintext non-loopback `http://` URLs and HTTPS-to-HTTP redirects are rejected.
- **Input hygiene:** `-SNAPSHOT` dependencies, path-traversal segments, and mixing positional targets with conflicting target flags fail closed cleanly. Non-Maven or non-JAR CycloneDX components are skipped transparently and recorded as `NON_JVM_IMAGE_CONTENT_UNSCANNED` limitations (failing closed with exit `18` only if zero Maven JAR coordinates remain). `xray-compare` requires at least 2 inputs; `xray-aggregate` requires at least 1 X-Ray JSON report.

## Blocking Capability Escalations in CI (GitHub Actions, Gradle, Maven)

### GitHub Actions (`.github/actions/sbob-xray`)

The composite action [`.github/actions/sbob-xray/action.yml`](../../.github/actions/sbob-xray/action.yml) supports `scan` (`xray`), `diff`, `auto-diff` (4-tier baseline cascade), and `compare` modes. It auto-downloads the platform `sbob-cli` archive (or uses a local `cli-jar` override) with mandatory SHA-256 verification (`sbob-sha256` / `cli-jar-sha256`), emits scan and diff SARIF (`upload-sarif: "true"` for all modes except `compare`), writes a bounded `$GITHUB_STEP_SUMMARY`, and optionally posts a sticky PR comment (`comment-on-pr: "true"`, capped at 60 KB):

```yaml
- uses: ./.github/actions/sbob-xray
  with:
    mode: auto-diff
    sbob-version: "0.1.0-alpha.1"
    sbob-sha256: "<64-char-lowercase-sha256>"
    target-jar: build/libs/app.jar
    policy: xray-policy.yaml
    entry-class: com.example.App
    app-packages: com.example
    fail-on-escalation: "true"
    upload-sarif: "true"
    sarif-out: build/reports/sbob/xray/diff.sarif
    html-out: build/reports/sbob/xray/diff.html
    comment-on-pr: "true"
    upload-baseline-artifact: "true"
```

When `mode: auto-diff` runs without an explicit `base-target-jar`/`base-target-dir`/`base-image`, it falls back from the PR base commit's baseline file to the latest default-branch baseline artifact, and finally bootstraps cleanly on first run with an `Auto-Diff Bootstrap` summary notice.

### Gradle Plugin (`dev.mazewall.sbob`)

Apply `dev.mazewall.sbob` and configure the Configuration-Cache-safe `sbob.xray` block to register `xraySbob`, `xrayDiffSbob`, `xrayCompareSbob`, and (on the root project) multi-project `xrayAggregate`:

```kotlin
plugins {
    java
    id("dev.mazewall.sbob") version "<version>"
}

sbob {
    xray {
        inputJar.set(layout.buildDirectory.file("libs/app.jar"))
        entryClass.set("com.example.App")
        appPackages.add("com.example")
        policyFile.set(layout.projectDirectory.file("xray-policy.yaml"))
        extraSinksFiles.from(layout.projectDirectory.file("custom-sinks.tsv"))
        sarifReportFile.set(layout.buildDirectory.file("reports/sbob/xray/xray.sarif"))
        baselineFile.set(layout.projectDirectory.file("sbob-xray-baseline.json"))
        diffSarifFile.set(layout.buildDirectory.file("reports/sbob/xray/diff.sarif"))
        githubSummaryFile.set(layout.buildDirectory.file("reports/sbob/xray/summary.md"))
        failOnEscalation.set(true)
        allowPartial.set(false)
    }
}
```

- **Default HTML & SARIF:** `xraySbob` emits `build/reports/sbob/xray/xray-report.{json,md,html}` by default (plus optional `sarifReportFile`), and `xrayDiffSbob` emits `xray-diff.{json,md,html}` (override via `diffHtmlFile`). Call `clearDefaultReports()` inside `xray { ... }` to unset all default JSON/Markdown/HTML outputs.
- **Baseline refresh:** Run `./gradlew xrayDiffSbob --update-baseline` (when `failOnEscalation` is `false`, or `-Psbob.xray.updateBaseline=true`) to bootstrap or refresh the raw baseline.
- **`--gav` scanning & comparison:** Pass `--gav g:a:v[:c]` (or set `gavCoordinate`, `mavenRepositories`, `m2CacheDir`, `resolveTransitiveGav`) on `xraySbob`, or compare JARs, JSON reports, and `--gav` coordinates side by side via `xrayCompareSbob` (add dependencies to `sbobXrayCompare`).
- **Multi-project aggregation:** Run `./gradlew xrayAggregate` on the root project (or `sbob xray-aggregate ...` from the CLI) to merge subproject `xraySbob` JSON reports into `build/reports/sbob/xray/xray-aggregate.{json,md,html}`.

### Maven Plugin (`dev.mazewall.sbob:sbob-maven-plugin`)

The thin JDK 17+ Maven plugin exposes `xray`, `xray-diff`, `xray-compare`, and the reactor aggregator goal `xray-aggregate` (default phase `verify`, `threadSafe=true`), delegating execution to `sbob-cli` via a 3-tier fail-closed resolver (`cliExecutable`/`cliJar` override -> JDK 25+ Maven artifact resolution of `dev.mazewall:sbob-cli:jar:all:<version>` -> SHA-256-verified Tier 3 `jlink` archive download when `cliArchiveSha256` is configured):

```bash
# Scan the project runtime classpath (writes target/sbob/xray/xray-report.{json,md,html} + optional SARIF/CycloneDX)
mvn dev.mazewall.sbob:sbob-maven-plugin:<version>:xray \
  -Dsbob.sarifReportFile=target/sbob/xray/xray-report.sarif \
  -Dsbob.cycloneDxReportFile=target/sbob/xray/xray-report.cdx.json

# Bootstrap or refresh baseline, then gate PR builds on capability escalation (exit 14)
mvn dev.mazewall.sbob:sbob-maven-plugin:<version>:xray-diff -Dsbob.updateBaseline=true
mvn dev.mazewall.sbob:sbob-maven-plugin:<version>:xray-diff -Dsbob.failOnEscalation=true

# Aggregate subproject JSON reports across a multi-module reactor
mvn dev.mazewall.sbob:sbob-maven-plugin:<version>:xray-aggregate \
  -Dsbob.aggregateCycloneDxFile=target/sbob/xray/xray-aggregate.cdx.json
```

To run without a JDK 25+ installation or Maven Central access, pass `-Dsbob.cliExecutable=<path>/bin/sbob`, `-Dsbob.cliJar=<path>/sbob-cli-all.jar -Dsbob.javaHome=<jdk25-home>` (optionally with `-Dsbob.cliJarSha256=<sha256>`), or `-Dsbob.cliArchiveSha256=<sha256>` for verified Tier 3 caching under the local Maven repository. Use `xray-compare` with `-Dsbob.compareTargets=...` / `-Dsbob.compareGavs=...` to emit `target/sbob/xray/xray-compare.{json,md,html}`.

## Advisory Policies, Custom Sinks & Exit Codes

### Advisory Suppression Policy (`xray-policy.yaml`)

`--policy <xray-policy.yaml>` suppresses known-accepted escalations in `xray-diff` while recording every suppression and omitted witness path in the `policyAudit` trail (JSON, Markdown, text, SARIF notification, and `$GITHUB_STEP_SUMMARY`). Policy files are advisory-only and never alter the raw snapshot written by `--update-baseline`. When suppressible escalations occur, `xray-diff` automatically prints a ready-to-paste `xray-policy.yaml` snippet in text, Markdown, and a collapsible `<details>` block inside `$GITHUB_STEP_SUMMARY` (with `TODO:` reason placeholders to fill in before adopting).

```yaml
version: 1
ignore:
  - artifact: "org.example:metrics-exporter:*"
    capabilities:
      - NET
      - ENV_AND_NET_EXFIL_PAIR
    reason: "Approved telemetry endpoint in platform VPC (SEC-1234)"
omitPaths:
  - "com.example.generated.*"
```

Accepted `capabilities` tokens: exact `JVM_EFFECT_*` names, short names without the `JVM_EFFECT_` prefix, risk flags (`CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `ENV_AND_EXEC_PAIR`, etc.), and shorthands (`NET`, `FS`, `NATIVE`, `EXEC`, `PROCESS`, `ENV`).

### Union-Only Custom Sinks (`--extra-sinks <tsv>`)

Extend detection additively with tab-separated `EXACT` sink files (`4 MiB` per file, `16 MiB` cumulative). Built-in JDK signatures cannot be overridden or removed:

```text
EXACT	com/example/NativeBridge#exec(Ljava/lang/String;)I	PROCESS_EXEC
EXACT	com/example/HttpClient#send(Ljava/net/URI;)V	NET_CONNECT_TCP
```

### Deterministic Exit Codes

| Exit Code | Enum Constant | Meaning |
| --- | --- | --- |
| `0` | — | Success (`COMPLETE_WITH_STATIC_LIMITATIONS`, or `PARTIAL_UNVERIFIED` with `--allow-partial`; no escalation under `--fail-on-escalation`). |
| `10` | `ERR_INVALID_INPUT` | Missing, corrupt, oversized, schema-invalid, or non-UTF-8 input/report file, or HTTP/network resolution failure. |
| `14` | `ERR_UNBOUND_REFLECTION_OR_ESCAPE` | Capability or readiness escalation detected under `--fail-on-escalation`. |
| `18` | `ERR_INVALID_CONFIGURATION` | Invalid/unknown subcommand or flags, conflicting options (e.g., `--update-baseline` + `--fail-on-escalation`), invalid `--policy` / `--extra-sinks` / `--gav`, or unsafe output path. |
| `21` | `ERR_SBOB_INTEGRITY_VERIFICATION_FAILED` | `PARTIAL_UNVERIFIED` scan without `--allow-partial` (outputs still written first), or `--gav` SHA-256/SHA-1 checksum mismatch/absence. |
| `23` | `ERR_UNSUPPORTED_PACKAGING_LAYOUT` | Invalid/ambiguous container image layout or staging/tar budget overflow (never bypassed by `--allow-partial`). |
