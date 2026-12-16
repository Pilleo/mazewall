---
status: active
owner_packages: ["io.mazewall.build", "io.mazewall.enforcer", "io.mazewall.profiler", "io.mazewall.platform"]
last_verified: 2026-12-16
---

# Testing & Verification Strategy

Mazewall separates host-safe unit/tooling verification from privileged Linux kernel containment tests while enforcing strict formatting, static analysis, coverage, and mutation floors.

## Local Verification Commands

| Scope | Command | Notes |
|---|---|---|
| Host-safe fast suite | `./gradlew unitCheck --configuration-cache` | Runs unit tests, `ktlintCheck`, `detektMain`, `detektWarningRatchet`, `validateBacklog`, `validateDocRefs`, `verifySupportedApiSurface`, `verifyPackageTopology` |
| Single module compile/test | `./gradlew :<mod>:compileKotlin` / `:<mod>:test --tests <Class>` | Preferred while iterating |
| Full local quality gate | `./gradlew build` | Runs full host + `BASELINE` integration suites |
| Opt-in frozen Tier E suite | `./gradlew -PincludeTierE=true :profiler-tier-e:unitCheck` | Compiles BTF, runs Tier E unit tests, `installedDistributionTest`, ArchUnit, Detekt, and ktlint |
| Single kernel test class | `./gradlew :enforcer:integrationTestFocused --tests <Class>` or `:enforcer:freshJvmTestFocused --tests <Class>` | Same `*Focused` pattern on `:profiler`; preserves canonical kernel `UP-TO-DATE` cache |
| Containerized kernel suite | `./scripts/run_containerized_tests.sh kernelCheck` | Runs `kernelCheck` inside Linux kernel >= 6.2 container with required capabilities |
| `build-logic` & Spring & Demos | `./gradlew -p build-logic check --build-cache`, `./gradlew -PincludeSpringIntegration=true :integrations:spring:mazewall-spring-boot:check :demos:cli-demo:check` | Independent composite build / opt-in Spring Boot + demo checks |

## CI Pipeline Topology (7 Required Parallel Lanes)

PR validation in `.github/workflows/ci.yml` splits verification into 7 independent parallel jobs converging on the required merge gate `build-test-publish`:

1. **`core-quality`**: Host compilation, unit tests, `ktlint`, Detekt + warning ratchet, ArchUnit (`ArchitectureTest`), API surface (`verifySupportedApiSurface`), package topology, `validateBacklog`, `validateDocRefs`, `verifyGradleReproducibility` (covering root, `build-logic`, and standalone `tools/ci` checksums/locks), JaCoCo coverage floor enforcement, and bare-metal `:portals:*` / `:profiler` `assemble` packaging. Starts at `t=0` independently of `prepare-ci-tool`.
2. **`integrations-and-consumers`**: Cached `build-logic` and standalone `tools/ci` checks (`./gradlew -p tools/ci check`), combined Spring Boot 4 + demo quality/`assemble` verification, and standalone consumer sample builds on JDK 25. Starts at `t=0`.
3. **`native-and-agentless`**: `tier-e` C++ CMake/CTest (`profiler/native/**` + JNI bootstrap helpers) and `profiler/hotspot-agentless` Go `make unit vuln`. Consumes the cached `mazewall-ci.jar` (`route --scope native-go`) from `prepare-ci-tool` using the preinstalled runner JDK without mutating `JAVA_HOME` (failing closed across verified PR merge diffs `HEAD^1..HEAD` on `tools/ci/`, `.github/actions/`, `.github/workflows/ci.yml`, or diff errors); on default-branch/tag pushes both run unconditionally with Go caches keyed on `profiler/hotspot-agentless/go.sum` and `dependencies.lock.json`.
4. **`baseline-kernel`**: Standard unprivileged/baseline container kernel gate (`-PmazewallKernelLane=BASELINE --max-workers=3`; packaging is handled outside Podman by `core-quality` and `integrations-and-consumers`). On `pull_request` events, `mazewall-ci.jar` (`route --scope baseline-kernel`) skips Podman/Gradle on safe-skip changes (such as docs, non-source Markdown, demos, integrations, `portals/codegen/`, `profiler-tier-e/`, or Go/non-header C++ changes), runs scoped module `:kernelCheck` tasks for `:profiler` or `:portals:worker`/`:portals:runtime` changes, and fails closed to full `:kernelCheck` + `verify_confined_helper_results.py baseline` on `platform/`, `enforcer/`, `build-logic/`, `infra/dev/`, `scripts/`, CI tooling, unrecognized paths, diff errors, and default-branch/tag pushes. Splits Podman `GRADLE_USER_HOME` caches under `run_containerized_tests.sh --print-cache-home` into `container-gradle-deps-v3` (wrapper + `caches/modules-2`, saved only on miss without `github.sha` churn) and `container-gradle-build-cache-v1` (`caches/build-cache-1` task outputs, keyed with `scripts/ci_cache_key.sh` excluding `tools/ci/*`). Zero-kernel and equal-floor modules skip unit re-execution in `:kernelCheck` (unit floors are enforced by `core-quality`), running `:portals:worker:integrationTest` cleanly as a kernel suite while keeping only `:platform:test` (for cross-module `:jacocoPlatformKernelReport`) and `:portals:runtime:test` (whose combined `0.70` floor exceeds its `0.60` unit floor).
5. **`confined-helper-kernel`**: Privileged `CONFINED` kernel suite (`-PmazewallKernelLane=CONFINED`) using rootful Docker (`CAP_CHECKPOINT_RESTORE` / `YAMA` checks), forwarding sanitized `CI`/`GITHUB_ACTIONS` booleans via `scripts/run_confined_helper_tests.sh` so `GoogleMavenCentralMirror` stays active in CI, with dependency caches keyed by confined wrapper/lockfile inputs (`restore-keys` pinned to wrapper), `confined-task-outputs-v1` falling back to image-scoped `build-cache-1`, and `'!tools/ci/**'` excluded from `BUILD_INPUTS`. On `pull_request` events, `mazewall-ci.jar` (`route --scope confined`) skips the Docker/Gradle execution when the PR merge diff touches only safe-skip paths (such as `docs/`, `portals/`, `profiler/` outside `profiler/native/include/`, `profiler-tier-e/`, `demos/`, `integrations/`, `detekt-rules/`, `config/`, or `tests/`), failing closed on any unrecognized path or diff error; default-branch/tag pushes always run unconditionally.
6. **`mutation-tests`**: PIT mutation testing across `:platform`, `:enforcer`, `:profiler`, and `:portals:runtime` (`--max-workers=2` to preserve a 1:1 CPU budget across 2-thread PIT minions). On `pull_request` events, `mazewall-ci.jar` (`route --scope mutation`) scopes targets fail-closed from the PR merge diff (`HEAD^1..HEAD`); non-PR events, unrecognized paths, and diffs outside safe-skip paths (note `profiler-tier-e/` is safe-skipped across core kernel and mutation lanes) run the scoped or full targets accordingly.
7. **`security-check`**: Runs without `setup-java` or `setup-gradle` on the runner, consuming the SHA-256-verified `mazewall-ci.jar` (`security-check`) from `prepare-ci-tool` alongside GitHub dependency review, `scripts/test_ci_required_gate.py`, and shell hook/container guard tests (`git_hook_environment_test.sh`, `containerized_runner_context_test.sh`). `mazewall-ci` enforces fixture-author spoofing checks, banned tracked path checks, `pre-commit` hook regex parity, SHA-40 action pinning (via `snakeyaml-engine`), `ci_required_gate.py` lane parity, `_publish-preview.yml` caller/permission policies, and Dependabot exclusions. Lockfile/checksum verification runs in `core-quality`.

Preview releases (tags `v*`) are isolated in `.github/workflows/_publish-preview.yml` (`workflow_call`), keeping `.github/workflows/ci.yml` focused on verification and snapshot publishing, with `.github/actions/setup-jdk-gradle` and `.github/actions/run-ci-tool` factoring out shared setup and SHA-256-verified CI tool invocation. `setup-jdk-gradle` defaults to `cache-read-only` outside default-branch pushes so branch/Dependabot builds do not evict warm `master` caches, excludes `caches/mazewall-test-kit` (`gradle-home-cache-excludes`, enforced by `WorkflowValidator`) to prevent nested TestKit bloat in `gradle-home-v2`, pairs `cache-cleanup: never` with a calendar-bounded Gradle `init.d` retention script (`3d` build cache / created resources, `7d` released wrappers, `14d` downloaded resources, `1d` daemon logs) so early failures with `0` build results do not wipe restored caches, and `PathRouter` skips non-source `*.md` docs across all gated lanes. Across the SHA-256-verified builds (`settings.gradle.kts`, `build-logic/settings.gradle.kts`, `tools/ci/settings.gradle.kts`), `exclusiveContent` routes `*.gradle.plugin` markers and Plugin-Portal-only groups directly to `gradlePluginPortal()`, while CI (`CI=true || GITHUB_ACTIONS=true`) prepends Google's Maven Central GCS mirror ahead of `mavenCentral()`. `:portals:codegen:test` stages the outer build's SHA-256-verified Kotlin/compiler dependencies from `GRADLE_USER_HOME` into `portals/codegen/build/testkit-m2` via `stageTestKitMavenRepo` so all TestKit functional fixtures resolve `--offline` without contacting Maven Central, while `consumerCheck` similarly stages the outer build's verified dependencies into `build/consumer-m2` via `stageConsumerMavenRepo` and runs `tests/consumers/` `--offline` when `consumerKotlinVersion` matches the root build's Kotlin version.

## Kernel Lanes & `KernelEnvironmentFingerprint`

Kernel tests must never silently skip or report false green when kernel prerequisites are absent:

- `KernelEnvironmentFingerprint` probes kernel version, Landlock ABI version, `YAMA` `ptrace_scope`, unprivileged userns/seccomp nesting, and PID namespace identity.
- **`BASELINE`**: Runs on Linux >= 6.2 without host-invasive capabilities (`CAP_SYS_ADMIN` / `ptrace` exceptions asserted explicitly).
- **`CONFINED`**: Exercises Landlock ABI 8 `TSYNC`, strict process isolation, and privileged helper tests; any missing capability fails the lane rather than downgrading assertions.

## Fresh C ABI Verification Oracle

All FFM layouts (`io.mazewall.ffi.Layouts`) and constants (`io.mazewall.ffi.NativeConstants`) are cross-checked against actual installed `<linux/seccomp.h>`, `<linux/filter.h>`, `<linux/landlock.h>`, and `<sys/prctl.h>` headers:

- Fresh C compilation emits exact `sizeof(...)` and `offsetof(...)` tuples from the system C compiler and compares them against FFM `StructLayout` sizes/offsets.
- Rejects struct drift (such as 64-bit `JAVA_LONG` mistakenly substituted for 32-bit `sock_filter.k` or C `int`).

## Coverage, Detekt & Mutation Floors

- **Detekt & ktlint**: Zero formatting or error-level Detekt violations (including banned blocking `Lock.lock()` signatures in `config/detekt/detekt.yml`); warning counts are capped by `detektWarningRatchet`.
- **JaCoCo & PIT**: Minimum line/branch coverage and mutation-kill thresholds are enforced per module so refactors cannot drop security-critical test assertions silently. Across CI lanes, `unitCheck` enforces unit floors on every module, while `kernelCheck` runs `jacocoKernelCoverageVerification` only where `combinedCoverageFloors` strictly exceeds `unitCoverageFloors` (`:portals:runtime`) plus cross-module `:jacocoPlatformKernelCoverageVerification` via `:jacocoPlatformKernelReport` (`:platform:test` + `:platform:integrationTest` + `:enforcer` kernel suites, excluding `:enforcer:test`); local `./gradlew check` / `./gradlew build` retains `:jacocoPlatformCombinedReport` and full combined reporting across all modules.
- **Reproducibility & Configuration Cache**: `:verifyGradleReproducibility` asserts deterministic task outputs and strict dependency locking / SHA-256 verification metadata.
