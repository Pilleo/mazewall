---
status: active
owner_packages: ["io.mazewall.build", "io.mazewall.enforcer", "io.mazewall.profiler", "io.mazewall.platform"]
last_verified: 2026-12-15
---

# Testing & Verification Strategy

Mazewall separates host-safe unit/tooling verification from privileged Linux kernel containment tests while enforcing strict formatting, static analysis, coverage, and mutation floors.

## Local Verification Commands

| Scope | Command | Notes |
|---|---|---|
| Host-safe fast suite | `./gradlew unitCheck --configuration-cache` | Runs unit tests, `ktlintCheck`, `detektMain`, `detektWarningRatchet`, `validateBacklog`, `validateDocRefs`, `verifySupportedApiSurface`, `verifyPackageTopology` |
| Single module compile/test | `./gradlew :<mod>:compileKotlin` / `:<mod>:test --tests <Class>` | Preferred while iterating |
| Full local quality gate | `./gradlew build` | Runs full host + `BASELINE` integration suites |
| Single kernel test class | `./gradlew :enforcer:integrationTestFocused --tests <Class>` or `:enforcer:freshJvmTestFocused --tests <Class>` | Same `*Focused` pattern on `:profiler`; preserves canonical kernel `UP-TO-DATE` cache |
| Containerized kernel suite | `./scripts/run_containerized_tests.sh kernelCheck` | Runs `kernelCheck` inside Linux kernel >= 6.2 container with required capabilities |
| `build-logic` & Spring & Demos | `./gradlew -p build-logic check`, `./gradlew -p integrations/spring check`, `./gradlew -p demos/vulnerable-web-app check` | Independent composite/subproject checks |

## CI Pipeline Topology (7 Required Parallel Lanes)

PR validation in `.github/workflows/ci.yml` splits verification into 7 independent parallel jobs converging on the required merge gate `build-test-publish`:

1. **`core-quality`**: Host compilation, unit tests, `ktlint`, Detekt + warning ratchet, ArchUnit (`ArchitectureTest`), API surface (`verifySupportedApiSurface`), package topology, `validateBacklog`, `validateDocRefs`, and JaCoCo coverage floor enforcement.
2. **`integrations-and-consumers`**: Spring Boot integration tests, starter checks, and standalone consumer sample builds.
3. **`native-and-agentless`**: `tier-e` C++ CMake/CTest (`profiler/native/**` + JNI bootstrap helpers) and `profiler/hotspot-agentless` Go `make unit vuln`. On `pull_request` events, each side runs only when its paths change (keeping the required lane green in seconds for unrelated PRs); on default-branch/tag pushes both run unconditionally with Go caches keyed on `profiler/hotspot-agentless/go.sum` and `dependencies.lock.json`.
4. **`baseline-kernel`**: Standard unprivileged/baseline container kernel integration + fresh-JVM suite (`-PmazewallKernelLane=BASELINE`).
5. **`confined-helper-kernel`**: Privileged `CONFINED` kernel suite (`-PmazewallKernelLane=CONFINED`) using rootful Docker (`CAP_CHECKPOINT_RESTORE` / `YAMA` checks).
6. **`mutation-tests`**: PIT mutation testing across `:platform` and `:enforcer` critical security code.
7. **`security-check`**: Fixture-author spoofing check (`Reject Fixture Commit Authors`), banned artifact path gate (`Reject Banned Artifact Paths`), GitHub dependency review, and CI workflow/gate integrity tests (`check_ci_workflows.py`, `test_ci_required_gate.py`).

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
- **JaCoCo & PIT**: Minimum line/branch coverage and mutation-kill thresholds are enforced per module so refactors cannot drop security-critical test assertions silently.
- **Reproducibility & Configuration Cache**: `:verifyGradleReproducibility` asserts deterministic task outputs and strict dependency locking / SHA-256 verification metadata.
