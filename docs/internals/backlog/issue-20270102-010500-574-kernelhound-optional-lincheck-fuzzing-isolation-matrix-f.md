---
title: "kernelhound: optional Lincheck/fuzzing, isolation matrix, freshJvm fork policy, SKIP_NON_LINUX_FAIL_LINUX, and arena reuse"
severity: "LOW"
status: "open"
dependencies: []
component: "kernelhound"
target_files:
  - "kernelhound/build.gradle.kts"
  - "kernelhound/src/test/kotlin/dev/mazewall/kernelhound/ScopedOfflineHermeticityTest.kt"
  - "kernelhound/src/integrationTest/kotlin/dev/mazewall/kernelhound/ScopedProfilerAssessDogfoodingIntegrationTest.kt"
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/JimageFdTracking.kt"
target_symbols:
  - "ActiveTaskRegistry"
  - "SessionLifecycleMachine"
  - "TestSupervisorProtocol"
  - "OptionalSbobCoreClassloadingTest"
  - "configureTestingFreshJvmLane"
  - "JimageFdTracking"
open_questions: false
---

# [LOW] kernelhound: optional Lincheck/fuzzing, isolation matrix, freshJvm fork policy, SKIP_NON_LINUX_FAIL_LINUX, and arena reuse

**Context:** Optional verification-depth, test-policy, and minor allocation improvements for `:kernelhound` identified during the KernelHound-chain audit. Coordinate edits to `kernelhound/build.gradle.kts` and `JimageFdTracking.kt` after active KernelHound hardening PRs land.

**Dependencies:** Coordinate with active KernelHound hardening PRs touching `kernelhound/` (especially `JimageFdTracking.kt` and `kernelhound/build.gradle.kts`).

**Scope & Exact Anchors:**
1. **Concurrency model checking:** Add Lincheck `@ModelCheckingCTest` coverage over `ActiveTaskRegistry` carrier directory and `SessionLifecycleMachine`.
2. **Protocol fuzzing:** Add `kotest-property` / Jazzer fuzzing over `TestSupervisorProtocol` frame parsing and decoding.
3. **Full optional-module isolation matrix:** Extend `OptionalSbobCoreClassloadingTest` to cover `sbob`-only, `portal`-only, `core`-only, and `--limit-modules` without `jdk.jfr`.
4. **Fresh-JVM fork policy:** Wire `BuildPolicy.resolveFreshJvmForks` in `configureTestingFreshJvmLane()` (`kernelhound/build.gradle.kts:48-60`).
5. **Fail-on-Linux assumption policy:** Apply `SKIP_NON_LINUX_FAIL_LINUX` (instead of unconditional `assumeTrue`) in:
   - `kernelhound/src/test/kotlin/dev/mazewall/kernelhound/ScopedOfflineHermeticityTest.kt:38,66`
   - `kernelhound/src/integrationTest/kotlin/dev/mazewall/kernelhound/ScopedProfilerAssessDogfoodingIntegrationTest.kt:32`
6. **Arena reuse:** Switch `kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/JimageFdTracking.kt:150-200` to loop-scoped confined arena reuse instead of per-iteration allocation.

**Acceptance Criteria:**
- Lincheck `@ModelCheckingCTest` passes for `ActiveTaskRegistry` carrier directory and `SessionLifecycleMachine` with zero linearizability/deadlock failures.
- Protocol fuzzing target runs deterministically in CI/unit tests without crashing or accepting malformed frames.
- `OptionalSbobCoreClassloadingTest` passes all 4 matrix modes (`sbob`-only, `portal`-only, `core`-only, `--limit-modules` without `jdk.jfr`).
- `configureTestingFreshJvmLane()` uses `BuildPolicy.resolveFreshJvmForks`.
- `ScopedOfflineHermeticityTest` and `ScopedProfilerAssessDogfoodingIntegrationTest` fail on Linux if `ScopedProfiler.isSupported()` is unexpectedly false and skip only on non-Linux hosts.
- `JimageFdTracking.kt` reuses a loop-scoped confined arena while preserving fail-closed revocation and arena close semantics.

---
<!-- id: issue-20270102-010500-574-kernelhound-optional-lincheck-fuzzing-isolation-matrix-f  file: issue-20270102-010500-574-kernelhound-optional-lincheck-fuzzing-isolation-matrix-f.md -->
