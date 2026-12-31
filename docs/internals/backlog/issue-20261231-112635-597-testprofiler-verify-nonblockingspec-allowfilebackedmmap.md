---
title: "TestProfiler: verify NonBlockingSpec allowFileBackedMmap(false) parity with IoBoundarySpec (JGit setPackedGitMMAP)"
severity: "LOW"
status: "open"
dependencies: []
open_questions: false
---

# [LOW] TestProfiler: verify NonBlockingSpec allowFileBackedMmap(false) parity with IoBoundarySpec (JGit setPackedGitMMAP)

**Context (Problem):** In Tier 4 testing against `org.eclipse.jgit:8.0.0.202612020050-r` (`T4-4D`, `setPackedGitMMAP(true)`), `TestProfiler.assertIoBoundary` with `allowFileBackedMmap(false)` caught `2× UNOBSERVABLE_FILE_BACKED_MMAP` (`mmapHits=2`), whereas `TestProfiler.assertNonBlockingThreads` with `allowFileBackedMmap(false)` returned `PASS` in the same test.

**Evidence:**
- Recorded in `docs/internals/research/oss-bug-hunt-findings-tier4.md` (`T4-4D`, `org.eclipse.jgit:8.0.0.202612020050-r` / `d0caa15b`, `WindowCacheConfig.java:204`):
  - `ioBoundary=VIOLATION(2) {UNOBSERVABLE_FILE_BACKED_MMAP=2} mmapHits=2`.
  - `nonBlocking=PASS` in the same test with `allowFileBackedMmap(false)`.
- Both evaluators already check `!spec.allowFileBackedMmap && obs.syscall == Syscall.MMAP`:
  - `testing/src/main/kotlin/io/mazewall/testing/internal/testing/IoBoundaryEvaluator.kt:86-97` (`evaluateMmap`).
  - `testing/src/main/kotlin/io/mazewall/testing/internal/testing/NonBlockingPurityEvaluator.kt:106-114` (`classifyBlindSpot`, calling `BlindSpotRules.isExemptMmap`).
  - `testing/src/main/kotlin/io/mazewall/testing/internal/testing/BlindSpotRules.kt:53-67` (`isExemptMmap`).
  - `testing/src/main/kotlin/io/mazewall/testing/api/NonBlockingSpec.kt:18,36,160` and `testing/src/main/kotlin/io/mazewall/testing/api/IoBoundarySpec.kt:36,103,329`.
- Because both paths share `BlindSpotRules.isExemptMmap` (though `IoBoundaryEvaluator` delegates via `IoBoundaryDiskFilter.isAllowedMmap`), the likely divergence to verify is thread-selection filtering in `NonBlockingPurityEvaluator.isMonitoredActiveThread` (`testing/src/main/kotlin/io/mazewall/testing/internal/testing/NonBlockingPurityEvaluator.kt:76,145-155`, e.g., `threadNameRegex` / `includeUnboundMatchingThreads` / `isTaskActiveForScope`) or test-side `WindowCacheConfig.install()` cache reuse avoiding a second `mmap(2)` syscall.

**Proposed Verification / Fix:**
- Reproduce `setPackedGitMMAP(true)` (and a minimal `FileChannel.map` control) under both `assertIoBoundary(allowFileBackedMmap = false)` and `assertNonBlockingThreads(allowFileBackedMmap = false)` with fresh cache state and matching thread registration (`TestProfiler.wrap` / `includeUnboundMatchingThreads`).
- Confirm whether `assertNonBlockingThreads` missed an actual `mmap(2)` syscall (evaluator/thread-filter bug) or saw no `mmap(2)` syscall due to `WindowCacheConfig` caching or unmatched test-thread names.
- If a parity gap exists, align `NonBlockingPurityEvaluator` with `IoBoundaryEvaluator`; otherwise, add a parity kernel test locking in both APIs and clarify `NonBlockingSpec` KDoc if thread-filtering behavior is intentional.

**Acceptance Criteria:**
- Root cause documented (evaluator/thread-filter gap vs. `WindowCacheConfig` cache reuse in `T4-4D`).
- Kernel parity test confirms `assertIoBoundary(allowFileBackedMmap = false)` and `assertNonBlockingThreads(allowFileBackedMmap = false)` both report `UNOBSERVABLE_FILE_BACKED_MMAP` on a fresh file-backed `mmap(2)` on a monitored thread.

---
<!-- id: issue-20261231-112635-597-testprofiler-verify-nonblockingspec-allowfilebackedmmap  file: issue-20261231-112635-597-testprofiler-verify-nonblockingspec-allowfilebackedmmap.md -->
