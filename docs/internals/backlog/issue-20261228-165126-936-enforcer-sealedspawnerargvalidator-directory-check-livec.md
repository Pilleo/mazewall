---
title: "Enforcer SealedSpawnerArgValidator directory check, LiveCorridorPlanResolver pin test, and monster test file splits"
severity: "LOW"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/SealedSpawnerArgValidator.kt"
  - "enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/LiveCorridorPlanResolver.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/api/execution/LiveCorridorPlanTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/PolicyTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/landlock/LandlockFailureModeTest.kt"
  - "enforcer/src/test/kotlin/io/mazewall/execution/OwnedRuntimeContextBridgeTest.kt"
  - "enforcer/src/confinedIntegrationTest/kotlin/io/mazewall/enforcer/supervisor/ConfinedHelperProcessFixture.kt"
  - "config/detekt/detekt-test.yml"
target_symbols:
  - "verifyWritableLeafParent"
  - "PINNED_WORKER_TAIL_CLASSES"
open_questions: false
---

# [LOW] Enforcer SealedSpawnerArgValidator directory check, LiveCorridorPlanResolver pin test, and monster test file splits

**Context:** Wave 5 audits (#417 items 7-8, #421 item 6) identified three low-risk cleanup/hardening items in :enforcer: (1) SealedSpawnerArgValidator.verifyWritableLeafParent (SealedSpawnerArgValidator.kt:224-242) calls openBeneathNoSymlinks(rootFd, parentRel, engine) on line 233 without requireDirectory = true (O_DIRECTORY), accepting a non-directory leaf parent on ENOENT. (2) LiveCorridorPlanResolver.kt:51-62 encodes PINNED_WORKER_TAIL_CLASSES as raw strings (OwnedDomain, OwnedDomain$WorkerRunnable, OwnedDomainLifecycleOps, OwnedInvocation); LiveCorridorPlanTest.kt:256,347 only checks containsAll(workerTailClassNames()) against the same list, with no assertion covering OwnedDomainHelperOps (OwnedDomain.kt:372-534). (3) Four legacy oversized test/fixture files exceed or approach the 1000 LOC ceiling: PolicyTest.kt (1085 LOC, excluded in detekt-test.yml:7), LandlockFailureModeTest.kt (1023 LOC, excluded in detekt-test.yml:7), OwnedRuntimeContextBridgeTest.kt (960 LOC, lines 67-347 inline 280 LOC OwnedRuntimeTestBase), and ConfinedHelperProcessFixture.kt (915 LOC, ~500-line runCase at 252-752 plus package/path mismatch package io.mazewall.ffi.networking under io/mazewall/enforcer/supervisor/).

**Needed:** Verify with ./gradlew :enforcer:test --tests "*SealedSpawner*" --tests io.mazewall.enforcer.api.execution.LiveCorridorPlanTest --tests "io.mazewall.PolicyTest" --tests "io.mazewall.landlock.LandlockFailureModeTest" --tests "io.mazewall.enforcer.api.execution.OwnedRuntimeContextBridgeTest".

---
<!-- id: issue-20261228-165126-936-enforcer-sealedspawnerargvalidator-directory-check-livec  file: issue-20261228-165126-936-enforcer-sealedspawnerargvalidator-directory-check-livec.md -->
