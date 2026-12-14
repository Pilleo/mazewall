---
title: "Investigate intermittent interrupted broker close cleanup classification"
severity: "MEDIUM"
status: "resolved"
updated: "2026-12-14"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/integrationTest/kotlin/io/mazewall/portal/ProcessBrokerIntegrationTest.kt"
target_symbols:
  - "ProcessBroker"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Investigate intermittent interrupted broker close cleanup classification

**Context:**
The unchanged full scanner hook failed interrupted close retains active acquisition for later cleanup at line142: closeFailure was not IncompleteBrokerCleanupException (1 of32 native tests). A fresh exact focused invocation then passed1/0/0/0 and the one full unchanged retry passed, producing9c41f3e7. No timeout, assertion, skip or Portal source was changed. Root cause remains unproven; retain failure XML/log and verify causal cleanup ordering rather than treating the rerun as a fix.

**Needed:**
1. Reproduce the cleanup classification with retained failed and passing traces; inspect the startup/closer causal wait and exception, then add a meaningful deterministic regression before any source correction.

**Fixture update (2026-12-05).** The test waits for launcher entry or surfaces an early startup failure. The fixture controls when the launcher resumes and verifies that startup still owns the acquisition immediately before interrupting the closer. Teardown retains the primary failure and attaches any cleanup failures. The pre-change focused case and all 35 post-change broker integration tests passed locally, along with integration test lint. The historical failure remains unreproduced.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

## Resolution (2026-12-14)
Confirmed two root causes where an interrupted `ProcessBroker.close()` escaped with raw `InterruptedException` instead of preserving interrupt status and surfacing `IncompleteBrokerCleanupException`:
1. `PortalOperationOwner.await(deadline)` (`portals/runtime/src/main/kotlin/io/mazewall/portal/PortalOperationOwner.kt`) rethrew `InterruptedException` whenever `dispatch` had not yet terminated or a live invocation remained unfinished after earlier `awaitBrokerStartup` interruption restored the interrupt flag, skipping `generationCaptures.retire(deadline)` and escaping `ProcessBroker.close()`. It now restores `Thread.currentThread().interrupt()` and returns `false` (matching `awaitMaintenance`, `awaitBrokerStartup`, and `PortalGenerationCaptures.awaitPhysicalEnd`).
2. `ProcessBroker.retireStartupAttempt`, `ProcessBroker.destroySlot`, and `StartupRetirement` (`portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt`) allowed `InterruptedException` from `withRetirementDeadline` (`PortalRetirementDeadline.kt` unchanged for `PortalRetirementAdmissionTest`), `PortalChannel.retire`, `PortalWorkerLaunchHandle.terminate`/`awaitExit`, and `awaitOutputPump` to enter `CleanupCollector` or unwind retirement directly, classifying `InterruptedException` as a primary failure instead of incomplete retirement. Extracted `withRetirementDeadlineOrInterrupted`, `attemptInterruptibleRetirement`, and `checkRetiredOrInterrupted` so interruption preserves interrupt status and leaves unfinished resources registered for retry under `IncompleteBrokerCleanupException`.

Verification (all executed after final edit, zero skipped/failed):
- Added `PortalRetirementAdmissionTest` unit regression (`operation owner await preserves interruption and returns false while dispatch is active`, 11/11 tests passing) and `ProcessBrokerIntegrationTest` regression (`interrupted close while worker reap is active classifies as incomplete cleanup and retries cleanly`, 36/36 tests passing).
- `./gradlew :portals:runtime:test :portals:runtime:ktlintCheck :portals:runtime:detektMain :portals:runtime:checkKotlinAbi :detektWarningRatchet --console=plain` passed.
- `./gradlew :portals:runtime:integrationTest --console=plain` passed.

---
<!-- id: issue-20261009-000016-699-investigate-intermittent-interrupted-broker-close-  file: issue-20261009-000016-699-investigate-intermittent-interrupted-broker-close-.md -->
