---
title: "Pin GenerationLifecycle successors instead of asserting not READY"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "enforcer"
target_modules:
  - ":enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/GenerationLifecycle.kt"
  - "enforcer/src/test/kotlin/io/mazewall/execution/GenerationLifecycleTest.kt"
target_symbols:
  - "GenerationLifecycle"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Pin GenerationLifecycle successors instead of asserting not READY

**Context:** `GenerationLifecycle.evaluate` is the pure phase table for an owned domain. `PREPARED` moves only `PREPARING` to `READY` and leaves `FAILED`, `DRAINING`, and `CLOSED` in place. `RETIRED` maps every phase to `CLOSED`. `GenerationLifecycleTest` checks the terminal `PREPARED` cases with `assertNotEquals(READY, ...)`, so a change that moved `FAILED` to `PREPARING` would still pass. The test named `retired generations never reopen on delayed preparation or failure` never sends `GenerationEvent.RETIRED`.

**Needed:** Assert the exact successor for every phase and event. `PREPARED` on `FAILED`, `DRAINING`, and `CLOSED` stays in that phase. `DRAIN` on `FAILED` and `CLOSED` stays there. `FAILED` on `CLOSED` stays `CLOSED`. `RETIRED` from `PREPARING`, `READY`, `DRAINING`, `FAILED`, and `CLOSED` is `CLOSED`. Keep the decision function unchanged in this change.

Verify with `./gradlew :enforcer:test --tests io.mazewall.execution.GenerationLifecycleTest`.

---
<!-- id: issue-20261215-003831-947-pin-generationlifecycle-successors-instead-of-asse  file: issue-20261215-003831-947-pin-generationlifecycle-successors-instead-of-asse.md -->
