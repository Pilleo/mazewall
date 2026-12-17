---
title: "Decompose ProcessBroker slot lifecycle and replace nullable-payload enum states in portals-runtime"
severity: "MEDIUM"
status: "open"
dependencies: []
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/AcceptedSocketHandoff.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalBrokerOwnership.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalServiceHealth.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalIo.kt"
target_symbols:
  - "ProcessBroker"
  - "ProcessBroker.destroySlot"
  - "ProcessBroker.callAdmitted"
  - "PortalIo.transfer"
open_questions: false
---

# [MEDIUM] Decompose ProcessBroker slot lifecycle and replace nullable-payload enum states in portals-runtime

**Context:** `:portals:runtime` hits `MaxFileLength` in `ProcessBroker.kt` (1680L), `CognitiveComplexMethod` on `destroySlot` (29) and `callAdmitted` (17), `PortalIo.transfer` (24), and 4 `EnumStateWithNullablePayload` instances across `AcceptedSocketHandoff`, `PortalBrokerOwnership`, and `PortalServiceHealth`.

**Needed:** Replace nullable-payload enum phases with closed sealed types and split slot lifecycle state machine from worker process, `Capability.ReadFd` cleanup, and cgroup orchestration under `:portals:runtime` while preserving broker fail-closed invariants and `ProcessBrokerIntegrationTest` behavior.

**Acceptance criteria:**
- Zero `MaxFileLength`, `CognitiveComplexMethod`, or `EnumStateWithNullablePayload` warnings in `ProcessBroker.kt`, `AcceptedSocketHandoff.kt`, `PortalBrokerOwnership.kt`, `PortalServiceHealth.kt`, and `PortalIo.kt`.
- `:portals:runtime:unitCheck`, `:portals:runtime:integrationTest`, and `./gradlew shrinkDetektWarningInventories` pass with empty `git diff -- '**/api/*.api'`.

---
<!-- id: issue-20261217-043236-596-decompose-processbroker-slot-lifecycle-and-replace-nulla  file: issue-20261217-043236-596-decompose-processbroker-slot-lifecycle-and-replace-nulla.md -->
