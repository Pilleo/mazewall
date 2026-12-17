---
title: "Reduce Zone 0 complexity in RawNativeTransfer, SupervisorValidationChannel, and RealNativeStackContexts"
severity: "HIGH"
status: "open"
dependencies: []
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/networking/SupervisorValidationChannel.kt"
  - "platform/src/main/kotlin/io/mazewall/ffi/internal/RawNativeTransfer.kt"
  - "platform/src/main/kotlin/io/mazewall/ffi/internal/RealNativeStackContexts.kt"
target_symbols:
  - "SupervisorValidationChannel.awaitReady"
  - "RawNativeTransfer.validate"
  - "RealNativeStackContexts"
open_questions: false
---

# [HIGH] Reduce Zone 0 complexity in RawNativeTransfer, SupervisorValidationChannel, and RealNativeStackContexts

**Context:** Zone 0 native/IPC paths trigger high Detekt complexity: `SupervisorValidationChannel.awaitReady` (complexity 27, `ThrowsCount`), `RawNativeTransfer.validate` (complexity 29), and `RealNativeStackContexts` (1431L + `ReceiptPhase` `EnumStateWithNullablePayload`).

**Needed:** Split pure frame/validation decoding and sealed receipt state transitions from FFM/errno/ownership boundaries while preserving Zone 0 safety invariants: fail-closed behavior, confined arenas, immediate `errno` capture, FFM downcalls behind `NativeEngine`, and C ABI layout sizes.

**Acceptance criteria:**
- Zero `CognitiveComplexMethod`, `ThrowsCount`, `MaxFileLength`, or `EnumStateWithNullablePayload` warnings in `SupervisorValidationChannel.kt`, `RawNativeTransfer.kt`, and `RealNativeStackContexts.kt`.
- `:platform:unitCheck`, `:enforcer:unitCheck`, `:enforcer:integrationTest`, and `./gradlew shrinkDetektWarningInventories` pass with empty `git diff -- '**/api/*.api'`.

---
<!-- id: issue-20261217-043235-551-reduce-zone-0-complexity-in-rawnativetransfer-supervisor  file: issue-20261217-043235-551-reduce-zone-0-complexity-in-rawnativetransfer-supervisor.md -->
