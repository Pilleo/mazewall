---
title: "Decompose monolithic ManagedRuntime and OwnedDomain lifecycle state machines"
severity: "HIGH"
status: "open"
dependencies: []
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/ManagedRuntime.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/OwnedDomain.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/PreparedOperationResources.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/DirectResolutionCapture.kt"
target_symbols:
  - "ManagedRuntime"
  - "OwnedDomain"
  - "PreparedOperationResources"
  - "DirectResolutionCapture"
open_questions: false
---

# [HIGH] Decompose monolithic ManagedRuntime and OwnedDomain lifecycle state machines

**Context:** Detekt expansion reveals `ManagedRuntime.kt` (3629L, 11 `CognitiveComplexMethod` warnings up to complexity 22, 2 `EnumStateWithNullablePayload`) and `OwnedDomain.kt` (1655L, 3 `CognitiveComplexMethod` warnings up to 19, 2 `EnumStateWithNullablePayload`), alongside `PreparedOperationResources.Phase` and `DirectResolutionCapture.Phase`, couple pure lifecycle transitions, carrier/generation state, and cleanup boundaries.

**Needed:** Extract pure sealed state transition tables from `ManagedRuntime` and `OwnedDomain`, replace nullable-payload enum phases with closed sealed interfaces, and enforce strict single-owner cleanup without altering public `api/*.api` or violating `GenericExceptionCatchArchitectureTest` / `SealedSecurityOutcomesArchitectureTest` / Zone 0 fail-closed guarantees.

**Acceptance criteria:**
- Zero `MaxFileLength`, `CognitiveComplexMethod`, or `EnumStateWithNullablePayload` warnings in `ManagedRuntime.kt`, `OwnedDomain.kt`, `PreparedOperationResources.kt`, and `DirectResolutionCapture.kt`.
- `:enforcer:unitCheck`, `:enforcer:integrationTest`, `:verifySupportedApiSurface`, and `./gradlew shrinkDetektWarningInventories` pass with empty `git diff -- '**/api/*.api'`.

---
<!-- id: issue-20261217-043234-695-decompose-monolithic-managedruntime-and-owneddomain-life  file: issue-20261217-043234-695-decompose-monolithic-managedruntime-and-owneddomain-life.md -->
