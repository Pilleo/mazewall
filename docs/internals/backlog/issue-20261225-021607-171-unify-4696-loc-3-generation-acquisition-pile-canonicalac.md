---
title: "Unify 4696-LOC 3-generation acquisition pile (CanonicalAcquisition + LegacyAcquisition + DirectResolutionCapture + 4-mode PreparedLandlock) and split dual-mode SocketHelperPool"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/CanonicalAcquisition.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/LegacyAcquisition.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/RuntimeLegacyControl.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/DirectResolutionCapture.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/PreparedOperationResources.kt,enforcer/src/main/kotlin/io/mazewall/landlock/PreparedLandlock.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SocketHelperPool.kt"
target_symbols:
  - "PreparedOperationResources,PreparedLandlock,ManagedRuntime,SocketHelperPool"
open_questions: false
---

# [MEDIUM] Unify 4696-LOC 3-generation acquisition pile (CanonicalAcquisition + LegacyAcquisition + DirectResolutionCapture + 4-mode PreparedLandlock) and split dual-mode SocketHelperPool

**Context:** :enforcer maintains 3 overlapping acquisition stacks (CanonicalAcquisition, LegacyAcquisition/RuntimeLegacyControl, and unwired DirectResolutionCapture), 4 PreparedPath slot types, 4 PreparedLandlock modes, and a dual-mode Legacy/Confined SocketHelperPool (~5,900 LOC combined).

**Needed:** Back PreparedOperationResources directly with flat TrackedOPathSlot + ReentrantReadWriteLock, delete ManagedRuntimeAcquisitionOwner/CanonicalAcquisition/PreparedResolutionOwner/DirectResolutionCapture/DirectClaimPermit/LegacyAcquisition (-3,836 LOC), simplify PreparedLandlock to single FD owner, and split LegacySocketHelperPool from ConfinedHelperLease.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (`:enforcer` execution & acquisition)
- **Execution Phase:** Phase B (Execution Acquisition Collapse — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Section D2)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
See full blueprint in `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` (Section D2):
- 4,696 LOC across 3 overlapping acquisition generations: `ManagedRuntimeAcquisitionOwner` + `CanonicalAcquisition*` (1,115 LOC), `LegacyAcquisition` + `RuntimeLegacyControl` (1,223 LOC), and unfinished `DirectResolutionCapture` + `DirectClaimPermit` + `PreparedResolutionOwner` (~1,690 LOC), plus 4 `PreparedPath` slot types, 4 `PreparedLandlock` modes, and dual-mode `Legacy`/`Confined` `SocketHelperPool.kt` (794 LOC).

### Implementation Blueprint
1. Back `PreparedOperationResources.resolve(...)` directly with a single flat `List<TrackedOPathSlot>` guarded by `ReentrantReadWriteLock` (`validate()` read lock, `claim()`/`retire()` write lock).
2. Delete `ManagedRuntimeAcquisitionOwner`, `CanonicalAcquisition*`, `PreparedResolutionOwner`, `DirectResolutionCapture`, `DirectCaptureLedger`, `DirectClaimPermit`, `DirectSlot`/`ManagedSlot`/`HelperSlot`, and `Storage.{Legacy, Direct}`.
3. Simplify `PreparedLandlock` to own only its `Ruleset` FD, replace `LegacyAcquisition` + `RuntimeLegacyControl` with linear `ResourceRetirement.runWithRollback` on `ManagedRuntime.manager` (-3,836 LOC total), and split `SocketHelperPool` into `LegacySocketHelperPool` vs `ConfinedHelperLease`.

### Module Boundary & Parallel-Agent Guardrails
- Keep `FrozenStackScoping.Live` (`OwnedStackScopingBootstrap` / `ConfinedHelperRelay`) working intact on the unified `PreparedOperationResources`!
- **Mandatory Live Corridor Migration Guardrail:** Migrate (never delete) `CheckedBootstrapRequest`, `TrustedHelperSupport`, `newCheckedRuntimeOwner`, and helper-only Landlock isolation (`excludedPaths` keeping the protected application root off the worker thread's `PreparedLandlock` ruleset) onto the unified `PreparedOperationResources`. Verify preservation with `LiveStackModeBConfinedIntegrationTest` and the PR 1b worker-Landlock exclusion test.
- Never edit frozen directories (`profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`; `profiler-tier-e/` and `profiler/native/` are owned by the Keep & Connect track per `ADR-008`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:apiDump :enforcer:check :enforcer:kernelCheck` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-171-unify-4696-loc-3-generation-acquisition-pile-canonicalac  file: issue-20261225-021607-171-unify-4696-loc-3-generation-acquisition-pile-canonicalac.md -->
