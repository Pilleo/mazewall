---
title: "Investigate ThreadCloneInspector ignoring InspectionContext.allowNonThreadClone on default-ALLOW policies"
severity: "LOW"
status: "resolved"
priority: high
dependencies: []
component: "core"
target_modules: []
target_files: 
  - "enforcer/src/main/kotlin/io/mazewall/seccomp/SyscallInspector.kt"
target_symbols: 
  - "ThreadCloneInspector"
open_questions: false
---

# 🟡 [Severity: LOW]: Investigate ThreadCloneInspector ignoring InspectionContext.allowNonThreadClone on default-ALLOW policies

**Context:**
SyscallInspector InspectionContext.allowNonThreadClone is never read; on default-ALLOW policies ThreadCloneInspector emits dead BPF argument-check instructions where both branches return ACT_ALLOW. Deferred to 0.2 fork/vfork/clone policy evaluation to keep 0.1.0 D2 syscall set untouched.

**Needed:**
1. Evaluate skipping ThreadCloneInspector when resolved clone action equals ACT_ALLOW alongside 0.2 fork/vfork/clone policy design.

## Resolution (2026-12-13)
- Updated `ThreadCloneInspector.getInspections` in `enforcer/src/main/kotlin/io/mazewall/seccomp/SyscallInspector.kt` to skip emitting BPF inspection instructions (`emptyList()`) whenever `context.resolveEffectiveAction(nr) == SeccompAction.ACT_ALLOW`, matching `SocketAddressFamilyInspector`.
- Preserved `CLONE_THREAD` allow-list inspection whenever `effectiveAction != SeccompAction.ACT_ALLOW` (default-DENY even with `allowNonThreadClone = true`, default-ALLOW with blocked `CLONE`, and supervised `EXECVE` upgrading `clone` to `ACT_NOTIFY`), protecting JVM thread creation under `enforcer/AGENTS.md`.
- Added unit/BPF-simulator TDD coverage in `enforcer/src/test/kotlin/io/mazewall/seccomp/BpfFilterTest.kt` across `Arch.AMD64` and `Arch.AARCH64`.
- Verified via `./gradlew :enforcer:unitCheck :enforcer:ktlintCheck :enforcer:detektMain :enforcer:checkKotlinAbi :lockdown:test --console=plain` (`BUILD SUCCESSFUL`).

---
<!-- id: issue-20261120-151800-504-investigate-threadcloneinspector-ignoring-inspecti  file: issue-20261120-151800-504-investigate-threadcloneinspector-ignoring-inspecti.md -->
