---
title: Introduce Context Parameters for Memory and Engine Scopes
severity: ENHANCEMENT
status: "deferred"
priority: low
dependencies: []
target_files:
- enforcer/src/main/kotlin/io/mazewall/NativeEngine.kt
target_modules:
- :enforcer
component: enforcer
effort: medium
paperclip_issue_id: "2920f6d5-de95-4ad8-a7ab-2b8bbbb76db5"
paperclip_identifier: "MAZ-1433"
---

# 🔵 [Severity: ENHANCEMENT]: Introduce Context Parameters for Memory and Engine Scopes

**Target:** Entire `:enforcer` module
**Context:** Many methods pass `Arena` or `NativeEngine` as explicit parameters, leading to verbose method signatures and "parameter drilling."
**Needed:** Refactor internal kernel-interface methods to use Kotlin 2.0+ `context(Arena)` or `context(NativeFileSystem)`. This ensures that operations like path allocation or syscall execution are only possible within an active, valid context, reducing boilerplate and improving clarity.

## Deferral Reason & Unblock Path

**Reason:** Depends on Kotlin stabilizing the experimental context parameters compiler feature (`-Xcontext-parameters`) without regressing JDK 22/Java interop or `:platform`/`:enforcer` FFM boundaries.

**Unblock Path:** Wait for Kotlin context parameters to graduate to stable in the repo Kotlin toolchain and approve enabling them cleanly in `build-logic`.
