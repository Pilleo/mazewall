---
title: "Resolve pre-existing optional profiler detektTooling debt"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "core"
target_modules: []
target_files:
  - "profiler/build.gradle.kts"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Resolve pre-existing optional profiler detektTooling debt

**Context:**
Task7b optional detektTooling FAILED with 87 errors in 36 unchanged files and no source-transfer helper errors. This optional analysis is not the mandatory combined build gate; no rules, baselines or gate conditions were waived. Retain the failure as unresolved debt after Task6b.

**Needed:**
1. Review the retained Task7b fixround1-detekt-tooling.xml findings and resolve the 36-file tooling debt in a separately scoped change without suppressing rules or changing mandatory gate coverage.

---

## Deferral Reason & Unblock Path

**Reason:** Verified on 2026-12-14 that `./gradlew :profiler:detektTooling` reports 91 errors across 38 files under `profiler/src/tooling/kotlin/**`, 37 of which are in `tierE/tools/**` including `TierEToolsMain.kt`, which is actively modified in sibling worktree `.worktrees/tier-e-agent-operator` (`feat/tier-e-agent-operator`).

**Unblock Path:** Wait for `feat/tier-e-agent-operator` to merge, resolve all 91 Detekt findings across the 38 `profiler/src/tooling/` files without baseline suppressions, and verify `./gradlew :profiler:detektTooling :profiler:test`.

<!-- id: issue-20261012-105213-824-resolve-pre-existing-optional-profiler-detekttooli  file: issue-20261012-105213-824-resolve-pre-existing-optional-profiler-detekttooli.md -->
