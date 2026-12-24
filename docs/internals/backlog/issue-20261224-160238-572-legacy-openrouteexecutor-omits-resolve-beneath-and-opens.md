---
title: "Legacy OpenRouteExecutor omits RESOLVE_BENEATH and opens unpinned /proc/<tid>/cwd"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorOpenPlan.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/OpenRouteExecutor.kt"
target_symbols:
  - "SupervisorOpenPlan"
  - "OpenRouteExecutor"
open_questions: false
---

# [HIGH] Legacy OpenRouteExecutor omits RESOLVE_BENEATH and opens unpinned /proc/<tid>/cwd

**Context:** SupervisorOpenPlan sets resolve = 0L for legacy Open/OpenAt, and OpenRouteExecutor opens /proc/<tid>/cwd without TraceeProcAuthority pidfd pinning when invoked outside authorityRoots.

**Needed:** Enforce RESOLVE_BENEATH / pidfd-pinned directory handles across all open routes or retire the legacy OpenRouteExecutor path with a regression test.

---
<!-- id: issue-20261224-160238-572-legacy-openrouteexecutor-omits-resolve-beneath-and-opens  file: issue-20261224-160238-572-legacy-openrouteexecutor-omits-resolve-beneath-and-opens.md -->
