---
title: "Controlled worker spawning"
severity: "HIGH"
status: "superseded"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
---

# 🟡 [Severity: HIGH]: Controlled worker spawning

**Context:**
Resolve the conflict between the broker's no-exec policy and its need to replace workers; consider a dedicated, narrowly authorized launcher rather than weakening the entire broker. (Java4Shell-roadmap P1 #10)

**Release boundary (2026-12-02):** This release does not build the launcher. Worker acquisition fails closed once this JVM has applied a MazeWall filter. See [issue-20261201-233514-786](issue-20261201-233514-786-refuse-portal-worker-spawn-after-this-jvm-applies-.md). Reopen this only with a new design for a launcher that exists before the host filter.

**Needed:**
1. Map the broker no-exec policy vs. worker replacement spawn paths.
2. Implement the narrowly authorized launcher for replacements with audit on every spawn.
3. Add tests proving the launcher cannot spawn arbitrary host commands and spawns are audited.
4. Wire launcher admission into readiness/spawn gates.
5. Run owning focused checks and the project completion gate.

---

**Disposition (`superseded`, 2026-12-14):** Unscheduled roadmap/enhancement idea consolidated into [docs/plans/IDEAS.md](../../../plans/IDEAS.md).

<!-- id: issue-20261120-170351-396-controlled-worker-spawning  file: issue-20261120-170351-396-controlled-worker-spawning.md -->
