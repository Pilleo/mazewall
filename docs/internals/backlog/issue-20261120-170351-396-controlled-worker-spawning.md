---
title: "Controlled worker spawning"
severity: "HIGH"
status: "deferred"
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

**Release boundary (2026-12-02):** This release does not build the launcher. Worker acquisition fails closed once this JVM has applied a MazeWall filter. See [issue-20261201-233514-786](resolved/issue-20261201-233514-786-refuse-portal-worker-spawn-after-this-jvm-applies-.md). Reopen this only with a new design for a launcher that exists before the host filter.

**Needed:**
1. Map the broker no-exec policy vs. worker replacement spawn paths.
2. Implement the narrowly authorized launcher for replacements with audit on every spawn.
3. Add tests proving the launcher cannot spawn arbitrary host commands and spawns are audited.
4. Wire launcher admission into readiness/spawn gates.
5. Run owning focused checks and the project completion gate.

---

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).

<!-- id: issue-20261120-170351-396-controlled-worker-spawning  file: issue-20261120-170351-396-controlled-worker-spawning.md -->
