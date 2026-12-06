---
title: "Refuse portal worker spawn after this JVM applies a MazeWall filter"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt"
  - "portals/runtime/src/integrationTest/kotlin/io/mazewall/portal/ProcessBrokerIntegrationTest.kt"
target_symbols:
  - "ProcessBroker"
open_questions: false
---

# 🟡 [Severity: HIGH]: Refuse portal worker spawn after this JVM applies a MazeWall filter

**Resolution (2026-12-02):** The common broker acquisition path checks MazeWall-owned filter state before endpoint allocation and again at child creation under the process installation lock. The fresh-JVM regression observes a healthy worker, startup refusal after real installation, and retirement without replacement or a new listener. The ordinary crash-and-replacement integration test supplies the positive control.

**Context:**
Portal workers must be spawned only while the broker JVM has not applied a MazeWall seccomp filter. A child inherits that filter, and a filtered broker cannot exec a replacement JVM. This release fails that acquisition closed. It does not add a launcher, weaken no-exec, or run the call in the host. The roadmap is docs/MazeWall_Security_Primitives_Roadmap.pdf. The release boundary is [issue-20261201-233548-428](issue-20261201-233548-428-state-the-security-primitives-portal-release-bound.md). The dedicated launcher in [issue-20261120-170351-396](../issue-20261120-170351-396-controlled-worker-spawning.md) stays deferred.

**Needed:**
1. Refuse in ProcessBroker.spawnWorker before creating a socket or child when this JVM has applied a MazeWall filter, using the same condition as SupervisorDaemonManager.refuseSpawnIfParentIsFiltered. An outer OCI profile alone does not refuse.
2. Apply that gate to initial start and to crashed-worker replacement. A refusal fails startup or the portal call, does not run the work in the host, and does not retry by spawning again.
3. Add tests for an unfiltered start and replacement, a filtered start that fails before a child exists, and a filtered replacement that fails closed without local execution.
4. Run the owning :portals:runtime tests and ./scripts/adkw check-backlog.

---
<!-- id: issue-20261201-233514-786-refuse-portal-worker-spawn-after-this-jvm-applies-  file: issue-20261201-233514-786-refuse-portal-worker-spawn-after-this-jvm-applies-.md -->
