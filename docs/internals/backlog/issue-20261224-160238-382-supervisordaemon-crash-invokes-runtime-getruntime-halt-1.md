---
title: "SupervisorDaemon crash invokes Runtime.getRuntime().halt(1) on host JVM"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorDaemonManager.kt"
target_symbols:
  - "SupervisorDaemonManager"
open_questions: false
---

# [HIGH] SupervisorDaemon crash invokes Runtime.getRuntime().halt(1) on host JVM

**Context:** SupervisorDaemonManager hard-halts the entire host JVM (Runtime.getRuntime().halt(1)) if the 64 MiB SupervisorDaemon sidecar OOMs or exits unexpectedly because stranded USER_NOTIF threads cannot resume.

**Needed:** Document/gate the availability blast radius behind explicit opt-in or retire in-process USER_NOTIF enforcement supervision in favor of process boundaries (:portals:* / MazewallProcess).

---
<!-- id: issue-20261224-160238-382-supervisordaemon-crash-invokes-runtime-getruntime-halt-1  file: issue-20261224-160238-382-supervisordaemon-crash-invokes-runtime-getruntime-halt-1.md -->
