---
title: "SupervisorDaemonConfined runs dumpable and without Landlock"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon.kt"
target_symbols:
  - "SupervisorDaemon"
open_questions: false
---

# [HIGH] SupervisorDaemonConfined runs dumpable and without Landlock

**Context:** SupervisorDaemon (--confined-read-v1) sets installReadOnlyLandlock = false (due to Linux hook_ptrace_access_check) and lockNonDumpable = false so the same-UID parent can read /proc/<daemonPid>/task/*/ns/*, allowing a same-UID compromised host to inspect daemon memory.

**Needed:** Replace same-UID /proc namespace polling with FD-pinned attestation or isolate supervisor credentials under distinct UID / retire in-process supervisor enforcement.

---
<!-- id: issue-20261224-160238-478-supervisordaemonconfined-runs-dumpable-and-without-landl  file: issue-20261224-160238-478-supervisordaemonconfined-runs-dumpable-and-without-landl.md -->
