---
title: "TraceeProcAuthority maps TOCTOU and experimental USER_NOTIF connect() sibling-thread race"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/TraceeProcAuthority.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorSessionHandler.kt"
target_symbols:
  - "TraceeProcAuthority"
  - "SupervisorSessionHandler"
open_questions: false
---

# [MEDIUM] TraceeProcAuthority maps TOCTOU and experimental USER_NOTIF connect() sibling-thread race

**Context:** TraceeProcAuthority.readable() checks /proc/<tid>/maps non-atomically before pread(/proc/<tid>/mem) (racy against sibling munmap/mremap), and experimental USER_NOTIF connect() mediation remains exposed despite unfixable sibling-thread sockaddr TOCTOU.

**Needed:** Quarantine or retire experimental USER_NOTIF connect() enforcement and harden/remove the legacy TraceeProcAuthority read path with explicit tests.

---
<!-- id: issue-20261224-160238-429-traceeprocauthority-maps-toctou-and-experimental-user-no  file: issue-20261224-160238-429-traceeprocauthority-maps-toctou-and-experimental-user-no.md -->
