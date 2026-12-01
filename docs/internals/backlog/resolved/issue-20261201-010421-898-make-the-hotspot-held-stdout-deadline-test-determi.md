---
title: "Make the HotSpot held stdout deadline test deterministic"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "profiler"
target_modules: [":profiler"]
target_files:
  - "profiler/src/test/kotlin/io/mazewall/profiler/hotspot/HotSpotSessionLifecycleTest.kt"
target_symbols:
  - "HotSpotSessionLifecycleTest"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Make the HotSpot held stdout deadline test deterministic

**Context:**
The JDK 25 full build ran 1,825 Profiler tests and failed at the zero-wait assertion for the actual stdout EOF gate. The focused lifecycle suite passed on retry. The fixture sleeps 50 ms after receiving the stop command, and only 100 ms is available for child shutdown and for the stdout reader to reach the gate. Under load, `finish()` can hit its deadline before the test establishes that the reader is held.

**Needed:**
1. Make entry into the real EOF gate precede deadline expiry under a controlled test clock. Preserve the assertions for sticky failure, pending ownership after child exit and until stdout release, and eventual retirement.

**Resolution (2026-12-01)**

The lifecycle test freezes the monotonic clock after startup, waits for the real stdout reader to reach the EOF gate, and then advances past the stop deadline. The assertions still cover pending ownership after child exit, sticky failure on close, and retirement after releasing stdout. All eight lifecycle tests passed on JDK 25.

---
<!-- id: issue-20261201-010421-898-make-the-hotspot-held-stdout-deadline-test-determi  file: issue-20261201-010421-898-make-the-hotspot-held-stdout-deadline-test-determi.md -->
