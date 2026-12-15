---
title: "Require an exact child readiness sentinel line"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "platform"
target_modules:
  - ":platform"
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/process/JvmChildProcess.kt"
  - "platform/src/test/kotlin/io/mazewall/core/JvmChildProcessTest.kt"
target_symbols:
  - "JvmChildProcess"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Require an exact child readiness sentinel line

**Context:** `JvmChildProcess.startStdoutPump` sets the ready latch when `line.contains(readySentinel)`. The seccomp daemon publishes readiness by printing `MAZEWALL_DAEMON_READY` alone on stdout. `ChildStartupTransaction.awaitReady` then treats the child as started. A stdout line that only includes the sentinel, such as `not MAZEWALL_DAEMON_READY yet`, also opens the latch. The daemon's own diagnostics go to stderr, so the current daemon process does not emit that line. The parent gate still accepts it from any child using this pump. `JvmChildProcessTest` checks that a line equal to `READY_OK` unblocks `awaitReady` and does not check a line that merely contains the sentinel.

**Needed:** Accept a line only when it is equal to the sentinel. Leave a line that contains the sentinel as ordinary output. Cover `not MAZEWALL_DAEMON_READY yet` in `JvmChildProcessTest` and assert that `awaitReady` stays false.

Verify with `./gradlew :platform:test --tests io.mazewall.core.JvmChildProcessTest`.

---
<!-- id: issue-20261215-004827-969-require-an-exact-child-readiness-sentinel-line  file: issue-20261215-004827-969-require-an-exact-child-readiness-sentinel-line.md -->
