---
title: "Surface a helper descriptor close failure from LiveListenerHandler"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "enforcer"
target_modules:
  - ":enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/LiveListenerHandler.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/internal/supervisor/LiveDaemonHandoffTest.kt"
target_symbols:
  - "LiveListenerHandler"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Surface a helper descriptor close failure from LiveListenerHandler

**Context:** `LiveListenerHandler.close` sends a pending descriptor through `SocketCleanup`, which records the failure and rethrows it. An in-flight helper read takes a different path: `close` cancels the read and, in `whenComplete`, closes an `Opened` descriptor inside empty `catch` blocks for `SupervisorCloseFailure` and `IOException`. `close` can return before that callback runs. The synchronous invalid-notification path calls `descriptor.close()` without swallowing the error. A failed close of the helper descriptor is therefore discarded, and the caller observes a successful `close`.

**Needed:** Close that helper descriptor on the same cleanup path as the pending descriptor. `close` must not return until the descriptor is closed or the close failure is retained and rethrown. Do not retry a close after `NativeCloseFailure`: the integer may already have been reused. Cover a completed helper read whose `Opened` descriptor throws `SupervisorCloseFailure` in `LiveDaemonHandoffTest`.

Verify with `./gradlew :enforcer:test --tests io.mazewall.enforcer.internal.supervisor.LiveDaemonHandoffTest`.

---
<!-- id: issue-20261215-004116-898-surface-a-helper-descriptor-close-failure-from-liv  file: issue-20261215-004116-898-surface-a-helper-descriptor-close-failure-from-liv.md -->
