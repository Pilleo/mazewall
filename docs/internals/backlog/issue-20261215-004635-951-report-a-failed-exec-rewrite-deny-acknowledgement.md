---
title: "Report a failed exec rewrite deny acknowledgement"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "enforcer"
target_modules:
  - ":enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorInstaller.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorExecRewriteExchange.kt"
  - "enforcer/src/test/kotlin/io/mazewall/enforcer/internal/supervisor/ExecRewriteDenyAckTest.kt"
target_symbols:
  - "SupervisorInstaller"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Report a failed exec rewrite deny acknowledgement

**Context:** `SupervisorInstaller.completeParentExecRewrite` always denies register rewrite. When reading the 48-byte request fails, it logs that failure and tries `sendExecRewriteAck(false)`. The `catch` around that second write is empty. `SupervisorExecRewriteExchange.request` has already written the request and is blocked in `readFully` for one acknowledgement byte, with `ACK_TIMEOUT_MILLIS` of 30 seconds. A missing byte becomes denial only after that wait, so the supervisor looks idle while the daemon is still blocked. A successful deny byte is `0`; a byte of `1` would acknowledge a rewrite that this path must not allow.

**Needed:** Keep the always-deny result. When `sendExecRewriteAck(false)` throws, record that transport failure the same way the rewrite read failure is recorded. Do not send another acknowledgement byte after a write that may already have reached the daemon. This change does not shorten the daemon wait when the socket write itself failed. Cover a channel whose deny-ack write throws in `ExecRewriteDenyAckTest` and assert the failure is recorded.

Verify with `./gradlew :enforcer:test --tests io.mazewall.enforcer.internal.supervisor.ExecRewriteDenyAckTest`.

---
<!-- id: issue-20261215-004635-951-report-a-failed-exec-rewrite-deny-acknowledgement  file: issue-20261215-004635-951-report-a-failed-exec-rewrite-deny-acknowledgement.md -->
