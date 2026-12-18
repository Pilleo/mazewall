---
title: "Migrate legacy ProfilerSessionHandler.processNotification tests to beginNotification and delete sync path"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/ProfilerSessionHandler.kt"
target_symbols:
  - "processNotification"
open_questions: false
---

# [MEDIUM] Migrate legacy ProfilerSessionHandler.processNotification tests to beginNotification and delete sync path

**Context:** 15 legacy unit tests in ProfilerDaemonSessionHandshakeTest, ProfilerDesignSpec, and ProfilerDaemonBenchmarkTest drive the deprecated synchronous processNotification() path with mock publisher/responder/memoryReader instead of the real beginNotification() reactor path (which requires bindCompletionWakeup and non-null ProfilerPreparation). Deferred from PR R2 with documented TooGenericExceptionCaught suppressions on processNotification and failTransport.

**Needed:** Migrate those 15 tests to `beginNotification()` with a fake completion wakeup and `ProfilerPreparation` (or delete redundant sync-only cases), then delete `processNotification()` and the legacy `failTransport()` fallback along with their `TooGenericExceptionCaught` suppressions.

---
<!-- id: issue-20261218-234526-597-migrate-legacy-profilersessionhandler-processnotificatio  file: issue-20261218-234526-597-migrate-legacy-profilersessionhandler-processnotificatio.md -->
