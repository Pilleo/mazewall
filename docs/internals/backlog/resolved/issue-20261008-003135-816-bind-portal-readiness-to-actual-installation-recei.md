---
title: "Bind portal readiness to actual installation receipt and launch generation"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "portals"
target_modules: [":portals:runtime", ":portals:worker"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalGenerationCaptures.kt"
  - "portals/runtime/src/test/kotlin/io/mazewall/portal/PortalGenerationCaptureTest.kt"
  - "portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalWorkerDriver.kt"
  - "portals/worker/src/test/kotlin/io/mazewall/portal/worker/PortalWorkerDriverTest.kt"
target_symbols:
  - "ProcessBroker"
  - "PortalGenerationCaptures"
  - "PortalWorkerDriver"
open_questions: false
---

# 🟡 [Severity: HIGH]: Bind portal readiness to actual installation receipt and launch generation

**Context:**
Parent permit and ACK precede containment, but final readiness uses a stdout sentinel and discards the actual required worker installation receipt.

**Needed:**
1. Require a strict bounded socket ready record from independently measured worker inputs after actual required process-wide receipt validation and dispatcher construction; retain receipt through physical execution end.

**Implementation evidence (fleet/20261008-portal):**
- Bounded canonical format-1 ready control record, exact session/PID and input/manifest/runtime generation; host no longer admits workers from stdout sentinel.
- Child validates independently measured requested generation before containment/guest; group metadata is required rather than missing-manifest fallback.
- Actual receipt validates required newly applied process-wide Seccomp/filesystem stages and static policy before dispatcher construction; process shutdown owner retains it beyond loop/main return and startup failure until actual JVM shutdown, including guest non-daemon thread lifetimes. Synchronous driver embeddings retire at their execution end.
- Meaningful incomplete-receipt red observed against base; focused owning and disposable-worker tests, including P2 cancellation/end coverage, passed during implementation. Final revision and logs are recorded in the task-1 fleet report.
- Final focused gate: 127 runtime unit tests, 45 worker unit tests and 29 named actual-worker integration tests; zero failures/errors/skips. Both module `detektMain` and root `detektWarningRatchet` passed. Tool logs: `/home/leanid/.local/state/agent-output/run-395a1399ba95/`; XML/count/scope verification: `run-4612bfa47513`. No full build or Docker gate was run; coordinator owns those combined acceptance checks.
- Operator launch/environment profiles and C4 physical-object pinning are separate unclosed P3 gates, outside this issue slice. Coordinator owns backlog index registration/archival after review.
- Physical-process follow-up: main-return-retirement mutation made both new actual-receipt lifecycle tests fail (run-9570d6ae5c3b); retaining the exact receipt until shutdown passed 127 runtime / 47 worker / 29 integration tests, both module Detekt analyses and warning ratchet (run-367d619cea58), zero owning skips/failures/errors.

**Round1 independent review corrections (I1–I3, M1; base d1c24309):**
- I1 supersedes the earlier shutdown-hook retirement claim: genuine unsupervised baseline receipts remain statically strongly rooted for the complete OS process lifetime. No hook close/clear; OS death is not Java retirement or supervised-lease proof. Real disposable native child holds guest shutdown work while a non-daemon guest executes, checks the actual receipt identity remains retained, and is physically reaped by the parent.
- I2 cached files and the exact classpath are checked against complete per-entry content of the unchanged verified ZIP, both on cache reuse and before generation capture. Replaced/missing/extra entries reject. Regression also compiles a different valid service implementation with identical actual manifest/schema and leaves original ZIP/digest/marker unchanged; zero child launches after replacement rejection. This stable association gap is fixed independently of deferred concurrent C4 pinning.
- I3 acquisition deadline/active authority covers host measurement. Finite text/count/depth/entry/byte bounds and interruptible FileChannel reads run in an explicitly registered physical capture owner. Timeout/cancel results do not certify physical I/O completion; non-interruptible work remains owned and prevents Closed until retry. Only startup caller launches after a final authority check; late capture completion has no child-launch effect. Tests cover expiry/cancel during blocked capture, actual digest/traversal cancellation, inactive entry, bounds and cleanup ownership.
- M1 new receipt finalization uses existing fatal-first identity-preserving CleanupFailures.merge for startup and execution, with ordinary-primary/fatal-retirement regression and existing inverse coverage.
- Targeted red: run-3de9063379a1. Final full focused owning/native/Detekt/ratchet gate: run-faaf52845a65. Additional real-cache-generation plus retained prepared-operation fixture gate: run-282446aabf19. Final revised commit/range/counts/full-hook evidence are in the task-1 report round1 appendix. Backlog index remains coordinator-owned.
- I3 cancellation self-review: FileChannel native close can synchronously wait on I/O inside Thread.interrupt. A real AbstractInterruptibleChannel held-close test failed by startup-result timeout (run-6cbe421fb042). Cancellation callbacks now have separately registered asynchronous physical ownership; both source and cancellation threads must actually terminate/join before the owner retires. This closes the control-plane blocking-cancel gap without asserting that one completion latch is thread/process death.

## Recursive-review residuals — 2026-11-04

The [recursive follow-up](../../reviews/2026-11-04-repository-review-recursive.md)
adds two **P2 source-confirmed residuals** under this issue's M1/I3 ownership.
Preserve the implemented corrections and historical evidence above; neither case
reopens the resolved reply-loop/transport issues or establishes a native leak.

- **[PRT-08](../../reviews/2026-11-04-repository-review-recursive.md#prt-08), M1:**
  `PortalWorkerDriver.kt:47–52` suppresses transport-close Error under an ordinary
  receive/send failure. Outer receipt finalization does not promote that suppressed
  fatal. Fold outcomes with existing `CleanupFailures.merge`; preserve exact fatal
  identity, ordinary context, once-only close and no second frame. A native-free
  driver test must inject IOException then a distinct close Error, plus reversed,
  fatal/fatal and identical-object controls. This is the inverse order missing from
  the existing driver tests, not the already-correct receipt fold.
- **[PRT-09](../../reviews/2026-11-04-repository-review-recursive.md#prt-09), I3:**
  `PortalGenerationCaptures.kt:26–29` registers before final authority check/start.
  Concurrent cancellation sees NEW (`:128–132`); physical-end accepts NEW (`:95`),
  then retirement removes the owner and joins its never-produced result (`:47–49`).
  Resumed startup fails its authority check without starting the sole producer
  (`:77–82`). Broker close can reach this after startup-join timeout
  (`ProcessBroker.kt:417–432`). Serialize never-started cancellation with start
  authority and publish/recognize its terminal outcome; do not forget a still-startable
  owner or join an unpublished result. Barrier after registration/before start:
  require zero action entry, deadline-bounded retirement and no retained owner;
  contrast actual-start/held-physical-work and preserve unobserved-fatal controls.

These schedules were source-reviewed, not executed. Required focused host/worker
regressions and affected native/full gates remain with implementation. Existing
physical source/cancellation joins, exact receipt lifetime and stable-cache
association keep their credit; C4 concurrent pinning remains separate.

## Verification (2026-12-04)

PRT-08 and PRT-09 both reproduced against the preceding revision. The worker regression observed an ordinary write failure in place of the fatal close error. The host regression timed out while retirement waited for the unpublished result of a registered capture held before start.

The worker now uses the shared fatal-first cleanup fold. The native-free tests verify exact throwable identity and suppression for both orderings, distinct fatal errors, and a repeated identical error, with one close and no appended frame. Capture start and cancellation now share a transition, and a cancellation that wins before start publishes a terminal outcome. The barrier test verifies deadline-bounded retirement, zero action entries, and zero retained owners. Existing running-capture, interrupt callback, and unobserved-fatal controls still pass.

Sixteen runtime unit, 12 worker driver, and 40 runtime integration tests passed with no failures or skips. The integration cases cover broker lifecycle, launch generation, stable cache integrity, and actual worker receipt lifetime. Both modules' ktlint and main Detekt checks passed.

---
<!-- id: issue-20261008-003135-816-bind-portal-readiness-to-actual-installation-recei  file: issue-20261008-003135-816-bind-portal-readiness-to-actual-installation-recei.md -->
