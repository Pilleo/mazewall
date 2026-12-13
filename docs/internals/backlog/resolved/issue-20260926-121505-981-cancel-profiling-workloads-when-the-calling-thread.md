---
title: "Cancel profiling workloads when the calling thread is interrupted"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "profiler"
target_modules: ["profiler"]
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/ProfilerService.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/ProfilerServiceTest.kt"
target_symbols:
  - "ProfilerService"
open_questions: false
---

# 🟡 [Severity: HIGH]: Cancel profiling workloads when the calling thread is interrupted

**Context:**
Caller interruption during worker.join exits profile through session cleanup without interrupting or retiring the workload thread, allowing work to outlive cancellation.

**Needed:**
1. Add a deterministic test interrupting the profiling caller while its workload is blocked on an interruptible latch.
2. Give every exit after worker startup an explicit retirement path, including interruption during the initial wait, grace wait, and session-cleanup failure.
3. Request workload cancellation, safely retire the profiling session, perform a bounded grace join, and propagate cancellation with caller interruption preserved/restored.
4. Report and retain an explicit lifecycle owner for any surviving worker rather than silently losing it; do not use forced thread termination.

## Evidence and failure scenario

Static review on 2026-09-26; not yet runtime-reproduced:

- `ProfilerService.kt:68–108`, especially line 84: `worker.join(...)` is unguarded against caller interruption. The explicit `worker.interrupt()` occurs only in the elapsed-time timeout branch.
- `session.use` closes the profiling session on this exceptional exit but does not cancel the workload.
- A workload blocked in `CountDownLatch.await()` can remain alive after the caller is interrupted. It can continue side effects and, when it inherits non-daemon status, prevent JVM exit.

## Acceptance criteria and validation

- Interrupt a caller only after the workload has signaled it is running; assert workload interruption and termination without sleep-based coordination.
- Exercise interruption during grace handling and a session-cleanup exception; neither may bypass workload retirement.
- Exercise an interruption-ignoring workload with an explicit test release mechanism: cleanup returns within its budget, reports the survivor, and retains ownership until it exits. Ensure the test itself leaves no live worker.
- Preserve primary cancellation/fatal identity and attach cleanup failures without losing them; preserve permanent-filter pass-through shutdown semantics.
- Existing elapsed-time timeout behavior remains covered by `ProfilerServiceTest`. Run focused service tests, `:profiler:test`, and the merge gate.

## Related work and boundaries

Residual cancellation gap after [bounded blocking waits](resolved/issue-20260823-172000-bound-blocking-waits.md); the elapsed-time timeout already exists. Read `../designs/core/notification-liveness-contract.md` before changing cleanup order. Keep the public profiling API compatible; expand declared scope before changing another lifecycle owner.

---
## Repository-review revalidation — 2026-11-04

[PN05-03](../reviews/2026-11-04-repository-review-findings.md#pn05-03) remains live.
Test **caller interruption**, separately from elapsed timeout, with a held interrupt-resistant
workload. Retain its original cancellation/physical-retirement owner and truthful incomplete
outcome; notification deadlines cannot complete arbitrary Java work. No duplicate issue or
historical cold-network diagnosis is implied.

## Resolution (2026-12-13)
- Updated `ProfilerService.profile(...)` and `ProfilerService.shutdown()` in `profiler/src/main/kotlin/io/mazewall/profiler/api/ProfilerService.kt` with a unified `retireWorker(...)` path handling caller `InterruptedException`, elapsed timeouts, and wait `Error`s: closes the session first via `closeWithResult()`, unconditionally interrupts the worker, runs a monotonic `System.nanoTime()` grace-join loop resilient to further caller interrupts, preserves primary throwables with suppressed cleanup/worker failures, restores caller interruption, and tracks live interrupt-resistant workers in `survivingWorkers` until termination so `shutdown()` reports `Incomplete` while any survivor stays alive.
- Added latch-coordinated TDD tests in `profiler/src/test/kotlin/io/mazewall/profiler/ProfilerServiceTest.kt` covering blocked-worker cancellation, suppressed `errno=13` cleanup failure preservation, and bounded survivor tracking + cleanup after release.
- Verified with `./gradlew :profiler:test --tests io.mazewall.profiler.api.ProfilerServiceTest :profiler:ktlintCheck :profiler:detektMain :profiler:checkKotlinAbi --console=plain` (`BUILD SUCCESSFUL`).

---
<!-- id: issue-20260926-121505-981-cancel-profiling-workloads-when-the-calling-thread  file: issue-20260926-121505-981-cancel-profiling-workloads-when-the-calling-thread.md -->
