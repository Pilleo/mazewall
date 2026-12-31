---
title: "TestProfiler: SyscallFault writeFromStack returns FAULT_NOT_TRIGGERED on Panama FFM pipe write (NuProcess)"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] TestProfiler: SyscallFault writeFromStack returns FAULT_NOT_TRIGGERED on Panama FFM pipe write (NuProcess)

**Context (Problem):** During Tier 4 testing against `com.zaxxer:nuprocess:4.0.0`, `TestProfiler.withFault` using either `SyscallMatchers.nonStdioWriteFromStack("com.zaxxer.nuprocess")` or `SyscallMatchers.writeFromStack("com.zaxxer.nuprocess")` together with `includeUnboundThreads(true)` failed with `FaultNotTriggeredException` (`FAULT_NOT_TRIGGERED`) even though `strace` confirmed `write(9, ...)` executed on the `ProcessEpoll` thread.

**Evidence:**
- Recorded in `docs/internals/research/oss-bug-hunt-findings-tier4.md` (`T4-9C`, `nuprocess-4.0.0` / `2bd5afe`):
  - Run 1 (`SyscallMatchers.nonStdioWriteFromStack("com.zaxxer.nuprocess")` + `includeUnboundThreads(true)`): `FaultNotTriggeredException` (`FAULT_NOT_TRIGGERED`).
  - Run 2 (`SyscallMatchers.writeFromStack("com.zaxxer.nuprocess")` + `includeUnboundThreads(true)`): `FaultNotTriggeredException` (`FAULT_NOT_TRIGGERED`).
  - External `strace` confirmed the `ProcessEpoll` thread issued `write(9, ...)` (`stdoutBytes=16384`), ruling out "syscall never reached kernel".
  - Upstream `BasePosixProcess.java:416-423` writes stdin via Panama FFM downcalls (`FfmSupport.java:97,107`, `NuKernel32.java:39`; `JVM_EFFECT_FFI_DOWNCALL=true` in `Tier4XrayHuntTest`), has swapped `EAGAIN` comments (`11 /*EAGAIN on MacOS*/ || 35 /*EAGAIN on Linux*/`), divides `availability /= 4`, and silently closes `stdin` on `EPIPE`.
- Mazewall paths involved:
  - `testing/src/main/kotlin/io/mazewall/testing/api/SyscallBarrier.kt:241,282` (`SyscallMatchers.writeFromStack`, `SyscallMatchers.nonStdioWriteFromStack`).
  - `testing/src/main/kotlin/io/mazewall/testing/api/SyscallFault.kt:94,142` (`includeUnboundThreads` mapping to `onlyWithinScopeTasks`).
  - `testing/src/main/kotlin/io/mazewall/testing/internal/testing/SyscallFaultCoordinator.kt:149-199` (`FaultNotTriggeredException` diagnostic path, `observedCandidateSyscalls`, `nonMatchingNearMisses`, `lastNearMissOrigin`, `staleDrops`).

**Proposed Investigation / Fix:**
- Capture `FaultNotTriggeredException` near-miss fields (`candidates`, `skipped`, `staleDrops`, `nearMisses`, `lastNearMissPreview`, `lastNearMissOrigin`) for a minimal Panama FFM `write(2)` downcall running on a pre-existing unbound background thread (such as `ProcessEpoll`).
- Check whether `ActiveTaskRegistry` thread resolution or stack-trace capture misses or misclassifies frames across Panama FFM downcalls when `includeUnboundThreads(true)` is set, or whether `SyscallFaultCoordinator` treats pipe `write(9, ...)` differently from socket/file writes.
- Fix the matching or frame-capture gap without weakening fail-closed `FaultNotTriggeredException` semantics.

**Acceptance Criteria:**
- Kernel regression test injecting `EPIPE`/`EAGAIN` via `SyscallMatchers.writeFromStack` and `SyscallMatchers.nonStdioWriteFromStack` (with `includeUnboundThreads(true)`) against a Panama FFM `write(2)` pipe call on a pre-existing background thread triggers the fault deterministically.
- Existing `SyscallFaultCoordinatorTest` and `SyscallBarrierCoordinatorTest` cases remain green.

---
<!-- id: issue-20261231-112632-410-testprofiler-syscallfault-writefromstack-returns-fault-n  file: issue-20261231-112632-410-testprofiler-syscallfault-writefromstack-returns-fault-n.md -->
