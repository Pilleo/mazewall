---
title: "TestProfiler: rare 5 s inspection stall in VT carrier-switch scenario (INSPECTION_TIMEOUT)"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] TestProfiler: rare 5 s inspection stall in VT carrier-switch scenario (INSPECTION_TIMEOUT)

**Context:** During a full multi-track benchmark matrix run, the virtual-thread carrier-switch I/O boundary scenario (`D_LC1_vt_carrier_switch_fp`) hit a single rare 5 s inspection stall that now fails closed with `ViolationRule.INSPECTION_TIMEOUT` (`5307.4 ms`, 2 expired non-futex notifications, 0 `FD_LEAK_DETECTED`).

- **Scenario:** A virtual thread acquires a HikariCP/H2 TCP connection, executes a query, calls `LockSupport.parkNanos(15 ms)` to encourage carrier migration, and executes a second query under `forbidConcurrentFdSharing` and `forbidOrphanedAsyncIo` (200 ms grace window).
- **Frequency:** 1 occurrence during the full matrix run; 0/59 standalone runs (9 plain + 30 with thread-dump watchdog + 20 in the stress gate: avg `307.5 ms`, max `356.6 ms`, 0 stalls).
- **Predates v2:** Before v2, the same scenario stalled for `6,264.1 ms` without expiring notifications cleanly (and previously emitted spurious `FD_LEAK_DETECTED` violations). v2 now surfaces the stall fail-closed as `INSPECTION_TIMEOUT` and eliminates the spurious FD leaks.
- **Thread-dump summary:** No stall occurred during the 30-run watchdog sweep or the 20-run `jcmd` stress gate (`Thread.print -l` and `Thread.dump_to_file -format=text`), so no stall dump was captured yet.
- **Suspected areas:**
  - Lock contention or `<clinit>` wait on the `mazewall-test-inspector` thread when handling a syscall during carrier handoff.
  - Virtual-thread stack capture or task-state lookup inside `ActiveTaskRegistry` / `LiveStackCorrelator` under host scheduling pressure.

**Needed:**
- Reproduce under CPU load or a tight loop with `jcmd Thread.print -l` and `Thread.dump_to_file -format=text` captured if a run exceeds 4 s.
- Identify the blocking frame on `mazewall-test-inspector`, `mazewall-test-stack-sampler`, `main`, and the virtual thread / carrier, and fix the root cause without weakening the 5 s fail-closed expiry.
- **Acceptance criteria:** 0 `INSPECTION_TIMEOUT` occurrences across 200 standalone runs of `D_LC1_vt_carrier_switch_fp` and 3 consecutive full multi-track matrix runs.

**Status:** PR #973 ships the eager `<clinit>` + carrier-migration scoring prewarm mitigation (`TestInspectorPrewarm`, `ActiveTaskRegistry.prewarmCarrierMigrationScoring()`) and `TestProfilerVtCarrierSwitchStressKernelTest` (with `-Dmazewall.vtStressIterations` forwarding and a 4 s stack-dump watchdog). Follow-up fix (`fix/test-profiler-prewarm-and-expiry-diagnostics`, prompted by an `iter=0` `INSPECTION_TIMEOUT x3` flake on PR #999 `job/163089187340` where the 15 s cold-start watchdog suppressed stack dumps) closes the remaining `TestInspectorPrewarm` cold paths (`IoBoundaryEvaluator.createHandler`/`inspectAndEvaluate`, `readSocketTarget`, `readSecondaryPathOperand`, `FdDescriptorTable` peer/refresh cases, and cross-module helpers), propagates `(tid, syscall, nr)` on `SupervisorEvent.InspectionExpired` / `INSPECTION_TIMEOUT`, and arms the 4 s in-scope watchdog on `iter=0` once `assertIoBoundary` enters its body. Kept open until 200 live `D_LC1` HikariCP/H2 TCP runs and 3 consecutive multi-track matrix runs confirm 0 `INSPECTION_TIMEOUT`.
**Status:** PR #973 ships the eager `<clinit>` + carrier-migration scoring prewarm mitigation (`TestInspectorPrewarm`, `ActiveTaskRegistry.prewarmCarrierMigrationScoring()`) and `TestProfilerVtCarrierSwitchStressKernelTest` (with `-Dmazewall.vtStressIterations` forwarding and a 4 s stack-dump watchdog). Task 3 adds verified 15-char `TASK_COMM_LEN` carrier caching (only when `sampledScore == SCORE_NATIVE_SYSCALL` on an unmapped truncated prefix) and bounded `CANDIDATE_PROBE_TIMEOUT_MS = 15L` per-candidate probing in `ActiveTaskRegistry` / `LiveStackCorrelator` (plus `ConnectResolution.Failed`/`NotApplicable`/`Reason` prewarm in `TestInspectorPrewarm`). Kept open because the PR #973 devbox kernel lacks Landlock ABI v1+/Yama; remains open until 200 live `D_LC1` HikariCP/H2 TCP runs and 3 consecutive multi-track matrix runs confirm 0 `INSPECTION_TIMEOUT`.
**Root cause & fix (`fix/test-profiler-jimage-safepoint-deadlock`, CI run `52757949721`):** Reproduced locally on 3/6 workers (`taskset -c 0-1`, `-Xmx128m`) with `-Xlog:safepoint=info,gc=info` and 2/4 workers with `strace -f -y -T -e trace=pread64`: a circular HotSpot safepoint deadlock where lazy JDK classloading calls `libjimage.so` `pread64` on `${java.home}/lib/modules` in `_thread_in_vm` (not safepoint-safe), freezes inside `seccomp_unotify`, blocks a `G1CollectForAllocation` or `ThreadDump` safepoint (`Reaching safepoint: 5.03s`, `Threads: 1 runnable`), and prevents the in-process Java thread `mazewall-test-inspector` from replying until the 5 s daemon deadline expires. Fixed out-of-process via parent-discovered `jimageFd` (`JimageFdDiscovery`, pre-`TSYNC` + post-`TSYNC` re-verification because Landlock `hook_ptrace_access_check` blocks daemon reads of `/proc/<parentPid>/fd/<fd>`) + kernel cBPF revocation rules (`close`/`dup2`/`dup3`/`close_range` without `CLOSE_RANGE_CLOEXEC`) + `JimageFdTracker` checking `/proc/<parentPid>/task/<tid>/status` (fail-closed on forked children/errors; `openat`/`read`/`pwrite64`/`mmap` and all `.jar`/app reads stay inspected). Also adds `VM Periodic Ta.*` to `LiveStackCorrelator.jvmHousekeepingCommRegex`. Kept open until 200 live `D_LC1` HikariCP/H2 TCP runs and 3 consecutive multi-track matrix runs confirm 0 `INSPECTION_TIMEOUT`.

---
<!-- id: issue-20261229-023930-174-testprofiler-rare-5-s-inspection-stall-in-vt-carrier-swi  file: issue-20261229-023930-174-testprofiler-rare-5-s-inspection-stall-in-vt-carrier-swi.md -->
