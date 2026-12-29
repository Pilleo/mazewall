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

**Status:** PR #973 ships the eager `<clinit>` + carrier-migration scoring prewarm mitigation (`TestInspectorPrewarm`, `ActiveTaskRegistry.prewarmCarrierMigrationScoring()`) and `TestProfilerVtCarrierSwitchStressKernelTest` (with `-Dmazewall.vtStressIterations` forwarding and a 4 s stack-dump watchdog). Kept open because the PR #973 devbox kernel lacks Landlock ABI v1+/Yama; remains open until 200 live `D_LC1` HikariCP/H2 TCP runs and 3 consecutive multi-track matrix runs confirm 0 `INSPECTION_TIMEOUT`.

---
<!-- id: issue-20261229-023930-174-testprofiler-rare-5-s-inspection-stall-in-vt-carrier-swi  file: issue-20261229-023930-174-testprofiler-rare-5-s-inspection-stall-in-vt-carrier-swi.md -->
