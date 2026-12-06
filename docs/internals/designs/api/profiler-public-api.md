---
title: "Profiler Public API Target"
scope: "profiler"
critical_syscalls: ["seccomp", "ioctl", "process_vm_readv"]
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/Profiler.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/ProfilingResult.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/BillOfBehavior.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/iterative/IterativeProfiler.kt"
keywords: ["public-api", "profiling", "coverage", "session-lifecycle"]
---

# Profiler Public API Target

## Current Strengths

`Profiler.profile { workload() }` is concise, preserves the workload result, and connects observations to `BillOfBehavior`, policy generation, DSL and JSON output.

## Confirmed Gaps

### Session Ownership

USER_NOTIF runtime ownership lives in `ProfilerService` and `ProfilerSession`. Independent services isolate dependencies, listeners, TIDs, buffers and cleanup outcomes. The static `Profiler` API delegates to one default service. Its `shutdown()` drains current sessions into pass-through while preserving the daemon for installed filters and allowing later sessions. The executor wrapper still exposes mutable recent logs. A public executor-session ownership API remains a separate proposal. Iterative profiling retains its separate registration model.

`ProfilerExecutorWrapper.snapshot()` now returns an immutable `ProfilingResult<Unit>` containing
both behavior and collector coverage. All submission methods install collection before entering a
user task. Wrapper shutdown stops admission and requests asynchronous collector retirement after
the executor terminates. Wait for `awaitTermination` before consuming a final snapshot. Its timeout
covers both executor termination and collector cleanup. Early service shutdown cuts off collection and
leaves coverage incomplete, even if accepted work later ends. A retired wrapper that never attempted
collection contributes an empty drained snapshot. `compileBillOfBehavior()` carries no completeness proof by itself.
Completeness requires an explicit normal stream-terminal record, successful
collector consumption, physical thread retirement and successful cleanup.
An observed producer exit can supply that record; bare EOF cannot. Session
leases prevent concurrent JVM child-retirement hooks from killing the daemon
before application shutdown drains its sessions, within a finite 30-second wait.

USER_NOTIF CONNECT captures bounded socket-address evidence in its owned helper
and emits the existing typed `ProfileObservation.Connect` only after decoding.
Legacy, unsupported, denied and partial inspections remain incomplete. These
addresses describe requested arguments in the observed thread scope, not an
approved destination or coverage of future paths.

### Strategy Selection

USER_NOTIF, iterative Landlock and descendant `strace` profiling have separate entry points and different limitations. A facade should accept `ProfileStrategy.AUTO`, select only a compatible strategy, and record the selected strategy and reason. It must never silently claim equivalent coverage between strategies.

### Confidence and Coverage

A dynamic trace cannot produce an “exact” policy. `ProfilingResult` should include a structured coverage report containing:

- thread or process scope;
- child-process and background-thread coverage;
- io_uring visibility;
- filesystem argument resolution quality;
- stack-attribution status;
- environment tuple and runtime versions;
- warnings, dropped events and incomplete shutdown/drain state.

### Behavioral Domain Model

`BillOfBehavior` should expose typed paths, syscall observations, executions and network observations rather than raw strings or engine-level `TraceEvent` keys. Its serialized schema and README examples must agree; documentation currently advertises `networkEndpoints`, which the data class does not expose.

### Proposed Shape

```kotlin
MazewallProfiler.open(ProfileOptions(strategy = ProfileStrategy.AUTO)).use { session ->
    val result = session.profile { workload() }
    result.value
    result.behavior
    result.coverage
    val policy = result.toPolicy()
}
```

Executor profiling should return a closeable `ProfilingExecutorSession` that owns its executor or explicitly adopts a dedicated one. Snapshots should be immutable:

```kotlin
session.snapshot(): ProfilingResult<Unit>
```

## Failure Semantics

Profiler setup, event loss, daemon failure and incomplete drain must be typed outcomes. A partial result may be returned only when explicitly requested and must carry `complete = false`; it must never be emitted as an enforcement-ready policy without an explicit override.

## Persisted Complete-Profile Evidence

`ProfilingResult.toProfileDocumentJson()` persists a versioned `ProfileDocument` that contains
both its `BillOfBehavior` and the measured `ProfilingCoverage`. `ProfileDocument.fromJson(...)`
is the only decoder for this format. The standalone Portal diagnostics launcher
uses the Profiler converter directly for `--complete-profile`. It requires
complete measured coverage and rejects plain SBoB JSON,
the removed `mazewallComplete` marker, legacy formats, and incomplete results.
The document is operator-controlled evidence without a signature.
