---
title: "CI/local test flakes and vacuous assertions across PortalAuditMonitor, WorkerPhysicalReceiptLifetime, SupervisorTerminalFailure, ProfilerStress, and ScopedBillOfBehavior tests"
severity: "HIGH"
status: "open"
dependencies: []
component: "build"
target_files:
  - "portals/runtime/src/test/kotlin/io/mazewall/portal/PortalAuditMonitorTest.kt,portals/runtime/src/test/kotlin/io/mazewall/portal/PortalAuditMonitorAndSessionTest.kt,portals/worker/src/integrationTest/kotlin/io/mazewall/portal/worker/WorkerPhysicalReceiptLifetimeTest.kt,enforcer/src/test/kotlin/io/mazewall/enforcer/supervisor/SupervisorTerminalFailureTest.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/ProfilerSession.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/ProfilerTraceListener.kt,profiler/src/freshJvmTest/kotlin/io/mazewall/profiler/ProfilerStressTest.kt,profiler/src/freshJvmTest/kotlin/io/mazewall/profiler/ScopedBillOfBehaviorTcpOnlyKernelTest.kt"
target_symbols:
  - "PortalAuditMonitorTest,WorkerPhysicalReceiptLifetimeTest,SupervisorTerminalFailureTest,ProfilerSession,ProfilerTraceListener,ProfilerStressTest"
open_questions: false
---

# [HIGH] CI/local test flakes and vacuous assertions across PortalAuditMonitor, WorkerPhysicalReceiptLifetime, SupervisorTerminalFailure, ProfilerStress, and ScopedBillOfBehavior tests

**Context:** PortalAuditMonitorTest leaks racing collector virtual threads; PortalAuditMonitorAndSessionTest omits reconnect assertions, races on StringBuilder, and leaks Files.walk; WorkerPhysicalReceiptLifetimeTest forwards -javaagent:jacocoagent.jar into a Landlock-confined child; SupervisorTerminalFailureTest uses a 50ms wall-clock deadline on non-timeout cases; ProfilerSession holds cleanupLock across sequential @Synchronized 5.5s Thread.join without socket SHUT_RDWR; ScopedBillOfBehaviorTcpOnlyKernelTest filters non-existent -$pid- JFR prefix.

**Needed:** Fix all 6 tests and parallelize lock-free ProfilerSession listener drain with shutdown(SHUT_RDWR) on join timeout.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Spring-Docs (or per-module owners in Phase A: `:portals`, `:enforcer`, `:profiler`)
- **Execution Phase:** Phase A (Immediate Flake Elimination)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `PortalAuditMonitorTest.kt:21, 30`: uses default `startCollector = true` without retiring sessions or calling `monitor.closed()`, leaking spinning virtual threads that race `monitor.lost(workerA)` against assertions.
- `PortalAuditMonitorAndSessionTest.kt:78-150`: never asserts `connections.get() == 2` or `secondConnRead` (`RESUME`), mutates unsynchronized `StringBuilder` across threads, omits `executor.awaitTermination`, and leaks `Files.walk(dir)` without `.use`.
- `WorkerPhysicalReceiptLifetimeTest.kt:20-90`: `JvmChildSpec` defaults to `JavaAgentSelection.All`, forwarding `-javaagent:jacocoagent.jar` into a Landlock-confined child whose shutdown hook fails writing `integrationTest.exec`; `LinkedBlockingQueue(64)` drops lines and `Thread.sleep(1000)` races `live-guest`.
- `SupervisorTerminalFailureTest.kt:104`: uses `Deadline.afterMillis(50)` on 3 non-timeout protocol-error cases.
- `ProfilerSession.kt:232-244` -> `ProfilerTraceListener.kt:430-523` -> `ProfilerStressTest.kt`: holds `cleanupLock` while sequentially calling `@Synchronized closeWithResult()` (`5.5s` `Thread.join` per listener) without `shutdown(socketFd, SHUT_RDWR)` to wake blocked native `read(2)`.
- `ScopedBillOfBehaviorTcpOnlyKernelTest.kt:55-58`: filters `"mazewall-sbob-jfr-$pid-"` when `JfrBackendImpl.kt:177` writes `"mazewall-sbob-jfr-"` (vacuous `0 == 0`).

### Implementation Blueprint
1. Pass `startCollector = false`, `.retireAfter`, and `monitor.closed()` in `PortalAuditMonitorTest`; use `CompletableFuture`/`BlockingQueue` + assert `RESUME` + `awaitTermination` + `Files.walk.use` in `PortalAuditMonitorAndSessionTest`.
2. Pass `javaAgents = JavaAgentSelection.None`, unbounded queue, and `CountDownLatch` in `WorkerPhysicalReceiptLifetimeTest`.
3. Use expired `Deadline` for `"timeout"` and `5_000ms` for protocol errors in `SupervisorTerminalFailureTest`.
4. Remove `@Synchronized` on `ProfilerTraceListener.closeWithResult()`, release `cleanupLock` before I/O/joins, broadcast `PASS_THROUGH_COMMAND_BYTE` then join concurrently, call `shutdown(socketFd, SHUT_RDWR)` on join timeout, assert `awaitTermination` + `shutdownNow()` in `ProfilerStressTest`, and fix the `"mazewall-sbob-jfr-"` prefix in `ScopedBillOfBehaviorTcpOnlyKernelTest`.

### Module Boundary & Parallel-Agent Guardrails
- Touch only the 6 named test files plus `ProfilerSession.kt` / `ProfilerTraceListener.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:test :portals:worker:integrationTest :enforcer:test --tests io.mazewall.enforcer.supervisor.SupervisorTerminalFailureTest :profiler:freshJvmTestFocused --tests io.mazewall.profiler.ProfilerStressTest :profiler:freshJvmTestFocused --tests io.mazewall.profiler.ScopedBillOfBehaviorTcpOnlyKernelTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-582-ci-local-test-flakes-and-vacuous-assertions-across-porta  file: issue-20261225-021607-582-ci-local-test-flakes-and-vacuous-assertions-across-porta.md -->
