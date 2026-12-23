---
title: "Close pre-existing test fixture leaks in :enforcer:test"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Close pre-existing test fixture leaks in :enforcer:test

**Context:** Tightening `NativeArenaSuiteLeakListener` in Round 2 Wave C surfaced pre-existing test-fixture leaks in `:enforcer:test` (while `:platform`, `:profiler`, `:portals:*`, and `:sbob:*` all pass with all 6 leak gates hard-fail). During Wave C, `SupervisorDaemonEngine` was made `AutoCloseable` and `seccomp-conn` x2 leaks were eliminated, along with leaks in `LiveDispatcherB7QualificationTest`, `LiveDaemonHandoffTest`, `ConfinedHelperControlTest`, `SupervisorDaemonEngineTest`, `SupervisorDaemonSharedStateTest`, `SupervisorSocketSessionTest`, `MazewallProcessUnitTest`, `SealedSpawnerServerAndClientTest`, `SealedHelperPreparationAndCeilingTest`, `SupervisorSocketUtilsTest`, and `MockNativeEngine`.

Remaining findings across 2 `:enforcer:test` executors (executor 742 passed cleanly):
- Executor 745:
  - `1,758` real `OwnedFileDescriptor`s adopted via `PreparedResourceSet.capture` -> `PreparedPath.open`.
  - `25` live `mazewall-manager-108..132` threads from tests with unsettled synthetic `ScopingPreparation.State` where `ManagedRuntime.drain()` returns `Incomplete` without calling `manager.shutdown()`.
  - `1` live `supervisor-socket-slot-0` thread from an unclosed `SocketHelperPool`.
- Executor 746:
  - `84` real `OwnedFileDescriptor`s adopted via `OwnedRuntimeTestBase.installDirectClaimNativeBoundary` -> `PreparedPath.TrackedOPathSlot.open`.
  - `4` unclosed descriptors rescued by `SubprocessPipeCleaner` GC fallback.

**Needed:**
1. Record the owning test class in `NativeArenaSuiteLeakListener` / `FdEpoch` (when `mazewall.leakAudit=true`) to pinpoint each remaining fixture without guesswork.
2. Close every remaining leaked `PreparedResourceSet`, `PreparedPath`, `ManagedRuntime`, `SocketHelperPool`, and `SubprocessPipe*` stream in `:enforcer:test`.
3. Remove the 3 temporary `systemProperty("mazewall.leakAudit.*", "false")` lines from `enforcer/build.gradle.kts` (`tasks.named<Test>("test")`) and verify `:enforcer:test` passes with all 6 gates hard-fail.

---
<!-- id: issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test  file: issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md -->
