---
title: "Close pre-existing test fixture leaks in :enforcer:test"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Close pre-existing test fixture leaks in :enforcer:test

**Context:** Tightening `NativeArenaSuiteLeakListener` in Round 2 Wave C surfaced pre-existing test-fixture leaks in `:enforcer:test` (while `:platform`, `:profiler`, `:portals:*`, and `:sbob:*` all pass with all 6 leak gates hard-fail). During Wave C, `SupervisorDaemonEngine` was made `AutoCloseable` and `seccomp-conn` x2 leaks were eliminated, along with leaks in `LiveDispatcherB7QualificationTest`, `LiveDaemonHandoffTest`, `ConfinedHelperControlTest`, `SupervisorDaemonEngineTest`, `SupervisorDaemonSharedStateTest`, `SupervisorSocketSessionTest`, `MazewallProcessUnitTest`, `SealedSpawnerServerAndClientTest`, `SealedHelperPreparationAndCeilingTest`, `SupervisorSocketUtilsTest`, and `MockNativeEngine`.

**Status update (Round 3 PR 4):**
- `:portals:runtime:integrationTest` now runs with `mazewall.leakAudit.fds=true` hard-fail (**0 FD leaks** after `PortalWorkerLaunchHandle.closeStreams()`). Only `1` `SubprocessPipeCleaner` GC rescue remains, so `gcRescues=false` is still scoped on `configurePortalIntegrationSuite()` and `isolatedLauncherQualification`.
- `:portals:codegen:functionalTest` narrowed from `mazewall.leakAudit=false` to `mazewall.leakAudit.descendants=false` (only TestKit daemons remain opted out).
- `:enforcer:integrationTest` still reports `458` `SubprocessPipeCleaner` GC rescues (`401 + 15 + 42` across executors 435–437; `SubprocessPipeCleaner.recordGcRescue()` is called from both `SubprocessPipeStreams.kt` and `SubprocessSocketStreams.kt`).
- `:enforcer:test` still has the 4 known buckets below (threads, FDs, GC rescues); `NativeArena`, `NativeMapping`, and descendant-process leak checks remain hard-fail.

Remaining findings in `:enforcer:test` (2 executors; executor 742 passed cleanly):
- Executor 745:
  - `1,758` real `OwnedFileDescriptor`s adopted via `PreparedResourceSet.capture` -> `PreparedPath.open`.
  - `25` live `mazewall-manager-108..132` threads from tests with unsettled synthetic `ScopingPreparation.State` where `ManagedRuntime.drain()` returns `Incomplete` without calling `manager.shutdown()`.
  - `1` live `supervisor-socket-slot-0` thread from an unclosed `SocketHelperPool`.
- Executor 746:
  - `84` real `OwnedFileDescriptor`s adopted via `OwnedRuntimeTestBase.installDirectClaimNativeBoundary` -> `PreparedPath.TrackedOPathSlot.open`.
  - `4` unclosed descriptors rescued by `SubprocessPipeCleaner` GC fallback.

**Needed:**
1. Record the owning test class in `NativeArenaSuiteLeakListener` / `FdEpoch` (when `mazewall.leakAudit=true`) to pinpoint each remaining fixture without guesswork.
2. Close every remaining leaked `PreparedResourceSet`, `PreparedPath`, `ManagedRuntime`, `SocketHelperPool`, and `SubprocessPipe*` / `SubprocessSocketStreams` stream across `:enforcer:test`, `:enforcer:integrationTest` (458 GC rescues), and `:portals:runtime:integrationTest` (1 GC rescue).
3. Remove the remaining `systemProperty("mazewall.leakAudit.*", "false")` opt-outs from `enforcer/build.gradle.kts` (`configureEnforcerSuite` and `tasks.named<Test>("test")`) and `portals/runtime/build.gradle.kts` (`gcRescues`), and verify all 6 gates pass hard-fail.

---
<!-- id: issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test  file: issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md -->
