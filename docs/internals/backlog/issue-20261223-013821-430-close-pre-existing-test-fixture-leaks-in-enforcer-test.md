---
title: "Close pre-existing test fixture leaks in :enforcer:test"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Close pre-existing test fixture leaks in :enforcer:test

**Context:** Tightening `NativeArenaSuiteLeakListener` in Round 2 Wave C surfaced pre-existing test-fixture leaks in `:enforcer:test` (while `:platform`, `:profiler`, `:portals:*`, and `:sbob:*` all pass with all 6 leak gates hard-fail). During Wave C, `SupervisorDaemonEngine` was made `AutoCloseable` and `seccomp-conn` x2 leaks were eliminated, along with leaks in `LiveDispatcherB7QualificationTest`, `LiveDaemonHandoffTest`, `ConfinedHelperControlTest`, `SupervisorDaemonEngineTest`, `SupervisorDaemonSharedStateTest`, `SupervisorSocketSessionTest`, `MazewallProcessUnitTest`, `SealedSpawnerServerAndClientTest`, `SealedHelperPreparationAndCeilingTest`, `SupervisorSocketUtilsTest`, and `MockNativeEngine`.

**Status update (Wave 4B PR 4):**
- `:platform` `NativeChildHandle` now exposes `public fun close() = closeAllStreams()` (keeping `Retireable` without `AutoCloseable` to avoid `MissingUseCall` detekt failures in untouched `:enforcer` callers `SocketHelperProcess.kt:294,374`), and `InheritedFdChildProcessTest` closes handles via `child.close()` in `finally`.
- Inspection of `SubprocessPipeStreams.kt` / `SubprocessSocketStreams.kt` confirmed that `SubprocessPipeInputStream` / `SubprocessPipeOutputStream` / `SubprocessSocketChannel` already mark `explicitClose = true` on `close()` / `retire()`, and `stdout`/`stderr` pipes intentionally remain open past child exit to preserve `process.waitFor(); readAllBytes()`. The remaining `SubprocessPipeCleaner` GC rescues (`458` in `:enforcer:integrationTest`, `4` in `:enforcer:test`, `1` in `:portals:runtime:integrationTest`) therefore originate from callers in `:enforcer` / `:portals` (`SubprocessLauncher`, `SealedSpawnerClient`, `RealSandboxedProcess`) not invoking `close()`/`retire()` on process teardown, which was out of scope for this `:platform`-only PR.
- No `mazewall.leakAudit.*=false` opt-outs were removed yet; `enforcer/build.gradle.kts` and `portals/runtime/build.gradle.kts` remain unchanged.

**Status update (Wave 4D PR 3):**
- `:portals:runtime:integrationTest` passes with all 6 leak gates hard-fail.
- `:enforcer:integrationTest` passes with all 6 leak gates hard-fail (`458 -> 0` `SubprocessPipeCleaner` GC rescues after closing `MazewallProcess` handles in `MazewallProcessLifecycleIntegrationTest`, `MazewallProcessSecurityIntegrationTest`, and `MazewallProcessProxyChannelIntegrationTest`). `mazewall.leakAudit.gcRescues=false` removed from both `configureEnforcerSuite` and `tasks.test`.
- `:enforcer:test` GC rescues reduced `4 -> 0` (`SealedSpawnerServerAndClientTest`, `SealedHelperPreparationAndCeilingTest`). `LiveAuthorizationFlowTest.PreparedStage2Target.close()` now retires `sessionFuture.get()`, `plan`, and `resources`; `LiveDispatcherB7QualificationTest.B7DaemonRelay.close()` now tracks and closes accepted sockets; `LandlockFailureModeTest` closes all 3 `Landlock.createRuleset(...)` FDs.
- `ResourceLeakGuard` now prints `SubprocessPipeCleaner.drainGcRescueTestNames()` on GC rescues.
- Remaining scoped opt-outs in `enforcer/build.gradle.kts` `tasks.test`: `mazewall.leakAudit.threads=false` (`25 mazewall-manager-*`, `34 supervisor-socket-slot-0`) and `mazewall.leakAudit.fds=false` (to re-enable after the remaining `2 EventFdCompletionWakeup` leaks and thread leaks are closed).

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

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`SubprocessPipeStreams` / `NativeChildHandle`) + Agent-Enforcer-Runtime-API (`:enforcer:test` fixtures & `enforcer/build.gradle.kts`)
- **Execution Phase:** Phase A (`SubprocessPipeCleaner` root fix in `:platform`) -> Phase B (remove `mazewall.leakAudit.*=false` in `enforcer/build.gradle.kts` & `portals/runtime/build.gradle.kts`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Implementation Blueprint
1. Record allocating JUnit `currentTestDisplayName` in `FdEpoch.LiveOwnedDescriptor` and `PipeReadinessCoordinator`/`SocketReadinessCoordinator` when `mazewall.leakAudit=true` for exact single-run attribution.
2. Deterministically close registered child stdio streams on process teardown in `NativeChildHandle.close()` / `RealSubprocessChannel` (eliminating the `458 + 4 + 1` `SubprocessPipeCleaner` GC rescues at the root).
3. Close/retire `PreparedResourceSet`, `SocketHelperPool` (`supervisor-socket-slot-0`), and `OwnedRuntimeTestBase` fixtures in `:enforcer:test` (greatly simplified once `issue-20261225-021607-171` collapses the 3 acquisition stacks), then delete `mazewall.leakAudit.{threads,fds,gcRescues}=false` from `enforcer/build.gradle.kts:119, 385-387` and `portals/runtime/build.gradle.kts:93, 149`.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:integrationTest :portals:runtime:integrationTest` with all 6 leak gates active and `git rm` this issue file in the resolving commit.

---
<!-- id: issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test  file: issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md -->
