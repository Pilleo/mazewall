---
title: "Unify NonblockingUnixStream + Layouts.TIMESPEC, :platform sidecar main() shells, PosixSpawnCore, ResourceRetirement, ChildStartupTransaction, O_APPEND, and prune 5 non-FSM *Machine.kt files"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/networking/ConfinedHelperChannel.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/SealedSpawnerMain.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/ProfilerPreparationMain.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/DaemonRunner.kt,platform/src/main/kotlin/io/mazewall/platform/process/ChildStartupTransaction.kt,platform/src/main/kotlin/io/mazewall/ffi/LinuxFileUapi.kt,platform/src/main/kotlin/io/mazewall/platform/seccomp/daemon/SeccompDaemonMachine.kt"
target_symbols:
  - "ConfinedHelperChannel,SealedSpawnerMain,ProfilerPreparationMain,ChildStartupTransaction,DecodedOpenFlags"
open_questions: false
---

# [MEDIUM] Unify NonblockingUnixStream + Layouts.TIMESPEC, :platform sidecar main() shells, PosixSpawnCore, ResourceRetirement, ChildStartupTransaction, O_APPEND, and prune 5 non-FSM *Machine.kt files

**Context:** ConfinedHelperChannel re-implements AF_UNIX poll/sendmsg/recvmsg and defines a rogue struct timespec outside io.mazewall.ffi.Layouts; SealedSpawnerMain/ProfilerPreparationMain copy-paste 100-LOC epoll loops; SupervisorDaemon/RealDaemonRunner duplicate USER_NOTIF shells; SocketCleanup/CleanupCollector duplicate ResourceRetirement; ChildStartupTransaction uses 3 nested FSMs around pure CleanupFailures.merge; DecodedOpenFlags.isWrite omits O_APPEND; 5 *Machine.kt files are aliases or pure functions.

**Needed:** Expand NonblockingUnixStream using Layouts.TIMESPEC, extract SeqpacketSidecarLoop + SeccompDaemonMainShell + PosixSpawnCore, fold SocketCleanup/CleanupCollector/ConfinedHookState into ResourceRetirement/ChildProcessResources, add OpenFlagBit.APPEND to DecodedOpenFlags.isWrite, and prune the 5 non-FSM *Machine.kt files.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` transport, sidecars, spawn, FSM helpers)
- **Execution Phase:** Phase A/B (`platform/` + sidecar `main()` callers)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `ConfinedHelperChannel.kt:415`: defines a rogue `MemoryLayout.structLayout` for `struct timespec` outside `io.mazewall.ffi.Layouts` and re-implements `AF_UNIX` `poll`/`send`/`recv`/`receiveDescriptor`.
- `SealedSpawnerMain.kt:82-261` & `ProfilerPreparationMain.kt:82-190`: verbatim 100-LOC `epoll` loop copy-paste (plus duplicate `ParentPidfd` and `lockNonDumpable` in `SealedSpawnerMain`); `SupervisorDaemon.kt` & `RealDaemonRunner.kt` duplicate `USER_NOTIF` daemon shells.
- `SocketCleanup.kt` & `CleanupCollector.kt` duplicate `ResourceRetirement`; `InheritedFdChildProcess.kt` & `SubprocessLauncher.kt` duplicate `posix_spawn` + pipe + reaper setup; `ChildStartupTransaction.kt:165-327` uses 3 nested FSMs (`ConfinedHookState`) around a 5-line `CleanupFailures.merge`.
- `LinuxFileUapi.kt:100-106`: `DecodedOpenFlags.isWrite` omits `OpenFlagBit.APPEND` (worked around in `OpenFlagsDecoder.kt:60`).
- 5 non-FSM `*Machine.kt` files: `SeccompDaemonMachine.kt` (8-LOC typealias), `TraceeAuthorityDecisionMachine.kt` (26-LOC 1-branch expression), `PortalReplacementMachine.kt` (sliding-window counter), `SupervisorNotificationMachine.kt` (stateless router), plus `ProfilerTraceListener.StartupCoordinator` (78-LOC 2-bit latch).

### Implementation Blueprint
1. Add deadline-aware `NonblockingUnixStream` `sendAll`/`recvExact`/`sendFd`/`recvFd` using `Layouts.TIMESPEC` in `:platform` and delete `ConfinedHelperChannel`'s rogue layout & transport loop.
2. Extract `SeqpacketSidecarLoop`, `SeccompDaemonMainShell`, and `PosixSpawnCore` in `:platform`; fold `SocketCleanup`/`CleanupCollector` into `ResourceRetirement` and `ConfinedHookState` into `ChildProcessResources`.
3. Add `OpenFlagBit.APPEND` to `DecodedOpenFlags.isWrite` (removing `OpenFlagsDecoder.kt:60`'s workaround).
4. Delete `SeccompDaemonMachine.kt`, simplify `TraceeAuthorityDecisionMachine` and `StartupCoordinator`, rename `PortalReplacementMachine` -> `RestartBudgetWindow` and `SupervisorNotificationMachine` -> `SupervisorNotificationRouter`, and add shared `StepOutcome<S, Eff>`.

### Module Boundary & Parallel-Agent Guardrails
- Coordinate internal `:platform` additions before updating `:enforcer`/`:profiler`/`:portals` callers.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew unitCheck kernelCheck updateArchitectureAtlas` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-635-unify-nonblockingunixstream-layouts-timespec-platform-si  file: issue-20261225-021607-635-unify-nonblockingunixstream-layouts-timespec-platform-si.md -->
