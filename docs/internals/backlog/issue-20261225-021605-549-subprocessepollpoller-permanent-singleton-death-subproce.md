---
title: "SubprocessEpollPoller permanent singleton death, SubprocessReaper waitFor deadlock, SubprocessSocketStreams leaked epoll mask, InheritedFdChildProcess rollback leaks, and SharedSegment raw address escape"
severity: "HIGH"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/subprocess/SubprocessEpollPoller.kt,platform/src/main/kotlin/io/mazewall/platform/subprocess/SubprocessReaper.kt,platform/src/main/kotlin/io/mazewall/platform/subprocess/SubprocessSocketStreams.kt,platform/src/main/kotlin/io/mazewall/platform/subprocess/InheritedFdChildProcess.kt,platform/src/main/kotlin/io/mazewall/ffi/internal/RealNativeEngine.kt"
target_symbols:
  - "SubprocessEpollPoller,SubprocessReaper,SubprocessSocketStreams,InheritedFdChildProcess,RealNativeEngine"
open_questions: false
---

# [HIGH] SubprocessEpollPoller permanent singleton death, SubprocessReaper waitFor deadlock, SubprocessSocketStreams leaked epoll mask, InheritedFdChildProcess rollback leaks, and SharedSegment raw address escape

**Context:** Uncaught RuntimeException kills shared SubprocessEpollPoller permanently while sharedRef keeps returning it; SubprocessReaper fails to re-arm EPOLLONESHOT or complete exitFuture on lock/waitid error; SubprocessSocketStreams leaks kernel epoll interest on InterruptedException and throws IllegalStateException from java.io streams; InheritedFdChildProcess leaks pipe ends/zombies on startup rollback; RealNativeEngine passes unpinned SharedSegment raw addresses.

**Needed:** Harden SubprocessEpollPoller loop isolation and fatal eviction, re-arm or fail exitFuture/close pidfd in SubprocessReaper, rearm epoll mask and throw IOException in SubprocessSocketStreams, add rollback close/waitid in InheritedFdChildProcess, and reject SharedSegment on raw-address syscall downcalls.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` subprocess & FFM engine)
- **Execution Phase:** Phase A (Immediate Parallel — `platform/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SubprocessEpollPoller.kt:168-254, 318-329`: uncaught `RuntimeException` (e.g. `RejectedExecutionException`) kills singleton `pollerThread` while `stopped == false` and `sharedRef` continues returning the dead poller, hanging all future `waitFor()` calls.
- `SubprocessReaper.kt:123-158, 191-215`: lock timeout or `waitid` exception logs and returns without re-arming `EPOLLONESHOT` or failing `exitFuture`, stranding `pidfd` and hanging `waitFor()` forever.
- `SubprocessSocketStreams.kt:162-165, 271-275, 396`: `InterruptedException` in `awaitReady` clears `readWaiter`/`writeWaiter` without calling `poller.rearm(...)`, and `withEpollStateLock` throws `IllegalStateException` instead of `IOException`.
- `InheritedFdChildProcess.kt:314-323, 361-389`: leaks sibling pipe end if `normalizeChildStdioFd` throws and leaves an unreaped zombie if `SubprocessReaper.attach` throws after `posix_spawn`.
- `RealNativeEngine.kt:45-60, 126-145`: passes raw `.address()` longs as `JAVA_LONG`, bypassing FFM `MemorySession` pinning if a `SharedSegment` is passed.

### Implementation Blueprint
1. Isolate per-callback/per-task `RuntimeException`s in `SubprocessEpollPoller.runLoop`; on fatal loop exit set `stopped = true`, CAS-clear `sharedRef`, and fail all active registrations.
2. Re-arm `EPOLLONESHOT` on transient lock/`EINTR` failure in `SubprocessReaper`, and complete `exitFuture` exceptionally + unregister/close `pidfd` on terminal error.
3. Call `poller.rearm` on `InterruptedException` and throw `IOException` on lock timeout in `SubprocessSocketStreams`.
4. Wrap `normalizeChildStdioFd` in `ResourceRetirement.runWithRollback` and call bounded `waitid(P_PID, childPid, WEXITED)` after `SIGKILL` on reaper-attach failure in `InheritedFdChildProcess`.
5. Reject `SharedSegment` inside `RawNativeTransfer` / raw-address syscall helpers (require `ConfinedSegment` or global arena, or use `ValueLayout.ADDRESS` downcalls).

### Module Boundary & Parallel-Agent Guardrails
- Touch only `platform/src/main/kotlin/io/mazewall/` and `:platform` tests.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :platform:check :platform:pitest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-549-subprocessepollpoller-permanent-singleton-death-subproce  file: issue-20261225-021605-549-subprocessepollpoller-permanent-singleton-death-subproce.md -->
