---
title: "LiveListenerHandler permanent SupervisorOwnedFd leak on timeout, LandlockState fatal Error demotion, ConfinedHelperControl Ready-before-seal race, and TraceeAuthorityNotificationWork CompletionException"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/LiveListenerHandler.kt,enforcer/src/main/kotlin/io/mazewall/landlock/LandlockState.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/ConfinedHelperControl.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/TraceeAuthorityNotificationWork.kt"
target_symbols:
  - "LiveListenerHandler,LandlockSession,ConfinedHelperControl,TraceeAuthorityNotificationWork"
open_questions: false
---

# [HIGH] LiveListenerHandler permanent SupervisorOwnedFd leak on timeout, LandlockState fatal Error demotion, ConfinedHelperControl Ready-before-seal race, and TraceeAuthorityNotificationWork CompletionException

**Context:** LiveListenerHandler.failHelperRead and post-read exceptions skip cancelling/disposing late helper descriptors (permanently leaking FDs); LandlockState.tryApplyRuleset catches Error and returns Rejected while subordinating fatal close Errors via addSuppressed; ConfinedHelperControl publishes Ready before onSealed installs daemon Seccomp/Landlock; TraceeAuthorityNotificationWork throws raw CompletionException.

**Needed:** Cancel and attach a whenComplete retirement disposer on all AwaitHelperRead exit paths plus rollback in handleOpenedDescriptor, rethrow Error and use CleanupFailures.merge in LandlockState, seal daemon before publishing Ready in ConfinedHelperControl, and handle exceptional futures cleanly in TraceeAuthorityNotificationWork.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` supervisor & Landlock lifecycle)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/internal/supervisor/` & `LandlockState.kt`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `LiveListenerHandler.kt:175-184, 299-352, 420-442`: `failHelperRead()` sets `phase = WorkPhase.Finished()` without cancelling `state.exchange.result` or registering a `whenComplete` disposer (so when `ConfinedHelperJob.done()` later completes `read.result` with an opened `SupervisorOwnedFd`, `complete(...)` returns `true` and leaks the FD permanently); `handleOpenedDescriptor` also leaks `descriptor` if `validatePostRead` throws.
- `LandlockState.kt:323, 327-374`: `tryApplyRuleset` catches `Error` and returns `LandlockApplyResult.Rejected` instead of rethrowing, and `interpretTerminalEffects` calls `kept.addSuppressed(closeFailure)` instead of `CleanupFailures.merge`.
- `ConfinedHelperControl.kt:290-341`: sets `controlSession = ControlSession.Ready(...)` under `gate`, releases `gate`, and only *then* calls `onSealed.invoke()` + `daemonSealed.set(true)`, letting concurrent `acceptLiveListener` calls enter before daemon Seccomp/Landlock is installed.
- `TraceeAuthorityNotificationWork.kt:70-77, 112-118`: calls `.join()` without checking `isCancelled || isCompletedExceptionally`, leaking raw `CompletionException`.

### Implementation Blueprint
1. Extract `cancelAndDisposeHelperRead(state: WorkPhase.AwaitHelperRead)` in `LiveListenerHandler` (`cancel(false)` + `whenComplete` retiring any late `Opened` descriptor) and invoke on timeout, `poll()` throw, and `retire()`; wrap `handleOpenedDescriptor` in `ResourceRetirement.runWithRollback`.
2. In `LandlockState.tryApplyRuleset`, rethrow `Error` after terminal cleanup and fold close errors via `CleanupFailures.merge`.
3. Add an intermediate `Sealing` state in `ConfinedHelperControl` so `onSealed.invoke()` and `daemonSealed.set(true)` complete **before** `ControlSession.Ready` is published.
4. Handle cancelled/exceptional futures in `TraceeAuthorityNotificationWork` by returning `terminal(SupervisorReplyEffect.Error(), NotifResult.TERMINATE)`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `LiveListenerHandler.kt`, `LandlockState.kt`, `ConfinedHelperControl.kt`, `TraceeAuthorityNotificationWork.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-649-livelistenerhandler-permanent-supervisorownedfd-leak-on  file: issue-20261225-021605-649-livelistenerhandler-permanent-supervisorownedfd-leak-on.md -->
