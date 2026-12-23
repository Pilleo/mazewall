---
title: "Shrink ConcurrentMutableStateBudget exclusions by refactoring legacy concurrent coordinators into immutable sealed state machines"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Shrink ConcurrentMutableStateBudget exclusions by refactoring legacy concurrent coordinators into immutable sealed state machines

**Context:** `mazewall.ConcurrentMutableStateBudget` (`maxMutableFields: 6`, `maxNullableOrBooleanVars: 3`, K2 Analysis API transitive passive-holder counting) is enabled across active modules with a ratcheted `excludes` list of **27 files (30 classes)** in `config/detekt/detekt.yml`. `SuppressionRationaleArchitectureTest` enforces that every entry has a group comment, matches an existing `.kt` file under active `src/main` roots, has no duplicates, and stays at or below `MAX_CONCURRENT_STATE_BUDGET_EXCLUDES = 27`.

Measured pre-existing exclusions `(mutableSlots, nullableOrBooleanVars)`:

### `:platform` (3 files, 4 classes)
- `io/mazewall/platform/process/ChildStartupTransaction.kt` — `ConfinedHookState` (13, 6), `ChildProcessResources` (10, 9)
- `io/mazewall/platform/seccomp/daemon/SeccompDaemonEngine.kt` — `SeccompDaemonEngine` (9, 1)
- `io/mazewall/platform/seccomp/daemon/SeccompSessionHandler.kt` — `SeccompSessionHandler` (6, 4)

### `:enforcer` (16 files, 17 classes)
- `io/mazewall/enforcer/api/execution/ManagedRuntime.kt` — `RuntimeOperations` (6, 5)
- `io/mazewall/enforcer/internal/execution/CanonicalAcquisition.kt` — `CanonicalAcquisition` (10, 6)
- `io/mazewall/enforcer/internal/execution/CheckedOperations.kt` — `RuntimeScopingState` (8, 7)
- `io/mazewall/enforcer/internal/execution/DirectResolutionCapture.kt` — `DirectResolutionCapture` (10, 5)
- `io/mazewall/enforcer/internal/execution/LegacyAcquisition.kt` — `LegacyAcquisition` (18, 13)
- `io/mazewall/enforcer/internal/execution/ManagedRuntimeOperationsSupport.kt` — `CanonicalRuntimeOps` (6, 5)
- `io/mazewall/enforcer/internal/execution/OwnedDomain.kt` — `OwnedDomain` (18, 11)
- `io/mazewall/enforcer/internal/execution/OwnedInvocation.kt` — `OwnedInvocation` (7, 4)
- `io/mazewall/enforcer/internal/supervisor/ConfinedHelperControl.kt` — `ConfinedHelperControl` (7, 4)
- `io/mazewall/enforcer/internal/supervisor/ConfinedHelperJob.kt` — `ConfinedHelperJob` (12, 8)
- `io/mazewall/enforcer/internal/supervisor/LiveInstallationLifetime.kt` — `LiveInstallationLifetime` (5, 4)
- `io/mazewall/enforcer/internal/supervisor/LiveListenerHandler.kt` — `LiveNotificationWork` (8, 5)
- `io/mazewall/enforcer/internal/supervisor/SocketHelperLifetime.kt` — `SocketHelperLifetime` (5, 4)
- `io/mazewall/enforcer/internal/supervisor/SocketHelperPool.kt` — `SocketHelperPool` (7, 3), `Job` (5, 5)
- `io/mazewall/enforcer/internal/supervisor/SupervisorDaemonManager.kt` — `SupervisorDaemonManager` (9, 7)
- `io/mazewall/enforcer/internal/supervisor/SupervisorInstallationLifetime.kt` — `SupervisorInstallationLifetime` (4, 4)

### `:portals:runtime` (3 files, 4 classes)
- `io/mazewall/portal/PortalOperationOwner.kt` — `PortalOperationOwner` (7, 1)
- `io/mazewall/portal/ProcessBroker.kt` — `ProcessBroker` (11, 4)
- `io/mazewall/portal/ProcessBrokerLaunch.kt` — `WorkerSlot` (7, 2), `StartupAttempt` (12, 6)

### `:profiler` (4 files, 4 classes)
- `io/mazewall/profiler/api/ProfilerSession.kt` — `ProfilerSession` (8, 3)
- `io/mazewall/profiler/internal/ProfilerTraceListener.kt` — `ProfilerTraceListener` (15, 5)
- `io/mazewall/profiler/internal/engine/SubprocessUserNotifCollector.kt` — `SubprocessUserNotifCollector` (11, 3)
- `io/mazewall/profiler/internal/hotspot/HotSpotSessionInterpreter.kt` — `HotSpotSessionInterpreter` (22, 6)

### `:demos:vulnerable-web-app` (1 file, 1 class)
- `demo/vulnapp/config/ServiceExecutorOwner.kt` — `ServiceExecutorOwner` (8, 4)

**Needed:**
1. Refactor the worst hotspots first (`HotSpotSessionInterpreter`, `LegacyAcquisition`, `OwnedDomain`, `ProfilerTraceListener`, `ConfinedHookState`, `ConfinedHelperJob`, `ProcessBrokerLaunch`, `ProcessBroker`) by collapsing scattered boolean flags and nullable `var` fields into immutable sealed phase types held in a single `AtomicReference` or lock-protected `var state`.
2. As each file passes `ConcurrentMutableStateBudget`, delete its entry from `config/detekt/detekt.yml` and decrement `MAX_CONCURRENT_STATE_BUDGET_EXCLUDES` in `tests/repository/src/test/kotlin/io/mazewall/SuppressionRationaleArchitectureTest.kt`.
3. Once all 27 entries are removed, remove the `excludes` block and delete this issue file.

---
<!-- id: issue-20261223-151646-263-shrink-concurrentmutablestatebudget-exclusions-by-refact  file: issue-20261223-151646-263-shrink-concurrentmutablestatebudget-exclusions-by-refact.md -->
