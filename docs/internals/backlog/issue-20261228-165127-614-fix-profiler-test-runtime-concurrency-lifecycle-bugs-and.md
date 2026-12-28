---
title: "Fix :profiler test-runtime concurrency/lifecycle bugs and unify ProfilerAssertionError base"
severity: "HIGH"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/testing/TestProfilerRuntime.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/testing/TestInspectorBridge.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/testing/LiveStackCorrelator.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/ProfilerDaemonManager.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/SubprocessProfileRunner.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/ScopedBehaviorTypes.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/TestProfilerTypes.kt"
target_symbols:
  - "TestProfilerRuntime"
  - "TestInspectorBridge"
  - "LiveStackCorrelator"
  - "ProfilerDaemonManager"
  - "StreamCaptureState"
open_questions: false
---

# [HIGH] Fix :profiler test-runtime concurrency/lifecycle bugs and unify ProfilerAssertionError base

**Context:** Wave 5 audits (#418 item 3, #422 items 5, 7-11; note SingleFlightSessionStarter #422 item 6 is handled separately if fixed cross-cutting) found six concurrency/lifecycle issues and one API inconsistency in :profiler: (1) TestProfilerRuntime.kt:353-381 unconditionally closes shared NativeArena gateArena after installer.join(HANDSHAKE_TIMEOUT_MS) even if installer.isAlive (UAF on futex/gateSegment); lines 306-312 leak inspector/clientFd/resources if discoverJvmHousekeepingTids() or inspector.beginLoop(clientFd) throws after tsyncInstalled = true. (2) TestInspectorBridge.kt:163-171,416-448 failLoop calls drainOutbound(allowWhenStopped = true) with no deadline, looping forever on EAGAIN against a stalled socket; TestProfilerRuntime.kt:707-712 closes clientFd while the inspector thread may still be alive. (3) LiveStackCorrelator.kt:94-118,120-143,315-332,461-468 can spawn/leak duplicate sampler threads, overwrite samplerTid = -1 after shutdown, retain cancelled requests in an unbounded LinkedBlockingQueue, skip cancelling queued futures on shutdown, and hang ready if gettid() throws. (4) ProfilerDaemonManager.kt:91-102 clears sharedDaemonContext/ownedResources outside finally after retireAfter. (5) SubprocessProfileRunner.kt:137-138,154-155,324-347 StreamCaptureState unsynchronized append() races with bytes() on join timeout. (6) SbobAssertionError (ScopedBehaviorTypes.kt:252) and MazewallAssertionError (TestProfilerTypes.kt:177) extend java.lang.AssertionError with no shared base class.

**Needed:** Introduce a shared ProfilerAssertionError : AssertionError base for SbobAssertionError and MazewallAssertionError, update profiler/api/profiler.api, and verify with ./gradlew :profiler:test :profiler:apiCheck.

---
<!-- id: issue-20261228-165127-614-fix-profiler-test-runtime-concurrency-lifecycle-bugs-and  file: issue-20261228-165127-614-fix-profiler-test-runtime-concurrency-lifecycle-bugs-and.md -->
