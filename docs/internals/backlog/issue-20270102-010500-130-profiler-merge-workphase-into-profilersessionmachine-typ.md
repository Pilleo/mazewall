---
title: "profiler: merge WorkPhase into ProfilerSessionMachine, type preparation errors, remove global runner, and expand PITest"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerSessionHandler.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerSessionMachine.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerState.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerPreparationProtocol.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerDaemon.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/compiler/OpenFlagsDecoder.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/TraceListenerMachine.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/SyscallPathResolver.kt"
  - "profiler/src/main/kotlin/dev/mazewall/profiler/internal/stackslot/StackSlotBootstrapCodec.kt"
target_symbols:
  - "ProfilerSessionHandler"
  - "ProfilerSessionMachine"
  - "ProfilerState"
  - "ProfilerPreparationProtocol"
  - "ProfilerDaemon"
  - "OpenFlagsDecoder"
  - "TraceListenerMachine"
  - "SyscallPathResolver"
  - "StackSlotBootstrapCodec"
open_questions: false
---

# [MEDIUM] profiler: merge WorkPhase into ProfilerSessionMachine, type preparation errors, remove global runner, and expand PITest

**Context:** Independent `:profiler` cleanup and safety-hardening items identified during the KernelHound-chain audit. No overlap with active `:kernelhound` hardening PRs.

**Scope & Exact Anchors:**
1. **Merge session state machine:** Fold `ProfilerSessionHandler.WorkPhase` into the FD-free `ProfilerSessionMachine` (`profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerSessionHandler.kt:147,160,210,268`, `ProfilerSessionMachine.kt:46-57`, `ProfilerState.kt:21-98`) so session phase transitions are pure, testable, and exhaustive.
2. **Typed preparation protocol decode errors:** Replace untyped `IOException("Malformed preparation response")` in `profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerPreparationProtocol.kt:37-148` with a sealed decode error type; document/guard the 65535-byte `DataOutput.writeUTF` payload limit.
3. **Remove mutable global runner:** Replace mutable global `ProfilerDaemon.runner` (`profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerDaemon.kt:18`) with explicit constructor/parameter injection.
4. **Deduplicate open-flags constants:** Reuse `:platform` definitions in `profiler/src/main/kotlin/dev/mazewall/profiler/compiler/OpenFlagsDecoder.kt:18-37`.
5. **KDoc accuracy:** Fix `TraceListenerMachine.preload` KDoc (`profiler/src/main/kotlin/dev/mazewall/profiler/internal/TraceListenerMachine.kt:48-61`) to match actual behavior.
6. **Eliminate string dispatch & ThreadLocal scratch:** Replace string-based syscall dispatch and `ThreadLocal` scratch buffers in `profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/SyscallPathResolver.kt:23-102,213` with typed dispatch and explicit per-call/owned buffers.
7. **Deduplicate `/proc/<pid>/stat` parsing:** Adopt `:platform`'s `ProcStatParser` in `profiler/src/main/kotlin/dev/mazewall/profiler/internal/stackslot/StackSlotBootstrapCodec.kt:289-304` (`readProcStarttimeTicks`).
8. **PITest coverage expansion:** Add `:profiler` PITest targets for:
   - `ProfilerSessionHandler*`
   - `ProfilerDaemonEngine*`
   - `ProfilerDaemon*`

**Dependencies:** None.

**Acceptance Criteria:**
- `ProfilerSessionHandler.WorkPhase` eliminated; `ProfilerSessionMachine` owns all session phases with unit test coverage in `ProfilerSessionMachineTest`.
- `ProfilerPreparationProtocol` returns typed decode errors and rejects/guards >65535-byte `writeUTF` payloads fail-closed (verified in `ProfilerPreparationProtocolTest` / `ProfilerPreparationProtocolLangSecTest`).
- `ProfilerDaemon.runner` global mutable field removed; concurrent tests pass without global state mutation.
- `OpenFlagsDecoder` delegates shared Linux flag constants to `:platform`; `StackSlotBootstrapCodec.readProcStarttimeTicks` delegates to `:platform`'s `ProcStatParser`.
- `SyscallPathResolver` uses typed dispatch without `ThreadLocal` scratch buffers.
- `TraceListenerMachine.preload` KDoc matches implementation.
- Expanded `:profiler` PITest targets pass configured mutation thresholds alongside `./gradlew :profiler:test`.

---
<!-- id: issue-20270102-010500-130-profiler-merge-workphase-into-profilersessionmachine-typ  file: issue-20270102-010500-130-profiler-merge-workphase-into-profilersessionmachine-typ.md -->
