---
title: "Refactor 800-992 LOC monster test harnesses via clean production seams (InvocationSettlement, HelperFrameTransport, LoopbackPortalWireBroker, LandlockEnvironment, BpfSimulator matrices)"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/test/kotlin/io/mazewall/execution/OwnedRuntimeContextBridgeTest.kt,enforcer/src/test/kotlin/io/mazewall/execution/PreparedCloseOwnershipTest.kt,enforcer/src/confinedIntegrationTest/kotlin/io/mazewall/enforcer/supervisor/ConfinedHelperProcessFixture.kt,portals/codegen/src/test/kotlin/io/mazewall/portal/codegen/PortalCodegenFunctionalTest.kt,enforcer/src/test/kotlin/io/mazewall/landlock/LandlockFailureModeTest.kt,enforcer/src/test/kotlin/io/mazewall/seccomp/BpfFilterTest.kt,enforcer/src/test/kotlin/io/mazewall/PolicyTest.kt"
target_symbols:
  - "OwnedInvocation,ConfinedHelperProtocol,Landlock,BpfFilter"
open_questions: false
---

# [MEDIUM] Refactor 800-992 LOC monster test harnesses via clean production seams (InvocationSettlement, HelperFrameTransport, LoopbackPortalWireBroker, LandlockEnvironment, BpfSimulator matrices)

**Context:** Monster 800-992 LOC test files rely on 8 GB OOM triggers, shaded-JaCoCo internal proxies, raw msghdr hex byte offsets in subprocesses, full Gradle TestKit daemons for wire byte bounds, global LinuxNative/System.setProperty mutations, and brittle raw BPF opcode assertions because production classes lack pure settlement/transport/environment seams.

**Needed:** Extract pure InvocationSettlement, HelperFrameTransport, LoopbackPortalWireBroker, and LandlockEnvironment seams, cap DomainLimits.maxAdmissions, and replace repetitive multi-thread/TestKit/hex-offset rituals with compact @ParameterizedTest state and verdict matrices.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (with `Agent-Portals` for `LoopbackPortalWireBroker`)
- **Execution Phase:** Phase B (After production seams in `:enforcer` and `:portals` land)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `OwnedRuntimeContextBridgeTest.kt` (961 LOC): repeats 40-line latch/executor rituals across 15 tests because `InvocationContextBridge` outcome folding is embedded in `OwnedInvocation`.
- `PreparedCloseOwnershipTest.kt` (918) + `Support.kt` (956) + `DirectResolutionCaptureTest.kt` (887): allocates `ArrayBlockingQueue(Int.MAX_VALUE)` (~8 GB!) to force `OutOfMemoryError` and reflects into shaded JaCoCo `ExecutionDataReader`.
- `ConfinedHelperProcessFixture.kt` (914): mutates raw `msghdr`/`iovec`/`cmsghdr` FFM byte offsets (`0x43`, `offset 131`) in live child JVMs because `ConfinedHelperProtocol` lacks a frame transport interface.
- `PortalCodegenFunctionalTest.kt` (925): boots Gradle TestKit daemons and two `ProcessBuilder("cat")` socket threads just to test malformed wire frames, duplicating the private method-ID hash formula.
- `LandlockFailureModeTest.kt` (911), `BpfFilterTest.kt` (992), `PolicyTest.kt` (945): mutate global `LinuxNative.setEngine`/`System.setProperty`, assert brittle raw BPF hex opcodes (`0x20`, `k == 36`), and duplicate policy intersection tests.

### Implementation Blueprint
1. Extract pure `InvocationSettlement.resolve(...)` -> 45-line 36-row `@ParameterizedTest`.
2. Replace `PreparedCloseOwnership*`/`DirectResolutionCaptureTest` with a `<150 LOC` `@ParameterizedTest` over the unified `PreparedOperationResources` close state machine + injected `DomainFactory` (deleting the 8 GB OOM and shaded-JaCoCo hacks).
3. Extract `internal interface HelperFrameTransport` for `ConfinedHelperProtocol` -> deterministic in-memory `@ParameterizedTest` for all 14 protocol fault modes + 3 real-kernel process tests.
4. Expose symbolic `*_METHOD_ID` constants on generated `*PortalDispatcher` and add `LoopbackPortalWireBroker(dispatcher)` -> `<10 ms` in-memory wire/codec fuzz & bounds matrix (shrinking Gradle TestKit to 3 plugin-wiring smoke tests).
5. Inject `LandlockEnvironment` in `LandlockSession` (zero global singleton mutation), replace raw opcode assertions in `BpfFilterTest:33-393` with `BpfSimulator` verdict tables, and turn `PolicyTest` into algebraic lattice property tests.

### Module Boundary & Parallel-Agent Guardrails
- Touch test suites and narrow internal DI seams in `:enforcer` and `:portals`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:check :portals:codegen:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-677-refactor-800-992-loc-monster-test-harnesses-via-clean-pr  file: issue-20261225-021607-677-refactor-800-992-loc-monster-test-harnesses-via-clean-pr.md -->
