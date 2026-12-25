---
title: "SBOB Stage K1 ratchet fails to halt JVM on Seccomp install or Phase-0 init exceptions and SbobObservationRecorder takes torn snapshots"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/internal/MazewallKernelEnforcementBackend.kt,sbob/spring-boot/src/main/kotlin/io/mazewall/sbob/spring/SbobStageK1RatchetListener.kt,sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/SbobObservationRecorder.kt"
target_symbols:
  - "MazewallKernelEnforcementBackend,SbobStageK1RatchetListener,SbobObservationRecorder"
open_questions: false
---

# [HIGH] SBOB Stage K1 ratchet fails to halt JVM on Seccomp install or Phase-0 init exceptions and SbobObservationRecorder takes torn snapshots

**Context:** installProcessSeccomp does not wrap enforcer exceptions in SbobFailureException and SbobStageK1RatchetListener catches only SbobFailureException, allowing a custom Spring event multicaster to serve traffic unratcheted; SbobObservationRecorder acquires lock 5 separate times during summary/JSON export.

**Needed:** Wrap installProcessSeccomp failures in SbobFailureException, catch Throwable -> Runtime.halt in SbobStageK1RatchetListener when haltOnFailure is true, and snapshot SbobObservationRecorder atomically under one lock acquisition.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-SBOB (`:sbob:runtime`, `:sbob:spring-boot`)
- **Execution Phase:** Phase A (Immediate Parallel — `sbob/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `MazewallKernelEnforcementBackend.kt:44-47` (`installProcessSeccomp`): does not wrap `:enforcer` exceptions into `SbobFailureException` (unlike `applyProcessLandlockWriteAllowlist` at L68-88).
- `SbobStageK1RatchetListener.kt:37-60`: catches only `SbobFailureException` to invoke `handleRatchetFailure` (`Runtime.getRuntime().halt(...)`). Any `MazewallException`, `IllegalStateException`, or Phase-0 `Class.forName` `LinkageError`/`ClassNotFoundException` escapes; if a Spring `ApplicationEventMulticaster` logs-and-swallows listener throws, the JVM serves traffic without Stage K1 confinement.
- `SbobObservationRecorder.kt:122-167`: `toTextSummary()` and `toReportJson()` acquire `synchronized(lock)` 5 separate times, producing torn cross-category snapshots, and `maxEntriesPerCategory` lacks `require(maxEntriesPerCategory >= 0)`.

### Implementation Blueprint
1. Wrap `installProcessSeccomp` in `MazewallKernelEnforcementBackend` with `failConfinement(...)` mapping into `SbobFailureException(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, ...)`.
2. In `SbobStageK1RatchetListener.ratchetRootContext`, catch `Throwable` and call `Runtime.getRuntime().halt(...)` whenever `runtimeContext.haltOnFailure` is `true` before rethrowing when `haltOnFailure` is `false`.
3. Add `require(maxEntriesPerCategory >= 0)` and take a single immutable `Snapshot` under one `synchronized(lock)` block in `SbobObservationRecorder`.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `sbob/runtime/` and `sbob/spring-boot/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :sbob:runtime:check :sbob:spring-boot:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-939-sbob-stage-k1-ratchet-fails-to-halt-jvm-on-seccomp-insta  file: issue-20261225-021604-939-sbob-stage-k1-ratchet-fails-to-halt-jvm-on-seccomp-insta.md -->
