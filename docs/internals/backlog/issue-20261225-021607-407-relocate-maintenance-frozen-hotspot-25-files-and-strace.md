---
title: "Annotate HotSpot* experimental in :profiler, unpublish StraceWorkloadRunner to src/tooling, drop kotlinx-coroutines-core, and de-god BillOfBehavior/ProfilingCoverage/TraceEvent"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/build.gradle.kts,profiler/src/main/kotlin/io/mazewall/profiler/api/BillOfBehavior.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/ProfilingCoverage.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/ProfileDocument.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/TraceEvent.kt,sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/SbobProjectionSections.kt,portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalWorkerMain.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/ProfilerTraceListener.kt"
target_symbols:
  - "BillOfBehavior,ProfilingCoverage,ProfileDocument,TraceEvent,SbobProjectionSections,PortalWorkerMain,ProfilerTraceListener"
open_questions: false
---

# [MEDIUM] Annotate HotSpot* experimental in :profiler, unpublish StraceWorkloadRunner to src/tooling, drop kotlinx-coroutines-core, and de-god BillOfBehavior/ProfilingCoverage/TraceEvent

**Context:** CLARIFIED ARCHITECTURAL SCOPE (D7): HotSpot* and StructuredProfile* MUST remain in profiler/src/main (main cannot depend on src/tooling, and MazewallProfiler.observeHotSpot / attach / ProfilingResult.structuredEvidence implement the documented HOTSPOT_AGENTLESS contract), annotated @MazewallExperimental + @ApiStatus.Experimental. Meanwhile, StraceWorkloadRunner ships an unconfined Class.forName reflection main() in profiler.jar; :profiler pulls kotlinx-coroutines-core solely for one internal Channel + runBlocking loop; BillOfBehavior destroys pruned openDetails and emits unsorted connects JSON; ProfilingCoverage smuggles pathFailures via PathDiagnostics : AbstractList<String>; ProfileDocument double-parses JSON; and TraceEvent (704 LOC), SbobProjectionSections (160-LOC dup), and PortalWorkerMain (3x arg parse) carry avoidable bloat.

**Needed:** Keep HotSpot* and StructuredProfile* in profiler/src/main with @MazewallExperimental + @ApiStatus.Experimental; relocate test-only StraceWorkloadRunner/DescendantStrace/StraceCollector/TraceableWorkload to profiler/src/tooling (removing STRACE from operator ProfileStrategy); replace TraceEventQueue Channel with ArrayBlockingQueue to remove kotlinx-coroutines-core from :profiler; fix BillOfBehavior openDetails rollup + deterministic sorting + explicit pathFailures + single-pass ProfileDocument serialization; and de-bloat TraceEvent, SbobProjectionSections, and PortalWorkerMain.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Profiler (`:profiler`, plus small local cleanups in `SbobProjectionSections.kt` & `PortalWorkerMain.kt`)
- **Execution Phase:** Phase A/B (`profiler/` internal cleanup)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- **Clarified `D7` Scope:** Keep `HotSpot*` (25 `internal/hotspot` files + public session/evidence wrappers) inside `profiler/src/main` so `MazewallProfiler.observeHotSpot`, `attach`, and `ProfilingResult.structuredEvidence` stay 100% intact per `profiler/HOTSPOT_AGENTLESS.md`, adding `@MazewallExperimental` + `@ApiStatus.Experimental` to the public `HotSpot*`/`StructuredProfile*` types.
- Move the non-operator `StraceWorkloadRunner` (`Class.forName(args[0]).newInstance()` unconfined `main()`), `DescendantStrace`, `StraceCollector`, and `TraceableWorkload` into `profiler/src/tooling` (removing `STRACE` and `SUBPROCESS_USER_NOTIF` from session `ProfileStrategy` in favor of `ProfileCollectorKind` on `ProfilingCoverage`, and updating `SidecarConfinementWitnessTest.kt:92`).
- `ProfilerTraceListener.kt:160-161, 384`: uses `kotlinx.coroutines.channels.Channel` + `runBlocking` on a dedicated platform thread — the sole reason `:profiler` depends on `kotlinx-coroutines-core`.
- `BillOfBehavior.kt:73, 76, 362-439`: mutates `internal var sbobEvidence` post-construction, drops `openDetails` for child files pruned beneath an opened parent directory, and serializes `connects` in non-deterministic `Set.copyOf` hash order.
- `ProfilingCoverage.kt:561-574` & `ProfileDocument.kt:60`: smuggles `pathFailures` inside `PathDiagnostics : AbstractList<String>` and double-parses `BillOfBehavior` JSON string -> `JsonElement`.
- Local bloat: internal `TraceEvent.kt` (704 LOC hand-rolled `copy`/`equals`/`hashCode` + 5 mutable `var`s), `SbobProjectionSections.kt:250-577` (160-LOC `projectOpens`/`projectExecs` duplication), `PortalWorkerMain.kt:120-655` (parses raw `args` 3 times).

### Implementation Blueprint
1. Add `@MazewallExperimental` + `@ApiStatus.Experimental` to public `HotSpot*`/`StructuredProfile*` classes; move `StraceWorkloadRunner`/`DescendantStrace`/`StraceCollector`/`TraceableWorkload` to `profiler/src/tooling` and split `ProfileCollectorKind` from `ProfileStrategy`.
2. Replace `TraceEventQueue` `Channel` with bounded `ArrayBlockingQueue`, remove `kotlinx-coroutines-core` from `profiler/build.gradle.kts` and `profiler/src/main/java/module-info.java`, and regenerate lockfiles.
3. Make `BillOfBehavior.sbobEvidence` a constructor `val`, roll up pruned child `ObservedOpenDetail` into ancestor directory keys, sort `connects` and `stackProfileDtos` deterministically, make `pathFailures` an explicit field on `ProfileIntegrity` (deleting `PathDiagnostics`), and use single-pass `@Serializable` `ProfileDocumentDto`.
4. Simplify internal `TraceEvent.kt` to immutable `data class` composition, extract `projectPathSection` in `SbobProjectionSections.kt`, and parse CLI args once into `WorkerLaunchPlan` in `PortalWorkerMain.kt`.

### Module Boundary & Parallel-Agent Guardrails
- Zero edits to frozen `profiler-tier-e/`, `profiler/jvm-enricher/`, or `profiler/hotspot-agentless/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :profiler:check :profiler:kernelCheck -PincludeTierE=true :profiler-tier-e:compileKotlin verifyGradleReproducibility updateArchitectureAtlas` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-407-relocate-maintenance-frozen-hotspot-25-files-and-strace  file: issue-20261225-021607-407-relocate-maintenance-frozen-hotspot-25-files-and-strace.md -->
