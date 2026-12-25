---
title: "StraceCollector passes -e trace=file,network, blinding io_uring detection and falsely certifying io_uring workloads as ProfileEvidence.Complete"
severity: "HIGH"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/collector/StraceCollector.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/ProfilingCoverage.kt"
target_symbols:
  - "StraceCollector,ProfilingCoverage"
open_questions: false
---

# [HIGH] StraceCollector passes -e trace=file,network, blinding io_uring detection and falsely certifying io_uring workloads as ProfileEvidence.Complete

**Context:** strace -e trace=file,network omits io_uring_setup/enter/register, so StraceCollector always reports IoUringVisibility.UNSEEN and ProfilingCoverage stamps complete=true on io_uring workloads; hasUring is also case-sensitive and trace files are read wholly into heap.

**Needed:** Include io_uring_setup,io_uring_enter,io_uring_register in strace filter, normalize syscall names with uppercase(Locale.ROOT), stream trace files line-by-line, and relocate StraceCollector to :profiler src/tooling.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Profiler (`:profiler` `StraceCollector`)
- **Execution Phase:** Phase A (Immediate Parallel — `profiler/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `StraceCollector.kt:70, 96, 107-115, 123-136`: runs `strace -ff -e trace=file,network`, which omits `io_uring_setup`, `io_uring_enter`, and `io_uring_register`. `drain()` reports `IoUringVisibility.UNSEEN` and `ProfilingCoverage.infer` (`ProfilingCoverage.kt:473`) stamps `complete = true` on `io_uring` workloads!
- `hasUring` checks `obs.name` case-sensitively without `.uppercase(Locale.ROOT)`, and `Files.readAllLines` + `buildString` loads entire multi-thread trace logs into heap.

### Implementation Blueprint
1. Pass `-e trace=file,network,io_uring_setup,io_uring_enter,io_uring_register` to `strace`, normalize `obs.name.uppercase(Locale.ROOT)` in `hasUring`, and stream per-thread trace files line-by-line into `StraceLogParser`.
2. Coordinate with `issue-20261225-021607-407` (Decision D7) to relocate `StraceWorkloadRunner` / `DescendantStrace` / `StraceCollector` out of published `profiler.jar` into `profiler/src/tooling`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `profiler/` (and `SidecarConfinementWitnessTest.kt:92` if `StraceWorkloadRunner` moves to `src/tooling`).
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :profiler:test :profiler:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-262-stracecollector-passes-e-trace-file-network-blinding-io  file: issue-20261225-021606-262-stracecollector-passes-e-trace-file-network-blinding-io.md -->
