---
title: "ScopedProfiler false-clean exfiltration bypasses via listeningPorts client-bind collision, missing DatagramChannelWrite, and unguarded 12-ancestor socket exclusion"
severity: "HIGH"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/scoped/TcpConservationDiff.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/scoped/ScopedBehaviorRunner.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/scoped/TcpConservationSensor.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/scoped/JfrBackendImpl.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/scoped/HarnessExclusionDetector.kt"
target_symbols:
  - "TcpConservationDiff,ScopedBehaviorRunner,TcpConservationSensor,JfrBackendImpl,HarnessExclusionDetector"
open_questions: false
---

# [HIGH] ScopedProfiler false-clean exfiltration bypasses via listeningPorts client-bind collision, missing DatagramChannelWrite, and unguarded 12-ancestor socket exclusion

**Context:** Binding an outbound client socket to a loopback port present in listeningPorts excludes the connection from both TCP_INFO conservation and JFR ephemeral attribution; JfrBackendImpl omits jdk.DatagramChannelWrite; HarnessExclusionDetector excludes sockets belonging to up to 12 ancestor PIDs even when isKnownTestRunner() is false.

**Needed:** Exclude loopback server sockets only when the remote endpoint also belongs to a socket owned by the current JVM, enable jdk.DatagramChannelWrite in JfrBackendImpl, gate ancestor socket exclusion on isKnownTestRunner(), and document cooperative sensor boundaries.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Profiler (`:profiler` `ScopedProfiler`)
- **Execution Phase:** Phase A (Immediate Parallel — `profiler/internal/scoped/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `TcpConservationSensor.kt:122-127`, `TcpConservationDiff.kt:148`, `ScopedBehaviorRunner.kt:324-326`: `listeningPorts` stores bare `Set<Int>`. Binding an outbound client socket to a loopback port matching any in-JVM listening port (`local.isLoopback && local.port in listeningPorts`) excludes the connection from **both** `TCP_INFO` conservation and JFR ephemeral write attribution!
- `JfrBackendImpl.kt:216`: enables `jdk.SocketWrite` only, omitting `jdk.DatagramChannelWrite`.
- `HarnessExclusionDetector.kt:45-58, 133-149`: excludes loopback sockets belonging to up to 12 ancestor PIDs even when `isKnownTestRunner()` is `false`.

### Implementation Blueprint
1. Exclude a loopback socket as in-JVM server traffic **only** when both endpoints belong to sockets owned by the current JVM (never merely `local.port in listeningPorts`).
2. Enable `jdk.DatagramChannelWrite` in `JfrBackendImpl` and document cooperative sensor boundaries clearly on `ScopedBillOfBehavior`.
3. Gate `collectAncestorSocketInodes` in `HarnessExclusionDetector` on `isKnownTestRunner() == true`.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `profiler/src/main/kotlin/io/mazewall/profiler/internal/scoped/` and scoped profiler tests.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :profiler:test :profiler:freshJvmTestFocused --tests io.mazewall.profiler.ScopedBillOfBehaviorTcpOnlyKernelTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-263-scopedprofiler-false-clean-exfiltration-bypasses-via-lis  file: issue-20261225-021606-263-scopedprofiler-false-clean-exfiltration-bypasses-via-lis.md -->
