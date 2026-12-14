---
title: "Qualify mounted virtual thread identity and logical scope"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "profiler"
target_modules: [profiler]
target_files:
  - "profiler/hotspot-agentless/internal/qualification/loom"
  - "experiments/hotspot-agentless/fixtures/java/VirtualThreadOracle.java"
  - "experiments/hotspot-agentless/internal/candidate/runner.go"
  - "experiments/hotspot-agentless/internal/candidate/verify.go"
  - "experiments/hotspot-agentless/tests/unit"
  - "docs/plans/2026-10-05-hotspot-loom-evidence.md"
target_symbols:
  - "Scope"
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: MEDIUM]: Qualify mounted virtual thread identity and logical scope

**Context:**
Carrier TID cannot identify virtual threads or async parents; capture-time mount and object lifetime proof is required before promotion

**Needed:**
1. Implement conservative identity model and oracle-independent virtual-thread corpus

Model/oracle/native experiment implemented:256tokens observed on1/2/4carrier TIDs,
no event-time virtual logical ID/mount/object proof. Parent history unavailable.
Pinned JavaThread source resolves/replaces OopHandle values; later reads do not
identify an earlier event. Keep production logical-scope promotion blocked. See
[evidence](../../plans/2026-10-05-hotspot-loom-evidence.md).


## Deferral (2026-12-13)

- HotSpot-agentless mounted virtual-thread identity (`profiler/hotspot-agentless/`, `experiments/hotspot-agentless/`) belongs to Track 3–4 outside the active 0.1.0/0.2.0 scope.
---

## Deferral Reason & Unblock Path

**Reason:** Bounded by stock-Linux kernel and HotSpot JVM runtime limits (JIT/GC safepoint lifetime, mounted virtual-thread carrier identity, all-source kernel loss conservation, and dense interpreter readout cost) that cannot be solved in host userspace alone (Track 4).

**Unblock Path:** Re-evaluate in an authorized rootful Linux kernel/JVM testbed if new upstream kernel/eBPF/OpenJDK capabilities arrive during Track 4, or record an explicit permanent scope boundary decision and archive.

<!-- id: issue-20261005-193139-727-qualify-mounted-virtual-thread-identity-and-logica  file: issue-20261005-193139-727-qualify-mounted-virtual-thread-identity-and-logica.md -->
