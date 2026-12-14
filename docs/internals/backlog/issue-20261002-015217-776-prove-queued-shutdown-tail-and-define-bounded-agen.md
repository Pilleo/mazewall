---
title: "Prove queued shutdown tail and define bounded agentless finalization ownership"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "experiment"
target_modules: []
target_files:
  - "experiments/hotspot-agentless"
  - "docs/plans/2026-10-02-agentless-finalization-design.md"
target_symbols:
  - "ebpfInstance.Stop"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Prove queued shutdown tail and define bounded agentless finalization ownership

**Context:**
Pinned Gadget closes event readers before detaching producer links; its receive loop does not terminate on ErrFlushed. Collector cancellation also stops OTel readers/consumers before enrichment finish, so worker joins cannot prove queued native buffers drained.

**Needed:**
1. Characterize queued native ring/perf tails under Close versus Flush and write a source-backed finalization state/ownership contract before changing capture lifecycle behavior.

**Evidence checkpoint (2026-10-02):**
The race-enabled native fixture proves eight published records become 1 delivered/
7 unconsumed after Close, versus all eight plus explicit flush boundary after
Flush, for ring and perf. Actual Gadget Close with a held datasource callback
completes/joins its owner yet leaves all seven queued tail records unconsumed.
Source-backed design specifies quiesce/flush/acknowledge/join ordering, separate
stop/abort lifetimes, bounded failure and strict component/loss claim semantics.
See [`queued-tail.md`](../../../profiler/experiments/hotspot-agentless/results/queued-tail.md)
and the scoped design. Keep open for lifecycle implementation and independent
verification of producer quiescence and final counter coverage.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Code and host/race tests already landed under `profiler/hotspot-agentless/`, while archival explicitly waits on an independent delivery/publication review or fresh native qualification of rebuilt collector assets in an authorized rootful Docker/kernel environment (Track 3–4 in `docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`).

**Unblock Path:** Complete independent delivery review of the landed `profiler/hotspot-agentless/` changes and run fresh native collector bundle qualification under authorized rootful Docker (or approve archival against existing host receipts during Track 3–4).

<!-- id: issue-20261002-015217-776-prove-queued-shutdown-tail-and-define-bounded-agen  file: issue-20261002-015217-776-prove-queued-shutdown-tail-and-define-bounded-agen.md -->
