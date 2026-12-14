---
title: "Reconcile Tier E ambient counters with inactive event semantics"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies: []
component: "profiler"
target_modules: ["profiler"]
target_files:
  - "profiler/src/test/kotlin/io/mazewall/profiler/testing/tierE/TierEA4DiagnosticSupport.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/testing/tierE/TierEA4DiagnosticSupportTest.kt"
  - "docs/internals/designs/profiler/tier-e-design.md"
  - "docs/internals/backlog/issue-20261104-095518-684-reconcile-tier-e-ambient-counters-with-inactive-ev.md"
  - "docs/internals/backlog/README.md"
target_symbols:
  - "productionIntegrity"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reconcile Tier E ambient counters with inactive event semantics

**Context:**
Cycle005 footer ambient_inactive_count2047 correctly matches2047 flag32 NO_ACTIVE_INVOCATION rows and2047 MZBD MAIN_INACTIVE rows. Another12567 flag4 NO_ACTIVE_INVOCATION rows match MAIN_NO_STORAGE; totalunattributed14614. Private classifier incorrectly equates ambient to all unattributed, causing false production/native-other-plane incompleteness. Closed zero-loss MZBD has20882committedrecords and production14922events/308resolved.

**Needed:**
1. Reconcile ambient count against its actual inactive reason and retained kernel receipt semantics, preserving totalcounts/identity/closure and malformed or mismatched evidence rejection. Add mixed-reason positive and counter/flag/stage negative regressions and offline replay of immutablecycle005.

**Follow-up J evidence:** Separate compiling mixed-reason behavioral RED/GREEN
retained, including baseline/localized paths and malformed/contradictory evidence
rejection. Actual cycle005 production comparison accepts ambient2047 against
2047inactive events/receipts, independently of12567no-storage events. Replay still
returns INCOMPLETE at multiple marker SET receipts, not production integrity.
Keep open pending controller review/fresh gate; no historical qualification claim.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Host diagnostic and hardening slices (`942`, `412`, `029`, `774`, `684`, `824`, `150` Step 1) landed on disk while the consumed one-shot A4 LIVE path was retired in `48527fe17`; remaining causal/uprobe-fanout/shared-FD investigation (`355`, `045`, `150`, `660`) and fresh kernel/controller gates require rootful Linux kernel execution after `feat/tier-e-agent-operator` merges (Track 3–4).

**Unblock Path:** Merge `feat/tier-e-agent-operator`, approve archiving the host-landed replay-verified controls (`942`/`412`/`029`/`774`/`684`/`824`), and run an authorized rootful kernel causal harness for `355`/`045`/`150`/`660` if Tier-E A4 investigation resumes.

<!-- id: issue-20261104-095518-684-reconcile-tier-e-ambient-counters-with-inactive-ev  file: issue-20261104-095518-684-reconcile-tier-e-ambient-counters-with-inactive-ev.md -->
