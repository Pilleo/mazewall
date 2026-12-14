---
title: "Join Tier E calls to the final observed marker state"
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
  - "docs/internals/backlog/issue-20261104-101631-824-join-tier-e-calls-to-the-final-observed-marker-sta.md"
  - "docs/internals/backlog/issue-20261104-101647-045-investigate-per-cpu-tier-e-uprobe-bpf-execution-fa.md"
  - "docs/internals/backlog/README.md"
target_symbols:
  - "joinObservedCalls"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Join Tier E calls to the final observed marker state

**Context:**
After J1/J2 correction, immutablecycle005 offline replay has40positiveinput/result joins and validproduction, but rejects each because eightcommitted sameinvocation SETreceipts precede entry. Controller decoded allcoldcalls: latestownedmarker across allIDs/stages is matchingSET; mainopen matches its exactsequence/generation with no intervening transition. SingleOrNull assumes oneprogram execution pernativepublication, not guaranteed by current perCPUperf-uprobe attachments.

**Needed:**
1. Select and validate the last unambiguous owned marker state at original-call entry from complete ordered receipts, preserving conflicting/clear/partial/identity/generation rejection and localizedmissing-main semantics. Add realistic repeated-SET and supersedingstate negatives; replay unchangedcycle005 before freshcapture.

Bounded implementation K changes only the six files above. J1/J2 stay preserved;
attachment/native/BPF changes belong to the separate fanout investigation. Keep
this issue open pending independent review, fresh cycle006 and the full gate.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Host diagnostic and hardening slices (`942`, `412`, `029`, `774`, `684`, `824`, `150` Step 1) landed on disk while the consumed one-shot A4 LIVE path was retired in `48527fe17`; remaining causal/uprobe-fanout/shared-FD investigation (`355`, `045`, `150`, `660`) and fresh kernel/controller gates require rootful Linux kernel execution after `feat/tier-e-agent-operator` merges (Track 3–4).

**Unblock Path:** Merge `feat/tier-e-agent-operator`, approve archiving the host-landed replay-verified controls (`942`/`412`/`029`/`774`/`684`/`824`), and run an authorized rootful kernel causal harness for `355`/`045`/`150`/`660` if Tier-E A4 investigation resumes.

<!-- id: issue-20261104-101631-824-join-tier-e-calls-to-the-final-observed-marker-sta  file: issue-20261104-101631-824-join-tier-e-calls-to-the-final-observed-marker-sta.md -->
