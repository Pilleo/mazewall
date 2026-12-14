---
title: "Compare Tier E open creation modes only when semantically used"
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
  - "docs/internals/backlog/issue-20261104-095502-774-compare-tier-e-open-creation-modes-only-when-seman.md"
  - "docs/internals/backlog/README.md"
target_symbols:
  - "joinObservedCalls"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Compare Tier E open creation modes only when semantically used

**Context:**
Cycle005 completed both fixture phases but all40coldjoins failed: MZOB retains JNI flags0/mode438 while ptrace reports O_RDONLY with no mode, decoded as0. Mode is unused without O_CREAT or full O_TMPFILE; glibc open64 initializes syscall mode0 and consumes varargs only when OPEN_NEEDS_MODE. Native raw records must remain unchanged, while creation-mode mismatches must still reject.

**Needed:**
1. Add behavioral regression for native0666 plus read-only oracle and retain mandatory exact creation mode comparison for O_CREAT/O_TMPFILE, input/flags/result/identity/closure checks; replay preserved cycle005 offline before fresh diagnostic.

**Follow-up J evidence:** Separate compiling behavioral RED/GREEN retained for
unused mode and exact creation-mode regressions. Actual cycle005 offline replay
now retains all40 native/oracle matches, but remains INCOMPLETE at multiple
marker SET receipts. This issue stays open pending controller review/fresh gate;
raw evidence and original outcome are unchanged.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Host diagnostic and hardening slices (`942`, `412`, `029`, `774`, `684`, `824`, `150` Step 1) landed on disk while the consumed one-shot A4 LIVE path was retired in `48527fe17`; remaining causal/uprobe-fanout/shared-FD investigation (`355`, `045`, `150`, `660`) and fresh kernel/controller gates require rootful Linux kernel execution after `feat/tier-e-agent-operator` merges (Track 3–4).

**Unblock Path:** Merge `feat/tier-e-agent-operator`, approve archiving the host-landed replay-verified controls (`942`/`412`/`029`/`774`/`684`/`824`), and run an authorized rootful kernel causal harness for `355`/`045`/`150`/`660` if Tier-E A4 investigation resumes.

<!-- id: issue-20261104-095502-774-compare-tier-e-open-creation-modes-only-when-seman  file: issue-20261104-095502-774-compare-tier-e-open-creation-modes-only-when-seman.md -->
