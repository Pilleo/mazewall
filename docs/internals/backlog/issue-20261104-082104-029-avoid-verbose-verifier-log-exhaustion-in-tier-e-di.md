---
title: "Avoid verbose verifier log exhaustion in Tier E diagnostics"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies: []
component: "profiler"
target_modules: [profiler]
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/tierE/engine/BpfProgLoadRequestEncoder.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/tierE/engine/BpfProgLoadRequestEncoderTest.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/tierE/engine/TierEBpfProgramLoadFailureEvidenceTest.kt"
  - "docs/internals/designs/profiler/tier-e-design.md"
  - "docs/internals/backlog/issue-20261104-082104-029-avoid-verbose-verifier-log-exhaustion-in-tier-e-di.md"
  - "docs/internals/backlog/README.md"
target_symbols:
  - "BpfProgLoadRequestEncoder"
  - "TierEBpfProgramLoadFailureEvidence"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Avoid verbose verifier log exhaustion in Tier E diagnostics

**Context:**
Cycle 001 retained same-call MZPL evidence for tier_e_marker: 398 submitted slots, errno28 ENOSPC, log_level1, log_true_size307202 versus capacity65536. Verbose logging demonstrably exceeds the fixed buffer; its finalization may mask an underlying verifier result. Preserve the failed capture and ordinary loader defaults.

**Needed:**
1. Use bounded stats-level verifier logging only for the explicit boundary diagnostic; prove default104-byte/level1 parity and diagnostic144-byte/level4 selection, then run the same freshly owned privileged workload and retain every result.

**Host result:** The encoder now requests stats-only level 4 for diagnostics;
ordinary requests retain level 1. The three focused encoder, layout and evidence
test classes passed 29 tests, and compile, distribution and quality checks passed.
The issue remains open pending fresh kernel and integration evidence; host tests
cannot establish whether the kernel load succeeds or another error is exposed.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Host diagnostic and hardening slices (`942`, `412`, `029`, `774`, `684`, `824`, `150` Step 1) landed on disk while the consumed one-shot A4 LIVE path was retired in `48527fe17`; remaining causal/uprobe-fanout/shared-FD investigation (`355`, `045`, `150`, `660`) and fresh kernel/controller gates require rootful Linux kernel execution after `feat/tier-e-agent-operator` merges (Track 3–4).

**Unblock Path:** Merge `feat/tier-e-agent-operator`, approve archiving the host-landed replay-verified controls (`942`/`412`/`029`/`774`/`684`/`824`), and run an authorized rootful kernel causal harness for `355`/`045`/`150`/`660` if Tier-E A4 investigation resumes.

<!-- id: issue-20261104-082104-029-avoid-verbose-verifier-log-exhaustion-in-tier-e-di  file: issue-20261104-082104-029-avoid-verbose-verifier-log-exhaustion-in-tier-e-di.md -->
