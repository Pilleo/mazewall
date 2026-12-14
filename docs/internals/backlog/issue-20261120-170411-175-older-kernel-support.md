---
title: "Older-kernel support"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies: []
component: "portal-runtime"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Older-kernel support

**Context:**
Support sandbox installation before JVM startup where Landlock TSYNC (ABI 8) is unavailable, without degrading the process-wide security guarantee. (Java4Shell-roadmap P2 #16)

**Needed:**
1. Map the minimum Landlock ABI/TSYNC availability matrix across supported kernels and JDKs.
2. Design the pre-TSYNC install path at JVM startup; preserve the process-wide security guarantee through readiness evidence.
3. Add regression tests for pre-TSYNC installation where the kernel supports it.
4. Wire the new install paths into the readiness/qualification gates.
5. Run owning focused checks and the project completion gate.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).

<!-- id: issue-20261120-170411-175-older-kernel-support  file: issue-20261120-170411-175-older-kernel-support.md -->
