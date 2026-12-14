---
title: "Qualify portal DTO constructor equivalence"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies: []
component: "portal-codegen"
target_modules: []
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalStubGenerator.kt"
target_symbols:
  - "PortalStubGenerator"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Qualify portal DTO constructor equivalence

**Context:**
An approved constructor may still change observable values when it receives already-normalized data. Effect qualification does not prove equivalence.

**Needed:**
1. Compare ordinary parser output with portal reconstruction for representative defaults, non-idempotent normalization, immutable creators and observable constructor effects. Keep these honest-worker tests separate from hostile-reply safety checks.
2. Use final-value transfer only where equivalent. If the selected backend cannot preserve behavior, require a reviewed adapter or reject with a field/creator diagnostic. Consider typed creator-argument capture only if corpus evidence justifies it.
3. Use the [standalone harness](resolved/issue-20261203-020603-081-add-a-standalone-portal-reconstruction-harness.md) for shared fixtures; leave passive-record effect checks with their [existing owner](issue-20261202-214752-274-restrict-portal-dto-reconstruction-to-an-allowlist.md).

## Current codec — 2026-12-05

`PersonParserBaselineTest` covers one non-idempotent constructor, `MarkedName`.
The current codec preserves values by copying parsed fields into `ParsedPerson`.
Calling that constructor again does not. The same field copy covers an omitted default age, a factory-only creator, and a constructor that counts calls. A second constructor call is not equivalent. Hostile-reply checks stay with their existing owner. A selected schema backend is still #684.

---

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).

<!-- id: issue-20261203-071022-457-qualify-portal-dto-constructor-equivalence  file: issue-20261203-071022-457-qualify-portal-dto-constructor-equivalence.md -->
