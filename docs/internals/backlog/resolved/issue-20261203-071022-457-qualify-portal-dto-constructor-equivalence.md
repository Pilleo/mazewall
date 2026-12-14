---
title: "Qualify portal DTO constructor equivalence"
severity: "MEDIUM"
status: "superseded"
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
3. Use the [standalone harness](issue-20261203-020603-081-add-a-standalone-portal-reconstruction-harness.md) for shared fixtures; leave passive-record effect checks with their [existing owner](issue-20261202-214752-274-restrict-portal-dto-reconstruction-to-an-allowlist.md).

## Current codec — 2026-12-05

`PersonParserBaselineTest` covers one non-idempotent constructor, `MarkedName`.
The current codec preserves values by copying parsed fields into `ParsedPerson`.
Calling that constructor again does not. The same field copy covers an omitted default age, a factory-only creator, and a constructor that counts calls. A second constructor call is not equivalent. Hostile-reply checks stay with their existing owner. A selected schema backend is still #684.

---

**Disposition (`superseded`, 2026-12-14):** Unscheduled roadmap/enhancement idea consolidated into [docs/plans/IDEAS.md](../../../plans/IDEAS.md).

<!-- id: issue-20261203-071022-457-qualify-portal-dto-constructor-equivalence  file: issue-20261203-071022-457-qualify-portal-dto-constructor-equivalence.md -->
