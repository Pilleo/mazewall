---
title: "Assess Spring Jackson portal integration after the Micronaut pilot"
severity: "LOW"
status: "deferred"
priority: medium
dependencies:
  - "issue-20261203-020603-388-intercept-one-finite-micronaut-json-body"
component: "integrations"
target_modules: []
target_files:
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: LOW]: Assess Spring Jackson portal integration after the Micronaut pilot

**Context:**
Revision 4 calls for a later Spring path using the same receiver contract. Existing Spring invocation containment does not qualify HTTP body interception.

**Needed:**
1. After the [measured Micronaut pilot](issue-20261028-230731-805-measure-realistic-packaged-application-adoption-an.md), trace one version-pinned finite Spring HTTP JSON path: converter selection, endpoint type, and effective Jackson creators, modules, mix-ins, views, subtypes and customizations.
2. Determine how trusted startup can pin or reject relevant configuration changes and ensure the protected path cannot fall back to local parsing. Reuse the same directional receiver contract without a mandatory Spring/Jackson dependency in core.
3. Report the supported scope, unresolved hooks and a go/no-go decision. This assessment does not promise universal Jackson compatibility or ship an adapter.

---

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).

<!-- id: issue-20261203-071023-106-assess-spring-jackson-portal-integration-after-the  file: issue-20261203-071023-106-assess-spring-jackson-portal-integration-after-the.md -->
