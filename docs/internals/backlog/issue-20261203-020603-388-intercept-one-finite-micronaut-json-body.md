---
title: "Intercept one finite Micronaut JSON body"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies:
  - "issue-20261203-020602-400-decide-portal-worker-confidentiality-domains"
  - "issue-20261203-020602-697-classify-a-pinned-micronaut-json-body-corpus"
  - "issue-20261203-020603-081-add-a-standalone-portal-reconstruction-harness"
  - "issue-20261203-071022-754-qualify-the-inbound-property-projection-for-portal"
component: "integrations"
target_modules: []
target_files:
  - "docs/guides/portal-service-isolation.md"
target_symbols: []
open_questions: true
---

# 🟡 [Severity: MEDIUM]: Intercept one finite Micronaut JSON body

**Context:**
A generated controller contract does not prove that every parsing path is intercepted. Micronaut reader selection depends on handlers, precedence, Netty's JSON handler and filters that can read the body first. The cited APIs span versions, so the version must be pinned before any hook is written.

Not an M1 gate. Streaming, multipart, direct mapper calls and Spring are outside this issue. One reference path only, after the corpus and harness exist and the workload's confidentiality domain is declared.

**Needed:**
1. Pin one Micronaut version and trace registry selection, filter ordering and argument binding for one finite `@Body` JSON route.
2. Keep the reference controller and DTO source unchanged. Confirm effective reader precedence and parser configuration at trusted startup. Choose one owner of the bounded raw body. A protected route uses the approved path before local parsing. If an earlier filter or conflicting reader can parse the body first and is not qualified, refuse to enable protection for that route.
3. Preserve validation and HTTP error mapping. Keep structural failure, parser rejection, worker failure and unknown completion distinct. Verify cancellation, in-flight limits and body/buffer release without blocking the event loop. Qualify actual confinement and worker lifecycle separately from interception coverage.

**Acceptance:**
- The selected route has a tested no-fallback path and a named list of bypasses that are not claimed.
- Unprotected routes remain explicit. No streaming or multipart request is parsed locally under the protected label.
- Core gains no required Micronaut dependency.

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).
