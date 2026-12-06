---
title: "Decide portal worker confidentiality domains"
severity: "MEDIUM"
status: "resolved"
priority: medium
dependencies: []
component: "docs"
target_modules: []
target_files:
  - "docs/guides/portal-service-isolation.md"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols:
  - "PortalInstanceMode"
open_questions: true
---

# 🟡 [Severity: MEDIUM]: Decide portal worker confidentiality domains

**Context:**
A compromised pooled worker can retain request A and include that data in a valid reply to request B. Seccomp cannot distinguish that from legitimate IPC. Recycling or cleanup does not prove erasure. The current modes are only `STATEFUL_SINGLETON` and `STATELESS`; the lifetime issue already forbids adding a one-shot or recycled mode there.

Not an M1 gate. This issue records the policy. It does not implement disposable workers.

**Needed:**
1. State that an ordinary shared pool is one confidentiality domain, not per-request isolation. Secrets that the parser does not need must not be placed there.
2. Define what evidence would justify a later session-scoped or fresh-worker policy. That policy must name spawn, retirement, cancellation and inherited descriptors before any mode is added.
3. Do not add a lifetime enum value, a recycle flag or a per-call spawn API.

**Acceptance:**
- The guide states the shared-pool limit without describing `STATELESS` as isolation or erasure.
- The first HTTP reference workload has an explicit, acceptable confidentiality domain; workloads that require a stronger lifetime are outside that pilot.
- No runtime behavior changes.

**Resolution evidence**

The [pilot confidentiality policy](../../reviews/2026-12-03-portal-micronaut-json-corpus.md#pilot-confidentiality-domain) selects one shared domain for synthetic input and names the evidence required before adding stronger lifetime modes.
