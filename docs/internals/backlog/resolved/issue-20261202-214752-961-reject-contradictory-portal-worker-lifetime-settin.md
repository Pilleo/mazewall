---
title: "Document current portal worker lifetime modes"
severity: "LOW"
status: "resolved"
priority: medium
dependencies: []
component: "docs"
target_modules: []
target_files:
  - "docs/guides/portal-service-isolation.md"
target_symbols:
  - "PortalInstanceMode"
open_questions: false
---

# 🟡 [Severity: LOW]: Document current portal worker lifetime modes

**Context:**
`PortalInstanceMode` has only `STATEFUL_SINGLETON` and `STATELESS`. There is no recycle, one-shot, or per-call lifetime field, so no contradictory lifetime setting can be constructed. Do not add a rejection API for one. `STATELESS` means no affinity and no recovery guarantee. It does not mean a new process, an erased heap, or a fresh JVM per call. `STATEFUL_SINGLETON` is one worker-side instance and one admitted invocation.

Do not add `Reusable`, `Recycled`, or `OneShot` here. That would rename the current modes and reopen per-call process spawn, which the security-primitives release boundary deferred. Recycling is a separate future design, not part of this issue. Not an M1 gate.

**Needed:**
1. Document the two modes in the guide, including that pooled stateless workers retain statics and caches.
2. State that no contradictory lifetime setting is expressible today, so this issue adds no validation and no new mode.

**Acceptance:**
- The guide does not describe `STATELESS` as one-shot or recycled.
- No new setting, rejection API, or process-per-call behavior.

## Verification (2026-12-04)

The usage guide now describes both supported modes, including the retained JVM
statics and caches in pooled stateless workers. The runtime exposes one instance
mode and has no separate process-recycling setting. The existing published
singleton counter and the real two-worker usage test demonstrate state locality.
