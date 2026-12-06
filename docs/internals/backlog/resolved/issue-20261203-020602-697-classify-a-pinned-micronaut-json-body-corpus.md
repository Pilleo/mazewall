---
title: "Classify a pinned Micronaut JSON body corpus"
severity: "MEDIUM"
status: "resolved"
priority: medium
dependencies:
  - "issue-20261203-020602-122-inspect-micronaut-reuse-before-a-portal-codec-chan"
component: "docs"
target_modules: []
target_files:
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Classify a pinned Micronaut JSON body corpus

**Context:**
A coverage claim needs a declared denominator. Revision 4 starts with finite JSON request bodies, not streaming, multipart or direct mapper calls. Unsupported and unknown routes stay in the denominator. No percentage is claimed today.

Not an M1 gate and not an integration. It follows the Micronaut reuse inspection.

**Needed:**
1. Pin the Micronaut version and a small documented set of applications. Record each finite JSON body by route, resolved type and media type.
2. Classify each body as automatic, adaptor needed, unsupported or unknown. Include filters and custom readers that can parse the body before the controller.
3. Do not exclude an unsupported route to raise the percentage. Do not implement interception in this issue.

**Acceptance:**
- The inventory has a complete finite-JSON denominator for the selected corpus and version.
- Streaming, multipart and direct `JsonMapper` calls are listed as outside that denominator, not as protected.

**Resolution evidence**

The [pinned corpus](../../reviews/2026-12-03-portal-micronaut-json-corpus.md) inventories five finite JSON routes across two upstream embedded-server applications.
