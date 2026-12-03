---
title: "Inspect Micronaut reuse before a portal codec change"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies:
  - "issue-20261203-020601-841-record-the-portal-receiver-side-threat-contract"
component: "portal-codegen"
target_modules: []
target_files:
  - "docs/internals/designs/portal/local-service-isolation-design.md"
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/BoundaryTypes.kt"
target_symbols:
  - "BoundaryTypes"
open_questions: true
---

# 🟡 [Severity: MEDIUM]: Inspect Micronaut reuse before a portal codec change

**Context:**
Revision 4 says to reuse Micronaut `BeanIntrospection` or generated Serde where the host contract can be enforced, and to generate only the missing piece. No backend has passed that gate. The current portal codec remains the comparison baseline. This issue is source inspection, not a codec replacement and not a Micronaut dependency in core.

A direct decoder is acceptable only when every operation during decode is already qualified. Later validation does not make an earlier callback safe. Custom deserializers may run in the worker. They must not become host reconstruction policy.

**Needed:**
1. Pin the Micronaut versions inspected. Trace `BeanIntrospection` and generated Serde for constructor selection, nested codecs, runtime switches, custom serializers and fallback.
2. Record whether direct reuse can reject unapproved host callbacks and fallback without a permanent fork or per-DTO edits. Name the host operations that remain unqualified.
3. Do not add a Micronaut dependency, a prototype codec or a Spring adapter in this issue. The existing passive-record issue remains the mechanical subset for the current codec.

**Acceptance:**
- The note says reuse, minimal generation, or rejection for each inspected path, with the version and the callback that decided it.
- Core still compiles without Micronaut or Spring.
- No coverage percentage or performance claim is made.

**Resolution evidence**

The [pinned Micronaut source review](../../reviews/2026-12-03-portal-micronaut-reuse.md) records the metadata reuse path, the remaining host callbacks, and the decision on general Serde decoding.
