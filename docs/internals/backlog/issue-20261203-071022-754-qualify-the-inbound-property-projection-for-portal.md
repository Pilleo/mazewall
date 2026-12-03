---
title: "Qualify the inbound property projection for portal DTOs"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies:
  - "issue-20261203-071022-117-bind-portal-decoding-to-a-receiver-owned-direction"
component: "portal-codegen"
target_modules: []
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/BoundaryTypes.kt"
target_symbols:
  - "BoundaryTypes"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Qualify the inbound property projection for portal DTOs

**Context:**
Constructor-backed POJO fields describe the current DTO shape, not necessarily what the application parser accepts. A protected parser needs an explicit receiver-owned projection.

**Needed:**
1. For the selected frontend, classify parser data inputs, derived/ignored properties, trusted authority and process-local state. Compare the effective inbound property model with constructor-backed transfer fields; emit path-specific diagnostics for unsupported differences.
2. Transfer only declared data. Re-establish trusted authority from host context and use legitimate creators or explicit adapters; never infer authority from a field or bypass object invariants to copy private state.
3. Qualify an ordinary unmodified DTO and an ignored/derived-state fixture. A protected operation with an unresolved projection must reject or require review, without treating all private state as a mandatory wire property.

---
<!-- id: issue-20261203-071022-754-qualify-the-inbound-property-projection-for-portal  file: issue-20261203-071022-754-qualify-the-inbound-property-projection-for-portal.md -->
