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
1. Take inbound fields, presence and supported construction mechanisms from the
   selected serializer's documented schema, metadata or explicit configuration.
   Reject a protected operation if the backend cannot supply the needed binding.
2. Define which declared inputs may cross the boundary. Recompute host-owned
   derived state and source authority from trusted host context.
3. Verify the supported path with an ordinary DTO and an ignored or derived
   property fixture. Exercise explicit rejection when the backend cannot
   represent the required field ownership or reconstruction.

**Implementation checkpoint:** The [standalone JDK 25 fixture](../../../tests/consumers/portal-reconstruction/README.md)
uses Serde's documented `@JsonIgnore` behavior for a settable display label.
The direct parser bound the supplied label before the annotation and leaves
the property unset with it. The packaged host derives its label from the
transferred names. This qualifies one ignored and derived field. The
protected-operation eligibility check and application authorization cases
remain open.

---
<!-- id: issue-20261203-071022-754-qualify-the-inbound-property-projection-for-portal  file: issue-20261203-071022-754-qualify-the-inbound-property-projection-for-portal.md -->
