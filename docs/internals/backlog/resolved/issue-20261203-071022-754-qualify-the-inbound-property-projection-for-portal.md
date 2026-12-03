---
title: "Qualify the inbound property projection for portal DTOs"
severity: "MEDIUM"
status: "resolved"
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

**Resolution (2026-12-03):** For the selected Person contract, Serde binds
first name, last name and age. It skips the explicitly ignored display label
and rejects an undeclared access level. The host derives the label from copied
names and uses host-supplied access for the review decision. The packaged
fixture tests reader and reviewer contexts with the same parsed reply. A
paired compile control accepts the ordinary record and rejects unsupported
object identity metadata using the pinned Serde processor.
