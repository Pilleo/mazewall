---
title: "Restrict portal reconstruction to passive Java records"
severity: "MEDIUM"
status: "deferred"
priority: medium
dependencies: []
component: "portal-codegen"
target_modules:
  - ":portals:codegen"
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/BoundaryTypes.kt"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
  - "docs/internals/designs/portal/portal-developer-experience.md"
target_symbols:
  - "BoundaryTypes"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Restrict portal reconstruction to passive Java records

**Context:**
`BoundaryTypes` checks shape, constructors and accessors. It does not execute them and does not prove them free of side effects. Host reconstruction of a worker-supplied value still runs with host privileges. A compact constructor that calls `audit`, `URL`, `File` or a logger is accepted today if the shape is legal. CG02 already records that constructors remain trusted application code.

A later hostile-input milestone can opt in a passive Java record subset. It must not be described as a purity proof, and it must not replace shape validation. Most existing DTOs will fail it. Do not auto-upgrade a structurally valid DTO into a "safe" one. Do not verify user `hashCode` or `equals` so the decoder can call them; the decoder must not call them. Purity is not an allocation bound. `BoundaryTypes` sees the compilation classpath, not the bytes a later host will load, so it cannot enforce a packaged-class match.

Not an M1 gate. Do not require users to implement a MazeWall interface.

**Needed:**
1. Prototype an opt-in passive Java record subset: canonical constructors that only initialize component fields, with no application class initialization or callbacks along the reconstruction path. Use existing decode limits and decoder-owned collections, with map keys limited to types with known equality and hashing behavior.
2. Do not add a packaged-class check to `BoundaryTypes`. If the deployment cannot establish that the host will execute the examined bytes, strict mode uses passive wire values and an explicit application mapping step. It must not silently decode into an unverified application DTO.
3. Keep today's structural path as the default. Report the offending instruction or member on rejection without executing the constructor.

**Acceptance:**
- A record whose compact constructor only assigns components can be marked eligible. A constructor that invokes an application or I/O method cannot.
- Generated decode does not call user `equals`, `hashCode` or `toString` on an eligible value.
- Documentation does not say the subset proves purity, termination, a memory bound, or which bytes the host will load.
