---
title: "Defer portal map-key construction until frame exhaustion"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
  - ":portals:codegen"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCodec.kt"
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalStubGenerator.kt"
target_symbols:
  - "PortalCodec.Reader"
  - "PortalStubGenerator"
open_questions: false
---

# 🟡 [Severity: HIGH]: Defer portal map-key construction until frame exhaustion

**Context:**
`PortalCodec.Reader.collectionCount()` already rejects a per-collection count above 16,384 and an aggregate above `DEFAULT_MAX_TOTAL_ELEMENTS`. That finding from the pinned revision is not still missing. `mutableMap` still decodes each key, calls `containsKey`, and inserts it before the frame is exhausted. `decodeDeferredMap` can defer record values, but it decodes keys through the ordinary path. A structured or application key can therefore run its constructor, `hashCode` or `equals` on a payload that is later rejected.

This is not an M1 gate and does not choose a new codec. The aggregate element counter is not a depth, allocation or callback bound.

**Needed:**
1. Reproduce a structured key whose constructor or equality method runs before a trailing malformed byte is rejected.
2. Keep key and value representations inert until `requireExhausted()` succeeds. Restrict the immediate-construction path to qualified scalar and enum keys whose equality does not call application code.
3. Preserve duplicate-key rejection, collection bounds and caller ownership. Do not call user `hashCode` or `equals` to detect duplicates.

**Acceptance:**
- A malformed frame with a structured key fails before that key's constructor or equality method runs.
- A qualified scalar or enum key still rejects duplicates and respects the existing aggregate element budget.
- Record values that are deferred today remain deferred.

**Resolution evidence**

Generated map keys now require built-in value scalars. The generator regression rejects a structured key and reports its contract path. Existing reader and generated-code regressions cover scalar duplicate rejection and deferred record values.
