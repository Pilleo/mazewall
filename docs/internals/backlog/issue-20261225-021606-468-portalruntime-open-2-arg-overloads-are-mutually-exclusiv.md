---
title: "v1.0 API cutover: Duration limits, PortalRuntimeConfig.builder(), legacy PortalReadRoot/PortalOperation, and RawPortal.builder()"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntime.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntimeConfig.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntimeLimits.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/RawPortal.kt"
target_symbols:
  - "PortalRuntime,PortalRuntimeConfig,PortalRuntimeLimits,RawPortal"
open_questions: false
---

# [HIGH] v1.0 API cutover: Duration limits, PortalRuntimeConfig.builder(), legacy PortalReadRoot/PortalOperation, and RawPortal.builder()

**Context:** Wave 1 shipped `PortalRuntimeOptions` and `PortalRuntime.open(config, options)` so capacity, restart, submission, and denial-observation controls can be combined without mutually exclusive 2-arg overloads.

**Remaining open work (breaking v1.0 cleanup):**
1. Convert `PortalRuntimeLimits` raw millisecond fields to `java.time.Duration` with `defaults()` + `builder()`.
2. Replace 9-arg positional `PortalRuntimeConfig` constructors/factories with `PortalRuntimeConfig.builder()`.
3. Delete dead public `PortalReadRoot`, `PortalReadGrant`, `PortalGroup`, `PortalServiceRef`, and `openReadOnly` legacy overloads (internalizing `PortalOperation`), and add synchronous `PreparedPortalOperation.call(A)` / `call(A, Duration)`.
4. Provide `RawPortal.builder(handlerClassName, handlerClasspath)` auto-discovering validated worker runtime JARs.

### Phase 2 Decision (`2026-12-26`)
- **Decision:** Keep open as the breaking v1.0 graduation PR; do **not** break `*/api/*.api` in Phase 2 so pre-1.0 binary compatibility (`verifyPublishedPortalBinaryCompatibility`) remains intact.
- **Canonical direction:** New docs and examples standardize on `Portals.isolate`, `PortalRuntime.open(config, PortalRuntimeOptions)`, `PortalGrantRoots.scoped`, and fluent `PortalRuntimeLimits.with*`. Legacy 2-arg `open` overloads and `PortalReadRoot`/`PortalReadGrant` are frozen for v1.0 removal.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:apiDump :portals:runtime:check :portals:codegen:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-468-portalruntime-open-2-arg-overloads-are-mutually-exclusiv  file: issue-20261225-021606-468-portalruntime-open-2-arg-overloads-are-mutually-exclusiv.md -->
