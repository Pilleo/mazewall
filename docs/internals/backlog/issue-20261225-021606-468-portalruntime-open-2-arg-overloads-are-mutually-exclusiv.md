---
title: "PortalRuntime.open 2-arg overloads are mutually exclusive alongside raw-ms PortalRuntimeLimits, 9-arg PortalRuntimeConfig, and dead PortalOperation/PortalReadRoot ABI"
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

# [HIGH] PortalRuntime.open 2-arg overloads are mutually exclusive alongside raw-ms PortalRuntimeLimits, 9-arg PortalRuntimeConfig, and dead PortalOperation/PortalReadRoot ABI

**Context:** PortalRuntime exposes 5 mutually exclusive open() overloads preventing callers from combining capacity, restart, submission, and denial-observation controls; PortalRuntimeLimits uses 8 raw ms primitives; PortalRuntimeConfig exposes 9-arg constructors; runtime.api ships unconstructible PortalOperation/PortalReadRoot/PortalReadGrant/bind surface.

**Needed:** Introduce PortalRuntime.builder(config), Duration-based PortalRuntimeLimits.builder(), and PortalRuntimeConfig.builder(); add PreparedPortalOperation.call(A) and RawPortal auto-discovered runtime classpath builder; delete dead PortalReadRoot/PortalReadGrant/PortalGroup/PortalServiceRef.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Portals (`:portals:runtime` public API)
- **Execution Phase:** Phase B (Public API Cutover — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Workflow 4)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `PortalRuntime.kt:306-339`: 5 separate 2-arg `open(config, X)` overloads make combining `PortalCapacityBudget`, `PortalRestartBudget`, `PortalSubmissionLimits`, and `PortalDenialObservation` impossible, and `open()` lacks `@JvmOverloads`.
- `PortalRuntimeLimits`: 8 primitive args using raw millisecond `Long`s instead of `Duration`; `PortalRuntimeConfig`: 9-arg positional constructors/`load` overloads.
- `portals/runtime/api/runtime.api:444-500`: `PortalOperation` and `PortalReadRoot` have zero public constructors/factories, making `PortalRuntime.bind(...)` and `openReadOnly(..., PortalReadRoot, ...)` dead public ABI alongside `PortalGrantRootId` -> `Capability.ReadFd`.

### Implementation Blueprint
1. Add `PortalRuntime.builder(config = PortalRuntimeConfig.loadBaseline())` combining all four controls, keeping `@JvmStatic @JvmOverloads fun open(config = ...)` for 1-liner use.
2. Convert `PortalRuntimeLimits` to `java.time.Duration` with `defaults()` + `builder()`, and replace 9-arg `PortalRuntimeConfig` factories with `PortalRuntimeConfig.builder()`.
3. Delete dead public `PortalReadRoot`, `PortalReadGrant`, `PortalGroup`, `PortalServiceRef`, and `PortalRuntime.bind(...)` (internalizing `PortalOperation`), add synchronous `PreparedPortalOperation.call(A)` / `call(A, Duration)`, and add `RawPortal.builder(handlerClassName, handlerClasspath)` auto-discovering validated worker runtime JARs.

### Module Boundary & Parallel-Agent Guardrails
- Touch `portals/runtime/` and `portals/runtime/api/runtime.api`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:apiDump :portals:runtime:check :portals:codegen:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-468-portalruntime-open-2-arg-overloads-are-mutually-exclusiv  file: issue-20261225-021606-468-portalruntime-open-2-arg-overloads-are-mutually-exclusiv.md -->
