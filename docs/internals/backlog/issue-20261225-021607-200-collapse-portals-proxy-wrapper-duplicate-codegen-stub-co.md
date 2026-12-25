---
title: "Collapse :portals Proxy wrapper, duplicate codegen stub codecs, 4 broker call pipelines, 7x-SHA-256 nested-ZIP bundle materializer, and 3-file ProcessBroker parameter bags"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntime.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/wire/PortalWireBroker.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/ProcessBrokerLaunch.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/ProcessBrokerSlotLifecycle.kt,portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalStubGenerator.kt,portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalOperationGenerator.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/spi/WorkerBundleMaterializer.kt"
target_symbols:
  - "PortalRuntime,PortalWireBroker,ProcessBroker,PortalStubGenerator,WorkerBundleMaterializer"
open_questions: false
---

# [MEDIUM] Collapse :portals Proxy wrapper, duplicate codegen stub codecs, 4 broker call pipelines, 7x-SHA-256 nested-ZIP bundle materializer, and 3-file ProcessBroker parameter bags

**Context:** :portals wraps generated stubs in java.lang.reflect.Proxy, emits duplicate method codecs in stubs and operations, maintains 4 parallel broker call paths, hashes worker JARs 6-8 times across 4 disk copies into /tmp, and slices ProcessBroker (2,310 LOC) across 5 parameter-bag classes with duplicated 6-resource retirement.

**Needed:** Route sync/async/RawPortal calls through one PortalOperation<A,R> kernel without reflection Proxy, emit each codec once, unify onto a single-pass content-addressed 0700 VerifiedWorkerClasspath validator/materializer, and refactor ProcessBroker around WorkerResourceBundle (-2,100+ LOC).

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Portals (`:portals:runtime`, `:portals:codegen`)
- **Execution Phase:** Phase A/B (`portals/` internal unification)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `PortalRuntime.kt:182-215`: wraps KotlinPoet-generated `<Service>_PortalStub` in `java.lang.reflect.Proxy.newProxyInstance` + `Method.invoke` (`@file:Suppress("ForbiddenImport")`), while `PortalStubGenerator` + `PortalOperationGenerator` emit **two copies** of every method's wire encoder/decoder and `ProcessBroker` maintains 4 parallel call paths.
- Worker bundle pipeline (`PortalWorkerBundleTask` -> `WorkerArtifactResourceMaterializer` -> `WorkerBundleMaterializer` -> `WorkerBundleIntegrity` -> `PortalWorkerGeneration`) hashes worker JARs 6–8 times across 4 disk copies into `/tmp/mazewall/portal-workers`, separate from `RawPortalClasspathValidation`.
- `ProcessBroker.kt` (798), `ProcessBrokerLaunch.kt` (784), `ProcessBrokerSlotLifecycle.kt` (728) pass 5 10-field parameter bags and duplicate 6-resource retirement (`StartupRetirement` vs `SlotDestroyer`).

### Implementation Blueprint
1. Make internal `PortalOperation<A, R>` the single invocation kernel across sync stubs, async operations, and `RawPortal` — injecting `ServiceScopedWireBroker` directly into `<Service>_PortalStub`, emitting each method codec once, and deleting `Proxy.newProxyInstance` (-1,150+ LOC).
2. Unify `PortalRuntime` and `RawPortal` around one single-pass content-addressed `0700` `VerifiedWorkerClasspath` validator/materializer (-750+ LOC).
3. Introduce `WorkerResourceBundle` unifying `StartupRetirement` and `SlotDestroyer` and decompose `ProcessBroker` into `WorkerLauncher`, `WorkerPool`, and `CallDispatcher`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `portals/runtime/`, `portals/codegen/`, and `portals/worker/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:codegen:check :portals:worker:check :portals:runtime:integrationTest :portals:worker:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-200-collapse-portals-proxy-wrapper-duplicate-codegen-stub-co  file: issue-20261225-021607-200-collapse-portals-proxy-wrapper-duplicate-codegen-stub-co.md -->
