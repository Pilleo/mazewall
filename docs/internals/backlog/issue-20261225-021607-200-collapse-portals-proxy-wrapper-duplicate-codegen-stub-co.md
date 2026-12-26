---
title: "Collapse :portals Proxy wrapper, duplicate codegen stub codecs, and ProcessBroker parameter bags"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntime.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/wire/PortalWireBroker.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/ProcessBrokerLaunch.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/ProcessBrokerSlotLifecycle.kt,portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalStubGenerator.kt,portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalOperationGenerator.kt"
target_symbols:
  - "PortalRuntime,PortalWireBroker,ProcessBroker,PortalStubGenerator"
open_questions: false
---

# [MEDIUM] Collapse :portals Proxy wrapper, duplicate codegen stub codecs, and ProcessBroker parameter bags

**Context:** Wave 4 shipped single-pass bundle SHA-256 verification (`VerifiedBundleReceipt`), eliminating redundant multi-pass bundle hashing.

**Remaining open work:**
1. Route sync/async/`RawPortal` calls through one `PortalOperation<A, R>` kernel without `java.lang.reflect.Proxy` and emit each method codec once in `:portals:codegen`.
2. Unify `RawPortalClasspathValidation` and `WorkerBundleMaterializer` around one single-pass content-addressed `0700` `VerifiedWorkerClasspath` validator/materializer (cold `WorkerBundleMaterializer.materialize` still reads the source ZIP across `verifiedArtifactSource`, `extractBundle`, and `WorkerBundleIntegrity.verify`; launch-path duplicate hashing is already resolved).
3. Unify `ProcessBroker` parameter bags and duplicated 6-resource retirement (`StartupRetirement` vs `SlotDestroyer`) around `WorkerResourceBundle`.

### Phase 2 Decision (`2026-12-26`)
- **Decision:** Deferred to the single v1.0 cutover PR alongside `issue-20261225-021606-468` (zero breaking `.api` changes in Phase 2).
- **Rationale:** Zero-plugin `Portals.isolate` already emits zero-reflection `java.lang.classfile` stubs via `RuntimeCodecClassGenerator`, so new adopters already avoid `java.lang.reflect.Proxy`.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:codegen:check :portals:worker:check :portals:runtime:integrationTest :portals:worker:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-200-collapse-portals-proxy-wrapper-duplicate-codegen-stub-co  file: issue-20261225-021607-200-collapse-portals-proxy-wrapper-duplicate-codegen-stub-co.md -->
