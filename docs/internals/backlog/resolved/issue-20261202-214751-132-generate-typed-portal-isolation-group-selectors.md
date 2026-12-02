---
title: "Generate typed portal isolation-group selectors"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules:
  - ":portals:codegen"
  - ":portals:runtime"
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalManifestGenerator.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalServiceManifest.kt"
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalServiceRegistry.kt"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
  - "docs/guides/portal-service-isolation.md"
target_symbols:
  - "PortalServiceManifest"
  - "PortalServiceRegistry"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Generate typed portal isolation-group selectors

**Context:**
`isolationGroup`, `policyProfile` and `workerArtifact` are strings on `PortalServiceManifest`. `PortalRuntime.get` and `bind` resolve by contract and service ID, so a valid service in another group is accepted. `PortalServiceRegistry` and `PortalWorkerServiceRegistry` reject a mixed launch shape when those manifests are loaded together, before spawn. They do not reject a wrong-group selection.

This is not an M1 gate. It does not replace the registry check, and it does not prove that two groups run in different processes. A group is shared trust, state and failure scope. Do not merge groups to save processes.

Generate one application-owned group catalog from the configuration used to produce the manifests. Per-module copies of a group marker are distinct types. Use the same invariant generics in Java and Kotlin. Raw types and unchecked casts can bypass static checks, so binding still checks group membership against the loaded registry. Manifest format 1 keeps its existing string fields.

**Needed:**
1. Generate invariant `Group<G>` handles and `ServiceRef<G, S>` references that bind through the existing runtime. A typed `get` of a service configured in another group must fail to compile in Java and Kotlin.
2. Do not add that mixed-shape check to `PortalManifestGenerator`. One module cannot see another's manifests. The existing registry check already covers the combined set passed to `PortalRuntime`. A build-time cross-module failure would be a separate application task and is not part of this change.
3. Keep existing lookups and runtime validation. Store the group ID on the reference and check it against the loaded registry before delegating. The check must not depend on the erased type parameter, so a raw or unchecked mismatch fails at runtime.

**Acceptance:**
- Java and Kotlin fixtures compile same-group lookups and reject typed cross-group lookups. A raw or unchecked mismatch fails at runtime.
- Mixed launch shapes remain the existing registry failure. This issue does not move that check into generation.
- No new manifest field, wire kind or process-separation claim.

**Resolution evidence**

- The application catalog generates invariant `PortalGroup<G>` and `PortalServiceRef<G, S>` values from generated manifests. Typed `PortalRuntime.get` checks the selected group and the loaded service registry.
- JDK 25 TestKit compiles same-group Java and Kotlin calls, rejects different group types in both compilers and rejects raw and mismatched manifest bindings before launch.
- A separate producer, application catalog and downstream caller use the same compiled group markers in the cross-project fixture.
