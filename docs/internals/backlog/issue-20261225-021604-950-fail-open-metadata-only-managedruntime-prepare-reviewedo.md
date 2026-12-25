---
title: "Fail-open metadata-only ManagedRuntime.prepare(ReviewedOperationArtifact, DomainLimits) overload skips OperationBinding SHA-256 and O_PATH verification"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/ManagedRuntime.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/ManagedRuntimeDrainSupport.kt"
target_symbols:
  - "ManagedRuntime"
open_questions: false
---

# [HIGH] Fail-open metadata-only ManagedRuntime.prepare(ReviewedOperationArtifact, DomainLimits) overload skips OperationBinding SHA-256 and O_PATH verification

**Context:** The 2-arg prepare(ReviewedOperationArtifact, DomainLimits) passes resources = null, causing prepareArtifactDomain to pass artifact = null to prepareDefinitionFn while stamping the returned InProcessDomain with artifact.binding without verifying JAR SHA-256 or pinning O_PATH resources.

**Needed:** Delete the 2-arg ManagedRuntime.prepare(ReviewedOperationArtifact, DomainLimits) overload and require PreparedOperationResources whenever preparing a ReviewedOperationArtifact.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (`:enforcer` `ManagedRuntime`)
- **Execution Phase:** Phase B (Public API & Execution Cutover)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `ManagedRuntime.kt:530-536` & `ManagedRuntimeDrainSupport.kt:389-400`: 2-arg `prepare(ReviewedOperationArtifact, DomainLimits)` passes `resources = null`, causing `prepareArtifactDomain` (`L398`) to pass `artifact = null` into `prepareDefinitionFn` (skipping `OperationBinding` SHA-256 verification, resource-generation verification, and `O_PATH` pinning) while stamping the returned `InProcessDomain` with `artifact.binding`.

### Implementation Blueprint
Delete the 2-arg `ManagedRuntime.prepare(ReviewedOperationArtifact, DomainLimits)` overload and require `PreparedOperationResources` whenever preparing a `ReviewedOperationArtifact`, updating `enforcer/api/enforcer.api` and callers.

### Module Boundary & Parallel-Agent Guardrails
- Touch `ManagedRuntime.kt`, `ManagedRuntimeDrainSupport.kt`, `enforcer.api`, and any test calling the 2-arg overload.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:apiDump :enforcer:test` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-950-fail-open-metadata-only-managedruntime-prepare-reviewedo  file: issue-20261225-021604-950-fail-open-metadata-only-managedruntime-prepare-reviewedo.md -->
