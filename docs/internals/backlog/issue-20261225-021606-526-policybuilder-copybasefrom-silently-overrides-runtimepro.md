---
title: "PolicyBuilder.copyBaseFrom silently overrides RuntimeProfile and degrades allowList to ACT_ALLOW, ProfilingResult.toPolicy defaults to NATIVE_IMAGE, and WorkerPolicyExtensions breaks Java chaining"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/PolicyBuilder.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/WorkerPolicyBuilder.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/WorkerPolicyBuilderExtensions.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/ProfilingResult.kt"
target_symbols:
  - "PolicyBuilder,WorkerPolicyBuilder,ProfilingResult"
open_questions: false
---

# [HIGH] PolicyBuilder.copyBaseFrom silently overrides RuntimeProfile and degrades allowList to ACT_ALLOW, ProfilingResult.toPolicy defaults to NATIVE_IMAGE, and WorkerPolicyExtensions breaks Java chaining

**Context:** copyBaseFrom overwrites defaultAction (turning allowList into ACT_ALLOW) and stickily sets allowMmapExec=true; ProfilingResult.toPolicy() defaults to NATIVE_IMAGE (allowMmapExec=false, crashing HotSpot JIT); allowFsExecute and TCP port methods sit in top-level WorkerPolicyExtensions breaking Java fluent chaining.

**Needed:** Provide explicit .from(base, runtime) factories and fail-closed copyBaseFrom, require or default RuntimeProfile safely on toPolicy/toDsl without double-forRuntime noise, and move all WorkerPolicyExtensions methods directly onto WorkerPolicyBuilder.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (`:enforcer` & `:profiler` policy builders)
- **Execution Phase:** Phase B (Public API Cutover — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Workflow 2 & 5)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `PolicyBuilder.kt:89-106` (`copyBaseFrom`): overwrites `defaultAction` (`allowList(...).base(NO_EXEC_HOTSPOT)` silently turns into `ACT_ALLOW`!) and stickily sets `if (policy.allowMmapExec) allowMmapExec = true` (forcing double `.forRuntime(runtime)` calls across `ProcessPolicies.kt` and `ProfilingResult.kt`).
- `ProfilingResult.kt:118-121` / `BillOfBehavior.kt:121-125`: no-arg `toPolicy()` defaults to `PURE_COMPUTE_UNSAFE` (`allowMmapExec = false`), crashing HotSpot JIT, and `BillOfBehavior.toDsl()` defaults `coverage = absent()` which unconditionally throws `IncompleteProfileException`.
- `WorkerPolicyBuilderExtensions.kt`: puts `allowFsExecute` and TCP port methods in top-level Kotlin extensions (`WorkerPolicyExtensions`), breaking fluent Java chaining.

### Implementation Blueprint
1. Provide `WorkerPolicyBuilder.from(base, runtime)` / `ProcessPolicyBuilder.from(base, runtime)`, make `copyBaseFrom` fail closed on `defaultAction` mismatch (`allowList` rejecting `ACT_ALLOW` base), and honor the builder's explicit `RuntimeProfile`.
2. Move all 7 methods from `WorkerPolicyBuilderExtensions.kt` directly onto `WorkerPolicyBuilder` (adding `File`/`Path` overloads) and delete `WorkerPolicyExtensions`.
3. Centralize `toPolicy(runtime: RuntimeProfile)` and `toDsl(runtime: RuntimeProfile)` on coverage-carrying `ProfileDocument` / `ProfilingResult` (deleting throwing/unsafe defaults on `BillOfBehavior`).

### Module Boundary & Parallel-Agent Guardrails
- Touch `enforcer/api/`, `profiler/api/`, `enforcer.api`, and `profiler.api`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew apiDump :enforcer:check :profiler:check consumerCheck` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-526-policybuilder-copybasefrom-silently-overrides-runtimepro  file: issue-20261225-021606-526-policybuilder-copybasefrom-silently-overrides-runtimepro.md -->
