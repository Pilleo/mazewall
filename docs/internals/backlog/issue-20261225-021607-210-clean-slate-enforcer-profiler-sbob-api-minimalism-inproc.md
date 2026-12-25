---
title: "Clean-slate enforcer/profiler/sbob API minimalism, InProcessDomain.call ergonomics, elimination of public data classes, and Java 25 interop sweep"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/Mazewall.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/InProcessDomain.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/ManagedRuntime.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/DomainLimits.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/Policy.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/PolicyDefinition.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/SealedCommandTemplate.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/StacktraceScopingPolicy.kt,tests/consumers/java-api/src/main/java/consumer/JavaApiConsumer.java"
target_symbols:
  - "InProcessDomain,ManagedRuntime,DomainLimits,Policy,SealedCommandTemplate,StacktraceScopingPolicy"
open_questions: false
---

# [HIGH] Clean-slate enforcer/profiler/sbob API minimalism, InProcessDomain.call ergonomics, elimination of public data classes, and Java 25 interop sweep

**Context:** Callers must pass redundant (runtime, domain) to Mazewall.callContained and two bare Durations to ManagedRuntime.open; DomainLimits allows maxAdmissions < workers; Policy/PolicyDefinition/PolicyPresets/SandboxDispatcher/PolicyKt.install proliferate nouns; SealedCommandTemplate has trap setters and untyped Map spawn; public data classes freeze binary ABI; @JvmStatic/@JvmOverloads/fun interface gaps and Kotlin Pair/Regex leaks break Java 25 ergonomics.

**Needed:** Move call/run/submit/captureInvocation onto InProcessDomain (deleting Mazewall.kt and SandboxDispatcher), add ManagedRuntime and DomainLimits builders (enforcing maxAdmissions >= workers), unify Policy/PolicyDefinition and ProcessSandboxBuilder + typed ArgSlot<T>.bind, convert public config/result data classes to final classes with builders, convert StacktraceScopingPolicy to fun interface, sweep @JvmStatic/@JvmOverloads, and expand JavaApiConsumer.java.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (`:enforcer`, `:profiler`, `:sbob` API minimalism & Java 25 interop)
- **Execution Phase:** Phase B (Public API Cutover — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Section 3)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `Mazewall.callContained(runtime, domain, callable)` forces redundant `(runtime, domain)` passing even though `InProcessDomain` already owns `internal val owner: ManagedRuntime`; `ManagedRuntime.open` takes two adjacent bare `Duration`s; `DomainLimits(64, 4)` allows `maxAdmissions < workers`.
- Noun proliferation: `Policy` vs `PolicyDefinition` (broken `component9` / `copy` missing extended state), `PolicyPresets`, `ProcessPolicies.workerFilesystem`, `PolicyKt.install()` (silently thread-local on `ProcessWideSafe`!), `InstallationAssessor`, `SandboxDispatcher` (`@PublishedApi getOrCreateElasticPool`).
- Subprocess builder drift: `SealedCommandTemplate.Builder` has trap setters (`degradedPolicy`, `redirect*` throwing at `build()`) and stringly-typed `Map<String, String>` `spawn`.
- Public `data class` binary-compatibility traps (`ProfileOptions`, `PortalWorkerProfile`, `InstallationAssessment`, `Platform.Diagnostics`, etc.) and missing `@JvmStatic`/`@JvmOverloads`/`fun interface StacktraceScopingPolicy` + leaked `kotlin.Pair`/`Regex` across `:enforcer` and `:sbob:*`.

### Implementation Blueprint
1. Move `call`, `callUnchecked`, `run`, `runUnchecked`, `submit`, and `captureInvocation` onto `InProcessDomain` (deleting `Mazewall.kt`, `SandboxDispatcher`, `PolicyKt.install`, `InstallationAssessor`, `PolicyPresets`), add `ManagedRuntime.open(preset, runtime)` + `ManagedRuntime.builder(...)`, and add `DomainLimits.workers(n).maxInFlight(m)` enforcing `maxAdmissions >= workers && maxAdmissions <= 65_536`.
2. Merge `Policy` and `PolicyDefinition` into one immutable `Policy<out S : PolicyScope>`.
3. Extract shared `ProcessSandboxBuilder<B>`, remove trap setters from `SealedCommandTemplate.Builder` (use `discardStdin/Stdout/Stderr()`), and type `ArgSlot<T>.bind(value: T): BoundArg` on `SealedProcessSpawner.spawn`.
4. Convert public config/result `data class`es to `final class`es with builders, make `StacktraceScopingPolicy` + `SyscallAuthorizationHandler` Java-friendly `fun interface`s, complete `@JvmStatic`/`@JvmOverloads` & Kotlin-type leak cleanup across `:enforcer`/`:profiler`/`:sbob:*`, align `@MazewallExperimental` with `STABILITY.md`, and expand `JavaApiConsumer.java` to exercise all Java 25 workflows.

### Module Boundary & Parallel-Agent Guardrails
- Coordinate `.api` dumps across `:enforcer`, `:profiler`, `:sbob:{runtime,agent,spring-boot}`, and `tests/consumers/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew apiDump unitCheck consumerCheck updateArchitectureAtlas` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-210-clean-slate-enforcer-profiler-sbob-api-minimalism-inproc  file: issue-20261225-021607-210-clean-slate-enforcer-profiler-sbob-api-minimalism-inproc.md -->
