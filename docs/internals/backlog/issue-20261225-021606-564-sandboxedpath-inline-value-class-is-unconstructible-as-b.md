---
title: "SandboxedPath inline value class is unconstructible as boxed from Java, breaks Set.contains() silently, and leaks mangled ABI signatures"
severity: "HIGH"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/lifecycle/SandboxedPath.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/FileSystemPolicy.kt"
target_symbols:
  - "SandboxedPath,FileSystemPolicy"
open_questions: false
---

# [HIGH] SandboxedPath inline value class is unconstructible as boxed from Java, breaks Set.contains() silently, and leaks mangled ABI signatures

**Context:** SandboxedPath is @JvmInline value class with private constructor and @JvmName('of') returning unboxed String, making Set<SandboxedPath> unconstructible from Java, causing policy.getAllowedFsReadPaths().contains(SandboxedPath.of('/tmp')) to silently return false, and leaking mangled *-1LBjqyU names into platform.api and enforcer.api.

**Needed:** Convert SandboxedPath from @JvmInline value class to a regular immutable final class with Path/String of(...) factories, and hide internal Deadline/PathNormalizer/ProcessTreeKt from platform.api.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` `SandboxedPath`)
- **Execution Phase:** Phase B1 (First Cross-Module API Step — unlocks `:enforcer` Java interop)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SandboxedPath.kt:22-50`: `@JvmInline value class SandboxedPath private constructor(public val value: String)` compiles `SandboxedPath.of(...)` to return `java.lang.String` with synthetic `box-impl`. Java callers cannot construct a boxed `SandboxedPath` (`FileSystemPolicy.AllowResources`), `policy.getAllowedFsReadPaths().contains(SandboxedPath.of("/tmp"))` compiles and **silently returns `false`**, and mangled `-1LBjqyU` names pollute `platform.api` and `enforcer.api`.

### Implementation Blueprint
1. Convert `SandboxedPath` from `@JvmInline value class` to `public final class SandboxedPath private constructor(public val value: String)` with `equals`/`hashCode`/`toString`, `@JvmStatic @JvmOverloads fun of(path: String, allowNonExistent: Boolean = false): SandboxedPath`, and `@JvmStatic @JvmOverloads fun of(path: Path, allowNonExistent: Boolean = false): SandboxedPath`.
2. Mark `Deadline`, `PathNormalizer`, and `ProcessTreeKt` `@MazewallInternal` (removing mangled/internal helpers from `platform.api`).

### Module Boundary & Parallel-Agent Guardrails
- Touch `SandboxedPath.kt`, `platform.api`, and regenerate `enforcer.api` (`./gradlew apiDump`).
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew apiDump :platform:check :enforcer:check consumerCheck` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-564-sandboxedpath-inline-value-class-is-unconstructible-as-b  file: issue-20261225-021606-564-sandboxedpath-inline-value-class-is-unconstructible-as-b.md -->
