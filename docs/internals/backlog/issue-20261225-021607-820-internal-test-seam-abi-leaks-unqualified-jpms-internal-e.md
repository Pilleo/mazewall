---
title: "Internal/test-seam ABI leaks, unqualified JPMS internal exports, and Gradle api/implementation dependency mismatches"
severity: "HIGH"
status: "open"
dependencies: []
component: "build"
target_files:
  - "profiler/build.gradle.kts,profiler/src/main/java/module-info.java,enforcer/src/main/java/module-info.java,platform/src/main/java/module-info.java,portals/codegen/build.gradle.kts,portals/worker/build.gradle.kts,enforcer/src/main/kotlin/io/mazewall/enforcer/api/InstallationReceipt.kt,sbob/runtime/build.gradle.kts"
target_symbols:
  - "InstallationReceipt,MazewallEvents,Platform"
open_questions: false
---

# [HIGH] Internal/test-seam ABI leaks, unqualified JPMS internal exports, and Gradle api/implementation dependency mismatches

**Context:** :profiler exports kotlinx.serialization as api/requires transitive with 0 public refs; :enforcer has 2 dead qualified exports to :profiler; :platform exports @MazewallInternal io.mazewall.platform.fd unqualified; :portals:codegen uses implementation for public ABI PortalInstanceMode and resolves runtimeClasspath eagerly; InstallationReceipt 10-arg ctor, Platform.resetToDefault, MazewallEvents mutators, and :sbob:runtime internal engine/KernelCapabilities leak into public .api.

**Needed:** Demote :profiler kotlinx.serialization to implementation/requires, delete dead JPMS exports, qualify io.mazewall.platform.fd, fix :portals:codegen api() and lazy Provider, internalize test seams and :sbob:runtime internals (reusing KernelFeatureMatrix), and replace byNames allowlists with @MazewallInternal.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Detekt-Build (`build.gradle.kts`, `module-info.java`, ABI seams)
- **Execution Phase:** Phase A (JPMS/Gradle fixes) + Phase B (ABI test-seam internalization)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `profiler/build.gradle.kts:272` & `profiler/src/main/java/module-info.java:6-7`: leaks `kotlinx.serialization.{core,json}` as `api` / `requires transitive` with 0 refs in `profiler.api`.
- `enforcer/src/main/java/module-info.java:15, 18`: 2 dead qualified exports (`io.mazewall.enforcer.internal`, `io.mazewall.ffi.enforcer`) to `io.mazewall.profiler`.
- `platform/src/main/java/module-info.java:6`: exports `@MazewallInternal`-only `io.mazewall.platform.fd` unqualified.
- `portals/codegen/build.gradle.kts:44-48, 110`: declares `implementation(project(":portals:runtime"))` despite exposing `PortalInstanceMode` in `codegen.api`, duplicates `compileOnly`+`runtimeOnly` `kotlin("reflect")`, and calls `configurations.runtimeClasspath.get()` eagerly at config time.
- Public test-seam/internal leaks: `SandboxDispatcher.getOrCreateElasticPool` (`@PublishedApi` on non-inline caller), `InstallationReceipt` 10-arg public ctor, `Platform.resetToDefault()`, `MazewallEvents` mutators, `:sbob:runtime` internal engine + duplicate `KernelCapabilities`, and `:portals:{worker,codegen}` `include { byNames }` allowlists.

### Implementation Blueprint
1. Change `:profiler` `kotlinx.serialization` to `implementation` + plain `requires`; remove `:enforcer`'s 2 dead qualified exports; qualify `io.mazewall.platform.fd` in `:platform/module-info.java` (updating `VerifyJpmsModules`); fix `:portals:codegen` `api(project(":portals:runtime"))`, `implementation(kotlin("reflect"))`, and lazy `Provider`; regenerate lockfiles (`./gradlew dependencies --write-locks` / `verifyGradleReproducibility`).
2. Drop `@PublishedApi` on `getOrCreateElasticPool`, internalize `InstallationReceipt` raw ctor, mark test hooks & `:sbob:runtime` internal engine `@MazewallInternal` (reusing `KernelFeatureMatrix`), and replace `include { byNames }` allowlists with `@MazewallInternal`.

### Module Boundary & Parallel-Agent Guardrails
- Coordinate `module-info.java` and `.api` changes with module owners.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew apiCheck unitCheck verifyGradleReproducibility` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-820-internal-test-seam-abi-leaks-unqualified-jpms-internal-e  file: issue-20261225-021607-820-internal-test-seam-abi-leaks-unqualified-jpms-internal-e.md -->
