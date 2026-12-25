---
title: "portals:codegen emits uncompilable Kotlin for non-Boolean is* properties, fails in Turkish locale, ignores TYPE_USE @Nullable, and mutates Gradle source sets in getter"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/BoundaryTypes.kt,portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalCodecEmitter.kt,portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalCodegenPlugin.kt"
target_symbols:
  - "BoundaryTypes,PortalCodecEmitter,PortalCodegenPlugin"
open_questions: false
---

# [HIGH] portals:codegen emits uncompilable Kotlin for non-Boolean is* properties, fails in Turkish locale, ignores TYPE_USE @Nullable, and mutates Gradle source sets in getter

**Context:** BoundaryTypes restricts is* property detection to Boolean (emitting broken record.isAdminRole() calls for non-Boolean Kotlin is* properties), calls titlecase() without Locale.ROOT, misses JSpecify/Spring ElementType.TYPE_USE @Nullable annotations on AnnotatedType (causing runtime NPE), and creates source sets inside DefaultPortalCodegenExtension.services.get().

**Needed:** Match Kotlin JvmAbi.startsWithIsPrefix regardless of return type, pass Locale.ROOT to titlecase, inspect AnnotatedType and type arguments recursively for @Nullable/@CheckForNull, and move default source-set creation out of the property getter.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Portals (`:portals:codegen`)
- **Execution Phase:** Phase A (Immediate Parallel — `portals/codegen/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `BoundaryTypes.kt:514, 545` & `PortalCodecEmitter.kt:209-210`: restricts `is*` Kotlin property detection to `Boolean`, emitting uncompilable `record.isAdminRole()` method calls for non-Boolean `is*` properties (`JvmAbi.getterName` uses `is*` for *all* types when `char[2]` is non-lowercase) and misclassifying `fun issue(): Boolean`.
- `BoundaryTypes.kt:468, 490, 523, 544`: `.titlecase()` omits `Locale.ROOT` (`id` -> `getİd` in `tr_TR`).
- `BoundaryTypes.kt:404-416, 461-476`: checks only declaration `annotations`, missing `@Target(ElementType.TYPE_USE)` `@Nullable` (JSpecify / Spring 6.2+) on `AnnotatedType` and type arguments, generating non-null encoders that crash with runtime `NullPointerException`.
- `PortalCodegenPlugin.kt:64-76`: `services.get()` mutates project state (`conventionsSelected = true`, creating source sets inside a getter).

### Implementation Blueprint
1. Match exact `JvmAbi.startsWithIsPrefix` (`name.startsWith("is") && name.length > 2 && !name[2].isLowerCase()`) verified against `@kotlin.Metadata` / backing field regardless of return type.
2. Pass `Locale.ROOT` to all `titlecase(Locale.ROOT)` calls.
3. Inspect `AnnotatedType` and nested `AnnotatedParameterizedType.annotatedActualTypeArguments` (plus contract method params/returns) for `@Nullable`/`@CheckForNull`.
4. Materialize default source-set conventions in `afterEvaluate` / explicit plugin hook instead of inside `services.get()`.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `portals/codegen/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :portals:codegen:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-389-portals-codegen-emits-uncompilable-kotlin-for-non-boolea  file: issue-20261225-021606-389-portals-codegen-emits-uncompilable-kotlin-for-non-boolea.md -->
