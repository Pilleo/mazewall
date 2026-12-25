---
title: "Add self-enforcing K2 Detekt rules and symbolic/fault verification gates (FatalErrorMustPropagate, 2-hop sync/CAS checks, PublicApiBinaryAndJavaSafety, PublicVisibilityContractTest, BpfSymbolicVerifier 64-bit gate, LifecycleRetirementFaultHarness)"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "detekt-rules"
target_files:
  - "detekt-rules/src/main/kotlin/io/mazewall/detekt/NoBlockingOrNestedSynchronized.kt,detekt-rules/src/main/kotlin/io/mazewall/detekt/NoSideEffectInAtomicUpdate.kt,detekt-rules/src/main/kotlin/io/mazewall/detekt/PublicApiJavaInterop.kt,enforcer/src/test/kotlin/io/mazewall/seccomp/BpfSymbolicVerifier.kt"
target_symbols:
  - "NoBlockingOrNestedSynchronized,NoSideEffectInAtomicUpdate,PublicApiJavaInterop,BpfSymbolicVerifier"
open_questions: false
---

# [MEDIUM] Add self-enforcing K2 Detekt rules and symbolic/fault verification gates (FatalErrorMustPropagate, 2-hop sync/CAS checks, PublicApiBinaryAndJavaSafety, PublicVisibilityContractTest, BpfSymbolicVerifier 64-bit gate, LifecycleRetirementFaultHarness)

**Context:** Existing 0-hop AST rules and 32-bit BPF sampling missed swallowed Errors under @Suppress('TooGenericExceptionCaught'), 2-hop @Synchronized blocking joins, CAS callee addSuppressed mutations, boxed @JvmInline value classes in Java collections, public data classes, unannotated public classes in byNames-excluded packages, and vacuous ALU_AND 0 / 64-bit argHi / 32-bit truncation BPF bugs.

**Needed:** Implement unsuppressible FatalErrorMustPropagate, 2-hop call-graph upgrades to NoBlockingOrNestedSynchronized and NoSideEffectInAtomicUpdate, generic-argument value-class & public-data-class bans in PublicApiJavaInterop, ClassFile-based PublicVisibilityContractTest, 64-bit ULONG64/INT32/ALU_AND-0 checks in BpfSymbolicVerifier, and step-counting LifecycleRetirementFaultHarness.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Detekt-Build (`:detekt-rules`, `BpfSymbolicVerifier`, `tests/repository`, `test-support`)
- **Execution Phase:** Phase A (implement rules & test harnesses) -> Phase B (enable repo-wide once violations in Waves 2–7 are fixed)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
See exact algorithms in `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` (Section 4):
- Existing linters/verifiers missed swallowed `Error`s under `@Suppress("TooGenericExceptionCaught")`, 2-hop `@Synchronized` blocking `Thread.join`, CAS callee `Throwable.addSuppressed` mutations, `@JvmInline value class` boxing bugs inside generic Java collections, `public data class` ABI freezes, unannotated `public` classes in `byNames`-excluded packages, vacuous `ALU_AND 0` / missing `argHi` / 32-bit `SYSCALL_DEFINE` truncation in cBPF, and multi-resource retirement short-circuiting.

### Implementation Blueprint
1. `mazewall.FatalErrorMustPropagate` (~75 LOC K2 rule in `:detekt-rules`, added to `ForbiddenSuppress`): require `catchBody.expressionType?.isNothingType == true` or `Runtime.halt` on every `catch` matching `java.lang.Error` / `Throwable`.
2. Upgrade `NoBlockingOrNestedSynchronized` and `NoSideEffectInAtomicUpdate` (~95 LOC) with a 2-hop intra-module `KaSession` callee walker checking `@Synchronized` and outer-scope/`Throwable.addSuppressed` mutations.
3. Extend `PublicApiJavaInterop.kt` (~80 LOC) to ban `public data class` on supported public APIs and ban `@JvmInline value class` inside generic type arguments (`depth > 0`) or `@JvmName` without `@JvmExposeBoxed`.
4. Add `PublicVisibilityContractTest.kt` (~85 LOC JDK 25 `ClassFile` scan) verifying every `ACC_PUBLIC` class across all 15 published modules is in `*.api` + unqualified-exported, Kotlin `internal`, or `@MazewallInternal`.
5. Extend `BpfSymbolicVerifier.kt` + `UnifiedBpfComposerMatrixTest.kt` (~85 LOC) with vacuous `ALU_AND 0` / dead-branch rejection, `ULONG64` `argHi` enforcement, and `INT32` high-word truncation monotonicity.
6. Add `LifecycleRetirementFaultHarness.kt` (~85 LOC in `test-support`) testing non-short-circuiting release, `Error` precedence, and retry idempotence across multi-resource owners.

### Module Boundary & Parallel-Agent Guardrails
- Touch `detekt-rules/`, `config/detekt/detekt.yml`, `enforcer/src/test/.../BpfSymbolicVerifier.kt`, `tests/repository/`, and `test-support/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :detekt-rules:check :tests:repository:test :enforcer:test --tests 'io.mazewall.seccomp.*'` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-352-add-self-enforcing-k2-detekt-rules-and-symbolic-fault-ve  file: issue-20261225-021607-352-add-self-enforcing-k2-detekt-rules-and-symbolic-fault-ve.md -->
