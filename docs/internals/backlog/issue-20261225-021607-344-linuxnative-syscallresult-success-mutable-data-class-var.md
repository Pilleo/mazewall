---
title: "LinuxNative.SyscallResult.Success mutable data class vars break equals/hashCode, OwnedInvocation mutates Throwable in CAS loop, and RealNativeStackContexts uses untracked Arena"
severity: "HIGH"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/engine/LinuxNative.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/OwnedInvocation.kt,platform/src/main/kotlin/io/mazewall/ffi/internal/RealNativeStackContexts.kt"
target_symbols:
  - "LinuxNative,OwnedInvocation,RealNativeStackContexts"
open_questions: false
---

# [HIGH] LinuxNative.SyscallResult.Success mutable data class vars break equals/hashCode, OwnedInvocation mutates Throwable in CAS loop, and RealNativeStackContexts uses untracked Arena

**Context:** *(Partially fixed: `OwnedInvocation` no longer calls `CleanupFailures.merge` inside CAS retry lambdas.)* Remaining: `SyscallResult.Success` puts mutable receipt vars in a data class primary constructor (mutating `hashCode`/breaking `equals` on `takeDescriptorReceipt`); `RealNativeStackContexts` calls `Arena.ofConfined()` directly instead of `NativeArena.ofConfined()`.

**Needed:** Move receipt consumption out of SyscallResult.Success primary constructor, move CleanupFailures.merge outside CAS retry lambdas in OwnedInvocation, and use NativeArena.ofConfined() in RealNativeStackContexts.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` & `:enforcer` `OwnedInvocation`)
- **Execution Phase:** Phase A (Immediate Parallel)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `LinuxNative.kt:106-125`: `SyscallResult.Success` (`@MazewallInternal`) puts mutable `var descriptorReceipts` and `var nextDescriptorReceipt` in a `data class` primary constructor under a false `[abi-compatibility]` rationale, mutating `hashCode()` and breaking `equals()` on `takeDescriptorReceipt()`.
- `OwnedInvocation.kt:89, 98, 104`: calls `CleanupFailures.merge(it, failure)` (`primary.addSuppressed(secondary)`) inside `AtomicReference.updateAndGet` CAS retry lambdas.
- `RealNativeStackContexts.kt:437`: calls `java.lang.foreign.Arena.ofConfined().use` instead of `NativeArena.ofConfined().use`.

### Implementation Blueprint
1. Move receipt consumption state out of `SyscallResult.Success`'s `data class` primary constructor (`AtomicInteger` in class body or non-data class), deleting `@Suppress("DataClassShouldBeImmutable")`.
2. Guard `observedFailure` under `lock` or store immutable failure list in `OwnedInvocation` so `addSuppressed` never runs inside a CAS retry lambda.
3. Replace `Arena.ofConfined().use` with `NativeArena.ofConfined().use` in `RealNativeStackContexts.kt:437`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `LinuxNative.kt`, `RealNativeStackContexts.kt`, and `OwnedInvocation.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :platform:test :enforcer:test` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021607-344-linuxnative-syscallresult-success-mutable-data-class-var  file: issue-20261225-021607-344-linuxnative-syscallresult-success-mutable-data-class-var.md -->
