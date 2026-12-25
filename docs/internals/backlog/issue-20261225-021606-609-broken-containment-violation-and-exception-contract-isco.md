---
title: "Broken containment violation and exception contract (isContainmentViolation false on ACT_ERRNO/Landlock, EINVAL false positive, uncatchable ContainmentChildLaunch.Refused, inconsistent MazewallException)"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/diagnostics/ContainmentViolationDetector.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/ContainmentViolationException.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/ContainmentChildLaunch.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/Platform.kt,platform/src/main/kotlin/io/mazewall/platform/syscall/Arch.kt,docs/architecture/security-model.md"
target_symbols:
  - "ContainmentViolationDetector,ContainmentViolationException,ContainmentChildLaunch"
open_questions: false
---

# [HIGH] Broken containment violation and exception contract (isContainmentViolation false on ACT_ERRNO/Landlock, EINVAL false positive, uncatchable ContainmentChildLaunch.Refused, inconsistent MazewallException)

**Context:** ContainmentViolationDetector.isContainmentViolation returns false on all Seccomp ACT_ERRNO, Landlock, and ManagedRuntime ContainmentViolationExceptions while matching generic errno=22 (EINVAL) and exposing mutable global state without @JvmStatic; ContainmentChildLaunch.Refused is nested in @MazewallInternal; Platform/Arch/InstallationReceipt/SbobParser throw inconsistent raw JDK exceptions; security-model.md misstates OBSERVED_POLICY_DENIAL.

**Needed:** Redesign immutable ContainmentViolationDetector in io.mazewall.enforcer.api with isViolation / isKernelObservedViolation / diagnose (dropping EINVAL and mutable globals), enrich ContainmentViolationException with Syscall/Arch/errnoName, promote Refused to a public MazewallException, align setup exceptions on MazewallException, and fix security-model.md.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (`:enforcer` & `:platform` exceptions/diagnostics)
- **Execution Phase:** Phase B (Public API Cutover — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Workflow 2)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `ContainmentViolationDetector.kt:229-231, 282, 323-349`: `isContainmentViolation(t)` requires `OBSERVED_POLICY_DENIAL`, returning **`false`** on all Seccomp `ACT_ERRNO`, Landlock, and `ManagedRuntime`-wrapped `ContainmentViolationException`s! Meanwhile `ERRNO_VIOLATION_REGEX` matches `errno=22` (`EINVAL`), Companion methods lack `@JvmStatic`, `DENIED_PHRASES` leaks a mutable `String[]`, and global mutators (`registerPhrase`, etc.) mutate process-wide state.
- `ContainmentChildLaunch.kt:9-24`: `Refused` is nested inside `@MazewallInternal object ContainmentChildLaunch`, making it uncatchable in Kotlin without opting into internal APIs.
- `Platform.kt:125-161`, `Arch.kt:84-97`, `InstallationReceipt.kt:106-125`, `SbobParser.kt:57-66` throw raw `UnsupportedOperationException` / `IllegalStateException` / wrapped `IllegalArgumentException` instead of `MazewallException` / `SbobFailureException`.
- `docs/architecture/security-model.md:72-76` wrongly claims `ContainedExecutors` wraps exceptions and `ManagedRuntime` yields `OBSERVED_POLICY_DENIAL`.

### Implementation Blueprint
1. Move `ContainmentViolationDetector`, `ContainmentDiagnostic`, and `ViolationMatcher` to `io.mazewall.enforcer.api`; make `ContainmentViolationDetector` immutable (`defaults()` + `builder()` using `java.util.regex.Pattern`, removing `EINVAL` `22` and mutable globals); use 2-state `ContainmentViolationEvidence { KERNEL_OBSERVED, JDK_PERMISSION_DENIAL }`; expose `@JvmStatic` `isViolation(t)` (`diagnose(t) != null`), `isKernelObservedViolation(t)`, and `diagnose(t)`.
2. Enrich `ContainmentViolationException` with `syscall: Syscall?`, `arch: Arch?`, and `errnoName: String?`.
3. Promote `ContainmentChildLaunch.Refused` to a top-level public `MazewallException` subclass, align `Platform`/`Arch`/`InstallationReceipt`/`SbobParser` exception types, and update `docs/architecture/security-model.md`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `platform/`, `enforcer/`, `sbob/runtime/SbobParser.kt`, and `docs/architecture/security-model.md`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew apiDump unitCheck consumerCheck` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-609-broken-containment-violation-and-exception-contract-isco  file: issue-20261225-021606-609-broken-containment-violation-and-exception-contract-isco.md -->
