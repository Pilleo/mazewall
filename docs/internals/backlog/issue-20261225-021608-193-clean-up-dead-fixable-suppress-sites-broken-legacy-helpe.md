---
title: "Clean up dead/fixable @Suppress sites, broken legacy helpers (SeccompAction.priority, isVirtualOrCarrierThread), Detekt thresholds, Gradle build hacks, and test reflection/sleep debt"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "build"
target_files:
  - "config/detekt/detekt.yml,platform/src/main/kotlin/io/mazewall/platform/syscall/SeccompAction.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/diagnostics/Validation.kt,enforcer/src/test/kotlin/io/mazewall/execution/OwnedRuntimeTest.kt,enforcer/src/test/kotlin/io/mazewall/ffi/internal/OwnedStackScopingPackagedAccessTest.kt,test-support/shared/src/main/kotlin/io/mazewall/IsolatedProcessTester.kt"
target_symbols:
  - "SeccompAction,ValidationKt,IsolatedProcessTester"
open_questions: false
---

# [MEDIUM] Clean up dead/fixable @Suppress sites, broken legacy helpers (SeccompAction.priority, isVirtualOrCarrierThread), Detekt thresholds, Gradle build hacks, and test reflection/sleep debt

**Context:** 6 @Suppress('MissingUseCall') on NotificationWork are dead and ~28 suppressions duplicate FailureBoundary/Retireable; SeccompAction.priority and ValidationKt.isVirtualOrCarrierThread are broken/misleading alongside vacuous contracts; LargeClass:1000 is shadowed by MaxFileLength:800; ForbiddenSuppress omits CyclomaticComplexMethod/UnsafeCast; UnusedImport/WildcardImport are disabled; 4x afterEvaluate hacks, dead Pitest/POM configs, hardcoded versions, stale test names, and IsolatedProcessTester runCatching remain.

**Needed:** Remove dead and redundant suppressions, delete SeccompAction.priority and misleading ValidationKt helpers, lower LargeClass to 550, tighten ForbiddenSuppress and import rules, clean Gradle conventions/versions, replace IsolatedProcessTester runCatching, and fix stale test names/sleeps.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Detekt-Build (coordinated across modules at completion)
- **Execution Phase:** Phase B (Final Craftsmanship & Detekt Ratchet Pass)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- 6 `@Suppress("MissingUseCall")` annotations on `NotificationWork` (`SeccompSessionHandler:318`, `SupervisorNotificationSession:34,45`, `LiveListenerHandler:96`, `TraceeAuthorityWorkFactory:31`, `ProfilerSessionHandler:81`) are completely dead (`NotificationWork` is `Retireable`, not `AutoCloseable`).
- ~28 fixable `@Suppress` sites duplicate `FailureBoundary` / `ResourceRetirement.finishFailure()` or use `AutoCloseable` on internal types (`ProcessBroker`, `PreparedStackScoping`) that belong on `Retireable`, plus `ContainedExecutorSeccompInstaller.kt:36` (`UnusedParameter` -> `context(_: LandlockOrderProof)`), multi-catch ladders in `ConfinedHelperJob`/`ConfinedHelperSession`, 14 stale `expected*Failure` catch names, magic `eventfd2` numbers `290L`/`19L` in `EventFdCompletionWakeup.kt:197-198`, and `Float.parseFloat("0.75")` in `SandboxDispatcher.kt:31`.
- Broken/misleading legacy helpers: `SeccompAction.priority` (`ACT_ERRNO` == `ACT_TRACE` == 4 > `ACT_NOTIFY` == 3), `ValidationKt.isVirtualOrCarrierThread` (`= thread.isVirtual`!), vacuous `contract { returns() }` blocks, duplicate `InstallationReceipt` `get*`/`is*` getters.
- `config/detekt/detekt.yml`: `LargeClass: 1000` is dead under `MaxFileLength: 800`; `ForbiddenSuppress` misses `CyclomaticComplexMethod` & `UnsafeCast`; `UnusedImport` & `WildcardImport` are disabled; 4x copy-pasted `afterEvaluate` `MazewallInternal` hacks, dead Pitest exclusion (`profiler/build.gradle.kts:309`), dead POM `<optional>` block (`mazewall.publishing-conventions.gradle.kts:106-122`), hardcoded `sqlite-jdbc`/`javax.annotation-api` versions, 6 `runCatching` calls in `IsolatedProcessTester.kt`, and stale test names (`OwnedRuntimeTest.kt:564`, `OwnedStackScopingPackagedAccessTest.kt:376`).

### Implementation Blueprint
1. Delete all 6 dead `MissingUseCall` suppressions, route ~20 catch blocks through `FailureBoundary`, migrate internal `ProcessBroker` to `Retireable`, fix `JfrBackendImpl:159` (`old?.use { it.stop() }`), normalize `SUPPRESSION-RATIONALE` categories in `.agents/CODE_QUALITY.md`, and remove magic numbers / stale `expected*` names.
2. Delete `SeccompAction.priority` and misleading `ValidationKt` helpers / vacuous contracts.
3. Set `LargeClass: 550`, add `CyclomaticComplexMethod` & `UnsafeCast` to `ForbiddenSuppress`, enable `UnusedImport` & `WildcardImport`, clean Gradle conventions & `libs.versions.toml`, replace `IsolatedProcessTester` `runCatching`, fix stale test names, and replace polling `Thread.sleep` waits with latches.
4. Flip staged Wave 3/4/5 Detekt gate flags to `true` once pre-existing sites settle (`FatalErrorMustPropagate: active`, `NoBlockingOrNestedSynchronized.checkTwoHop`, `NoSideEffectInAtomicUpdate.checkTwoHop`, `PublicApiJavaInterop.checkPublicDataClasses`, `PublicApiJavaInterop.checkValueClassGenerics`) and lower `cpdCheck` `--minimum-tokens` to target `90` after Wave 4 deduplication.

### Module Boundary & Parallel-Agent Guardrails
- Run as the final mechanical polish pass once module restructurings settle.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew build verifyGradleReproducibility` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021608-193-clean-up-dead-fixable-suppress-sites-broken-legacy-helpe  file: issue-20261225-021608-193-clean-up-dead-fixable-suppress-sites-broken-legacy-helpe.md -->
