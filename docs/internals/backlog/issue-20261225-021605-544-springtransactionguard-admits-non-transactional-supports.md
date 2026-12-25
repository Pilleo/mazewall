---
title: "SpringTransactionGuard admits non-transactional SUPPORTS/NOT_SUPPORTED/NEVER propagations and BoundInvocationInterceptor SimpleS0 commits DB writes on checked kernel denials"
severity: "HIGH"
status: "open"
dependencies: []
component: "spring"
target_files:
  - "integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringTransactionGuard.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/BoundInvocationInterceptor.java"
target_symbols:
  - "SpringTransactionGuard,BoundInvocationInterceptor"
open_questions: false
---

# [HIGH] SpringTransactionGuard admits non-transactional SUPPORTS/NOT_SUPPORTED/NEVER propagations and BoundInvocationInterceptor SimpleS0 commits DB writes on checked kernel denials

**Context:** SpringTransactionGuard.validate checks propagation in 0..6 (admitting SUPPORTS, NOT_SUPPORTED, NEVER for non-record methods so SQL auto-commits before a containment denial) and permits globalRollbackOnParticipationFailure=false; SimpleS0 allows default Spring checked-exception commit rules so kernel AccessDeniedException/SocketException commits transactions.

**Needed:** Require isPhysicalTransactionPropagation and globalRollbackOnParticipationFailure=true unconditionally in SpringTransactionGuard, fail closed in trackTransaction if no physical transaction is active, and enforce rollback-on-denial probes plus observedFailure pre-commit check across all transactional modes.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Spring-Docs (`:integrations:spring:mazewall-spring-boot`)
- **Execution Phase:** Phase B (After `:enforcer` `InProcessDomain.call` & `ContainmentViolationDetector` land, or Phase A internal bugfix first)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SpringTransactionGuard.java:86-98`: `if (propagation < PROPAGATION_REQUIRED || propagation > PROPAGATION_NESTED)` (`0..6`) admits `SUPPORTS (1)`, `NOT_SUPPORTED (4)`, and `NEVER (5)` because `isPhysicalTransactionPropagation` (L96) only runs when `returnType.isRecord()`! At runtime, `trackTransaction` (L156) returns early when `!isActualTransactionActive()`, running SQL statements with `autoCommit = true` and permanently committing writes before a Seccomp/Landlock denial!
- `SpringTransactionGuard.java:65-67, 137-143, 208`: allows `globalRollbackOnParticipationFailure == false` and does not taint `scope` on inner `@PostAuthorize` `AuthorizationDeniedException`, allowing outer transactions to commit unauthorized inner SQL writes.
- `BoundInvocationInterceptor.java:65, 150-169, 314-343` (`SimpleS0`): permits default Spring `RuleBasedTransactionAttribute` rules that **commit on checked `IOException`s** (`AccessDeniedException`, `SocketException` thrown by JDK 25 on kernel `EACCES`/`EPERM`), and ignores `InvocationEvidence.observedFailure` before commit.

### Implementation Blueprint
1. Unconditionally enforce `SpringDeploymentSupport.isPhysicalTransactionPropagation(propagation)` and `manager.isGlobalRollbackOnParticipationFailure() == true` in `SpringTransactionGuard`, and fail closed (`throw rejected(...)`) in `trackTransaction` if `!TransactionSynchronizationManager.isActualTransactionActive()`.
2. Record `AuthorizationDeniedException` / `AccessDeniedException` (or `status.isRollbackOnly()`) in `SpringTransactionEffects.Scope`.
3. Enforce `PROTECTED_ROLLBACK_PROBES` (`ContainmentViolationException`, `AccessDeniedException`, `IOException`, `SecurityException`) and pre-commit `observedFailure` rollback bridging across all transactional modes.

### Module Boundary & Parallel-Agent Guardrails
- Touch `integrations/spring/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :integrations:spring:mazewall-spring-boot:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-544-springtransactionguard-admits-non-transactional-supports  file: issue-20261225-021605-544-springtransactionguard-admits-non-transactional-supports.md -->
