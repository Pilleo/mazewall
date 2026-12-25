---
title: "Spring integration OwnerBoundDomainDelegate shutdown hang, 3rd-retry false-opaque bug, privateLookupIn JPMS failure, ASM9 SpringRecordResults theater, and manual ProxyFactory footgun"
severity: "HIGH"
status: "open"
dependencies: []
component: "spring"
target_files:
  - "integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/OwnerBoundDomainDelegate.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/BoundedFailureLedger.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/LegacyDomainDelegate.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/BoundInvocationInterceptor.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringOperationBinder.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringRecordResults.java"
target_symbols:
  - "OwnerBoundDomainDelegate,BoundedFailureLedger,BoundInvocationInterceptor,SpringOperationBinder,SpringRecordResults"
open_questions: false
---

# [HIGH] Spring integration OwnerBoundDomainDelegate shutdown hang, 3rd-retry false-opaque bug, privateLookupIn JPMS failure, ASM9 SpringRecordResults theater, and manual ProxyFactory footgun

**Context:** BoundedFailureLedger treats any 3rd Throwable reference as permanent opaque failure and automaticRetirementReserved hangs Spring stop(Runnable); LegacyDomainDelegate holds monitor across drain; BoundInvocationInterceptor uses privateLookupIn(TransactionAspectSupport) (fails under JPMS) and re-validates advisor chains twice per call; SpringRecordResults runs ASM9 on shared-heap return records; unbound @MazewallOperation beans silently run uncontained.

**Needed:** Delete LegacyDomainDelegate, OwnerBoundDomainDelegate, BoundedFailureLedger, and SpringRecordResults; validate advisor chains once at bind time without privateLookupIn; replace 70-line manual SpringOperationBinder wiring with MazewallOperationRegistration + fail-closed MazewallOperationBeanPostProcessor scanning all beans.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Spring-Docs (`:integrations:spring:mazewall-spring-boot` & `mazewall-spring-boot-starter`)
- **Execution Phase:** Phase B (`integrations/spring/` — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Workflow 6)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `BoundedFailureLedger.java:29-36` & `OwnerBoundDomainDelegate.java:132-189`: compares `Throwable` history by `!=` reference identity and promotes any 3rd observation to `retirementFailure` (blocking `Phase.CLOSED` even on `Complete`), while `automaticRetirementReserved = true` during `start()` makes subsequent `stop(Runnable)` a silent no-op (hanging Spring shutdown for 30s).
- `LegacyDomainDelegate.java:35-76`: holds `synchronized(owner)` across blocking `prepare` and `drain`.
- `BoundInvocationInterceptor.java:46-50, 240, 279`: calls `MethodHandles.privateLookupIn(TransactionAspectSupport.class)` (returns `null` under strict JPMS without `--add-opens`) and re-walks advisor chains + annotations **twice on every call** on an already-frozen proxy.
- `SpringRecordResults.java`: 143 LOC of ASM9 bytecode inspection banning Kotlin `@JvmRecord` on shared-heap in-process return values.
- `SpringOperationBinder.java`: requires ~70 lines of manual `ProxyFactory` boilerplate, breaks multi-bean `inApprovedCommonDomain` (`L171`), and silently leaves `@MazewallOperation` beans uncontained if omitted from `validateRequiredBindings`.

### Implementation Blueprint
1. Delete `LegacyDomainDelegate`, `OwnerBoundDomainDelegate`, `BoundedFailureLedger`, and `SpringRecordResults`; implement one clean lock-free-across-I/O `SmartLifecycle` directly on `ManagedRuntime` / `InProcessDomain`.
2. Validate proxy advisor topology once at bind/freeze time without `privateLookupIn(TransactionAspectSupport.class)`, supporting both transactional and non-transactional `@MazewallOperation` beans.
3. Introduce declarative `MazewallOperationRegistration` (`forOperation` / `forReviewedArtifact`) + auto-configured `MazewallOperationBeanPostProcessor` in `mazewall-spring-boot-starter` that scans **every** bean in `BeanFactory` and fails startup closed if any `@MazewallOperation` method is unbound, final, non-public, or lazy.

### Module Boundary & Parallel-Agent Guardrails
- Touch `integrations/spring/` and update Spring demo consumers if affected.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :integrations:spring:mazewall-spring-boot:check :integrations:spring:mazewall-spring-boot-starter:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-825-spring-integration-ownerbounddomaindelegate-shutdown-han  file: issue-20261225-021605-825-spring-integration-ownerbounddomaindelegate-shutdown-han.md -->
