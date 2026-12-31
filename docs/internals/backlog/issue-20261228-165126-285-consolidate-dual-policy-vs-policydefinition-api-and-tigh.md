---
title: "Consolidate dual Policy vs PolicyDefinition API and tighten InstallationReceipt"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/api/Policy.kt"
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/api/PolicyDefinition.kt"
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/api/InstallationReceipt.kt"
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/api/SealedProcessSpawner.kt"
target_symbols:
  - "Policy"
  - "PolicyDefinition"
  - "InstallationReceipt"
open_questions: false
---

# [HIGH] Consolidate dual Policy vs PolicyDefinition API and tighten InstallationReceipt

**Context:** Wave 5 audit (audit-api-design-full #418) found dual Policy vs PolicyDefinition API contracts plus broken destructuring and mutable extendedState: (1) Policy.kt:39 still coexists with PolicyDefinition while ProcessPolicyBuilder.build(), WorkerPolicyBuilder.build(), ProcessLockdown.Builder.withPolicy(...) (ProcessLockdown.kt:234), and Policy.combine(...) (Policy.kt:107-120) expose Policy; PolicyState (Policy.kt:41-43,82-83) only guards nullable compiledFiltersField. (2) PolicyDefinition.kt:124-144 defines manual component1()..component11() where component9() is internal while 1..8, 10, 11 are public, breaking Kotlin destructuring outside :enforcer. (3) PolicyDefinition.kt:44-45,59-97 holds mutable @Volatile private var extendedState solely to preserve a pre-1.0 constructor signature. (4) PolicyDefinition.kt:56 uses nullable allowedSocketDomains: Set<Int>? instead of a sealed SocketDomainPolicy (unlike TcpPortPolicy.Unrestricted). (5) PolicyDefinition.kt:16 KDoc directs callers to internal [PolicyBuilder] (PolicyBuilder.kt:25). (6) InstallationReceipt.kt:33-53 exposes a @MazewallInternal public flag-bag constructor (installed, failure, fallback) despite already modeling sealed Outcome internally (outcomeFromFlags at :181-194). (7) SealedProcessSpawner.kt:12 KDoc references deleted NO_EXEC_HOTSPOT. Cross-module caller impact spans :enforcer, :profiler, :sbob:runtime, demos/, and integrations/spring/.

**Needed:** Update callers across :enforcer, :profiler, :sbob:runtime, demos/, and integrations/spring/, regenerate */api/*.api via ./gradlew updateKotlinAbi, and verify with ./gradlew :enforcer:test --tests "*InstallationReceipt*" :enforcer:apiCheck.

---
<!-- id: issue-20261228-165126-285-consolidate-dual-policy-vs-policydefinition-api-and-tigh  file: issue-20261228-165126-285-consolidate-dual-policy-vs-policydefinition-api-and-tigh.md -->
