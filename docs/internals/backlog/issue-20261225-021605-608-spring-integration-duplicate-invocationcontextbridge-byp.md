---
title: "Spring integration duplicate InvocationContextBridge bypasses enforcer worker quarantine, leaves stale SecurityContextHolder under none(), and shares mutable SecurityContextImpl"
severity: "HIGH"
status: "open"
dependencies: []
component: "spring"
target_files:
  - "integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/InvocationContextBridge.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/ManagedRuntimeDispatcher.java,integrations/spring/mazewall-spring-boot/src/main/java/io/mazewall/spring/SpringSecurityContextBridge.java"
target_symbols:
  - "InvocationContextBridge,ManagedRuntimeDispatcher,SpringSecurityContextBridge"
open_questions: false
---

# [HIGH] Spring integration duplicate InvocationContextBridge bypasses enforcer worker quarantine, leaves stale SecurityContextHolder under none(), and shares mutable SecurityContextImpl

**Context:** io.mazewall.spring.InvocationContextBridge duplicates :enforcer's bridge and wraps Callable inside callContained without OwnedInvocation.withContext (skipping worker quarantine on restore failure), fails to clear pooled worker SecurityContextHolder when none() is used, and shares a mutable SecurityContextImpl reference between caller and worker threads.

**Needed:** Delete duplicate io.mazewall.spring.InvocationContextBridge, route SpringSecurityContextBridge through InProcessDomain/ManagedRuntime.captureInvocation with a defensive SecurityContext copy, and enforce clean SecurityContextHolder on worker entry/exit.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Spring-Docs (`:integrations:spring:mazewall-spring-boot`)
- **Execution Phase:** Phase B (`integrations/spring/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `InvocationContextBridge.java` in `io.mazewall.spring` duplicates `:enforcer`'s `io.mazewall.enforcer.api.execution.InvocationContextBridge`, and `ManagedRuntimeDispatcher.java:27-29` wraps `Callable` manually inside `callContained` instead of `captureInvocation`, bypassing `OwnedInvocation.withContext` worker quarantine when context cleanup throws.
- `ManagedRuntimeDispatcher.java:16-18`: defaults to `InvocationContextBridge.none()`, which neither propagates nor clears `SecurityContextHolder` on pooled `InProcessDomain` platform threads — leaking stale `Authentication` across tenants!
- `SpringSecurityContextBridge.java:31`: passes `strategy.getContext()` by mutable reference into `DelegatingSecurityContextCallable` (allowing worker mutations or caller HTTP-timeout clears to race across the containment boundary, and polluting empty caller `ThreadLocal`s).

### Implementation Blueprint
1. Delete duplicate `io.mazewall.spring.InvocationContextBridge`; implement `:enforcer`'s `InvocationContextBridge` and route through `domain.captureInvocation(...)` so restore failures quarantine the worker.
2. Snapshot `Authentication` without mutating empty caller `ThreadLocal`s and wrap it in a fresh `strategy.createEmptyContext()` copy per worker call.
3. Require `SpringSecurityContextBridge` whenever Spring Security authorization advice is present, and unconditionally clear/verify empty `SecurityContextHolder` on worker entry/exit when `none()` is used.

### Module Boundary & Parallel-Agent Guardrails
- Touch `integrations/spring/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :integrations:spring:mazewall-spring-boot:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-608-spring-integration-duplicate-invocationcontextbridge-byp  file: issue-20261225-021605-608-spring-integration-duplicate-invocationcontextbridge-byp.md -->
