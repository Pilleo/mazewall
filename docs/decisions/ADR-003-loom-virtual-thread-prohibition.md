# ADR-003: Prohibit Virtual Threads (Project Loom) for Containment, JVMTI-eBPF Stack Profiler & Live Corridor

- **Status:** Accepted
- **Date:** 2026-12-15
- **Area:** `:enforcer`, `:platform`, `:profiler`

## Context

Seccomp-BPF, Landlock (thread-scoped `landlock_restrict_self`), and JVMTI-eBPF `task_storage` bind to Linux OS tasks (`task_struct` / carrier LWP), not Java virtual-thread continuations (`java.lang.VirtualThread`).

## Decision

Fail closed (`Thread.isVirtual()`) on every containment entry point (`ContainedExecutors`, `ManagedRuntime`), Live Corridor worker threads, `agent.cpp` `InvocationScope`/`task_storage`, and pure-JVM `MazewallContext.withContext` scope entry. Unbounded `Lock.lock()` calls in core modules are likewise forbidden by Detekt (`ForbiddenMethodCall`) to avoid uninterruptible deadlocks (use `tryLock(timeout, unit)`, short non-blocking private monitors, or lock-free coordination).

## Rationale

- Installing thread-local Seccomp/Landlock from a virtual thread permanently contaminates the underlying carrier platform thread across unrelated future virtual threads.
- Parking a virtual thread mid-Tier-E scope leaves the `ContextId` bound on the carrier LWP, silently attributing another task's syscalls to the wrong identity instead of `UNKNOWN (0)` (§11 Risk 5).

## Consequences

- Application work requiring containment or scoped attribution must dispatch on dedicated platform threads (`Executors.newFixedThreadPool`, etc.).
- Removal of virtual-thread checks requires kernel continuation-aware primitives that do not currently exist in upstream Linux.
