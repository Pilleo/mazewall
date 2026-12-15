# ADR-002: Classic BPF Linear Scan & Mandatory Tier 1 Baseline

- **Status:** Accepted
- **Date:** 2026-12-15
- **Area:** `:enforcer`, `:platform`

## Context

Seccomp uses Linux classic BPF (`struct sock_filter`), where `jt` and `jf` are unsigned 8-bit jump offsets (`<= 255` instructions) and total filter depth/instruction limits are kernel-bounded. Meanwhile, JVM applications routinely use shared pools (`ForkJoinPool`, `CompletableFuture`), where thread-local Tier 2 filters alone cannot confine arbitrary submitted lambdas or native ACE.

## Decision

1. Keep `BpfFilter` as a deterministic, forward-only linear scan grouped into bounded forward jumps (`<= 255` offset), trapping `clone3` with `ENOSYS` so `glibc` falls back to inspectable `clone`.
2. Require process-wide **Tier 1** (`TSYNC`) lockdown as the mandatory foundation beneath thread-scoped **Tier 2** containment, while routing untrusted native/parser workloads to separate OS processes (`:portals:*`).
3. Never introduce eBPF enforcement programs, dynamic loops, or silent removal of JVM coordination syscalls (`futex`, `rt_sigreturn`, memory reclaim).

## Consequences

- Any change to BPF layout requires checking differential syscall verdicts and the C ABI oracle (`struct sock_filter.k` is 32-bit unsigned, never `JAVA_LONG`).
- Thread-scoped Tier 2 documentation must explicitly disclose shared-heap limits. See [security-model.md](../architecture/security-model.md) and [enforcer-bpf.md](../architecture/enforcer-bpf.md).
