---
title: "Cross-composer Seccomp drift, unchunked 8-bit cBPF jump bomb, and 6-composer unification onto BpfRuleCompiler"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/seccomp/SeccompComposerPrimitives.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/SubprocessSeccompComposer.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/PortalWorkerSeccompComposer.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/SealedSpawnerSeccompComposer.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/UserNotifDaemonSeccompComposer.kt,profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/SubprocessUserNotifFilter.kt"
target_symbols:
  - "SeccompComposerPrimitives,SubprocessSeccompComposer,PortalWorkerSeccompComposer,SealedSpawnerSeccompComposer,UserNotifDaemonSeccompComposer,SubprocessUserNotifFilter"
open_questions: false
---

# [HIGH] Cross-composer Seccomp drift, unchunked 8-bit cBPF jump bomb, and 6-composer unification onto BpfRuleCompiler

**Context:** 6 separate Seccomp composers duplicate prctl/clone/ioctl/hardening sets and diverge on 64-bit argHi checks, unchunked >100-syscall linear jump blocks (8-bit jt/jf overflow risk), missing PRCTL and AllowTcpConnect BIND/LISTEN/ACCEPT denials in SubprocessSeccompComposer, missing TIOCSTI/TIOCLINUX ioctl denials, UserNotifDaemon SENDTO/null-PID gaps, PolicyBuilder OPEN* overwrite, and SbobPolicyCompiler kernelAbuseDenylist drift.

**Needed:** Introduce a single chunked (<=100) BpfRuleSet + BpfRuleCompiler enforcing 64-bit argHi safety and JVM-floor disjointness, migrate all 6 profiles onto declarative specs, and close all identified syscall/ioctl/flag gaps.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` Seccomp composers, coordinated with `:profiler` `SubprocessUserNotifFilter` & `:sbob:runtime` `SbobPolicyCompiler`)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/seccomp/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- 6 separate Seccomp composers (`BpfFilter`, `PortalWorkerSeccompComposer`, `SealedSpawnerSeccompComposer`, `SubprocessSeccompComposer`, `UserNotifDaemonSeccompComposer`, `SubprocessUserNotifFilter`) total ~2,408 LOC, duplicating `SAFE_PRCTL_OPTIONS` 4x, `CLONE3+CLONE` 5x, and `CROSS_PROCESS_AND_KERNEL_SURFACE_SYSCALLS` 3x.
- `SeccompComposerPrimitives.emitUnconditionalEpermDenylist` (`L333-362`) and `SubprocessUserNotifFilter.compile` (`L79-85`) emit unchunked linear jump tables (~140+ syscalls in `PortalWorker`, approaching cBPF's 255-instruction 8-bit `jt`/`jf` overflow).
- Concrete security drift: `SeccompComposerPrimitives.kt:129-130` (`fcntl(F_SETFL)`) and `emitResourceSelfOnlyRules` (`checkArgHi = false`) omit `argHi == 0`; `SubprocessSeccompComposer` emits zero `PRCTL` rule and leaves `BIND`/`LISTEN`/`ACCEPT`/`ACCEPT4` open under `AllowTcpConnect`; `DENIED_IOCTL_REQUESTS` omits `TIOCSTI` (`0x5412`) and `TIOCLINUX` (`0x541C`); `UserNotifDaemonSeccompComposer` allows `SENDTO` for accepting roles and skips `KILL`/`TGKILL`/`SETPGID` rules when `hostTargetPid == null`; `PolicyBuilder.build()` (`L240-245`) overwrites explicit `ACT_NOTIFY`/`ACT_LOG` on `OPEN*` when Landlock is enabled; `SbobPolicyCompiler.kernelAbuseDenylist`/`pathWriteMutateSyscalls` misses `PROCESS_VM_*`, `PIDFD_GETFD`, `OPEN_BY_HANDLE_AT`, `FCHMODAT2`, `MKNOD*`, `*XATTR*`.

### Implementation Blueprint
1. Build one internal `BpfRuleSet` + chunked (`<= 100` per jump block) `BpfRuleCompiler` in `io.mazewall.seccomp` enforcing arch/x32 guard, uniform 64-bit `argHi` checks, duplicate-NR conflict detection, and JVM-floor disjointness.
2. Express `PortalWorker`, `UserNotifDaemon`, `SealedSpawner`, `Subprocess`, and `SubprocessUserNotifFilter` as compact 30–65 LOC declarative profiles over `BpfRuleCompiler`.
3. Close all 7 security drift gaps listed above and verify every profile with `BpfStaticVerifier` + `BpfSymbolicVerifier`.

### Module Boundary & Parallel-Agent Guardrails
- Primary work in `enforcer/src/main/kotlin/io/mazewall/seccomp/`; update `SubprocessUserNotifFilter.kt` and `SbobPolicyCompiler.kt` syscall sets in lockstep. Run `./gradlew updateArchitectureAtlas` when composer file count changes.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:pitest :profiler:test :sbob:runtime:test updateArchitectureAtlas` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-799-cross-composer-seccomp-drift-unchunked-8-bit-cbpf-jump-b  file: issue-20261225-021604-799-cross-composer-seccomp-drift-unchunked-8-bit-cbpf-jump-b.md -->
