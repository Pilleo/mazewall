---
title: "BpfFilter ArgCheck.MaskEquals emits vacuous ALU_AND 0 bypassing upper-32-bit clone flags, plus missing CREAT alias, unconditional AF_UNIX bypass, and unfiltered CLONE_NEW"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/seccomp/BpfFilter.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/SyscallInspector.kt"
target_symbols:
  - "BpfFilter,ThreadCloneInspector,SocketAddressFamilyInspector"
open_questions: false
---

# [HIGH] BpfFilter ArgCheck.MaskEquals emits vacuous ALU_AND 0 bypassing upper-32-bit clone flags, plus missing CREAT alias, unconditional AF_UNIX bypass, and unfiltered CLONE_NEW

**Context:** MaskEquals with 32-bit masks emits (argHi & 0) == 0 (always true), passing upper-32-bit clone flags like CLONE_INTO_CGROUP; validateSupervisedAliasSymmetry omits CREAT; SocketAddressFamilyInspector rewrites ACT_NOTIFY to ACT_ALLOW for AF_UNIX and allows AF_UNIX under NO_NETWORK; ThreadCloneInspector leaves CLONE_NEW* unfiltered when allowNonThreadClone is true.

**Needed:** Enforce argHi == 0 on 64-bit clone flags (or non-vacuous high-word masks), add CREAT to supervised open alias symmetry, preserve ACT_NOTIFY and gate AF_UNIX explicitly in SocketAddressFamilyInspector, and deny CLONE_NEW_MASK even when allowNonThreadClone is true.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` BPF & inspectors)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/internal/seccomp/` & `enforcer/seccomp/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `BpfFilter.kt:271-294` + `SyscallInspector.kt:141`: `ArgCheck.MaskEquals(CLONE_THREAD or CLONE_NEW_MASK, CLONE_THREAD)` has `maskHi == 0, expectedHi == 0` and emits `loadAbsolute(argOffsetHi); and(0); jumpIfEqual(0)` — a tautology (`(hi & 0) == 0` is always true!) that passes upper-32-bit `clone` flags such as `CLONE_INTO_CGROUP` (`1L << 33`) straight to `ACT_ALLOW`.
- `BpfFilter.kt:417-440`: `validateSupervisedAliasSymmetry` checks `open`/`openat`/`openat2` but omits `Syscall.CREAT` on `AMD64`.
- `SyscallInspector.kt:208-235` (`SocketAddressFamilyInspector`): rewrites `ACT_NOTIFY` to `ACT_ALLOW` for `AF_UNIX` and unconditionally punches an `AF_UNIX` `socket()` hole in `NO_NETWORK` / `PURE_COMPUTE` (OpenJDK `UnixDispatcher` uses `socketpair`, not `socket`).
- `SyscallInspector.kt:122-152` (`ThreadCloneInspector`): returns `emptyList()` when `allowNonThreadClone && effectiveAction == ACT_ALLOW`, leaving `CLONE_NEW*` namespace creation unblocked under `NO_NETWORK` / `denyNetwork`.

### Implementation Blueprint
1. Enforce `argHi == 0` on 64-bit `clone` flags (and forbid `maskHi == 0 && maskLo != 0` without explicit high-word zero check in `BpfFilter`).
2. Add `arch[Syscall.CREAT]` to the `"open"` supervised alias family in `validateSupervisedAliasSymmetry`.
3. Never downgrade `ACT_NOTIFY` to `ACT_ALLOW` in `SocketAddressFamilyInspector`, and gate `AF_UNIX` `socket()` allowance behind an explicit policy flag rather than unconditionally allowing it under `NO_NETWORK`.
4. Emit `CLONE_NEW_MASK -> ACT_ERRNO()` in `ThreadCloneInspector` even when `allowNonThreadClone == true`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `enforcer/src/main/kotlin/io/mazewall/enforcer/internal/seccomp/` and `io/mazewall/seccomp/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:pitest :enforcer:integrationTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-431-bpffilter-argcheck-maskequals-emits-vacuous-alu-and-0-by  file: issue-20261225-021604-431-bpffilter-argcheck-maskequals-emits-vacuous-alu-and-0-by.md -->
