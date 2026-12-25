---
title: "denyChildProcessFork bypassed via inherited clone(CLONE_VM|CLONE_VFORK) + execve defeating child fork containment and maxConcurrentChildren"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/seccomp/SubprocessSeccompComposer.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/SealedSpawnerSeccompComposer.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/SubprocessLauncher.kt"
target_symbols:
  - "SubprocessSeccompComposer,SealedSpawnerSeccompComposer,SubprocessLauncher"
open_questions: false
---

# [HIGH] denyChildProcessFork bypassed via inherited clone(CLONE_VM|CLONE_VFORK) + execve defeating child fork containment and maxConcurrentChildren

**Context:** Static cBPF installed pre-posix_spawn leaves clone(CLONE_VM|CLONE_VFORK) open in the child (and omits argHi==0 in SubprocessSeccompComposer while MazewallProcess lacks denyChildProcessFork), allowing recursive posix_spawn, multi-thread vfork chaining, and setpgid orphan escapes.

**Needed:** Implement one-shot ephemeral SECCOMP_FILTER_FLAG_NEW_LISTENER PID-gated clone(CLONE_VM|CLONE_VFORK) mediation (notif.pid == spawnerTid -> CONTINUE, close notifFd immediately after posix_spawn returns; optional initial-exec gate when extraExecutables is empty) paired with optional delegated cgroup v2 pids.max + cgroup.kill.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` subprocess & seccomp)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/subprocess/` & `enforcer/seccomp/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
See full kernel proof in `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` (Section D3):
- Static cBPF installed pre-`posix_spawn` leaves `clone(CLONE_VM | CLONE_VFORK)` open in the child (`SubprocessSeccompComposer.kt:171-185`, `SealedSpawnerSeccompComposer.kt:147-162`), omits `argHi(0) == 0` in `SubprocessSeccompComposer`, and omits `denyChildProcessFork` on `MazewallProcess.Builder`.
- Compromised children can recursively call `posix_spawn` on `mainExecutable`/`ld-linux`, chain multi-thread `CLONE_VFORK` without `execve`, and call `setpgid(0, 0)` to survive `SubprocessReaper` and `maxDuration`.

### Implementation Blueprint
1. Expose `denyChildProcessFork(Boolean = true)` on shared `ProcessSandboxBuilder` / `MazewallProcess.Builder` and enforce `argHi(0) == 0` on `clone`.
2. Implement **One-Shot Ephemeral `SECCOMP_FILTER_FLAG_NEW_LISTENER` PID-Gated `clone` Mediation**:
   - When `denyChildProcessFork == true`, `CLONE_THREAD` stays `ACT_ALLOW` in cBPF (0 runtime overhead on child threads), `FORK`/`VFORK`/other `CLONE` -> `EPERM`, `CLONE3` -> `ENOSYS`, and `clone(CLONE_VM | CLONE_VFORK)` -> `SECCOMP_RET_USER_NOTIF`.
   - Service `notifFd` on `SubprocessEpollPoller.shared()` with zero tracee memory reads (zero TOCTOU): allow `CONTINUE` **only** when `notif.pid == spawnerTid && !consumed`, setting `consumed = true` strictly when `SECCOMP_IOCTL_NOTIF_SEND` returns `0` (preserving `ERESTARTSYS`/`-ENOENT` signal-restart liveness), and reply `-EPERM` otherwise.
   - When `spec.extraExecutables.isEmpty()`, also gate the child's initial `EXECVE`/`EXECVEAT` in the same ephemeral listener, then **`close(notifFd)` immediately when `posix_spawn` returns** (0 steady-state FDs, in-kernel `-ENOSYS` thereafter).
   - If `seccomp(NEW_LISTENER)` returns `EBUSY` (outer `USER_NOTIF` listener already active), throw `UnsupportedKernelFeatureException` under `STRICT` and degrade with warning only under explicit `BEST_EFFORT_LINUX`.
3. Add optional delegated cgroup v2 resource limits (`pids.max`, `memory.max`, `cgroup.kill`) to bound `CLONE_THREAD` `RLIMIT_NPROC` thread-bombs.

### Module Boundary & Parallel-Agent Guardrails
- Touch `enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/` and `io/mazewall/seccomp/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:freshJvmTestFocused --tests io.mazewall.enforcer.api.MazewallProcessFreshJvmTest :enforcer:freshJvmTestFocused --tests io.mazewall.enforcer.api.SealedProcessSpawnerFreshJvmTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-778-denychildprocessfork-bypassed-via-inherited-clone-clone  file: issue-20261225-021604-778-denychildprocessfork-bypassed-via-inherited-clone-clone.md -->
