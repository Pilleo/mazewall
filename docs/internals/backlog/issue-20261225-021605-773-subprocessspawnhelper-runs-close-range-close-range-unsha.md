---
title: "SubprocessSpawnHelper runs close_range(CLOSE_RANGE_UNSHARE) after beforeSpawn child Seccomp and MazewallProcess omits CloseRangeUnshare"
severity: "HIGH"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/subprocess/SubprocessFdPlan.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/SubprocessLauncher.kt"
target_symbols:
  - "SubprocessSpawnHelper,SubprocessLauncher"
open_questions: false
---

# [HIGH] SubprocessSpawnHelper runs close_range(CLOSE_RANGE_UNSHARE) after beforeSpawn child Seccomp and MazewallProcess omits CloseRangeUnshare

**Context:** SubprocessSpawnHelper.spawnWithCloseSink runs beforeSpawn() (installing restrictive child Seccomp) before closeRange(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC), and SubprocessLauncher.start refuses CloseRangeUnshare, breaking STRICT on musl/Alpine and leaving a /proc/self/fd scan TOCTOU on BEST_EFFORT_LINUX.

**Needed:** Execute closeRange(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) on the ephemeral handoff thread before beforeSpawn(), unify SubprocessLauncher.start on CloseFrom -> CloseRangeUnshare, and delete ExplicitCloses / scanOpenNonCloexecFds.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` subprocess, coordinated with `Agent-Enforcer-Kernel` `SubprocessLauncher`)
- **Execution Phase:** Phase A (Immediate Parallel — `platform/subprocess/` + `SubprocessLauncher.kt`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SubprocessFdPlan.kt:444-463`: `SubprocessSpawnHelper.spawnWithCloseSink` invokes `beforeSpawn()` at L444 (installing child Landlock + Seccomp on the ephemeral thread) and calls `subprocess.closeRange(..., CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC)` *afterward* at L457 — failing if child Seccomp blocks `close_range`.
- `SubprocessLauncher.kt:327-402`: `MazewallProcess` refuses `CloseRangeUnshare` (unlike `startLandlockOnly` at L266), breaking `STRICT` on musl/Alpine Linux and scanning `/proc/self/fd` on the parent thread before handoff under `BEST_EFFORT_LINUX` (TOCTOU FD leak from concurrent sibling threads).

### Implementation Blueprint
1. Execute `closeRange(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC)` **before** `beforeSpawn()` inside the ephemeral handoff thread (asserting ephemeral-thread execution so caller FD tables are never unshared accidentally).
2. Unify `SubprocessLauncher.start` (`MazewallProcess`) onto `CloseFrom` -> `CloseRangeUnshare` (Linux 5.11+ < Landlock 5.13+ floor) and delete `ExplicitCloses` + `scanOpenNonCloexecFds`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `SubprocessFdPlan.kt` and `SubprocessLauncher.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :platform:test :enforcer:test :enforcer:freshJvmTestFocused --tests io.mazewall.enforcer.api.MazewallProcessFreshJvmTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-773-subprocessspawnhelper-runs-close-range-close-range-unsha  file: issue-20261225-021605-773-subprocessspawnhelper-runs-close-range-close-range-unsha.md -->
