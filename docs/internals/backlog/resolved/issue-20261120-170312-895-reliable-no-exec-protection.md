---
title: "Reliable no-exec protection"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "enforcer"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: HIGH]: Reliable no-exec protection

**Context:**
Block execve and execveat so HotSpot JIT thread creation works; review alternative process-creation mechanisms without blocking legitimate JVM thread creation. (Java4Shell-roadmap P0 #2)

**Needed:**
1. Establish a regression matrix of thread creation paths used by supported JDKs (Loom, C1/C2, profiler/service threads) and container runtimes.
2. Implement execve/execveat denial and verify every matrix path still creates threads and the denial fires for real execs.
3. Review alternative process-creation mechanisms and document rejected candidates with reasons in the issue.
4. Wire readiness assertions for the denied-exec state and coverage of all supported JDKs.
5. Run owning focused checks and the project completion gate.

## Resolution (2026-12-13)

- Added fresh-JVM regression matrix `enforcer/src/integrationTest/kotlin/io/mazewall/enforcer/ProcessLockdownKernelTest.kt` verifying real `execve`/`ProcessBuilder` `EPERM` denial across pre-existing threads, newly spawned platform threads, Virtual Threads, `ForkJoinPool.commonPool()`, HotSpot JIT execution, and `-Dio.mazewall.selfVerify=true` for all four `ProcessLockdown.Preset`s (`ELASTICSEARCH`, `OPENSEARCH`, `MAZEWALL`, `MAZEWALL_STRICT`).
- Documented the **Alternative Process-Creation & Async Execution Mechanism Review (`ProcessLockdown`)** in `docs/internals/designs/core/security-considerations.md`:
  - `fork`/`vfork` remain permitted in the default `MAZEWALL` preset for compatibility (with descendants inheriting `NO_NEW_PRIVS` + `execve`/`execveat` `EPERM`) and are explicitly blocked in `ELASTICSEARCH`, `OPENSEARCH`, and `MAZEWALL_STRICT`.
  - `clone3` returns `ENOSYS` forcing glibc fallback to `clone` (which HotSpot needs with `CLONE_THREAD` for Java/C1/C2/GC/carrier threads).
  - `posix_spawn` is a userspace libc wrapper over `clone`/`vfork` + `execve`, already neutralized by `execve`/`execveat` denial.
  - `io_uring_register` requires an initialized ring FD from blocked `io_uring_setup`, and `memfd_secret` cannot execute binaries when `execve`/`execveat` are blocked; leaving both out of `:platform`'s public `Syscall` enum preserves frozen JVM ABI compatibility while process-wide `MazewallProcess` / worker profiles block all of them internally when needed.
- Verified: `./gradlew -PmazewallKernelLane=BASELINE :enforcer:integrationTestFreshJvm --tests io.mazewall.enforcer.ProcessLockdownKernelTest :enforcer:ktlintCheck :detektWarningRatchet --console=plain` (`3 tests, 0 skipped, 0 failures`).
---
<!-- id: issue-20261120-170312-895-reliable-no-exec-protection  file: issue-20261120-170312-895-reliable-no-exec-protection.md -->
