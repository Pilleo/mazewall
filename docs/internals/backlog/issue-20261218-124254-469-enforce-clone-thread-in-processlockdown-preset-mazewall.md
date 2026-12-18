---
title: "Enforce CLONE_THREAD in ProcessLockdown Preset.MAZEWALL_STRICT"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Enforce CLONE_THREAD in ProcessLockdown Preset.MAZEWALL_STRICT

**Context:** During the Zone 0 hostile security review of Track 2C (`SealedProcessSpawner`), an audit of [ProcessFilterInstaller.kt](../../../enforcer/src/main/kotlin/io/mazewall/seccomp/ProcessFilterInstaller.kt#L55-L82) and [SyscallInspector.kt](../../../enforcer/src/main/kotlin/io/mazewall/seccomp/SyscallInspector.kt#L122-L144) identified that `ProcessLockdown.Preset.MAZEWALL_STRICT` omits `Syscall.CLONE` from `MAZEWALL_STRICT_BLOCKED_SYSCALLS`. Because `ProcessLockdown` compiles filters with `defaultAction = SeccompAction.ACT_ALLOW`, `ThreadCloneInspector` returns no inspection rules whenever `resolveEffectiveAction(nr) == ACT_ALLOW`. As a result, a JVM running under `Preset.MAZEWALL_STRICT` can still invoke `clone(SIGCHLD)` to fork a child process that does not call `execve`, inheriting any open file descriptors (including helper IPC or service sockets).

**Needed:** Ensure `ProcessLockdown.Preset.MAZEWALL_STRICT` permits `clone` only when `CLONE_THREAD` is set (and denies `CLONE_NEW_*` / non-thread `clone` forks with `EPERM`) while preserving JVM platform/virtual-thread creation. Add AMD64/AARCH64 BPF simulation tests and a fresh-JVM containment test verifying `Thread.ofPlatform()` / `Thread.ofVirtual()` succeed while `clone(SIGCHLD)` fails with `EPERM`.

---
<!-- id: issue-20261218-124254-469-enforce-clone-thread-in-processlockdown-preset-mazewall  file: issue-20261218-124254-469-enforce-clone-thread-in-processlockdown-preset-mazewall.md -->
