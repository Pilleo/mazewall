---
status: active
owner_packages: ["io.mazewall.platform.seccomp.daemon", "io.mazewall.enforcer.internal.supervisor"]
last_verified: 2026-12-24
---

# Seccomp USER_NOTIF Liveness & Supervisor Proxy

`SECCOMP_RET_USER_NOTIF` pauses a tracee thread in the kernel on each matched syscall until a supervisor/profiler daemon receives the notification and replies. Losing or dropping a single notification leaves that tracee thread stuck indefinitely in uninterruptible wait.

## Hard Liveness Contracts

1. **ACK every notification**: Every notification ID read via `SECCOMP_IOCTL_NOTIF_RECV` **must** receive a terminal `SECCOMP_IOCTL_NOTIF_SEND` reply (`CONTINUE`, error `-EPERM`/`-EACCES`, or `ADDFD`) on every exception, cancellation, or shutdown path.
2. **One poll / single-owner reader**: The shared `SeccompDaemonEngine` / `SeccompSessionReactor` owns the listener FD exclusively. Never share a single `USER_NOTIF` FD across competing pollers or retry an already-retired FD integer.
3. **TOCTOU check via `NOTIF_ID_VALID` & proof tokens**: Whenever inspecting tracee memory (`/proc/<pid>/mem` or `process_vm_readv`), validate the cookie via `SECCOMP_IOCTL_NOTIF_ID_VALID` **before** and **after** dereferencing user-space pointers. Listener-side pipelines enforce this order at compile time through `NotifValidated.PreRead -> NotifValidated.PostRead` proof tokens (`UserNotifValidation.validatePreRead`, `validatePostRead`, `revalidate`, and `withValidatedRead`), whose constructors are module-internal to `:platform`. If `ENOENT` indicates the notification disappeared (e.g., killed by `SIGKILL`), treat the ID as dead and release request resources cleanly without retrying the syscall.
4. **Never inspect tracee from the tracee's own JVM safepoint-sensitive path**: `USER_NOTIF` daemon threads must run on dedicated uncontained platform threads outside any contained executor and free of Java classloading locks that a paused tracee thread might hold.

## Listener Installation vs `TSYNC`

- The Linux kernel rejects combining `SECCOMP_FILTER_FLAG_TSYNC` with `SECCOMP_FILTER_FLAG_NEW_LISTENER` (`EINVAL`). Never combine them in one `seccomp(2)` call.
- **Enforcer Supervisor**: Installs thread-local `NEW_LISTENER` filters per worker or uses explicit handoff via `SCM_RIGHTS` over `PrivateUnixEndpoint`. When worker Landlock is enabled (`!processWide && policy.enforceLandlock && policy.hasSupervisedSyscalls`), `ContainedExecutors` pre-arms the one-shot `seccomp-install-coordinator` daemon thread before `landlock_restrict_self` (preserving ADR-001 Landlock-before-Seccomp ordering on the worker) so the coordinator, validation listener, and owner watcher threads retain Tier-1-only credentials without inheriting worker Landlock.
- **Profiler Two-Step `TSYNC`**: For process-wide profiling, Step 1 installs the real filter with `NEW_LISTENER` (returning the listener FD), and Step 2 installs a single-instruction dummy `SECCOMP_RET_ALLOW` filter with `TSYNC` to propagate the full filter tree onto existing GC/JIT threads.

## Safe `ADDFD` Mediation

- When mediation grants access to a resource (e.g., supervisor broker opening a verified path), use `SECCOMP_IOCTL_NOTIF_ADDFD` with `SECCOMP_ADDFD_FLAG_SEND` so fd installation and syscall completion occur atomically inside the kernel.
- Never allow tracee-supplied path buffers read before `ID_VALID` re-check to authorize host opens; verify canonical roots (`O_PATH` / `openat2` + `RESOLVE_BENEATH`) before issuing `ADDFD`.
- All supervised opens flow through `TraceeProcAuthority` -> `TraceeAuthorityExecution` (the legacy unpinned `OpenRouteExecutor` / `authorityRoots = null` fallback has been removed). Non-bypass JVM-authorized opens pin the authorized canonical parent directory via `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and execute `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` to close symlink-swap TOCTOU races between `prepare()` and `execute()`. `SupervisorOpenPlan` never emits `resolve = 0L`.
- Exec supervision (`execve`/`execveat`) via `USER_NOTIF` is unsupported and fails closed with `-EPERM` across all architectures (no dead `O_PATH` open or rewrite exchange); Live stack scoping (`OwnedStackScopingBootstrap`) is explicitly gated to Linux `AMD64`.
- For Live stack scoping, supervisor-owned `ConfinedHelperControl.LiveAdmission` commits monotonic single-use `(invocation, publication)` consumption only when atomic `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND` succeeds (`Sent`), keeping `inFlight` held until reply completion and leaving consumption unadvanced on `NotificationGone` (`ENOENT`) or pre-`ADDFD` `ID_VALID` failure so legitimate `ERESTARTSYS`/`EINTR` retries succeed while replays fail closed with `-EPERM`.

## Clean Shutdown & Retirement

- Daemon shutdown interrupts/stops pollers using a sticky broadcast `eventfd` (`DaemonLivenessConfig.enableEventfdWakeup`) that wakes both the `SeccompDaemonEngine` accept loop and every active `SeccompSessionReactor` worker loop in 0ms (never drained so every concurrent poller observes `POLLIN` until shutdown finishes; retired only after `AcceptLoopFinished` drains connection workers), drains already-dequeued in-flight requests with fail-closed `-EPERM` (supervisor) or `-ENOSYS`/error (or `CONTINUE` only for non-enforcing profiler graceful detach), and retires `FileDescriptor<SeccompNotif, ...>` ownership **only** after the worker loop exits.
- Native `ENOENT` on `NOTIF_SEND` after tracee death is terminal completion for that notification, not a retryable error.

## Experimental `connect()` Supervision Caveats

- `SupervisorSessionHandler` also includes experimental `USER_NOTIF` `connect()` mediation intended for outbound IP/CIDR filtering where Landlock TCP port rules alone are too coarse.
- **Limitations**: This path is currently unqualified for production Loom or arbitrary carrier-thread pools. Socket address structs in tracee memory remain subject to TOCTOU races if shared across threads; `ID_VALID` catches thread death, not concurrent mutation of tracee stack/heap buffers by a sibling thread unless isolated. Production workloads requiring strict host/network isolation should use `CLONE_NEWNET` or Portal worker boundaries instead.

## Out-of-Process Daemon Self-Confinement

- `UserNotifDaemonSeccompComposer` compiles role-scoped `SECCOMP_FILTER_FLAG_TSYNC` filters with a 64-bit-safe `ioctl` allowlist (`argHi(1) == 0 && argLo(1) == cmd.toInt()`) and per-role syscall ceilings for `ProfilerPreparation`, `SocketHelperConfined`, `SocketHelperLegacy`, `SupervisorDaemonConfined`, and `ProfilerDaemon`.
- `DaemonSecurityAttestation` enforces read-only Landlock over `/` before Seccomp (ADR-001) when requested, checks `PR_GET_DUMPABLE == 0`, verifies every OS thread via `/proc/self/task/*/status` (`NoNewPrivs == 1`, `Seccomp == 2`, `Seccomp_filters >= before + 1`), and runs live negative syscall probes (`io_uring_setup`, `memfd_create`, `socket(AF_INET)` -> `EPERM`).
- `ProfilerPreparationMain --fd3-seqpacket` adopts its inherited FD 3 `AF_UNIX`/`SOCK_SEQPACKET` control socket and pins its parent via `ParentPidfd` (`getppid` -> `pidfd_open` -> `getppid`) strictly before sealing with `UserNotifDaemonRole.ProfilerPreparation`, then runs a single-threaded `epoll` loop over `[controlSocket, parentPidfd]` replying with plain `write(2)` (`allowSendMsg = false`).
- `SocketHelperMain --fd3 <parentPid> [--confined-read-v1]` receives its `AF_UNIX`/`SOCK_STREAM` channel directly on inherited FD 3 via pure-Java `posix_spawn` (`InheritedFdChildProcess`) with no filesystem socket path and no `SocketHelperOwner` `/proc/<ppid>/stat` polling. Confined mode pins `ParentPidfd` pre-seal, monitors `[channel, parentPidfd]` in `ConfinedHelperChannel`, locks `PR_SET_DUMPABLE=0` strictly after `recheckAncestry()`, enables `LANDLOCK_RESTRICT_SELF_TSYNC` on Landlock ABI v8+, installs `TSYNC` Seccomp across all threads, and attests via `prctl` + live negative Landlock (`open("/proc/self/task")` -> `EACCES`) + Seccomp probes. Legacy mode registers `ParentPidfd` on `SubprocessEpollPoller.shared()` (halting with exit code `125` on owner death) and seals with `UserNotifDaemonRole.SocketHelperLegacy` (`lockNonDumpable = false`).
- `SupervisorDaemon` (both `Legacy` and `--confined-read-v1`) pins `ParentPidfd.pinCurrentParent` strictly before building/sealing the engine, enables `eventfd` + `parentPidfd` liveness on `SeccompDaemonEngine`, and threads `ownerPidfd` into `ConfinedHelperControl` -> `ConfinedHelperChannel` so owner death aborts in-flight control exchanges via kernel `poll` with zero `/proc` polling. `--confined-read-v1` self-confines on first `setupReady=true` (transitioning lineage to `HelperSecurityObservation.Lineage.DaemonSealed`), installs `TSYNC` Seccomp with BPF read-only `open`/`openat` write-flag denial + `openat2` and FS-mutation `EPERM` (instead of Landlock, due to Linux `hook_ptrace_access_check` on parent `/proc/<parentPid>/task/<parentPid>/ns/*` verification; retaining `ADDFD`, `accept4`, `sendmsg`), and intentionally omits `PR_SET_DUMPABLE=0` so the unprivileged same-UID parent `ConfinedHelperSession` can continue reading `/proc/<daemonPid>/task/<daemonPid>/ns/*`.
- `ProfilerDaemon` (`RealDaemonRunner` / `ProfilerDaemonEngine`) pins `ParentPidfd.pinCurrentParent` strictly before `beforeReady` Seccomp sealing (which denies `PIDFD_OPEN`), monitors `[serverFd, shutdownWakeupFd, parentPidfd]` in `SeccompAcceptPoll`, and uses `SeccompDaemonEngine`'s nonblocking `accept4(SOCK_CLOEXEC | O_NONBLOCK)` with `EINTR` retry instead of the blocking `NativeSocketManager.accept` path.
- `SidecarConfinementWitnessTest` (`java.lang.classfile`) enforces an exhaustive registry over every production `public static void main(String[])` entrypoint across all 15 modules.
