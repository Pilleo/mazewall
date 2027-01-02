---
status: active
owner_packages: ["dev.mazewall.enforcer.api", "dev.mazewall.enforcer.engine", "dev.mazewall.portal"]
last_verified: 2026-12-21
---

# Mazewall Security Model & Threat Boundaries

Mazewall enforces defense-in-depth inside Linux JVMs using **Landlock LSM** (filesystem paths, TCP/IP ports on ABI v4+, IPC scope on ABI v6+/v8) and **Seccomp-BPF** (syscall filtering), extended to OS process boundaries via `:portals:*`.

## Core Security Invariants

1. **Fail closed always**: Never swallow, downgrade, or silently bypass `EPERM` or `EACCES`. Kernel rejections, unsupported ABIs, missing FD ownership, and integrity mismatches abort containment setup or execution unless an explicit caller opt-in requests fallback.
2. **Landlock before Seccomp**: Always enforce Landlock rulesets before installing Seccomp-BPF so no intermediate filter can block Landlock setup syscalls or expose a partial window.
3. **Never block JVM coordination syscalls**: Blocking `futex`, `rt_sigreturn`, safepoint signals, or memory-reclaim calls hangs the HotSpot VM. See [enforcer-bpf.md#jvm-syscall-floor](enforcer-bpf.md#jvm-syscall-floor).
4. **Irreversibility**: Seccomp filters and Landlock domains last for the lifetime of the thread (or process under `TSYNC`). Closing a receipt or `ManagedRuntime` retires JVM bookkeeping, never kernel restrictions.

## Tiered Isolation Architecture

| Tier | Kernel Scope | Protected Against | Exposed / Out of Scope |
|---|---|---|---|
| **Tier 1 (Baseline)** | Process-wide via `SECCOMP_FILTER_FLAG_TSYNC` + Landlock ABI 8 `TSYNC` | Process creation (`NO_EXEC_HOTSPOT`), JIT/native-thread escapes using child `execve` | Ambient heap/filesystem authority needed by host JVM threads |
| **Tier 2 (Thread-Scoped)** | Single platform thread (`ContainedExecutors`, `ManagedRuntime`) | Logical Java exploits (SSRF, arbitrary file open/write, subprocess spawn) on contained worker | Shared JVM heap, unrestricted sibling/async threads (`ForkJoinPool`, virtual-thread carriers), native ACE |
| **Portals (`:portals:*`)** | Separate child JVM process + pre-exec Landlock (ABI v1+, Linux 5.13+) + hardened `TSYNC` Seccomp baseline (post-exec ABI v8 in isolated daemon mode) + optional cgroups v2 | Java RCE, native JNI/FFM ACE inside guest, host heap secret disclosure | Host-side codec/receiver bugs if host violates [portals.md#receiver-side-trust-contract](portals.md#receiver-side-trust-contract); shared pool confidentiality across calls |

### Thread vs Process Isolation

Because Linux threads share a single virtual address space (`CLONE_VM`), thread-scoped Seccomp/Landlock is a **logical syscall boundary**, not a hardware memory boundary:

- **Java Concurrency Bypass**: Malicious Java code inside a Tier 2 thread that submits work to `CompletableFuture.runAsync()`, `ForkJoinPool.commonPool()`, `Thread.startVirtualThread()`, or another uncontained executor escapes Tier 2 unless **Tier 1 is stacked process-wide first**.
- **Loom Carrier Contamination**: Installing Seccomp or Landlock from a Java virtual thread permanently taints its shared carrier OS thread. Containment entrypoints reject virtual threads (`Thread.isVirtual()`). See [ADR-003](../decisions/ADR-003-loom-virtual-thread-prohibition.md).
- **Native ACE**: If guest code gains native arbitrary code execution (JNI, unchecked FFM, JVM C2 exploit) inside the same process, it can overwrite sibling thread stacks or heaps. Untrusted native/parser workloads require **Portal process isolation**.

## Baseline Policy Surfaces (`ProcessLockdown.Preset.MAZEWALL`)

`ProcessLockdown.Preset` exposes exactly three presets: `MAZEWALL` (hardened default, folding the former `MAZEWALL_STRICT`), `ELASTICSEARCH`, and `OPENSEARCH`. `ELASTICSEARCH` (`{EXECVE, EXECVEAT, FORK, VFORK}`) and `OPENSEARCH` (`+ PTRACE, PROCESS_VM_READV, PROCESS_VM_WRITEV, PIDFD_GETFD`) carry `isUpstreamCompatibilityOnly = true` and exist strictly for upstream syscall parity.

`ProcessLockdown.builder(preset)` (and Kotlin `ProcessLockdown.install(preset) { ... }`) executes an atomic **Landlock-then-Seccomp** transaction under `ContainmentStateRegistry.withProcessWriteLock` and defaults Landlock to `LandlockProcessScope.PROCESS_WIDE_TSYNC` (fail-closed requiring ABI v8+; `CALLING_THREAD_ONLY` is explicit opt-in). Composable fluent toggles (`blockProcessCreation()`, `blockCrossProcessInspection()`, `blockNetwork()`, `blockFilesystemMutations()`, `denyExecutableMappings()`) are available directly on `ProcessPolicyBuilder`, `WorkerPolicyBuilder`, and `ProcessLockdown.Builder`.

`ProcessPolicyBuilder.denyList().blockProcessCreation().build()` and `ProcessLockdown.Preset.MAZEWALL` block process-creation and asynchronous execution escape vectors across the process:

- `execve`, `execveat`
- `memfd_create`, `memfd_secret`
- `io_uring_setup`, `io_uring_enter`, `io_uring_register` (prevents kernel async ring bypasses of synchronous syscall inspection)
- `clone3` (unconditionally trapped with `ENOSYS` so `glibc`/runtimes fall back to inspectable `clone`)

Under `ProcessLockdown.Preset.MAZEWALL` and default hard lockdown, zero process-creation capability exists (`ProcessLockdown.Receipt.spawnerChannelOpen == false`): `ContainmentChildLaunch.requireUnfiltered` fails closed on child spawns, with no ambient spawner and no silent fallback.

### Opt-In Pre-Lockdown Catalog Spawning (`SealedProcessSpawner`)

Workloads that must retain Tier 1 `ProcessLockdown.Preset.MAZEWALL` on the host JVM while spawning a fixed set of `MazewallProcess` commands can explicitly configure and open an experimental [SealedProcessSpawner](../../enforcer/src/main/kotlin/dev/mazewall/enforcer/api/SealedProcessSpawner.kt) **before** calling `ProcessLockdown.install(...)`. This launches one pre-lockdown `-Xint` pure-JVM helper over an `AF_UNIX` `SOCK_SEQPACKET` channel with `PR_SET_DUMPABLE = 0`, dual parent-death detection (`SOCK_SEQPACKET` EOF + `pidfd_open`), immutable binary/classpath verification, pre-exec Layer 1 Landlock, Layer 1 `TSYNC` Seccomp (denying `personality(READ_IMPLIES_EXEC)` and dangerous kernel surfaces), typed `ArgSlot` validation (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`), and Layer 2 child confinement protecting both host and helper PIDs/PGIDs. Concurrent or subsequent `ProcessLockdown.install(...)` records `spawnerChannelOpen = true` on `ProcessLockdown.Receipt`; because host ACE can invoke the open socket FD directly, the effective blast radius is the union of all sealed catalog entries (see [proposal-sealed-process-spawner.md](proposal-sealed-process-spawner.md)).

### Rejection of `EXECVE` / `EXECVEAT` Stacktrace Scoping

`USER_NOTIF` stacktrace scoping for `Syscall.EXECVE` and `Syscall.EXECVEAT` is rejected upfront with `IllegalArgumentException` in both `ContainedExecutors.validateScopingComposition` and `SupervisorInstaller.installCapturedSupervisedFilterForThread`, directing operators to `MazewallProcess` / `SealedProcessSpawner`. The legacy `SpawnAuthorizationStore` and `JVMValidationListener` `/proc/<pid>/mem` + `PATH` exec-path resolution machinery have been retired; `SupervisorNotificationRouter` retains its unconditional `SupervisedKind.Exec -> Abort(EPERM)` defense-in-depth rule.

## Deployment & Kernel Constraints

- **Kubernetes / Container `seccompProfile`**: Modern default seccomp profiles in Docker (`moby/profiles`), `containerd >= 1.6` (`landlock_*` added in `17a2831f7`, `close_range` in `v1.5.0`, `seccomp` since at least `v1.4.13`), and CRI-O/Podman (`containers/common`) permit `seccomp`, `landlock_*`, and `close_range` out of the box (returning `ENOSYS` for `clone3` without `CAP_SYS_ADMIN` — handled by Mazewall's `clone` fallback — and gating `pidfd_getfd` behind `CAP_SYS_PTRACE`). A cluster-admin **`Localhost` seccomp profile** (e.g., via Security Profiles Operator or DaemonSet) is needed only on older runtimes (`containerd < 1.6` lacking `landlock_*` or `< 1.5` lacking `close_range`), hardened/custom cluster profiles that restrict those syscalls, or outer `USER_NOTIF` listeners where `SECCOMP_FILTER_FLAG_NEW_LISTENER` returns `EBUSY`.
- **`NO_NEW_PRIVS`**: Installing unprivileged Seccomp or Landlock sets `PR_SET_NO_NEW_PRIVS` permanently on the calling thread/process; setuid transitions stop working as designed.
- **Inherited File Descriptors**: Seccomp/Landlock cannot revoke already-open descriptors (`read`/`write` remain permitted). Sensitive host descriptors must carry `O_CLOEXEC` and close before child handoff; use [enforcer-landlock-workers.md](enforcer-landlock-workers.md) for scoped capability passing. For `MazewallProcess`, `ProcessNetworkPolicy.PreConnectedProxy` explicitly grants the child one already-connected `AF_UNIX` `SOCK_STREAM` descriptor at FD `3` (`CHILD_FD = 3`) while denying `socket()`, `connect()`, `bind()`, `listen()`, `accept*()`, `sendmsg()`, `sendmmsg()`, and non-null `sendto()` across all Landlock ABIs.
- **SSRF & IP Filtering**: Landlock ABI v4+ filters TCP ports (`connect`/`bind`), not IP addresses or DNS names; `169.254.169.254` on an allowed port remains reachable unless blocked at network/namespace level. Experimental `USER_NOTIF` `connect()` mediation has liveness limits documented in [usernotif-liveness.md](usernotif-liveness.md). When pairing `MazewallProcess` with an external UDS proxy via `PreConnectedProxy.UnixSocket(path)`, the host connects using `O_PATH | O_NOFOLLOW` + `/proc/self/fd` pre-spawn (`SO_PEERCRED` reflects the host JVM PID, and a single stream cannot reconnect or multiplex multiple raw `HTTP CONNECT` tunnels).
- **JVMTI-eBPF Non-Authorization & Live Corridor Seeding**: Raw JVMTI-eBPF (`ContextId` / eBPF / JVMTI-eBPF) telemetry is tracee-controlled and carries `policy_eligibility = false`; `toPolicy()` always fails closed. Per [ADR-008](../decisions/ADR-008-observational-seeding-of-live-corridor-plans.md), observational profiles may only *seed* an operator-reviewed `LiveCorridorPlan` strictly inside an operator-declared read root and `--entry` method, re-verified against pinned JAR/`jrt:/` class bytes and enforced synchronously via JVMTI + `SECCOMP_IOCTL_NOTIF_ADDFD`.
- **Landlock Metadata Limitation (Live Corridor)**: Linux Landlock (ABI 1–8) does not mediate `stat`, `statx`, `newfstatat`, `access`, `faccessat`, or `readlinkat` metadata syscalls. Removing a protected root from a Live Corridor worker's Landlock ruleset closes direct worker open/directory access as defense-in-depth alongside Seccomp `ACT_NOTIFY`/`ACT_ERRNO`, but does not hide file-existence/size metadata from unenrolled code on the worker thread.

## Detecting Containment Violations & Attack Telemetry

On JDK 25 (with `SecurityManager` / `AccessControlException` permanently removed by JEP 486), the JVM has **no single exception type** for kernel-enforced Seccomp-BPF or Landlock denials. Instead, kernel `EPERM` (`1`) and `EACCES` (`13`) surface differently depending on the JDK API:

| Blocked operation | Observed JVM behavior |
|---|---|
| `java.nio.file.Files` / NIO channels (`openat`, `mkdir`, `unlink`, …) | `java.nio.file.AccessDeniedException` (extends `IOException`) |
| Legacy `java.io.File` / `FileInputStream` / `FileOutputStream` | `java.io.FileNotFoundException` (`"(Permission denied)"` / `"(Operation not permitted)"`) |
| `Socket` / `ServerSocket` / `DatagramSocket` / `SocketChannel` | `java.net.SocketException` (`"Permission denied"` / `"Operation not permitted"`) |
| `ProcessBuilder.start()` / `Runtime.exec()` (`clone`/`vfork`/`execve`) | `java.io.IOException` (`"Cannot run program ...: error=1, Operation not permitted"`) |
| FFM / JNI native calls (`mmap`/`mprotect`/`prctl`) | Raw `-1` + `errno` (wrapped as `NativeSyscallException` in Mazewall) |
| `SeccompAction.ACT_KILL_PROCESS` / `ACT_KILL_THREAD` | **`SIGSYS`** (no Java exception; kernel audit logs `SECCOMP`) |

### Recommended Catch & Blocking Pattern

1. **Inside managed execution** (`ManagedRuntime` / `InProcessDomain`, Spring AOP): catch `dev.mazewall.enforcer.api.ContainmentViolationException` (subclass of `dev.mazewall.platform.MazewallException`). It preserves `evidence` and, when available, structured `errno`, `errnoName`, `syscallNr`, `syscall`, and `arch`. (`ContainedExecutors` preserves underlying exceptions without synthesizing `KERNEL_OBSERVED` evidence.)
2. **Outside managed wrappers** (e.g., `installOnProcess` or global HTTP `@RestControllerAdvice` / servlet filters where raw JDK `IOException`s bubble out): catch `ContainmentViolationException` first, then pass fallback `IOException` / `Exception` instances to `ContainmentViolationDetector.diagnose(throwable)`, which walks the full cause and suppressed chain. `ContainmentViolationDetector.isViolation(throwable)` returns `true` for any diagnosed violation (`diagnose(throwable) != null`), while `isKernelObservedViolation(throwable)` requires `KERNEL_OBSERVED`.
3. **Auto-block vs. alert:**
   - **`KERNEL_OBSERVED`** (structured `ContainmentViolationException` recorded at a Mazewall kernel-facing boundary): high-confidence containment breach signal — safe to trigger automated session/IP blocking, WAF rules, and alerting.
   - **`JDK_PERMISSION_DENIAL`** (raw `AccessDeniedException` / `SocketException` / `IOException` matched heuristically; `EINVAL`/`22` is excluded): alert, throttle, or correlate with the active policy boundary before hard-blocking, because ordinary OS file permissions can also produce `EACCES`.

### Preset & Syscall Boundary Hardening

- `ProcessLockdown.Preset.MAZEWALL` and `blockProcessCreation()` block `FORK`, `VFORK`, `UNSHARE`, `SETNS`, `MEMFD_CREATE`, `MEMFD_SECRET`, `USERFAULTFD`, `BPF`, and `IO_URING_*` (with `MAZEWALL` also blocking `PTRACE`, `PROCESS_VM_*`, `PIDFD_GETFD`, and non-thread `CLONE`).
- `blockNetwork()` blocks `SyscallGroups.NETWORK_ALL` and `SyscallGroups.IO_URING`; callers opting out of process-creation restrictions call `allowNonThreadClone()` explicitly.
- `ThreadCloneInspector` enforces `allowNonThreadClone` on default-`ACT_ALLOW` policies, and `PolicyDefinition.applyIoUringRules` blocks all `SyscallGroups.IO_URING` entry points whenever default action != `ACT_ALLOW`, Landlock filesystem or TCP enforcement is active, or **any** syscall is restricted (unless explicitly opted out), backed by the exhaustive `SyscallFamily` taxonomy.
