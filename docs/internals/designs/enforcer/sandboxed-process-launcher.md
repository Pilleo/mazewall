---
title: "Sandboxed Subprocess Launcher (MazewallProcess)"
scope: "enforcer | platform | profiler | release"
critical_syscalls:
  - "posix_spawn"
  - "pidfd_open"
  - "pidfd_send_signal"
  - "waitid"
  - "epoll_create1"
  - "epoll_ctl"
  - "epoll_wait"
  - "pipe2"
  - "close_range"
  - "landlock_create_ruleset"
  - "landlock_add_rule"
  - "landlock_restrict_self"
  - "seccomp"
  - "execveat"
  - "memfd_create"
  - "unshare"
  - "setns"
  - "openat"
  - "fcntl"
  - "ioctl"
  - "process_vm_readv"
  - "prctl"
  - "clone"
  - "clone3"
  - "setpgid"
  - "setsid"
  - "kill"
  - "tgkill"
  - "tkill"
  - "prlimit64"
  - "socket"
  - "socketpair"
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/syscall/Syscall.kt"
  - "platform/src/main/kotlin/io/mazewall/platform/syscall/Arch.kt"
  - "platform/src/main/kotlin/io/mazewall/ffi/Layouts.kt"
  - "platform/src/test/resources/abi/layout_oracle.c"
  - "enforcer/src/main/kotlin/io/mazewall/landlock/Landlock.kt"
  - "enforcer/src/main/kotlin/io/mazewall/landlock/LandlockState.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/state/ContainmentStateRegistry.kt"
  - "enforcer/src/test/kotlin/io/mazewall/ArchitectureTest.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/MazewallProfiler.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/ProfilingCoverage.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/BillOfBehavior.kt"
  - "STABILITY.md"
keywords:
  - "MazewallProcess"
  - "subprocess"
  - "posix_spawn"
  - "pidfd"
  - "epoll"
  - "landlock"
  - "seccomp"
  - "pt_interp"
  - "loom"
  - "profiler"
  - "user_notif"
  - "release-strategy"
---

# Design Document: Sandboxed Subprocess Launcher (`MazewallProcess`)

* **Status:** Accepted / ADR-Locked (Final)
* **Target Modules:** `:platform` (FFM syscalls, layouts, ELF `PT_INTERP` parser, `posix_spawn` + `pidfd`/`epoll` launcher and non-blocking pipe poller), `:enforcer` (`io.mazewall.enforcer.api` primary home for process-wide zero-profiling presets and `MazewallProcess`), `:profiler` (`ProfileStrategy` subprocess flavours and `BillOfBehavior` → `ProcessSandboxSpec` compiler), incubator Spring AI adapters (`ToolCallback` / `spring-ai-agent`), and release/consumer qualification under `tests/consumers/`
* **Target Runtime:** Linux 5.13+ (Landlock ABI v1–v8, Seccomp-BPF), JDK 25+ (`--release 25` / `-Xjdk-release=25`, pure FFM API, `explicitApi()`, `checkKotlinAbi`, `verifySupportedApiSurface`), `x86_64` qualified (`aarch64` planned via `issue-768`)

---

## 1. Context & Problem Statement

JVM applications and AI agent runtimes frequently execute short-lived external CLI binaries (`git`, `python3`, `ffmpeg`, `jq`, `ripgrep`) over untrusted inputs. Mazewall currently covers two boundaries, leaving an operational gap between them:

1. **`:enforcer` (In-Process Thread Containment):** Confines synchronous Confused Deputy bugs on a JVM thread, while sibling threads still share virtual memory, open file descriptors, and global pools.
2. **`:portals` (Pooled JVM RPC Workers):** Provides full address-space isolation for JVM code, but requires a JVM worker RPC protocol rather than executing arbitrary external binaries.

Crossing an `execve` boundary wipes the parent JVM address space and closes `FD_CLOEXEC` descriptors. Installing thread-local Landlock and Seccomp rulesets immediately prior to `posix_spawn` places the child inside an OS-level containment boundary without root privileges, container daemons (typically 150–800 ms cold start), or unprivileged user namespaces (`CLONE_NEWUSER`, restricted by default on Ubuntu 24.04+ AppArmor and hardened EKS/GKE nodes).

---

## 2. Locked Architectural Decisions (ADRs)

### ADR-1: Pure-FFM `posix_spawn` + `pidfd` + `epoll` in `:platform`

Mazewall will **not** invoke `ProcessBuilder.start()` / `ProcessImpl.<init>` inside the child's sandbox, nor ship a native pre-exec trampoline binary. Instead, `:platform` invokes `libc` `posix_spawn` directly on a disposable `Thread.ofPlatform()`, while all pipe I/O, process handle capture, and `pidfd_open`/`waitid` reaping run on unrestricted threads via a shared `epoll` poller.

* **Why `ProcessBuilder` on a restricted thread was rejected:** `ProcessImpl.<init>` reads `/proc/{pid}/stat` on the restricted thread (breaking `toHandle().isAlive()`/`destroy()` if `/proc` withholds `READ_FILE`), spawns global `"process reaper"` threads from the restricted thread whenever two or more children overlap or after 60 s idle, and exposes JFR/logging/classloading/`Redirect` opens to the child's sandbox.
* **Why a native trampoline binary via `ProcessBuilder` was rejected:**
  1. OpenJDK's `jspawnhelper` (`closeDescriptors()`) unconditionally closes every inherited FD above FD 2 before `execve` (even without `O_CLOEXEC`), breaking FD passing (`rulesetFd`, `memfd`) through `ProcessBuilder`.
  2. Opening `/proc/self` (`O_PATH`) in Landlock pins one `struct inode`, not the dentry; under memory pressure dcache eviction causes `proc_pid_make_inode()` to allocate a new `struct inode`, silently failing `/proc/self/*` with `EACCES` mid-run (and grandchildren have different PIDs anyway).
  3. Shipping multi-arch native ELF binaries violates Mazewall's pure-JVM zero-native-artifact distribution model and fails on hardened hosts with `noexec` writable mounts and `vm.memfd_noexec=2`.

### ADR-2: Fail Fast Under Tier 1 `NO_EXEC`

If the host JVM has already installed process-wide Tier 1 `NO_EXEC` (`SECCOMP_FILTER_FLAG_TSYNC`), every subsequent `Thread.ofPlatform()` inherits `NO_EXEC` and cannot `execve`. `MazewallProcess.start(...)` fails fast via `ContainmentChildLaunch.requireUnfiltered()` with `IllegalStateException` rather than silently spawning a hidden helper process. An explicit operator-owned `PreForkedProcessSpawner` (initialized before `ProcessLockdown.install(...)`) is deferred to a separate opt-in design if needed.

### ADR-3: Explicit `ProcAccess` Enum & Honest L4 Network API

* `/proc` exposure is governed by `ProcAccess { NONE, BASIC_SYSINFO }` (default `NONE`). `BASIC_SYSINFO` grants `READ_FILE` solely to the regular-file inodes `/proc/cpuinfo` and `/proc/meminfo` — zero parent PID exposure.
* No `allowOutboundHttpsOnly()` or `AllowTcpConnect(setOf(443, 53))` DNS preset is shipped. Under `AllowTcpConnect`, Seccomp blocks UDP (`SOCK_DGRAM`), causing standard `getaddrinfo()` resolvers to fail immediately on `EPERM` without falling back to TCP 53 (and `/etc/resolv.conf` frequently symlinks into `/run/systemd/resolve/`). `AllowTcpConnect(ports)` is documented honestly as a Layer-4 TCP port filter; a composable `allowSystemTlsCerts()` path helper (resolving `/etc/ssl/certs` symlinks) is provided, and hostname-based HTTPS + SSRF protection should route through an explicit host-side HTTP/CONNECT proxy.

---

## 3. Goals, Non-Goals & Hard Architectural Invariants

### Goals

* Provide a `ProcessBuilder`-equivalent API in `io.mazewall.enforcer.api` returning `SandboxedProcess : Process` with sub-millisecond typical sandbox setup overhead (expected ~300–800 µs p50, 1–5 ms p99, verified in a standalone benchmark under `benchmarks/`).
* Enforce VFS least privilege, `PT_INTERP` + single-binary `EXECUTE` pinning, environment secret scrubbing, and L4 socket/port isolation without root or `CLONE_NEWUSER`.
* Block same-UID child attacks against the parent JVM: signals, `ptrace`/memory reads, `/proc/{parent}` reads, and cross-process resource/scheduler/SHM DoS (`prlimit64`, `setpriority`, `sched_setaffinity`, `ioprio_set`, SysV SHM).
* Preserve full Virtual Thread (Loom) compatibility — zero carrier pinning during both spawn and pipe `InputStream`/`OutputStream` I/O.

### Non-Goals (v1)

* CPU, memory, or PID quotas via cgroups v2.
* Hostname/IP-level egress filtering or SSRF prevention.
* macOS or Windows backends (non-Linux always fails closed with `UnsupportedPlatformException`, even under `BEST_EFFORT_LINUX`).
* Direct shebang (`#!`) script launching without explicitly naming the interpreter binary (for example, pass `/usr/bin/python3` + script path as an argument).

### Hard Architectural Invariants

* **INV-1 (Zero `TSYNC`):** Neither `SECCOMP_FILTER_FLAG_TSYNC` nor `LANDLOCK_RESTRICT_SELF_TSYNC` (ABI v8, Linux 7.0+) may ever be passed on the launcher thread.
* **INV-2 (No `ProcessImpl` Inside Sandbox):** `ProcessImpl.<init>` and `processReaperExecutor` are bypassed entirely; launching uses `:platform` FFM `posix_spawn` and reaping uses `:platform`'s unrestricted `pidfd`/`epoll` thread.
   * **INV-3 (Zero Loom Carrier Pinning & Pool Contamination):** Virtual Threads and pooled platform threads must never invoke `landlock_restrict_self` or `seccomp`, must never hold `processInstallationLock`, must never execute blocking FFM `read(2)`/`write(2)` downcalls on pipe streams, and must never hold a `synchronized` monitor across `LockSupport.park()` (which pins Virtual Thread carriers on JDK 22–23 prior to JEP 491).
* **INV-4 (Thread-Confined FFM Memory & Typed FDs):** Every native struct (`sock_fprog`, `posix_spawnattr_t`, `posix_spawn_file_actions_t`, `argv`/`envp` C strings) must be allocated in a confined `Arena` owned by the exact OS thread executing the downcall (`ScopedBpfProgram` pattern). All FDs use `:platform`'s typed `FileDescriptorRole` (never `FileDescriptor.unsafe`); temporary `O_PATH` FDs close immediately after `landlock_add_rule`.
* **INV-5 (Never Mutate Host Dumpability or `PR_SET_PDEATHSIG`):** `prctl(PR_SET_DUMPABLE, ...)` is strictly forbidden (process-wide `mm_struct` side effect breaking `jcmd`/`jstack` and Mazewall supervisor inspection, reset on `execve` anyway). `prctl(PR_SET_PDEATHSIG, ...)` is also forbidden on the ephemeral launcher thread because Linux delivers `PDEATHSIG` as soon as the spawning OS thread exits.
* **INV-6 (ArchUnit & Package Topology Compliance):** `:enforcer` never imports `java.lang.foreign.*`; all FFM downcalls, layouts, ELF parsing, pipes, and `epoll`/`pidfd` reaping live in `:platform`. Public API types live under `io.mazewall.enforcer.api` with zero non-whitelisted `:platform` types leaked in signatures (`verifySupportedApiSurface`).
* **INV-7 (Fail-Closed Default & Explicit Degradation):** Defaults are `ProcessNetworkPolicy.DenyAll`, `ProcAccess.NONE`, and `ProcessDegradedPolicy.STRICT`. `ProcessDegradedPolicy` ignores global `IO_MAZEWALL_FALLBACK` environment overrides; missing OS/kernel support throws existing `UnsupportedPlatformException` / `UnsupportedKernelFeatureException`.

---

## 4. End-to-End Execution Lifecycle

### 4.1 Pre-Flight Preparation (Unrestricted Caller Thread)

1. **Input & Binary Validation:**
   * Verify `executable.isAbsolute`, reject NUL (`\u0000`) bytes in `executable`, `args`, `workingDir`, and `environment` keys/values, and validate `AllowTcpConnect` ports are non-empty and within `1..65535`.
   * Resolve canonical paths via `toRealPath()`.
   * Inspect `executable` with `:platform`'s pure-Kotlin ELF64 header reader (validating `p_offset + p_filesz <= fileSize` and NUL termination):
     * Fail closed (`IllegalArgumentException`) if the file is not a valid Linux ELF binary (including `#!` shebang scripts).
     * Detect dynamic linking strictly by **`PT_INTERP` program header presence** (never `e_type == ET_DYN`, which is also set on static PIE binaries).
     * If `PT_INTERP` is present, resolve `Path.of(ptInterp).toRealPath()` so Debian/Ubuntu usr-merge symlinks (such as `/lib64/ld-linux-x86-64.so.2`) work cleanly with `Landlock.kt`'s `O_NOFOLLOW`.

2. **Stdio Pipe & Redirect Setup + FD Normalization:**
   * **`Redirect.PIPE`:** Create pipes via `pipe2(fds, O_CLOEXEC)` (leaving the **child** end blocking so CLI tools do not hit unexpected `EAGAIN` on stdio) and set `O_NONBLOCK` **only on the parent end** via `fcntl(parentFd, F_SETFL, O_NONBLOCK)`.
   * **`Redirect.from` / `to` / `appendTo`:** Open the host file with `O_CLOEXEC` on the unrestricted caller thread.
   * **`Redirect.DISCARD`:** Pre-open `/dev/null` (`O_RDONLY | O_CLOEXEC` for stdin, `O_WRONLY | O_CLOEXEC` for stdout/stderr), normalize to FD `>= 3`, `adddup2` onto `0/1/2`, close the parent copy after `posix_spawn` (and on failure), and return `InputStream.nullInputStream()` / `OutputStream.nullOutputStream()`.
   * **`Redirect.INHERIT`:** Emit **no `adddup2`** for that descriptor (calling `adddup2(0, 0)` fails with `EBADF` if parent stdio is closed in a daemonized JVM); `addclosefrom_np(3)` preserves inherited FDs `0..2`.
   * **`redirectErrorStream(true)`:** When `stdoutRedirect == Redirect.INHERIT`, probe whether host FD 1 is actually open (`fcntl(1, F_GETFD)`) before emitting `adddup2(1, 2)` — if host FD 1 is closed (for example, in a daemonized JVM), pre-open `/dev/null` (`O_WRONLY | O_CLOEXEC`) and `adddup2` it to FD 2 (or skip `adddup2(1, 2)`) so `posix_spawn` never fails with `EBADF`. Otherwise emit `adddup2(stdoutChildFd, 2)` and return `InputStream.nullInputStream()` from `getErrorStream()`.
   * **Daemonized-JVM FD-clobber guard & registration order:** Normalize every pre-opened child-side FD so its numeric value is `>= 3` via `fcntl(fd, F_DUPFD_CLOEXEC, 3)` (closing the original if `< 3`) before passing it to `posix_spawn_file_actions_adddup2`. This also guarantees `oldfd != newfd` so `dup2` always clears `FD_CLOEXEC` on `0/1/2`. Because `posix_spawn_file_actions` executes strictly in registration order, **`addclosefrom_np(3)` (or `BEST_EFFORT_LINUX` explicit closes) MUST be registered strictly after all `adddup2` actions**.

3. **Landlock Ruleset & Seccomp Program Preparation:**
   * Build `PreparedLandlock` (`rulesetFd` with `O_CLOEXEC`), closing every temporary `O_PATH` FD immediately after `landlock_add_rule` inside a `finally` block.
   * Build the immutable heap `BpfProgram` via `BpfBuilder` for `Arch.current()`.

4. **`glibc` / `musl` Spawn Capability Check (Cached at Startup):**
   * Probe `posix_spawn_file_actions_addchdir_np` (glibc 2.29+ / musl 1.2.4+) and `posix_spawn_file_actions_addclosefrom_np` (glibc 2.34+ only; absent on musl/Alpine and RHEL 8/Debian 11).
   * If `addchdir_np` is absent, fail closed with `UnsupportedKernelFeatureException` (never `chdir` on the host JVM).
   * If `addclosefrom_np` is absent (glibc `< 2.34` or musl):
     * Under **`ProcessDegradedPolicy.STRICT`:** **Fail closed** with `UnsupportedKernelFeatureException` (guarantees atomic `close_range(3, ~0U, 0)` closure of all non-`O_CLOEXEC` FDs).
     * Under **`ProcessDegradedPolicy.BEST_EFFORT_LINUX`:** Emit a structured degradation warning, scan `/proc/self/fd` on the unrestricted caller thread **after** pre-opening stdio FDs (excluding our pre-opened FDs), and register explicit `posix_spawn_file_actions_addclose` entries for non-`O_CLOEXEC` FDs above FD 2 (documenting the residual race if another JVM thread opens a non-`O_CLOEXEC` FD between scan and spawn).
   * **Outer container `close_range` caveat:** If an outer Docker/Kubernetes Seccomp profile rejects `close_range`, glibc's `addclosefrom_np(3)` falls back to opening `/proc/self/fd` (blocked by `ProcAccess.NONE`) and looping `close(3..RLIMIT_NOFILE)`, triggering a 300+ ms latency cliff. Operators must allow `close_range` in any outer container Seccomp profile.

### 4.2 Ephemeral Platform Thread Spawn & Lock Coordination

1. Start a fresh, unpooled `Thread.ofPlatform().name("mazewall-spawn-" + id).daemon(true)` (allowlisted in `ArchitectureTest.kt`) and await a `CompletableFuture` on the caller thread (zero carrier pinning on Virtual Threads).
2. On the ephemeral platform thread:
   * Acquire `ContainmentStateRegistry.processInstallationLock.readLock()` (refactored from `Any` to `ReentrantReadWriteLock`; every existing `synchronized(processLock)` call site migrates to `writeLock()`, including `ContainedExecutors.installInternal` and `PolicyCompilationCache` access; `MazewallProcess` holds `readLock()` **strictly** around `requireUnfiltered()` + `posix_spawn` and never calls `PolicyCompilationCache` or `installInternal` while holding `readLock()`).
   * Inside `try { ... } finally { readLock.unlock() }`:
     1. Call `ContainmentChildLaunch.requireUnfiltered()` (fails fast if Tier 1 `NO_EXEC` is active).
     2. Open a thread-local confined `Arena`. Materialize `sock_fprog` (`ScopedBpfProgram`), `argv`, `envp`, opaque zeroed buffers for `posix_spawnattr_t` (512 B, 8-byte aligned), `posix_spawn_file_actions_t` (256 B, 8-byte aligned), and `sigset_t`, and invoke libc `*_destroy` in `finally`. On `posix_spawnattr_t`, set **`POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF`** (`pgroup = 0`): pass an empty `sigset_t` (`sigemptyset`) to `posix_spawnattr_setsigmask` (clearing HotSpot's altered thread signal mask) and a `sigset_t` containing `SIGPIPE` (`sigemptyset` + `sigaddset(SIGPIPE)`) to `posix_spawnattr_setsigdefault` (resetting HotSpot's `SIGPIPE = SIG_IGN`, which otherwise inherits across `execve` and causes CLI tools such as `git`, `python3`, `jq`, and `ffmpeg` to spin or misbehave on closed downstream pipes). On `posix_spawn_file_actions_t`, register `addchdir_np`, all `adddup2` actions (including `adddup2(1, 2)` for `Redirect.INHERIT` + `redirectErrorStream` only when `fcntl(1, F_GETFD) >= 0`, otherwise redirecting FD 2 to `/dev/null`), and **strictly last** `addclosefrom_np(3)` (or `BEST_EFFORT_LINUX` closes).
     3. Call `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
     4. Call `landlock_restrict_self(rulesetFd, 0)` (flags strictly `0`).
     5. Call `seccomp(SECCOMP_SET_MODE_FILTER, 0, sockFprogPtr)` (flags strictly `0`).
     6. Call `posix_spawn(&childPid, executablePath, fileActions, attr, argv, envp)`. Unlike raw Linux syscalls, `posix_spawn()` returns the positive error code **directly** (never `-1` + `errno`), so the `:platform` FFM binding must inspect the return value directly and must **not** read `CapturedCallState("errno")` on failure.
     7. **Unconditional handoff:** Even if the caller thread was interrupted while waiting on the `CompletableFuture`, if `posix_spawn` returned `0`, immediately hand `childPid` (and open parent pipe FDs) to the unrestricted reaper/cleanup coordinator so no child or FD can ever leak as an orphan/zombie.
   * Ephemeral launcher thread exits immediately.

### 4.3 Unrestricted Ownership, Non-Blocking Pipe I/O & `pidfd` Reaping (`:platform`)

Immediately upon receiving `childPid` on the unrestricted thread (or inside the handoff callback on caller interruption):

1. Close `rulesetFd` and all **child-side** pipe/redirect FDs in the parent immediately (preventing EOF deadlocks on stdout/stderr reads), and close all FDs in `try/finally` on any spawn failure.
2. Open `pidfd = pidfd_open(childPid, 0)` (reusing `:platform`'s existing `NativeEngine.pidfdOpen()` and `FileDescriptorRole.PidFd`; `O_CLOEXEC` is set implicitly by `pidfd_open`) and **eagerly capture `ProcessHandle.of(childPid)`** before `waitid` can reap the child.
3. Register `pidfd` on `:platform`'s single shared unrestricted `epoll` poller thread (allowlisted in `ArchitectureTest.kt`):
   * **Arch-dependent `struct epoll_event` ABI:** `:platform` `Layouts.kt` and `layout_oracle.c` must model `struct epoll_event` per architecture: `__attribute__((packed))` 12 bytes (`data` at offset 4) on `x86_64`, versus non-packed 16 bytes (4-byte padding, `data` at offset 8) on `aarch64`.
   * **Loom-safe `EPOLLONESHOT` pipe streams (`ReentrantLock`, waiter-before-arm):** Custom `InputStream` / `OutputStream` wrappers perform non-blocking `read(2)`/`write(2)` via `:platform` and coordinate using **`ReentrantLock`** (never `synchronized` monitors) so JDK 22–23 Virtual Threads never pin carrier threads across `LockSupport.park()`. When `read`/`write` hits `EAGAIN`/`EWOULDBLOCK`, the thread MUST publish itself into the waiter slot **before** calling `epoll_ctl(..., EPOLL_CTL_MOD, EPOLLONESHOT)` and then call `LockSupport.park()` in a re-check loop (preventing a lost wakeup if the `epoll` poller fires before the waiter slot is visible). Never leave `EPOLLOUT` or unread `EPOLLIN`/`EPOLLHUP` armed while idle (prevents 100% CPU busy-spin). Concurrent `read`/`write` and `close`/`destroy` coordinate via atomic ref-counting and per-FD `ReentrantLock` guards. Translate pipe `write(2)` `EPIPE` (JVM ignores `SIGPIPE`) to `IOException("Broken pipe")`.
   * **Reaping, exit-code decoding & PGID-reuse safety:** Under a per-process reaper lock:
     * `destroy()` / `destroyForcibly()` first check `reaped == false`, send the signal via `pidfd_send_signal(pidfd, sig, NULL, 0)` and (for `destroyForcibly`) `kill(-childPid, SIGKILL)` **strictly before** `waitid` reaps `childPid` and releases the PGID, plus a `:platform` `ProcessTree` descendant sweep as defense-in-depth against grandchildren that called `setpgid(0, 0)`. Once reaped, subsequent `destroy()` / `destroyForcibly()` calls are safe no-ops.
     * When `epoll` reports `pidfd` readable, the poller acquires the per-process reaper lock, calls `waitid(P_PIDFD, pidfd, &siginfo, WEXITED | WNOHANG)` (retrying `epoll_wait` on `EINTR`), marks `reaped = true`, closes `pidfd` immediately, decodes exit status matching OpenJDK (`CLD_EXITED` → `si_status & 0xFF`; `CLD_KILLED` / `CLD_DUMPED` → `128 + si_status`), and completes `onExit()` futures on an unrestricted executor (`ForkJoinPool.commonPool()` / virtual-thread executor) — **never** executing user callbacks on the `epoll` thread.
     * **Post-`waitFor()` `readAllBytes()` drain contract:** The standard Java idiom `process.waitFor(); process.getInputStream().readAllBytes()` must work with zero data loss. On child exit, never discard unread kernel pipe bytes on `EPOLLHUP` or break grandchildren still writing to stdout/stderr: either keep the parent pipe read FD open until EOF/`close()`/`Cleaner`, or drain residual unread bytes into a bounded in-memory buffer served by `InputStream.read()` before closing the FD.
4. `SandboxedProcess : Process` overrides `waitFor(long, TimeUnit)` using `CompletableFuture.get(...)` (avoiding `Process`'s default 100 ms polling loop). On JDK 24+, `Process.waitFor(Duration)` delegates automatically to `waitFor(long, TimeUnit)`.

---

## 5. Kernel Policy Specification

### 5.1 Landlock Ruleset & ABI Negotiation

Reuses `LandlockCapabilityProbe` and `PreparedLandlock`, relaxing `LandlockState.kt` so `ipcScope` (`LANDLOCK_SCOPE_SIGNAL` \| `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`) is permitted on non-`processWide` subprocess rulesets:

| Landlock ABI | Mainline Kernel | Capabilities Added | `MazewallProcess` Policy Behavior |
| --- | --- | --- | --- |
| **ABI v1** | 5.13+ | Base VFS read, write, execute, dir, device/FIFO/socket creation | Hard minimum baseline. Fail closed with `UnsupportedKernelFeatureException` under `STRICT` if unavailable. |
| **ABI v2** | 5.19+ | `LANDLOCK_ACCESS_FS_REFER` | Handled by default (blocks cross-directory rename/hardlink escapes). |
| **ABI v3** | 6.2+ | `LANDLOCK_ACCESS_FS_TRUNCATE` | Handled by default; paired automatically with writable paths and safe character devices. |
| **ABI v4** | 6.7+ | `LANDLOCK_ACCESS_NET_BIND_TCP`, `LANDLOCK_ACCESS_NET_CONNECT_TCP` | Both `BIND_TCP` and `CONNECT_TCP` set in `handled_access_net` under `AllowTcpConnect(ports)` (denying all TCP binds while allowing only specified connect ports). Fails closed on ABI v1–v3 under `STRICT`. |
| **ABI v5** | 6.10+ | `LANDLOCK_ACCESS_FS_IOCTL_DEV` | Handled by default; blocks arbitrary device `ioctl` while kernel permits safe `FIOCLEX`/`FIONBIO`. |
| **ABI v6** | 6.12+ | `LANDLOCK_SCOPE_SIGNAL`, `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` | Enabled by default via `LandlockState` `ipcScope`. Isolates signals and host abstract UNIX sockets; backfilled via Seccomp on ABI v1–v5. |
| **ABI v7** | 6.15+ | Audit logging flags on `landlock_restrict_self` | Audit flags log **enforced** `EACCES` denials only (no permissive mode exists). Opt-in diagnostics only. |
| **ABI v8** | 7.0+ | `LANDLOCK_RESTRICT_SELF_TSYNC` | **Explicitly banned (`INV-1`).** |

#### Mandatory Landlock Baseline Rules

1. **Single-File Executable & `PT_INTERP` Pinning:**
   * Grant `READ_FILE | EXECUTE` **only** on single regular-file inodes (`toRealPath()`): the canonical `executable`, its parsed `PT_INTERP` loader (when dynamically linked and `includeSystemLibraries == true`), and any explicitly listed `allowExecutable(...)` binaries.
   * **Honest Threat Model Boundary:** True single-binary `execve` pinning holds strictly for **statically linked binaries** (no `PT_INTERP`). For dynamically linked binaries, `PT_INTERP` pinning blocks direct `execve` of system binaries (`/bin/sh`, `/usr/bin/*`, `/usr/lib/*`), but because Linux Landlock does not hook `mmap(PROT_EXEC)`, a compromised dynamic child can still invoke `execve("/lib64/ld-linux-...", ["ld-linux", "/any/readable/or/writable/ELF"])` or `dlopen()` inside its own address space; any code loaded that way remains confined by the child's active Landlock domain, `no_new_privs`, and Seccomp denylist.
2. **Shared Libraries (`READ_FILE | READ_DIR` Only):**
   * When `includeSystemLibraries == true`, grant `READ_FILE | READ_DIR` (**no `EXECUTE`**) on existing host library roots (`/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`) and `READ_FILE` on `/etc/ld.so.cache`.
3. **Safe Character Devices (`Landlock.kt` Fix Required):**
   * Fix `Landlock.kt` (currently checking `File.isFile`, which returns `false` for char devices and causes `EINVAL` if directory bits aren't stripped) so non-directory inodes (`!Files.isDirectory(path, NOFOLLOW_LINKS)`) strip directory-only access bits cleanly.
   * Grant `READ_FILE | WRITE_FILE` (plus `TRUNCATE` on ABI v3+) on `/dev/null`, `/dev/zero`, `/dev/urandom`, and `/dev/random`.
4. **`/proc` Policy (`ProcAccess`):**
   * `ProcAccess.NONE` (default): Zero `/proc` rules added.
   * `ProcAccess.BASIC_SYSINFO`: `READ_FILE` strictly on `/proc/cpuinfo` and `/proc/meminfo` file inodes.
5. **Optional `allowSystemTlsCerts()` Helper:**
   * Scans distro CA trust roots (`/etc/ssl/certs`, `/etc/ca-certificates`, `/usr/share/ca-certificates`, `/etc/pki/tls/certs`, and `/etc/pki/ca-trust` for RHEL/Fedora/Rocky/Amazon Linux 2023), recursively resolves symlink target ancestors (`toRealPath()`) so Landlock `O_NOFOLLOW` never breaks on RPM `/etc/pki/tls/certs/ca-bundle.crt` → `/etc/pki/ca-trust/...` symlinks, skips absent paths (failing closed if no trust roots resolve), and grants `READ_FILE | READ_DIR`.

### 5.2 Seccomp-BPF Companion Denylist

Architecture-aware (`x86_64` and `aarch64` via `:platform` `Arch.kt`) **denylist** built with `BpfBuilder` (`checkArch` + `rejectX32` prologue), defaulting unmatched syscalls (including `close_range`, required by `addclosefrom_np(3)`) to `SECCOMP_RET_ALLOW`:

| Threat Category | Seccomp-BPF Rule (All 32-bit PID/flag checks mask low 32 bits `args_lo` to prevent upper-32-bit bypass) |
| --- | --- |
| **`clone3` & `clone` namespace escape** | Return **`SECCOMP_RET_ERRNO(ENOSYS)`** on `clone3` (`Clone3Inspector`) so `libc` falls back to `clone`. Use a dedicated subprocess clone inspector (do **not** reuse `ThreadCloneInspector(allowNonThreadClone=false)`, because glibc `posix_spawn` uses `clone(CLONE_VM \| CLONE_VFORK \| SIGCHLD)`): permit normal thread/vfork clones while denying `clone` with `EPERM` whenever `(args_lo[0] & CLONE_NEW_MASK) != 0`. Deny `unshare` and `setns` with `EPERM`. |
| **Fileless ELF execution** | Deny `memfd_create`, `memfd_secret`, and `execveat` when `(args_lo[4] & AT_EMPTY_PATH) != 0` with `EPERM`. |
| **Same-UID parent memory, FD & SysV SHM attacks** | Unconditionally deny `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_open`, `pidfd_getfd`, `kcmp`, `process_madvise`, `process_mrelease`, `move_pages`, `migrate_pages`, `get_mempolicy`, `shmget`, `shmat`, and `shmctl` with `EPERM`. |
| **Same-UID parent signaling & PGID re-entry** | Capture `parentTgid = getpid()` and **`parentPgid = getpgid(0)`** (never assume `parentPgid == parentTgid`, which fails under Gradle/systemd). Unconditionally deny `pidfd_send_signal`, `tkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, and **`setsid`** with `EPERM`. Restrict **`setpgid`** to **`args_lo[0] == 0 && args_lo[1] == 0`** (permits `POSIX_SPAWN_SETPGROUP`, blocks `setpgid(0, parentPgid)` + `kill(0, SIGKILL)`; residual caveat: a forked grandchild may still call `setpgid(0, 0)` to leave `-childPid` — true grandchild teardown immunity requires cgroup v2 or PID namespaces). On `kill`, deny (`EPERM`) when `args_lo[0]` equals `parentTgid`, `0xFFFFFFFF` (`-1`), or `(-parentPgid) & 0xFFFFFFFF`; on `tgkill`, since classic BPF `BPF_JLE` is unsigned, deny when `args_lo[0] == parentTgid`, `args_lo[0] == 0`, or `(args_lo[0] & 0x80000000u) != 0` (`args_lo[0] >= 0x80000000u`). |
| **Same-UID cross-process resource & scheduler DoS** | (Required even on ABI v6+ because `LANDLOCK_SCOPE_SIGNAL` does not cover these): `prlimit64`, `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`, `sched_setattr`: deny (`EPERM`) whenever **`args_lo[0] != 0`** (blocks both `parentTgid` and sibling JVM TIDs; `sched_setaffinity(tid != 0)` returning `EPERM` is typically tolerated by native worker pools such as `ffmpeg`/OpenMP, to be verified empirically in `kernelCheck`). `setpriority`: deny unless `args_lo[0] == PRIO_PROCESS (0)` and `args_lo[1] == 0`. `ioprio_set`: deny unconditionally with `EPERM`. |
| **High-risk kernel attack surface** | Deny `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, `add_key`, `request_key`, `mount`, `umount2`, `move_mount`, `fsopen`, `open_tree`, `pivot_root`, and `chroot` with `EPERM`. |
| **Socket family, type & protocol filtering** | **`DenyAll`:** Deny `socket`/`socketpair` outside `{AF_UNIX}` (`EPERM`). Allow `socketpair(AF_UNIX, ...)` for internal tool IPC; on Landlock ABI v1–v5 (no `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`), also deny `socket(AF_UNIX, ...)`. **`AllowTcpConnect(ports)` (ABI v4+):** Deny `socket`/`socketpair` outside `{AF_UNIX, AF_INET, AF_INET6}`; on ABI v4–v5 also deny `socket(AF_UNIX, ...)` under `STRICT`. For `AF_INET`/`AF_INET6` on `socket()`, compute `baseType = args_lo[1] & ~(SOCK_NONBLOCK \| SOCK_CLOEXEC)` and require **`baseType == SOCK_STREAM (1)`** AND **`args_lo[2] (protocol) in {0, IPPROTO_TCP (6)}`** (blocks UDP, `SOCK_RAW`, `SOCK_SEQPACKET`, `IPPROTO_SCTP`, `IPPROTO_MPTCP`). **`Unrestricted`:** Allow `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_NETLINK` (permitting `SOCK_RAW` on `AF_NETLINK` so `getifaddrs()`/`ip`/Go `net.Interfaces()` work), while blocking `AF_PACKET`, `AF_VSOCK`, and `SOCK_RAW` on `AF_INET`/`AF_INET6`. |

### 5.3 Environment Scrubbing & Subtree Cleanup

* **Default-Empty Environment:** Inherited `System.getenv()` is never copied. Minimal baseline populated by default: `PATH=/usr/local/bin:/usr/bin:/bin`, `LANG=C.UTF-8`, plus `HOME` and `TMPDIR` pointing to an explicit writable scratch path (or `/nonexistent` if none is configured). Additional variables require `.env(k, v)` or `.passThroughEnv(keys)`.
* **Subtree Cleanup:** `destroyForcibly()` executes `pidfd_send_signal(SIGKILL)` + `kill(-childPid, SIGKILL)` strictly prior to reaping (eliminating PGID reuse races), followed by `:platform`'s `ProcessTree` sweep as defense-in-depth against grandchildren that invoked `setpgid(0, 0)`.

---

## 6. Public API Surface (`io.mazewall.enforcer.api`)

Placed directly in `io.mazewall.enforcer.api` to comply with `docs/internals/designs/api/package-topology.md`, `ArchitectureTest.kt`, `explicitApi()`, `checkKotlinAbi`, and `verifySupportedApiSurface`, with zero non-whitelisted `:platform` types exposed. Until Stage 1 Preview promotion, experimental types carry dual Java + Kotlin opt-in enforcement (`@MazewallExperimental` with `@RequiresOptIn` + `@ApiStatus.Experimental`, or isolated incubator separation — never KDoc-only); note `:enforcer` currently inherits only `org.jetbrains:annotations:13.0` transitively via `kotlin-stdlib`, so Phase 3 declares `compileOnly("org.jetbrains:annotations:...")` (`>= 17.0` for `@ApiStatus.Experimental`), and `verifySupportedApiSurface` in `build.gradle.kts` permits `CLASS`-retention JetBrains annotations on `enforcer/api/enforcer.api`:

```kotlin
package io.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus
import java.io.IOException
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

@RequiresOptIn(level = RequiresOptIn.Level.ERROR, message = "Experimental MazewallProcess API")
@Retention(AnnotationRetention.BINARY)
public annotation class MazewallExperimental

@ApiStatus.Experimental
@MazewallExperimental
public sealed interface ProcessNetworkPolicy {
    /** Blocks AF_INET/AF_INET6 and non-UNIX socket families. Default. */
    public data object DenyAll : ProcessNetworkPolicy

    /**
     * Allows outbound IPv4/IPv6 TCP connections strictly to [ports] (Landlock ABI v4+ required).
     * Blocks UDP (including standard UDP DNS), raw sockets, SCTP/MPTCP, and TCP bind().
     * Does not prevent SSRF to localhost/IMDS on allowed ports; use an explicit HTTP proxy for L7 filtering.
     */
    public data class AllowTcpConnect(public val ports: Set<Int>) : ProcessNetworkPolicy {
        init {
            require(ports.isNotEmpty()) { "ports must not be empty; use DenyAll instead" }
            require(ports.all { it in 1..65535 }) { "all ports must be in 1..65535" }
        }
    }

    /**
     * Permits AF_INET, AF_INET6, AF_UNIX, and AF_NETLINK (including AF_NETLINK SOCK_RAW for getifaddrs/ip);
     * still blocks AF_PACKET, AF_VSOCK, and AF_INET/AF_INET6 SOCK_RAW.
     */
    public data object Unrestricted : ProcessNetworkPolicy

    public companion object {
        @JvmStatic
        public fun denyAll(): ProcessNetworkPolicy = DenyAll

        @JvmStatic
        public fun allowTcpConnect(ports: Set<Int>): ProcessNetworkPolicy = AllowTcpConnect(ports)

        @JvmStatic
        public fun unrestricted(): ProcessNetworkPolicy = Unrestricted
    }
}

@ApiStatus.Experimental
@MazewallExperimental
public enum class ProcAccess {
    /** Denies all /proc access. Default. */
    NONE,

    /** Grants READ_FILE strictly on /proc/cpuinfo and /proc/meminfo (zero parent PID exposure). */
    BASIC_SYSINFO,
}

@ApiStatus.Experimental
@MazewallExperimental
public enum class ProcessDegradedPolicy {
    /** Fail closed with UnsupportedPlatformException / UnsupportedKernelFeatureException. Default. */
    STRICT,

    /**
     * On Linux 5.13+, enforce maximum supported kernel controls and log structured warnings.
     * Still fails closed on non-Linux OSes and ignores global IO_MAZEWALL_FALLBACK.
     */
    BEST_EFFORT_LINUX,
}

@ApiStatus.Experimental
@MazewallExperimental
public class ProcessSandboxSpec internal constructor(
    command: List<String>,
    public val workingDir: Path,
    readOnlyPaths: Set<Path>,
    readWritePaths: Set<Path>,
    extraExecutables: Set<Path>,
    environment: Map<String, String>,
    public val includeSystemLibraries: Boolean,
    public val procAccess: ProcAccess,
    public val networkPolicy: ProcessNetworkPolicy,
    public val degradedPolicy: ProcessDegradedPolicy,
    public val stdinRedirect: Redirect,
    public val stdoutRedirect: Redirect,
    public val stderrRedirect: Redirect,
    public val redirectErrorStream: Boolean,
) {
    public val command: List<String> = command.toList()
    public val readOnlyPaths: Set<Path> = readOnlyPaths.toSet()
    public val readWritePaths: Set<Path> = readWritePaths.toSet()
    public val extraExecutables: Set<Path> = extraExecutables.toSet()
    public val environment: Map<String, String> = environment.toMap()

    override fun equals(other: Any?): Boolean = TODO()
    override fun hashCode(): Int = TODO()
    override fun toString(): String = TODO() // redacts environment values
}

@ApiStatus.Experimental
@MazewallExperimental
public abstract class SandboxedProcess internal constructor() : Process() {
    /** Waits up to [timeout]; on expiry, terminates the process group/subtree and throws [TimeoutException]. */
    @Throws(TimeoutException::class, InterruptedException::class)
    public abstract fun runAndWait(timeout: Duration): Int

    /** Zero-polling wait backed by CompletableFuture; JDK 24+ Process.waitFor(Duration) delegates here automatically. */
    @Throws(InterruptedException::class)
    abstract override fun waitFor(timeout: Long, unit: TimeUnit): Boolean

    /** Completes on an unrestricted executor, never on the internal epoll poller thread. */
    abstract override fun onExit(): CompletableFuture<Process>
}

@ApiStatus.Experimental
@MazewallExperimental
public object MazewallProcess {
    @JvmStatic
    @Throws(IOException::class)
    public fun start(spec: ProcessSandboxSpec): SandboxedProcess = TODO()

    @JvmStatic
    public fun builder(executable: Path, vararg args: String): Builder = Builder(executable, args.toList())

    @JvmStatic
    public fun builder(executable: Path, args: List<String>): Builder = Builder(executable, args)

    public class Builder internal constructor(
        private val executable: Path,
        private val args: List<String>,
    ) {
        /**
         * Sets child working directory (defaults to canonical `user.dir` if omitted).
         * Note: Setting `workingDir` changes CWD only (`chdir`); it does NOT implicitly grant
         * Landlock `READ_DIR`, `READ_FILE`, or `WRITE_FILE` on [dir] — declare those explicitly.
         */
        public fun workingDir(dir: Path): Builder = apply { /* ... */ }
        public fun allowReadOnly(vararg paths: Path): Builder = apply { /* ... */ }
        public fun allowReadWrite(vararg paths: Path): Builder = apply { /* ... */ }
        public fun allowExecutable(vararg binaries: Path): Builder = apply { /* ... */ }
        public fun allowSystemTlsCerts(): Builder = apply { /* resolves distro CA symlinks + /etc/pki/ca-trust; fails closed if none */ }
        public fun env(key: String, value: String): Builder = apply { /* rejects NUL */ }
        public fun passThroughEnv(vararg keys: String): Builder = apply { /* ... */ }
        public fun withoutSystemLibraries(): Builder = apply { /* ... */ }
        public fun procAccess(access: ProcAccess): Builder = apply { /* ... */ }
        public fun networkPolicy(policy: ProcessNetworkPolicy): Builder = apply { /* ... */ }
        public fun degradedPolicy(policy: ProcessDegradedPolicy): Builder = apply { /* ... */ }
        public fun redirectInput(source: Redirect): Builder = apply { /* ... */ }
        public fun redirectOutput(destination: Redirect): Builder = apply { /* ... */ }
        public fun redirectError(destination: Redirect): Builder = apply { /* ... */ }
        public fun redirectErrorStream(merge: Boolean): Builder = apply { /* ... */ }
        public fun inheritIO(): Builder = apply { /* ... */ }

        public fun buildSpec(): ProcessSandboxSpec = TODO()

        @Throws(IOException::class)
        public fun start(): SandboxedProcess = MazewallProcess.start(buildSpec())
    }
}
```

---

## 7. Verification & Security Regression Matrix

Executed across Mazewall's existing Gradle suites (`test`, `integrationTest`, `integrationTestFreshJvm`, `kernelCheck`) on `x86_64` and `aarch64` without root privileges:

| Test ID | Suite | Scenario | Expected Kernel & JVM Outcome |
| --- | --- | --- | --- |
| **T-01** | `integrationTest` | **Virtual Thread non-pinning (JDK 22 & 25) & host dumpability** | Run 50 concurrent `MazewallProcess` launches (including blocking stdout/stderr reads and stdin writes) on Virtual Threads across both JDK 22 (confirming zero `synchronized` monitor pinning pre-JEP 491) and JDK 25 under JFR recording (`jdk.VirtualThreadPinned`, threshold `0ms`). Zero pinned events on `MazewallProcess` / `SandboxedProcess` I/O; host `ForkJoinPool.commonPool()` stays unrestricted; host `prctl(PR_GET_DUMPABLE)` stays `1`. |
| **T-02** | `integrationTest` | **`isAlive()`, `waitFor`, `readAllBytes()`, PGID cleanup & non-reuse** | Spawn `/bin/sleep 60` + child fork, and also verify `process.waitFor(); process.getInputStream().readAllBytes()` preserves all output after exit. Verify `isAlive()` and `toHandle().isAlive()` are `true`, `destroyForcibly()` terminates child and process group immediately with `128 + SIGKILL (137)`, and repeated `destroyForcibly()` after reap is a safe no-op (never signals a recycled PGID). |
| **T-03** | `integrationTest` | **Concurrent `ProcessBuilder`, interruption, redirects & FD-clobber safety** | Overlap `MazewallProcess` launches (covering `PIPE`, `DISCARD`, `INHERIT`, `from`/`to`/`appendTo`, `redirectErrorStream`) with standard `ProcessBuilder("/bin/cat", "/etc/hosts")`; interrupt a caller mid-spawn and verify zero zombies, zero leaked pipe/`pidfd` FDs, and no `epoll` busy-spin when stderr/stdout goes unread. |
| **T-04** | `kernelCheck` | **`PT_INTERP` usr-merge resolution, shebang rejection & shell-out block** | Verify `#!` script fails closed pre-spawn; allow `/usr/bin/python3` and verify `subprocess.run(["/bin/sh", "-c", "id"])` and executing an unlisted `/usr/lib/*` binary fail with `EACCES`; verify char devices (`/dev/null`) open cleanly without `EINVAL`. |
| **T-05** | `kernelCheck` | **Fileless `memfd` & `clone3`/`clone` namespace escapes** | Test helper invokes `memfd_create` + `execveat(AT_EMPTY_PATH)` (`EPERM`), `clone3(CLONE_NEWUSER)` (`ENOSYS`), `clone(CLONE_NEWUSER)` / `unshare(CLONE_NEWUSER)` (`EPERM`), while normal child `pthread_create` succeeds. |
| **T-06** | `kernelCheck` | **Same-UID kill, PGID re-entry, 64-bit PID, `prlimit64`, `sched_setaffinity`, SysV SHM** | Test helper attempts `kill(ppid, SIGKILL)`, `kill((1L shl 32) \| ppid, SIGKILL)`, `kill(-parentPgid, SIGKILL)`, `setsid()`, `setpgid(0, parentPgid)`, `pidfd_open(ppid, 0)`, `tkill(siblingTid, SIGKILL)`, `prlimit64(ppid, ...)`, `sched_setaffinity(siblingTid, ...)`, `shmget(...)`, `ptrace(PTRACE_ATTACH, ppid)`, and `open("/proc/{ppid}/environ")`. All fail (`EPERM` / `EACCES`); parent JVM stays healthy. |
| **T-07** | `kernelCheck` | **Socket enum/protocol, `AF_NETLINK` & `BIND_TCP` checks** | Under `AllowTcpConnect(setOf(443))` (ABI v4+): UDP `SOCK_DGRAM`, `SOCK_RAW`, `IPPROTO_SCTP`, `AF_NETLINK`, and TCP `bind()` fail (`EPERM`/`EACCES`), while `socket(AF_INET, SOCK_STREAM \| SOCK_CLOEXEC, 0)` succeeds and `connect(:80)` fails with `EACCES`. Under `Unrestricted`: `socket(AF_NETLINK, SOCK_RAW \| SOCK_CLOEXEC, NETLINK_ROUTE)` succeeds while `AF_PACKET`, `AF_VSOCK`, and `AF_INET` `SOCK_RAW` fail. |
| **T-08** | `integrationTest` | **Environment scrubbing, `ProcAccess` & `RLIMIT_NOFILE` latency** | Host secrets absent unless `passThroughEnv` is used; `ProcAccess.NONE` blocks `/proc/cpuinfo`, `BASIC_SYSINFO` permits `/proc/cpuinfo` while blocking `/proc/self/environ`; soft `RLIMIT_NOFILE = 1048576` keeps `/bin/true` median setup overhead below 1 ms (requiring outer container Seccomp profiles to permit `close_range`). |
| **T-09** | `integrationTestFreshJvm` | **Tier 1 `NO_EXEC` fail-fast & `ReentrantReadWriteLock` `TSYNC` safety** | Concurrent `installOnProcess` (`TSYNC`) waits cleanly on `processInstallationLock.writeLock()` without failing mid-spawn; post-`NO_EXEC` `MazewallProcess.start()` fails fast with `IllegalStateException`. |
| **T-10** | `test` | **ArchUnit, ABI, Topology & Coverage Floor** | `ArchitectureTest` passes (zero `java.lang.foreign.*` in `:enforcer`, thread allowlists and `sealedSecurityOutcomesHaveAClosedSubclassSet` verified), `./gradlew :enforcer:checkKotlinAbi :platform:checkKotlinAbi :verifySupportedApiSurface :verifyPackageTopology` pass, and `:enforcer` host `unitCheck` meets the 82% coverage floor via the `internal` `NativeEngine` injection seam. |
| **T-11** | `kernelCheck` | **`SUBPROCESS_USER_NOTIF` descendant-tree profiling, `FD_CLOEXEC` & relative `openat`** | Profile a multi-process CLI workload (`python3` spawning a child helper, opening relative paths via `openat(dirfd, relpath)` + `SECCOMP_IOCTL_NOTIF_ID_VALID`, reading `/proc/cpuinfo`, making a loopback TCP connect). Verify `notifFd` is not inherited by the child (`FD_CLOEXEC`), `EPOLLHUP` yields `drainComplete = true`, zero leaked `notifFd` descriptors, complete `ProfilingCoverage`, and round-trip `toProcessSandboxSpec()` enforcement passes with zero `EACCES`/`EPERM`. |
| **T-12** | `test` | **Packaged consumer & `:lockdown` retirement release gate** | Verify external packaged Java 22 (catching checked `IOException` from `start()` and checked `TimeoutException` from `runAndWait()`) and Kotlin (`2.4.21+`) consumer tests under `tests/consumers/` pass against staged `:enforcer` + `:profiler` Maven artifacts on JDK 22 and JDK 25, verify dual `@MazewallExperimental` / `@ApiStatus.Experimental` opt-in enforcement, and confirm compatibility with retiring standalone `:lockdown` into `:enforcer` presets. |

---

## 8. New Profiler Flavours (`:profiler` Integration)

### 8.1 Why Existing `:profiler` Flavours Do Not Cover `MazewallProcess`

Existing `ProfileStrategy` values (`USER_NOTIF`, `EBPF`, `HYBRID_NO_URING`, `HOTSPOT_AGENTLESS`, and deprecated `STRACE`) target in-JVM threads and lambdas: they rely on Java stack attribution (`StackAttribution`), JVM `PR_SET_PTRACER` daemon authorization, and `BillOfBehavior.toPolicy()`, which compiles into `Policy<PolicyScope.ThreadLocalOnly>`. External binaries launched via `MazewallProcess` cross `execve` into non-JVM processes where Java stack attribution does not apply and where child helper binaries (`extraExecutables`), `/proc` reads (`ProcAccess`), and L4 TCP ports (`ProcessNetworkPolicy`) must be discovered across the entire spawned descendant tree.

### 8.2 Four Subprocess Profiler Flavours

1. **`SUBPROCESS_USER_NOTIF` (Default Dev/Test Discovery — Zero Root, Zero External Tools, Yama `ptrace_scope = 1` Compatible):**
   * Installs a `SECCOMP_RET_USER_NOTIF` filter (`SECCOMP_FILTER_FLAG_NEW_LISTENER`, zero `TSYNC`) on the ephemeral `posix_spawn` thread immediately before `posix_spawn` (without Landlock restriction during pure observation; optional `io_uring_setup` → `EPERM` denial for `HYBRID_NO_URING` parity).
   * **Explicit `FD_CLOEXEC` on `notifFd`:** Unlike `pidfd_open()`, Linux's `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, ...)` returns `notifFd` **without `O_CLOEXEC` set**. The launcher thread MUST immediately call `fcntl(notifFd, F_SETFD, FD_CLOEXEC)` (and include `notifFd` in explicit `posix_spawn_file_actions_addclose` on the `BEST_EFFORT_LINUX` musl fallback) so `notifFd` never leaks into the child. The kernel still automatically inherits the installed filter across `posix_spawn`, `fork`, `clone`, and `execve` into `childPid` and all descendants.
   * **Strict handoff-before-spawn ordering & zero lazy classloading (prevents self-deadlock):** Once the ephemeral launcher thread installs `SECCOMP_RET_USER_NOTIF`, the very first intercepted syscall inside `posix_spawn` (such as `execve` in the `CLONE_VM | CLONE_VFORK` helper) pauses until the collector replies `CONTINUE`. Crucially, lazy JVM classloading inside that window invokes `openat()` on JARs (which is intercepted by the newly installed filter) and will self-deadlock if any uninitialized Kotlin class or lambda is touched. Therefore, the handoff primitives (for example, pre-allocated `AtomicInteger` + `CountDownLatch` / `LockSupport.unpark`) and **all Kotlin/Java classes and lambdas touched in that sequence MUST be pre-initialized on the launcher thread before calling `seccomp(NEW_LISTENER)`**. Between `seccomp(NEW_LISTENER)` and `posix_spawn`, the launcher thread executes **zero intercepted syscalls** (ensuring `fcntl`, `futex`, `clone`, `mmap`, and `rt_sigprocmask` are not intercepted), hands `notifFd` to the unrestricted parent-JVM collector thread, and awaits the ready signal confirming the collector is actively polling `notifFd` **before** invoking `posix_spawn`.
   * **Why an unrestricted parent-JVM collector thread works cleanly here:** Unlike in-JVM tracing, the tracee is an external OS process, so pausing a child syscall in `USER_NOTIF` can never stall parent JVM GC safepoints. Moreover, under Linux Yama `ptrace_scope = 1`, the parent JVM is the direct ancestor of `childPid` and its descendants, so `process_vm_readv` succeeds without `PR_SET_PTRACER` or elevated capabilities.
   * **Exact descendant-tree drain proof:** The kernel delivers `EPOLLHUP` on `notifFd` only after the ephemeral launcher thread, `childPid`, and *every* forked descendant have exited, providing exact `drainComplete = true` evidence for `ProfilingCoverage`. The collector obeys `profiler/AGENTS.md` INV-1: every accepted notification receives exactly one terminal `CONTINUE` or `ENOENT` reply, and `notifFd` is always closed on session error or teardown.
   * **Captured observations & relative `openat` resolution:** Observes `openat`/`openat2` (with complete `OpenFlagsEvidence` separating `readOnlyPaths` from `readWritePaths` and classifying `/proc/*` reads into `ProcAccess`), `execve`/`execveat` (discovering `extraExecutables` beyond `executable` + `PT_INTERP`), `socket`/`connect`/`bind` (via existing `SockaddrDecoder` → `ProcessNetworkPolicy`), and `io_uring_setup` (honestly recording `IoUringVisibility.BLIND` or `BLOCKED`, never fabricating completeness). When `openat`/`openat2` passes a relative path with `dirfd != AT_FDCWD`, the collector resolves `/proc/<tid>/fd/<dirfd>` (or `/proc/<tid>/cwd` for `AT_FDCWD`), joins it with the `process_vm_readv`-read relative path, and validates the notification with `SECCOMP_IOCTL_NOTIF_ID_VALID` afterward so relative opens never corrupt `ProcessSandboxSpec` paths.
   * **Security boundary:** Dev/test discovery only (subject to `USER_NOTIF` pointer TOCTOU per `profiler/AGENTS.md` and `STABILITY.md`); never an enforcement boundary.
2. **`SUBPROCESS_ITERATIVE_LANDLOCK` (Yama `ptrace_scope >= 2` Fallback — Zero `process_vm_readv`):**
   * Extends `:profiler`'s `IterativeProfiler` model for hardened hosts or containers where Yama `ptrace_scope >= 2` blocks `process_vm_readv`.
   * Iteratively refines candidate `ProcessSandboxSpec` path and port allowlists across repeatable test runs using enforced Landlock `EACCES` failure feedback, recording `PathResolutionQuality` and explicit `ProfileEvidence.Incomplete` warnings when non-deterministic branches were not exercised.
3. **`SUBPROCESS_LANDLOCK_AUDIT` (Linux 6.15+ / Landlock ABI v7+ — Staging & Production Denial Triage):**
   * Runs `MazewallProcess` under its **actual enforced** Landlock + Seccomp policy with ABI v7 audit flags enabled (`LANDLOCK_RESTRICT_SELF_LOG_*` — logging *enforced* `EACCES` denials only, never a permissive observe mode) and feeds structured kernel denial records into `:profiler`'s `triage` (`DiagnosticReport`) so operators can diagnose unexpected `EACCES` failures in staging/production without attaching `USER_NOTIF`.
4. **`SUBPROCESS_EBPF_TIER_E` (Privileged / Split-Privilege Sidecar — High-Throughput & `io_uring`-Visible):**
   * Extends `:profiler`'s existing Tier E collector (`SchedProcessExecTracepoint`, `RawSyscallTracepoint`, `TierERingBufferCollector`) scoped to the spawned process group / root `childPid` tree, providing zero-syscall-pause tracing and `IoUringVisibility.OBSERVED` completeness for `io_uring`-heavy or latency-sensitive external binaries.

### 8.3 Profiler Facade & `BillOfBehavior` Compilation Contract (`io.mazewall.profiler.api`)

* **Facade entrypoint:** `MazewallProfiler.profileProcess(spec: ProcessSandboxSpec)` (and `Builder` overload) returns `ProfilingResult<SandboxedProcessOutcome>` containing `BillOfBehavior`, `ProfilingCoverage` (`processWide = false`, `stacks = StackAttribution.SKIPPED`, explicit descendant-tree coverage, `ioUring` visibility, and `complete` integrity proof), and persisted `ProfileDocument` JSON support.
* **Compilation to `ProcessSandboxSpec` & DSL:** Add `BillOfBehavior.toProcessSandboxSpec(base, coverage)` and `BillOfBehavior.toProcessDsl(coverage)` (mirroring `toPolicy()` / `toDsl()`):
  * Refuses `ProfileEvidence.Incomplete` results by default unless explicitly opted in via an internal test/demo seam (`toProcessSandboxSpecAllowingIncomplete`).
  * Strips baseline system-library, `PT_INTERP`, and safe `/dev/*` noise already covered by `MazewallProcess` defaults.
  * Classifies observed `/proc/*` reads into `ProcAccess` (failing closed / emitting explicit warnings if non-`BASIC_SYSINFO` `/proc` paths were accessed).
  * Maps observed outbound TCP endpoints into `ProcessNetworkPolicy.AllowTcpConnect(ports)` (emitting explicit warnings for UDP/DNS or loopback/IMDS endpoints), and generates copy-pasteable `MazewallProcess.builder(...)` Kotlin/Java DSL.

---

## 9. Release & Rollout Strategy

> [!NOTE]
> **2026-12-14 Roadmap Alignment:** Revisions in [2026-12-13-mazewall-master-strategy-roadmap.md](../../../plans/2026-12-13-mazewall-master-strategy-roadmap.md) and [ai-agent-threat-coverage-and-strategy.md](../../research/ai-agent-threat-coverage-and-strategy.md) supersede the rollout ordering in §9 and §10 below: `:lockdown` is already removed from Gradle and CI, Maven Central publishing plus Phases 1–4 enforcement core ship before §8's profiler flavours, JDK 25+ (`--release 25`) is the explicit runtime floor, and Spring AI / `spring-ai-agent` adapters are deferred behind external adoption.

Aligned with `STABILITY.md` and the current Mazewall consolidation direction (superseding the earlier `docs/plans/2026-11-28-release-cleanup-roadmap.md` `:lockdown`-first layout):

### 9.1 Retiring Standalone `:lockdown` & Consolidating Around `:enforcer`

Standalone `:lockdown` (`io.mazewall:mazewall-lockdown`) was an interim split that is **deprecated and scheduled for retirement before `0.2.0`**. Process-wide lockdown folds directly into `:enforcer`'s zero-profiling presets alongside `MazewallProcess`. Rather than burying `MazewallProcess` behind `:lockdown`, `:enforcer` (zero-profiling process-wide presets + `MazewallProcess`) becomes the single front door of `README.md` and `STABILITY.md`.

### 9.2 Staged Stability & Versioning Roadmap

| Stage | Target Version | Stability Tier (`STABILITY.md`) | Scope & Mandatory Qualification Gates |
| --- | --- | --- | --- |
| **Stage 0 — Experimental** | `0.2.0-SNAPSHOT` (`master`) | **Experimental** | Land `:platform` primitives, `:enforcer` `MazewallProcess` API, and `:profiler` `SUBPROCESS_USER_NOTIF` + `toProcessSandboxSpec()`. Enforce accidental-use prevention in **both** languages via either physical incubator separation or dual opt-in annotations (`@MazewallExperimental` with `@RequiresOptIn` for Kotlin compiler enforcement + `@ApiStatus.Experimental` for Java IDEs, with isolated Java entry points) — never KDoc-only. |
| **Stage 1 — Developer Preview** | `0.2.0-alpha.1` (GitHub Packages) | **Preview** | Promote `MazewallProcess` and `SUBPROCESS_USER_NOTIF` alongside `:enforcer`'s zero-profiling process-wide presets to **Preview** in `STABILITY.md` with a dedicated quickstart and `CHANGELOG.md` entry. Gates: external packaged Java 22 and Kotlin (`2.4.21+`) consumer tests in `tests/consumers/` (`--enable-native-access`); CI kernel matrix across Linux `5.15` (ABI v1), `6.8` (ABI v4), `6.12+` (ABI v6), and `7.0+` (ABI v8, verifying zero `TSYNC`) on `x86_64` and `aarch64` (JDK 22 & 25); clean `checkKotlinAbi`, `verifySupportedApiSurface`, `verifyPackageTopology`, `ArchitectureTest`, and `:enforcer` 82% / `:profiler` 60% host coverage floors. |
| **Stage 2 — Beta & Final** | `0.2.0-beta.1` → `0.2.0` | **Beta → Stable** | Complete standalone `:lockdown` retirement, run a `jdeps` / `-verbose:class` closure audit to keep `:enforcer` lean (free of profiler, serialization, and supervisor bloat), freeze checked-in `:enforcer` ABI dumps (`enforcer.api`), and enforce source + binary compatibility across `0.2.x`. Publish on GitHub Packages first (`io.mazewall`), promoting to Maven Central once namespace verification and `SECURITY.md` disclosure routing are complete. |

### 9.3 Documentation & Operator Rollout Checklist

* Position `:enforcer` (zero-profiling process-wide presets + `MazewallProcess`) as the front door of `README.md` and `STABILITY.md`, removing standalone `:lockdown` as the primary recommended entry point.
* Update `STABILITY.md` (support matrix, glibc `>= 2.34` / kernel floors, Preview/Beta workflow rows), `CHANGELOG.md` (under `Unreleased` until tagged), and `docs/public-api.md`, and verify packaged Java 22 / Kotlin consumer projects under `tests/consumers/`.

---

## 10. Phased Implementation Breakdown

1. **Phase 1 — `:platform` Syscalls, Layouts, ELF Parser & Poller/Reaper:**
   * Reuse existing `:platform` primitives (`Syscall.PIDFD_OPEN`, `Syscall.PIDFD_GETFD`, `FileDescriptorRole.PidFd`, `NativeEngine.pidfdOpen()`, `Arch.perfEventOpen`).
   * Add Seccomp-filtered missing syscalls (`KILL`, `TGKILL`, `TKILL`, `PIDFD_SEND_SIGNAL`, `RT_SIGQUEUEINFO`, `RT_TGSIGQUEUEINFO`, `KCMP`, `PROCESS_MADVISE`, `PROCESS_MRELEASE`, `MOVE_PAGES`, `MIGRATE_PAGES`, `GET_MEMPOLICY`, `SHMGET`, `SHMAT`, `SHMCTL`, `PRLIMIT64`, `SETPRIORITY`, `IOPRIO_SET`, `SCHED_SETSCHEDULER`, `SCHED_SETPARAM`, `SCHED_SETATTR`, `SCHED_SETAFFINITY`, `MEMFD_SECRET`, `IO_URING_REGISTER`, `PERF_EVENT_OPEN` enum, `KEYCTL`, `ADD_KEY`, `REQUEST_KEY`, `MOVE_MOUNT`, `FSOPEN`, `OPEN_TREE`, `SOCKETPAIR`, `SETSID`, `SETPGID`) to `Syscall.kt` and `Arch.kt` (both `AMD64` and `AARCH64` + table tests).
   * Add `NativeEngine`-only downcalls (do not add to Seccomp `Syscall`/`Arch` enums): `getpgid`, `posix_spawn*` (including `posix_spawnattr_setsigmask`, `posix_spawnattr_setsigdefault`, `sigemptyset`, `sigaddset`, inspecting positive return codes directly — never `CapturedCallState("errno")`), `waitid`, `epoll_create1`/`epoll_ctl`/`epoll_wait`, `pipe2`, `close_range`.
   * Add `Layouts.kt` definitions (`LANDLOCK_NET_PORT_ATTR`, 128-byte `siginfo_t` with 4-byte padding at offset 12, and **architecture-dependent `struct epoll_event`**: 12-byte `__attribute__((packed))` with `data` at offset 4 on `x86_64` vs. 16-byte with `data` at offset 8 on `aarch64`) and opaque oversized buffer constants for `posix_spawnattr_t` (512 B), `posix_spawn_file_actions_t` (256 B), and `sigset_t`, all verified (`sizeof(...) <= BUFFER_SIZE`) in `platform/src/test/resources/abi/layout_oracle.c`, plus `glibc`/`musl` symbol probing (`addchdir_np`, `addclosefrom_np`).
   * Implement pure-Kotlin ELF64 `PT_INTERP` parser (with `toRealPath()` resolution and `#!` rejection) and typed `FileDescriptorRole` `ReentrantLock`-guarded `EPOLLONESHOT` pipe streams (publishing waiter before arming `EPOLLONESHOT` and preserving post-`waitFor()` `readAllBytes()` output) + `pidfd_open`/`waitid` reaper, registering `addclosefrom_np(3)` strictly after all `adddup2` actions.
2. **Phase 2 — `:enforcer` Kernel Fixes & Policy Composers:**
   * Fix `Landlock.kt` char-device non-directory bit-stripping (line 503) and relax `LandlockState.kt` (line 286) so `ipcScope` is allowed on subprocess rulesets.
   * Refactor `ContainmentStateRegistry.processInstallationLock` from `Any` to `ReentrantReadWriteLock`, migrating all existing `synchronized(processLock)` sites (including `ContainedExecutors.installInternal` and `PolicyCompilationCache` mutation) to `writeLock()` and acquiring `readLock()` strictly around `requireUnfiltered()` + `posix_spawn`.
   * Build the subprocess Landlock composer (`PT_INTERP` pinning, `ProcAccess`, `allowSystemTlsCerts()` with `/etc/pki/ca-trust` + symlink target ancestors, `BIND_TCP | CONNECT_TCP`) and Seccomp denylist composer (dedicated subprocess clone inspector + `Clone3Inspector`, 32-bit PID/PGID guards, unsigned `tgkill` high-bit check, `prlimit64`/`sched_*`/SHM guards, socket enum/protocol checks), behind an `internal` `NativeEngine` seam for host unit-test coverage.
3. **Phase 3 — Public API (`io.mazewall.enforcer.api`) & ArchUnit:**
   * Declare `compileOnly("org.jetbrains:annotations:...")` (`>= 17.0` for `@ApiStatus.Experimental`) in `:enforcer` (regenerating dependency locks and verification metadata via `./gradlew dependencies --write-locks --write-verification-metadata sha256`) and confirm `verifySupportedApiSurface` accepts `CLASS`-retention JetBrains annotations on `enforcer/api/enforcer.api`.
   * Implement `MazewallProcess` (`@Throws(IOException::class)` on `start`), `ProcessSandboxSpec`, `SandboxedProcess` (`@Throws(TimeoutException::class, InterruptedException::class)` on `runAndWait`), `ProcessNetworkPolicy` (with `@JvmStatic` factories), `ProcAccess`, and `ProcessDegradedPolicy` with dual `@MazewallExperimental` / `@ApiStatus.Experimental` opt-in enforcement, `explicitApi()` KDoc, NUL-byte/port/absolute-path validation, and `ArchitectureTest.kt` allowlists (ephemeral spawner thread, shared `epoll` poller thread, and `sealedSecurityOutcomesHaveAClosedSubclassSet`).
   * Update ABI dumps via `:enforcer:updateKotlinAbi` / `:platform:updateKotlinAbi` and verify `:enforcer:checkKotlinAbi`, `:platform:checkKotlinAbi`, `:verifySupportedApiSurface`, and `:verifyPackageTopology`.
4. **Phase 4 — Security Regression Matrix & Benchmarks:**
   * Implement T-01 through T-10 across `test`, `integrationTest`, `integrationTestFreshJvm`, and `kernelCheck`.
   * Add a standalone latency benchmark under `benchmarks/` (keeping JMH out of `:enforcer` dependencies) to populate the README latency table.
5. **Phase 5 — `:profiler` Subprocess Flavours (`T-11`):**
   * Implement `SUBPROCESS_USER_NOTIF` (`fcntl(notifFd, F_SETFD, FD_CLOEXEC)`, pre-initialization of all handoff primitives and touched classes before `seccomp(NEW_LISTENER)`, zero-intercepted-syscall handoff before `posix_spawn`, unrestricted parent-JVM collector, relative `openat(dirfd, ...)` + `SECCOMP_IOCTL_NOTIF_ID_VALID` resolution, and `EPOLLHUP` descendant-tree drain), `BillOfBehavior.toProcessSandboxSpec()` / `toProcessDsl()`, `SUBPROCESS_LANDLOCK_AUDIT` triage integration (ABI v7+), and follow-on `SUBPROCESS_ITERATIVE_LANDLOCK` / `SUBPROCESS_EBPF_TIER_E` support (`Profiler*` >= 60% coverage).
6. **Phase 6 — Release Qualification, `:lockdown` Retirement & Spring AI Adapters (`T-12`):**
   * Add packaged external Java 22 and Kotlin (`2.4.21+`) consumer tests under `tests/consumers/`, fold process-wide presets cleanly into `:enforcer` while retiring standalone `:lockdown`, update `README.md` / `STABILITY.md` / `docs/public-api.md` / `CHANGELOG.md` for `:enforcer` front-door + Experimental → Preview (`0.2.0-alpha.1`) rollout, run the `jdeps` closure audit before Beta, and wrap `MazewallProcess` in a **stable plain Spring AI `ToolCallback` wrapper** (compatible with Spring Boot 3.x/4.x without depending on experimental `0.8.0`) plus **`spring-ai-agent` (incubator)** and `:demos:agent-sandbox-demo`.
