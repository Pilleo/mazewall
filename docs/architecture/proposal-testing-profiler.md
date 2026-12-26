---
status: experimental
owner_packages: ["io.mazewall.profiler.api", "io.mazewall.profiler.internal.testing"]
last_verified: 2026-12-26
---

# Design Proposal: Kernel-Level Testing & Concurrency Profiler (`TestProfiler`)

* **Target Modules:** `:profiler` (`io.mazewall.profiler.api` experimental public DSL + `io.mazewall.profiler.internal.testing` engine; zero edits to `:platform` or `:enforcer`, zero new Gradle modules, zero new `main()` entrypoints, zero new third-party dependencies) and `:demos:cli-demo` (outreach presentation tour).
* **Target Runtime:** Linux 5.15+ (`x86_64`, `aarch64`) for live kernel assertions, JDK 25+ (`--release 25`); graceful configurable skip on macOS/Windows (`OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX`).

---

## 1. Objective & Scope

Extend `:profiler` (building on Layer 1 `ScopedProfiler` in [scoped-sbob-profiling.md](scoped-sbob-profiling.md) and `ProfilerDaemon` in [profiler-usernotif.md](profiler-usernotif.md)) with `@MazewallExperimental` `TestProfiler` to catch five bug classes that pure-Java bytecode agents (`BlockHound`, `Byteman`, `datasource-proxy`, `Lincheck`) cannot observe across JDK native methods, FFM/JNI C/Rust libraries, libc resolvers, and real kernel sockets:

1. **Transaction & I/O Boundary Hygiene (`assertIoBoundary`):** Forbid non-DB external network calls, DNS lookups (`UDP/TCP :53` and `AF_UNIX` `/run/systemd/resolve/*` or `/var/run/nscd/*`), and disk I/O (ignoring classpath `.jar`/`.class` loads by default), while enforcing DB `WRITE -> READ` roundtrip budgets, Layer 1 `TCP_INFO` byte budgets, and `/proc/self/fd` descriptor-leak checks (`forbidFdLeaks()`).
2. **Cross-Thread FD Sharing & Orphaned Async I/O (`forbidConcurrentFdSharing`, `forbidOrphanedAsyncIo`):** Flag simultaneous `inFlightSyscalls > 1` or multi-`Thread.threadId()` sharing of a scope-bound `DB_SOCKET` (without false-positiving on sequential Virtual Thread carrier migration), and detect child tasks or scope-bound FDs performing I/O during an `orphanWindow` after scope close.
3. **Native-Aware Non-Blocking Thread Purity (`assertNonBlockingThreads`):** Catch blocking regular-file syscalls, non-`O_NONBLOCK` socket I/O, native FFM/JNI `clock_nanosleep`/`nanosleep`, blocking `poll`/`ppoll`/`pselect6` on non-selector FDs, and optional strict `FUTEX_WAIT` on active carrier/event-loop threads (post-JEP 491's primary remaining Virtual Thread pinning hazard), while excluding JDK NIO `Poller` and GC/JIT housekeeping threads.
4. **Deterministic I/O Race-Window Stretching (`withBarrier` / `SyscallBarrier`):** Hold N parties inside `seccomp_unotify` on exact socket/file syscalls matched by port, flat or scatter-gather (`writev`/`sendmsg` `iovec`) wire payload substring, or Java stack frame, then release simultaneously or FIFO-staggered — with a pool-starvation & TLS-ciphertext diagnostic watchdog (`BarrierTimeoutException`).
5. **Hidden Lock Serialization Budgets (`assertContentionBudget`):** Count contended kernel `FUTEX_WAIT` / `FUTEX_WAIT_BITSET` / `futex_waitv` entries (BPF pre-filtered in kernel space so `FUTEX_WAKE` stays `SECCOMP_RET_ALLOW`) plus per-worker CPU vs. wall-clock off-CPU ratios after configurable warmup bursts.

Explicit non-goals for v1:
- Surgical negative-`errno` fault injection (`withFault` returning `-ENOSPC`/`-EIO`) remains deferred in [IDEAS.md](../plans/IDEAS.md) due to niche storage-only demand and JVM classloader blast-radius edge cases.
- No `junit-jupiter-api` or `kotlinx-coroutines-core` runtime dependency in `:profiler`; failures throw `MazewallAssertionError` / `BarrierTimeoutException` (subclasses of `java.lang.AssertionError`) and skips throw `org.opentest4j.TestAbortedException` reflectively when present on the test classpath (falling back to a no-op skip return or `UnsupportedPlatformException` per `OnUnsupportedPlatform`).

---

## 2. Architecture & Liveness Invariants

### 2.1 Multi-In-Flight `--test-supervisor` Mode in Existing `ProfilerDaemon`

Standard `ProfilerSessionHandler` and `SeccompSessionHandler` process strictly one pending notification per listener FD (`ActivePending`), which would deadlock a 2-party `SyscallBarrier` and hide concurrent FD overlap. `RealDaemonRunner` adds an internal `--test-supervisor <socketPath>` dispatch mode on the existing `ProfilerDaemon` entrypoint (preserving `SidecarConfinementWitnessTest` and `UserNotifDaemonRole.ProfilerDaemon` self-confinement):

1. **Zero `TSYNC` Self-Trap:** Because `ProfilerDaemon` runs in a `ParentPidfd`-pinned child OS process, Two-Step `TSYNC` in the test JVM monitors pre-existing JDK Virtual Thread `ForkJoinPool` carriers without trapping the daemon's own `poll`/`ioctl` loop.
2. **O(1) `inspectorTid` & `samplerTid` Bypass & Zero-IPC `futex` Accounting:** At handshake, the test JVM registers its dedicated uncontained `TestInspectorThread` `tid` (`inspectorTid`) and stack sampler `tid` (`samplerTid`). Inside `ProfilerDaemon`:
   - Any notification from `inspectorTid`, `samplerTid`, or other registered internal helper `tid`s is immediately replied to with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` in O(1) without IPC, preventing recursive self-inspection deadlocks under `TSYNC`.
   - When no test rule is active (`activeRuleMask == 0`), all notifications fast-path `CONTINUE` in the daemon, allowing **install-once filter multiplexing** per JVM fork across dozens of `@Test` methods.
   - `FUTEX` / `FUTEX_WAITV` notifications increment `futexWaitsByTid[notif.pid]` directly inside `ProfilerDaemon` and immediately `CONTINUE` without IPC (unless `forbidContendedFutex` stack capture is active), avoiding HotSpot monitor/allocator deadlocks.
3. **Pre/Post `NOTIF_ID_VALID` TOCTOU Contract:**
   - `ProfilerDaemon` validates `UserNotifValidation.validatePreRead` before sending `EVENT_NOTIF(id, pid, nr, args[0..5])` over the `AF_UNIX` control socket to `TestInspectorThread`.
   - `TestInspectorThread` performs same-process (`getpid()`) non-owning `FileDescriptor.generic(fd)` inspection (`fstat`, `fcntl(F_GETFL)`, `getpeername`, `getsockopt`), `process_vm_readv` buffer/iovec reads, and live `Thread.getStackTrace()` capture (bounded by a timeout), then sends `CMD_VALIDATE_AND_COMMIT(id, decision)`.
   - `ProfilerDaemon` runs `UserNotifValidation.validatePostRead` **before** holding a barrier or committing the verdict. On `ENOENT` (tracee interrupted by signal mid-read), `ProfilerDaemon` replies `RESP_COMMIT_STALE(id)` and `TestInspectorThread` discards the sample cleanly.
4. **Unconditional Watchdog Liveness:** Every held notification carries a monotonic `deadlineNanos` in `ProfilerDaemon`. On timeout, socket EOF, or parent exit (`ParentPidfd`), `ProfilerDaemon` replies `SECCOMP_USER_NOTIF_FLAG_CONTINUE` to all held IDs so tracee threads and connection pools always shut down cleanly.

### 2.2 FD Table Recycling & Loom Correlation

- **`FdDescriptorTable` without `close(2)` Traps:** Keyed by `fd` and validated via double-`fstat` `(st_dev, st_ino)` + `SO_COOKIE` (reusing `TcpConservationSensor`'s recycling proof). Whenever an integer `fd` is closed and reused, `(st_dev, st_ino)` changes and invalidates the stale entry without trapping `close(2)`.
- **Loom Carrier-Switch Safety:** Platform threads bind `tid -> ActiveTaskBinding` directly via cached `NativeProcess.gettid()`. Virtual Threads register `Thread -> ActiveTaskBinding(scopeId, logicalThreadId = thread.threadId())` (plus `TestProfiler.enterTask()` for explicit async/coroutine hops). While `notif.pid` is frozen in `seccomp_unotify`, the mounted Virtual Thread cannot unmount and sits in `Thread.State.RUNNABLE` at its native syscall frame (unlike unmounted Virtual Threads parked at `Continuation.yield0`), allowing `LiveStackCorrelator` to attribute `(scopeId, logicalThreadId, stackTrace)` without `ADR-003` carrier bleed.
