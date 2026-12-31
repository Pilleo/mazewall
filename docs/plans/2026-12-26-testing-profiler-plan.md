# Kernel-Level Testing & Concurrency Profiler (`TestProfiler`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `@MazewallExperimental` `TestProfiler` inside `:profiler` (plus an outreach showcase in `:demos:cli-demo`) delivering transaction/async I/O hygiene, cross-thread FD & orphan detection, native-aware non-blocking thread purity, deterministic `SyscallBarrier` race stretching, and BPF-filtered `futex` contention budgets.

**Architecture:** Reuse `:platform` FFM bindings, Layer 1 `ScopedProfiler` (`TCP_INFO` / `SO_COOKIE`), `SockaddrDecoder`, and `TraceeMemoryReader` with zero edits to `:platform` or `:enforcer` and zero new Gradle modules or `main()` entrypoints. Extend `ProfilerDaemon` (`RealDaemonRunner`) with an internal `--test-supervisor` multi-in-flight `seccomp_unotify` mode paired with an in-JVM `TestInspectorThread` (`inspectorTid` O(1) auto-continue bypass, pre/post `NOTIF_ID_VALID` TOCTOU commits, zero-IPC daemon `futex` counters, and install-once filter multiplexing).

**Tech Stack:** Kotlin 2.4 / JDK 25 (`--release 25`), Linux `seccomp_unotify` (5.15+), `:platform` `NativeEngine` & `BpfProgram`, JUnit Jupiter 6.

**Spec:** `docs/architecture/proposal-testing-profiler.md`

## Global Constraints

- **Zero edits to `:platform`, `:enforcer`, or frozen trees** (`profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `profiler/native/`, `profiler-tier-e/`, `sbob/core/`).
- **Zero new runtime dependencies & zero `kotlinx.coroutines.*` in `profiler/src/main`:** Use `java.time.Duration` on JVM-visible APIs (`@JvmSynthetic` overloads for `kotlin.time.Duration`), `ThrowingRunnable` / `ThrowingCallable<T>` for Java 25 checked-exception interop (`@JvmSynthetic` on Kotlin function-type overloads to avoid `javac` ambiguity), and `java.lang.AssertionError` subclasses (`MazewallAssertionError`, `BarrierTimeoutException`).
- **Strict API & Detekt compliance:** All public declarations require `explicitApi()`, `@MazewallExperimental`, and `@ApiStatus.Experimental`; zero `public data class` declarations; zero `java.lang.foreign.*` imports outside `dev.mazewall.profiler.ffi..` (`ProfilerArchitectureTest`); zero `java.net.*` imports inside `dev.mazewall.profiler.internal.engine..`; zero `kotlin.runCatching`; zero `else ->` on sealed/enum `when`; respect K2 `mazewall.ConcurrentMutableStateBudget` (`maxMutableFields: 6`, `maxNullableOrBooleanVars: 3`) and cognitive/cyclomatic complexity `<= 15`.
- **Git & branch discipline:** Work on a feature branch (never commit or push directly to `master`); preserve unrelated files; do not create Git worktrees unless authorized.
- **FD ownership (`ADR-004`):** Inspect tracee FDs exclusively via non-owning `FileDescriptor.generic(fd)` borrows; own and retire `listenerFd`, sockets, and `eventfd`s via `ResourceRetirement` so all 6 `ResourceLeakGuard` gates stay green.

## Review Focus

1. **FD recycling without `close(2)` traps:** Closing `DB_SOCKET` `fd=42` and opening `/tmp/cache.bin` on `fd=42` must invalidate the cached `DB_SOCKET` entry via `(st_dev, st_ino)` mismatch in `FdDescriptorTable` (tested in Task 2).
2. **Signal interrupt (`ENOENT`) mid-inspection:** When a target thread is interrupted between `validatePreRead` and `CMD_VALIDATE_AND_COMMIT`, `validatePostRead` returns `null` and the supervisor must reply `RESP_COMMIT_STALE` so the inspector discards both violations and barrier arrivals without hanging (tested in Task 3).
3. **Sequential Virtual Thread carrier migration vs. true cross-thread sharing:** A single Virtual Thread (`logicalThreadId = 77`) migrating `carrier_tid_1 -> EAGAIN -> carrier_tid_2` on one `DB_SOCKET` with `inFlight == 1` must pass, whereas two distinct Virtual Threads (`77` vs `78`) touching that socket sequentially or concurrently must raise `CONCURRENT_FD_SHARING` (tested in Task 5).
4. **Scatter-gather `writev`/`sendmsg` and TLS ciphertext on `SyscallBarrier`:** `socketWriteContaining` must match ASCII SQL split across `struct iovec` segments in `writev`, while encrypted TLS (`0x17 0x03`) traffic must set `observedTlsCiphertext = true` on `BarrierTimeoutException` with an actionable hint (tested in Tasks 2 & 7).
5. **Modern glibc 2.39 / Ubuntu 24.04 syscall routing:** C `usleep()` routes to `clock_nanosleep` (not `nanosleep`) and `getaddrinfo()` routes to `AF_UNIX` `/run/systemd/resolve/io.systemd.Resolve` (not only UDP `:53`); both must be caught (tested in Tasks 2 & 6).

---

## File Structure

- **Public API (`profiler/src/main/kotlin/dev/mazewall/profiler/api/`):**
  - Create `TestProfilerTypes.kt`: `OnUnsupportedPlatform`, `ViolationRule`, `FdKind`, `ObservedFdMetadata`, `KernelViolation`, `MazewallAssertionError`, `BarrierTimeoutException`, `ThrowingCallable`, `IntThrowingConsumer`.
  - Create `IoBoundarySpec.kt`: fluent configuration builder for Feature 1 & Feature 2 (`assertIoBoundary`).
  - Create `NonBlockingSpec.kt`: fluent configuration builder for Feature 3 (`assertNonBlockingThreads`).
  - Create `SyscallBarrier.kt`: `BarrierReleaseOrder`, `SyscallMatcher`, `SyscallMatchers`, `SyscallBarrier` for Feature 4.
  - Create `ContentionBudgetSpec.kt`: `ContentionBudgetSpec` and `ContentionBudgetResult` for Feature 5.
  - Create `TestProfiler.kt`: public entrypoints (`isUserNotifSupported`, `enterTask`, `assertIoBoundary`, `assertNonBlockingThreads`, `withBarrier`, `assertContentionBudget`).
- **Internal Engine (`profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/` & `internal/engine/`):**
  - Create `ObservedTestSyscall.kt`: architecture-exact (`AMD64`/`AARCH64`) syscall table + category lookup.
  - Create `TestProfilerBpfFilter.kt`: verified cBPF filter trapping `ObservedTestSyscall` + BPF `(op & 0x7f)` kernel pre-filter for `FUTEX_WAIT`/`FUTEX_WAIT_BITSET`.
  - Create `FdDescriptorTable.kt`: `(st_dev, st_ino, SO_COOKIE)`-validated FD classifier (`/proc/self/fd`, `fstat`, `fcntl(F_GETFL)`, `getpeername`, `getsockopt`, `SockaddrDecoder`).
  - Create `PayloadMemoryReader.kt`: `process_vm_readv` reader for path operands, `sockaddr`, flat buffers, scatter-gather `iovec`/`msghdr` payloads, and TLS record header detection.
  - Create `TestSupervisorProtocol.kt`: binary control frames between `ProfilerDaemon --test-supervisor` and `TestInspectorThread`.
  - Create `TestSupervisorDaemonMode.kt`: multi-in-flight `poll` loop, `inspectorTid` O(1) bypass, zero-IPC `futex` counter map, pre/post `UserNotifValidation`, held-barrier deadline watchdog.
  - Modify `profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/DaemonRunner.kt`: route `--test-supervisor <socketPath>` in `RealDaemonRunner.runDaemon`.
  - Create `ActiveTaskRegistry.kt` & `LiveStackCorrelator.kt`: platform `tid` + Loom `VirtualThread` scope/task correlation, `/proc/self/task/<tid>/comm` reader, and bounded stack-trace capture.
  - Create `TestProfilerRuntime.kt`: install-once multiplexed `USER_NOTIF` session client + `OnUnsupportedPlatform` gate.
  - Create `IoBoundaryEvaluator.kt`: pure decision engine + `IoScope` runner (DB roundtrips, TCP bytes via `ScopedProfiler`, DNS/network/disk rules, concurrent FD sharing, post-close orphan window, FD leak diff).
  - Create `NonBlockingPurityEvaluator.kt`: pure decision engine for carrier/event-loop blocking violations & thread exclusions.
  - Create `SyscallBarrierCoordinator.kt`: barrier party matching, simultaneous/FIFO release, pool-starvation & TLS timeout diagnostics.
  - Create `ContentionBudgetRunner.kt`: warmup & measured worker bursts + daemon `futex` & `ThreadMXBean` CPU/off-CPU reporting.
- **Tests, Demos & Docs:**
  - Unit tests (`profiler/src/test/kotlin/dev/mazewall/profiler/testing/`): `ObservedTestSyscallOracleTest.kt`, `TestProfilerBpfFilterTest.kt`, `FdDescriptorTableTest.kt`, `PayloadMemoryReaderTest.kt`, `TestSupervisorSessionTest.kt`, `IoBoundaryEvaluatorTest.kt`, `NonBlockingPurityEvaluatorTest.kt`, `SyscallBarrierCoordinatorTest.kt`.
  - Live Linux kernel suites (`profiler/src/freshJvmTest/kotlin/dev/mazewall/profiler/testing/`): `TestProfilerIoBoundaryKernelTest.kt`, `TestProfilerNonBlockingKernelTest.kt`, `TestProfilerBarrierKernelTest.kt`, `TestProfilerContentionKernelTest.kt`.
  - Outreach demo (`demos/cli-demo/`): `ConcurrencyRaceExample.kt`, `TestingProfilerPresentationTest.kt`, modify `demos/cli-demo/build.gradle.kts` and `demos/README.md`.
  - Docs & generated snapshots: update `docs/architecture/scoped-sbob-profiling.md`, `profiler/api/profiler.api`, and `docs/architecture/atlas.md`.

---

### Task 1: Public Types, `ObservedTestSyscall` UAPI Table & BPF Pre-Filtering Compiler

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/api/TestProfilerTypes.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/ObservedTestSyscall.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/TestProfilerBpfFilter.kt`
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/ObservedTestSyscallOracleTest.kt`
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/TestProfilerBpfFilterTest.kt`

**Interfaces:**
- Produces:
  - `dev.mazewall.profiler.api.{OnUnsupportedPlatform, ViolationRule, FdKind, ObservedFdMetadata, KernelViolation, MazewallAssertionError, BarrierTimeoutException, ThrowingCallable, IntThrowingConsumer}`
  - `internal enum class ObservedTestSyscall(val amd64: Int, val aarch64: Int, val linuxName: String, val category: TestSyscallCategory)` with `fun numberFor(arch: Arch): Int` and `companion object { fun byNumber(arch: Arch): Map<Int, ObservedTestSyscall> }`
  - `internal object TestProfilerBpfFilter { fun compile(arch: Arch): BpfProgram<BpfStatus.Verified> }`

- [ ] **Step 1: Write the failing UAPI oracle and BPF simulator unit tests**

```kotlin
// ObservedTestSyscallOracleTest.kt
@Test
fun `all ObservedTestSyscall numbers match host sys_syscall_h headers`() {
    val arch = Arch.current()
    val macros = readHostSyscallMacros() // cc -dM -E -x c - <<< "#include <sys/syscall.h>"
    for (entry in ObservedTestSyscall.entries) {
        val nr = entry.numberFor(arch)
        if (nr < 0) continue
        assertEquals(nr, macros[entry.linuxName], "Mismatch for ${entry.name} on $arch")
    }
}

// TestProfilerBpfFilterTest.kt
@ParameterizedTest
@EnumSource(Arch::class)
fun `BPF filter traps FUTEX_WAIT and FUTEX_WAIT_BITSET including PRIVATE and REALTIME flags while allowing FUTEX_WAKE`(arch: Arch) {
    val prog = TestProfilerBpfFilter.compile(arch)
    val futexNr = ObservedTestSyscall.FUTEX.numberFor(arch)
    assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, BpfSimulator.evaluate(prog, arch, futexNr, longArrayOf(0, 0L))) // FUTEX_WAIT
    assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, BpfSimulator.evaluate(prog, arch, futexNr, longArrayOf(0, 128L))) // FUTEX_WAIT_PRIVATE
    assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, BpfSimulator.evaluate(prog, arch, futexNr, longArrayOf(0, 128L or 256L or 9L))) // FUTEX_WAIT_BITSET_PRIVATE|REALTIME
    assertEquals(NativeConstants.SECCOMP_RET_ALLOW, BpfSimulator.evaluate(prog, arch, futexNr, longArrayOf(0, 1L))) // FUTEX_WAKE
    assertEquals(NativeConstants.SECCOMP_RET_ALLOW, BpfSimulator.evaluate(prog, arch, futexNr, longArrayOf(0, 129L))) // FUTEX_WAKE_PRIVATE
    assertEquals(NativeConstants.SECCOMP_RET_ALLOW, BpfSimulator.evaluate(prog, arch, Syscall.CLOSE.numberFor(arch), longArrayOf(3)))
    assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, BpfSimulator.evaluate(prog, arch, ObservedTestSyscall.CLOCK_NANOSLEEP.numberFor(arch), longArrayOf(0)))
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.*"`
Expected: FAIL (unresolved symbols `ObservedTestSyscall`, `TestProfilerBpfFilter`).

- [ ] **Step 3: Implement `TestProfilerTypes.kt`, `ObservedTestSyscall.kt`, and `TestProfilerBpfFilter.kt`**

Include exact verified pairs in `ObservedTestSyscall`: `SOCKET(41, 198)`, `CONNECT(42, 203)`, `ACCEPT(43, 202)`, `ACCEPT4(288, 242)`, `SENDTO(44, 206)`, `RECVFROM(45, 207)`, `SENDMSG(46, 211)`, `RECVMSG(47, 212)`, `READ(0, 63)`, `WRITE(1, 64)`, `READV(19, 65)`, `WRITEV(20, 66)`, `OPEN(2, -1)`, `OPENAT(257, 56)`, `OPENAT2(437, 437)`, `CREAT(85, -1)`, `PREAD64(17, 67)`, `PWRITE64(18, 68)`, `PREADV(295, 69)`, `PWRITEV(296, 70)`, `PREADV2(327, 286)`, `PWRITEV2(328, 287)`, `FSYNC(74, 82)`, `FDATASYNC(75, 83)`, `STATX(332, 291)`, `NEWFSTATAT(262, 79)`, `UNLINK(87, -1)`, `UNLINKAT(263, 35)`, `FUTEX(202, 98)`, `FUTEX_WAITV(449, 449)`, `NANOSLEEP(35, 101)`, `CLOCK_NANOSLEEP(230, 115)`, `POLL(7, -1)`, `PPOLL(271, 73)`, `SELECT(23, -1)`, `PSELECT6(270, 72)`, `EPOLL_WAIT(232, -1)`, `EPOLL_PWAIT(281, 22)`, `EPOLL_PWAIT2(441, 441)`. In `TestProfilerBpfFilter`, mask `argLo(1)` on `FUTEX` with `0x7f` (`BPF_AND | BPF_K`, `0x7f`) and jump to `notify` only on `0` (`FUTEX_WAIT`) or `9` (`FUTEX_WAIT_BITSET`), jumping to `allow` for all other `FUTEX` ops; never trap `CLOSE`, `IOCTL`, `FCNTL`, `FSTAT`, `GETSOCKOPT`, `GETPEERNAME`, `READLINKAT`, or `PROCESS_VM_READV`.

- [ ] **Step 4: Run tests to verify pass**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.*"`
Expected: PASS.

- [ ] **Step 5: Commit on feature branch**

Create feature branch `feat/testing-profiler` if still on `master`, stage Task 1 files, and commit: `feat(profiler): add TestProfiler domain types, UAPI syscall table, and futex-filtered BPF compiler`.

---

### Task 2: Recycling-Safe `FdDescriptorTable` & Scatter-Gather `PayloadMemoryReader`

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/FdDescriptorTable.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/PayloadMemoryReader.kt`
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/FdDescriptorTableTest.kt`
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/PayloadMemoryReaderTest.kt`

**Interfaces:**
- Consumes: `NativeEngine`, `TraceeMemoryReader`, `SockaddrDecoder`, `ProcReadlink`, `ObservedFdMetadata`, `FdKind`
- Produces:
  - `internal class FdClassifierConfig(val dbPorts: Set<Int>, val dbUnixPrefixes: Set<String>)`
  - `internal class FdDescriptorTable(private val native: NativeEngine)` with `fun inspect(fd: Int, config: FdClassifierConfig, connectTarget: NetworkEndpoint? = null): ObservedFdMetadata?` and `fun snapshotLiveDescriptors(): Set<DescriptorKey>` (`DescriptorKey(val fd: Int, val dev: Long, val ino: Long, val linkTarget: String?)`)
  - `internal class PayloadSample(val previewBytes: ByteArray, val looksLikeTlsAppData: Boolean)`
  - `internal class PayloadMemoryReader(private val memoryReader: TraceeMemoryReader)` with `context(arena: NativeArena) fun readPathOperand(tid: Tid, syscall: ObservedTestSyscall, args: LongArray): String?`, `context(arena: NativeArena) fun readSocketTarget(tid: Tid, syscall: ObservedTestSyscall, args: LongArray): NetworkEndpoint?`, and `context(arena: NativeArena) fun readWritePayload(tid: Tid, syscall: ObservedTestSyscall, args: LongArray, maxBytes: Int = 512): PayloadSample?`

- [ ] **Step 1: Write failing unit tests covering FD recycling, `systemd-resolved` DNS classification, `iovec` scatter-gather reads, and TLS record detection**

```kotlin
// FdDescriptorTableTest.kt
@Test
fun `reclassifies recycled fd integer when st_ino changes without close trap and recognizes systemd-resolved DNS`() {
    // 1. Mock/live socket on fd=12 connected to 127.0.0.1:5432 -> FdKind.DB_SOCKET
    // 2. Mutate (st_dev, st_ino) on fd=12 to S_IFREG /tmp/out.txt -> FdKind.REGULAR_FILE_TEMP (cache invalidated!)
    // 3. Connect target NetworkEndpoint("unix:/run/systemd/resolve/io.systemd.Resolve", null) -> FdKind.DNS_SOCKET
    // 4. UDP peer port 53 -> FdKind.DNS_SOCKET; /etc/resolv.conf -> FdKind.REGULAR_FILE_ETC_RESOLVER
}

// PayloadMemoryReaderTest.kt
@Test
fun `reassembles scatter-gather writev iovecs up to 512 bytes and flags TLS 0x17 0x03 records`() {
    // Allocate 2 native iovecs ("UPDATE wallet ", "SET balance = 20") via NativeArena, read via PayloadMemoryReader on Pid(current)
    // Assert UTF-8 contains "UPDATE wallet SET balance = 20" and looksLikeTlsAppData == false
    // Allocate [0x17, 0x03, 0x03, 0x00, 0x20, ...] -> assert looksLikeTlsAppData == true
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.FdDescriptorTableTest" --tests "dev.mazewall.profiler.testing.PayloadMemoryReaderTest"`
Expected: FAIL.

- [ ] **Step 3: Implement `FdDescriptorTable.kt` and `PayloadMemoryReader.kt`**

In `FdDescriptorTable`, borrow `FileDescriptor.generic(fd)` (`ADR-004`), run double-`fstat` `(st_dev, st_ino)` around `fcntl(F_GETFL)`, `getsockopt(SOL_SOCKET, SO_COOKIE / SO_DOMAIN / SO_TYPE)`, `getpeername`, and `ProcReadlink.read("/proc/self/fd/$fd")`; cache by `fd` and invalidate whenever `(st_dev, st_ino)` differs. Classify `.jar`/`.jmod`/`/lib/modules`/`.class` as `REGULAR_FILE_CLASSPATH`, `/etc/hosts` & `/etc/resolv.conf` & `/etc/nsswitch.conf` as `REGULAR_FILE_ETC_RESOLVER`, `java.io.tmpdir` / `/tmp/` / `/var/tmp/` as `REGULAR_FILE_TEMP`, `anon_inode:[eventpoll]` / `anon_inode:[eventfd]` / `S_IFIFO` as `EVENT_LOOP_SELECTOR`. In `PayloadMemoryReader`, support flat buffers (`WRITE`, `PWRITE64`, `SENDTO`) and `struct iovec` arrays (`WRITEV`, `PWRITEV`, `PWRITEV2`, and `SENDMSG` `msghdr.msg_iov`, capped at `8` segments and `maxBytes = 512`).

- [ ] **Step 4: Run tests to verify pass**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.FdDescriptorTableTest" --tests "dev.mazewall.profiler.testing.PayloadMemoryReaderTest"`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit on `feat/testing-profiler`: `feat(profiler): add inode-validated FdDescriptorTable and iovec/TLS PayloadMemoryReader`.

---

### Task 3: Multi-In-Flight `--test-supervisor` Mode in `ProfilerDaemon`

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/TestSupervisorProtocol.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/TestSupervisorDaemonMode.kt`
- Modify: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/DaemonRunner.kt:24-35`
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/TestSupervisorSessionTest.kt`

**Interfaces:**
- Consumes: `UserNotifValidation`, `UserNotifReceive`, `UserNotifReply`, `ParentPidfd`, `DaemonSecurityAttestation`, `UserNotifDaemonRole.ProfilerDaemon`, `ObservedTestSyscall`
- Produces:
  - `internal object TestSupervisorProtocol` (binary framing for `HELLO`, `EVENT_NOTIF`, `CMD_SET_MODE`, `CMD_REGISTER_BYPASS_TID`, `CMD_VALIDATE_AND_COMMIT`, `CMD_RELEASE_NOTIFS`, `CMD_QUERY_FUTEX`, `RESP_COMMIT_OK`, `RESP_COMMIT_STALE`, `RESP_FUTEX_COUNTS`)
  - `internal class TestSupervisorDaemonMode(private val native: NativeEngine)` with `fun runLoop(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>, parentPidfd: Int, stopEventFd: Int)`

- [ ] **Step 1: Write failing unit tests for multi-in-flight holding, `inspectorTid` O(1) bypass, `ENOENT` post-read stale discard, zero-IPC `futex` counting, and deadline watchdog auto-release**

```kotlin
// TestSupervisorSessionTest.kt
@Test
fun `holds 2 concurrent notifications simultaneously, bypasses inspectorTid immediately, and discards stale ENOENT on commit`() {
    // Drive TestSupervisorDaemonMode over a real AF_UNIX socketpair + MockNativeEngine listenerFd:
    // 1. Notification from inspectorTid=900 -> replied CONTINUE immediately with 0 EVENT_NOTIF frames written
    // 2. Notification #1 (tid=101) & Notification #2 (tid=102) both dequeued while #1 is held in HOLD_BARRIER
    // 3. Simulate ENOENT on SECCOMP_IOCTL_NOTIF_ID_VALID for Notification #3 during CMD_VALIDATE_AND_COMMIT -> returns RESP_COMMIT_STALE
    // 4. FUTEX notifications increment per-tid counter and return accurate counts on CMD_QUERY_FUTEX
    // 5. Expired barrier deadline auto-sends CONTINUE so no tracee hangs
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.TestSupervisorSessionTest"`
Expected: FAIL.

- [ ] **Step 3: Implement `TestSupervisorProtocol.kt`, `TestSupervisorDaemonMode.kt`, and `--test-supervisor` routing in `RealDaemonRunner`**

In `RealDaemonRunner.runDaemon`, if `args.size >= 2 && args[0] == "--test-supervisor"`, pin `ParentPidfd.pinCurrentParent(native)`, bind the `AF_UNIX` server socket at `args[1]`, self-confine via `DaemonSecurityAttestation.lockAndInstall(..., UserNotifDaemonRole.ProfilerDaemon, ...)`, emit `DAEMON_READY_SENTINEL`, accept the peer-authenticated parent connection + `SCM_RIGHTS` `listenerFd`, and run `TestSupervisorDaemonMode.runLoop`. Keep `SidecarConfinementWitnessTest` and `ProfilerArchitectureTest` green (no `java.net.*` in `internal.engine`, no new `main()`).

- [ ] **Step 4: Run unit & repository witness tests to verify pass**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.TestSupervisorSessionTest" --tests "dev.mazewall.profiler.api.ProfilerArchitectureTest"`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit on `feat/testing-profiler`: `feat(profiler): add multi-in-flight --test-supervisor mode to ProfilerDaemon`.

---

### Task 4: Loom-Safe `ActiveTaskRegistry`, `LiveStackCorrelator` & Multiplexed `TestProfilerRuntime`

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/ActiveTaskRegistry.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/LiveStackCorrelator.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/TestProfilerRuntime.kt`
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/LiveStackCorrelatorTest.kt`

**Interfaces:**
- Consumes: `TestSupervisorProtocol`, `TestProfilerBpfFilter`, `FdDescriptorTable`, `PayloadMemoryReader`, `OnUnsupportedPlatform`
- Produces:
  - `internal class TaskCorrelation(val scopeId: Long, val logicalThreadId: Long, val threadName: String, val isVirtual: Boolean, val isTaskActive: Boolean, val stackTrace: List<StackTraceElement>)`
  - `internal object ActiveTaskRegistry` (`fun openScope(captureChildTasks: Boolean): ScopeRegistration`, `fun enterTask(scopeId: Long = currentScopeId()): AutoCloseable`, `fun resolveAtFreeze(tid: Int): TaskCorrelation`)
  - `internal object TestProfilerRuntime` (`fun isSupported(): Boolean`, `fun checkPlatformGate(policy: OnUnsupportedPlatform): Boolean`, `fun <T> withActiveHandler(ruleMask: Int, forwardFutex: Boolean, handler: InspectedNotifHandler, block: () -> T): T`)

- [ ] **Step 1: Write failing tests for platform/Virtual Thread correlation and `OnUnsupportedPlatform` policies**

```kotlin
// LiveStackCorrelatorTest.kt
@Test
fun `correlates active VirtualThread in RUNNABLE native frame while ignoring parked sibling VirtualThreads`() {
    // Spawn 1 parked VirtualThread (CountDownLatch.await -> WAITING) and 1 active VirtualThread inside ActiveTaskRegistry.enterTask()
    // Verify resolveAtFreeze attributes logicalThreadId and stackTrace to the active RUNNABLE VirtualThread and clears cleanly on close()
}

@Test
fun `checkPlatformGate respects SKIP_NON_LINUX_FAIL_LINUX, SKIP_ALWAYS, and FAIL_ALWAYS`() {
    // Verify non-Linux + SKIP_NON_LINUX_FAIL_LINUX aborts/skips, while Linux + unsupported kernel + SKIP_NON_LINUX_FAIL_LINUX throws UnsupportedKernelFeatureException
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.LiveStackCorrelatorTest"`
Expected: FAIL.

- [ ] **Step 3: Implement `ActiveTaskRegistry.kt`, `LiveStackCorrelator.kt`, and `TestProfilerRuntime.kt`**

In `TestProfilerRuntime`, lazily start one shared `--test-supervisor` daemon + `TestInspectorThread` (`name = "mazewall-test-inspector"`, `isDaemon = true`, pre-registered as `inspectorTid`) and install **at most one** Two-Step `TSYNC` `TestProfilerBpfFilter` per JVM lifetime (with a `shutdown` hook that switches `CMD_SET_MODE(0)` and drains cleanly so `ResourceLeakGuard` sees zero leaked FDs/processes/threads when `stopForTest()` runs, or reuses `ProfilerDaemonManager` lifecycle conventions). When `checkPlatformGate` chooses to skip, dynamically load `org.opentest4j.TestAbortedException` if available on the test classpath so JUnit 5/6 marks the test `ABORTED/SKIPPED`.

- [ ] **Step 4: Run tests to verify pass**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.LiveStackCorrelatorTest"`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit on `feat/testing-profiler`: `feat(profiler): add Loom-safe task/stack correlator and install-once TestProfilerRuntime`.

---

### Task 5: Feature 1 & 2 — `IoBoundarySpec`, `IoBoundaryEvaluator`, Orphan Window & Showcase Kernel Test A

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/api/IoBoundarySpec.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/api/TestProfiler.kt` (initial entrypoints: `isUserNotifSupported`, `enterTask`, `assertIoBoundary`, `assertIoBoundaryValue`)
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/IoBoundaryEvaluator.kt`
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/IoBoundaryEvaluatorTest.kt`
- Test: `profiler/src/freshJvmTest/kotlin/dev/mazewall/profiler/testing/TestProfilerIoBoundaryKernelTest.kt`

**Interfaces:**
- Consumes: `TestProfilerRuntime`, `ScopedProfiler` (for `maxDbBytesTransferred`), `FdDescriptorTable`, `PayloadMemoryReader`, `ActiveTaskRegistry`
- Produces: `IoBoundarySpec` and `TestProfiler.assertIoBoundary` / `assertIoBoundaryValue`

- [ ] **Step 1: Write failing unit tests for roundtrip state machine & Loom carrier migration, plus Showcase Kernel Test A**

```kotlin
// IoBoundaryEvaluatorTest.kt
@Test
fun `counts WRITE_TO_READ DB roundtrips and distinguishes VirtualThread carrier migration from concurrent FD sharing`() {
    // 1. WRITE -> WRITE -> READ -> WRITE -> READ on DB_SOCKET => roundtrips = 2
    // 2. Same logicalThreadId=55 across tid=201 then tid=202 with inFlight=1 => 0 violations
    // 3. logicalThreadId=55 then logicalThreadId=56 on same DB_SOCKET cookie => CONCURRENT_FD_SHARING
    // 4. Overlapping inFlight=2 on same DB_SOCKET across tid=201 and tid=202 => CONCURRENT_FD_SHARING
}

// TestProfilerIoBoundaryKernelTest.kt
@Test
fun `showcase A - catches mid-tx external connect, post-return orphaned disk write, and shared JDBC socket while allowing sequential VirtualThread migration`() {
    // Embedded loopback mock-DB server:
    // 1. Clean VirtualThread query migrating across carrier hops passes maxDbRoundtrips(2) & forbidConcurrentFdSharing()
    // 2. Service making outbound connect + spawning CompletableFuture virtual thread writing temp file 20ms after return
    //    fails with BOTH FORBID_EXTERNAL_NETWORK and ORPHANED_ASYNC_IO containing live Java stack frames
    // 3. Two VirtualThreads sharing one DB socket fails with CONCURRENT_FD_SHARING
}
```

- [ ] **Step 2: Run unit test to verify failure**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.IoBoundaryEvaluatorTest"`
Expected: FAIL.

- [ ] **Step 3: Implement `IoBoundarySpec.kt`, `IoBoundaryEvaluator.kt`, and `TestProfiler.assertIoBoundary`**

Track per-`SocketIdentity` `(phase: IDLE | WRITE_PHASE | READ_PHASE, roundtrips, inFlightCount, ownerLogicalThreadId)`. Transition `ACTIVE -> ORPHAN_WINDOW` on `block` exit and hold observation open for `orphanWindow` (default `50ms`) when `forbidOrphanedAsyncIo` is enabled, flagging any syscall from a scope-affiliated thread or scope-touched FD as `ORPHANED_ASYNC_IO`. When `forbidFdLeaks` is enabled, diff `FdDescriptorTable.snapshotLiveDescriptors()` before and after scope close. Delegate `maxDbBytesTransferred` to `ScopedProfiler` `TCP_INFO` deltas on `dbPorts`.

- [ ] **Step 4: Run unit and focused fresh-JVM kernel tests to verify pass**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.IoBoundaryEvaluatorTest"` and `./gradlew :profiler:freshJvmTestFocused --tests "dev.mazewall.profiler.testing.TestProfilerIoBoundaryKernelTest"`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit on `feat/testing-profiler`: `feat(profiler): implement assertIoBoundary transaction hygiene, FD sharing, and orphan detection`.

---

### Task 6: Feature 3 — Native-Aware Non-Blocking Thread Purity ("Kernel BlockHound") & Showcase Kernel Test B

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/api/NonBlockingSpec.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/NonBlockingPurityEvaluator.kt`
- Modify: `profiler/src/main/kotlin/dev/mazewall/profiler/api/TestProfiler.kt` (add `assertNonBlockingThreads`)
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/NonBlockingPurityEvaluatorTest.kt`
- Test: `profiler/src/freshJvmTest/kotlin/dev/mazewall/profiler/testing/TestProfilerNonBlockingKernelTest.kt`

**Interfaces:**
- Consumes: `TestProfilerRuntime`, `ActiveTaskRegistry`, `FdDescriptorTable`
- Produces: `NonBlockingSpec` and `TestProfiler.assertNonBlockingThreads`

- [ ] **Step 1: Write failing unit tests for Poller/GC exclusions & Showcase Kernel Test B (FFM native `usleep` and native file read)**

```kotlin
// NonBlockingPurityEvaluatorTest.kt
@Test
fun `ignores Poller, GC, and idle worker futex parking while flagging blocking syscalls during active tasks`() {
    // Assert Read-Poller, Write-Poller, G1 Young RemSet, C2 CompilerThread0, and isTaskActive==false are excluded
    // Assert REGULAR_FILE_APP read, O_NONBLOCK==false socket read, CLOCK_NANOSLEEP, and PPOLL(timeout != 0) trip exact ViolationRule
}

// TestProfilerNonBlockingKernelTest.kt
@Test
fun `showcase B - catches native FFM usleep and blocking file read on worker thread while allowing VirtualThread sleep and non-blocking NIO`() {
    // 1. VirtualThread Thread.sleep(15) + non-blocking SocketChannel I/O inside assertNonBlockingThreads -> PASSES cleanly
    // 2. FFM Linker.nativeLinker() downcall to libc "usleep"(10_000) inside TestProfiler.enterTask() on ForkJoinPool worker
    //    -> FAILS with ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD (clock_nanosleep/nanosleep) + Java stack trace
}
```

- [ ] **Step 2: Run unit test to verify failure**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.NonBlockingPurityEvaluatorTest"`
Expected: FAIL.

- [ ] **Step 3: Implement `NonBlockingSpec.kt`, `NonBlockingPurityEvaluator.kt`, and `TestProfiler.assertNonBlockingThreads`**

Default target `/proc/self/task/<tid>/comm` regex: `^(ForkJoinPool-\d+-worker-\d+|reactor-http-.*|nioEventLoopGroup-.*|DefaultDispatcher-worker-\d+)$`. Exclude `^(Read-Poller.*|Write-Poller.*|Poller.*|G1.*|ZGC.*|C1 Compiler.*|C2 Compiler.*|VM Thread.*|JFR.*|Reference Handler|Finalizer|Common-Cleaner|mazewall-.*)$`. Require `correlation.isTaskActive == true`. For `POLL` (`args[2]` int timeout != 0) and `PPOLL`/`PSELECT6` (`args[2]`/`args[4]` non-zero `timespec` via `PayloadMemoryReader`), flag `BLOCKING_POLL_ON_NONBLOCKING_THREAD` when target FDs are not `EVENT_LOOP_SELECTOR`.

- [ ] **Step 4: Run unit and focused fresh-JVM kernel tests to verify pass**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.NonBlockingPurityEvaluatorTest"` and `./gradlew :profiler:freshJvmTestFocused --tests "dev.mazewall.profiler.testing.TestProfilerNonBlockingKernelTest"`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit on `feat/testing-profiler`: `feat(profiler): implement native-aware non-blocking thread purity assertions`.

---

### Task 7: Feature 4 — Deterministic `SyscallBarrier` Interleaving & Showcase Kernel Test C

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/api/SyscallBarrier.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/SyscallBarrierCoordinator.kt`
- Modify: `profiler/src/main/kotlin/dev/mazewall/profiler/api/TestProfiler.kt` (add `withBarrier`)
- Test: `profiler/src/test/kotlin/dev/mazewall/profiler/testing/SyscallBarrierCoordinatorTest.kt`
- Test: `profiler/src/freshJvmTest/kotlin/dev/mazewall/profiler/testing/TestProfilerBarrierKernelTest.kt`

**Interfaces:**
- Consumes: `TestProfilerRuntime`, `PayloadMemoryReader`, `FdDescriptorTable`
- Produces: `SyscallBarrier`, `SyscallMatcher`, `SyscallMatchers`, `BarrierReleaseOrder`, and `TestProfiler.withBarrier`

- [ ] **Step 1: Write failing unit tests & Showcase Kernel Test C (20-run 2-thread lost-update reproduction + pool-size-1 timeout diagnostic)**

```kotlin
// TestProfilerBarrierKernelTest.kt
@Test
fun `showcase C - deterministically reproduces 2-thread SELECT-then-UPDATE lost update across 20 consecutive runs`() {
    // Local TCP stateful wallet server handling "SELECT balance" and "UPDATE wallet SET balance="
    repeat(20) {
        server.resetBalance(100)
        val barrier = SyscallBarrier.create(
            parties = 2,
            timeout = Duration.ofSeconds(3),
            matcher = SyscallMatchers.socketWriteContaining(server.port, "UPDATE wallet SET balance="),
        )
        val results = TestProfiler.withBarrier(barrier) {
            Executors.newVirtualThreadPerTaskExecutor().use { pool ->
                val a = pool.submit<Boolean> { client.withdrawIfSufficient(80) }
                val b = pool.submit<Boolean> { client.withdrawIfSufficient(80) }
                listOf(a.get(), b.get())
            }
        }
        assertEquals(listOf(true, true), results)
        assertEquals(20, server.currentBalance())
    }
}

@Test
fun `releases held notification and throws actionable BarrierTimeoutException when connection pool has size 1`() {
    // Max-1-connection semaphore client with parties=2 and timeout=250ms:
    // Assert BarrierTimeoutException(arrivedParties=1, expectedParties=2) mentioning connection pool capacity, and verify subsequent query on that pooled connection succeeds cleanly!
}
```

- [ ] **Step 2: Run unit test to verify failure**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.SyscallBarrierCoordinatorTest"`
Expected: FAIL.

- [ ] **Step 3: Implement `SyscallBarrier.kt`, `SyscallBarrierCoordinator.kt`, and `TestProfiler.withBarrier`**

When `matcher` matches an incoming notification, commit `HOLD_BARRIER` via `CMD_VALIDATE_AND_COMMIT` (ignoring if `RESP_COMMIT_STALE`). Once `heldIds.size == barrier.parties`, send `CMD_RELEASE_NOTIFS` simultaneously (or sequentially sleeping `staggerDelay` between single-ID `CMD_RELEASE_NOTIFS` for `FIFO_STAGGERED`). On `timeout`, send `CMD_RELEASE_NOTIFS` for all currently held IDs **before** throwing `BarrierTimeoutException` containing the exact diagnostic guidance (and appending a TLS ciphertext note when `observedTlsCiphertext == true`).

- [ ] **Step 4: Run unit and focused fresh-JVM kernel tests to verify pass**

Run: `./gradlew :profiler:test --tests "dev.mazewall.profiler.testing.SyscallBarrierCoordinatorTest"` and `./gradlew :profiler:freshJvmTestFocused --tests "dev.mazewall.profiler.testing.TestProfilerBarrierKernelTest"`
Expected: PASS (20/20 deterministic race hits + clean pool-size-1 recovery).

- [ ] **Step 5: Commit**

Commit on `feat/testing-profiler`: `feat(profiler): implement deterministic SyscallBarrier race-window stretching`.

---

### Task 8: Feature 5 — BPF-Filtered `futex` Contention Budgets & Acceptance Kernel Test

**Files:**
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/api/ContentionBudgetSpec.kt`
- Create: `profiler/src/main/kotlin/dev/mazewall/profiler/internal/testing/ContentionBudgetRunner.kt`
- Modify: `profiler/src/main/kotlin/dev/mazewall/profiler/api/TestProfiler.kt` (add `assertContentionBudget`)
- Test: `profiler/src/freshJvmTest/kotlin/dev/mazewall/profiler/testing/TestProfilerContentionKernelTest.kt`

**Interfaces:**
- Consumes: `TestProfilerRuntime` (`CMD_SET_MODE(resetFutexCounts = true)` & `CMD_QUERY_FUTEX`), `ManagementFactory.getThreadMXBean()`
- Produces: `ContentionBudgetSpec`, `ContentionBudgetResult`, and `TestProfiler.assertContentionBudget`

- [ ] **Step 1: Write failing 8-worker contention vs. lock-free acceptance kernel test**

```kotlin
// TestProfilerContentionKernelTest.kt
@Test
fun `8-worker burst trips futex contention budget on contended ReentrantLock while lock-free LongAdder passes`() {
    val lock = ReentrantLock()
    assertThrows<MazewallAssertionError> {
        TestProfiler.assertContentionBudget(workers = 8, warmupIterations = 2, maxFutexWaits = 2L) {
            repeat(200) {
                lock.lock()
                try { Blackhole.spinNanos(5_000L) } finally { lock.unlock() }
            }
        }
    }

    val adder = LongAdder()
    val clean = TestProfiler.assertContentionBudget(workers = 8, warmupIterations = 2, maxFutexWaits = 4L) {
        repeat(200) { adder.increment() }
    }
    assertTrue(clean.futexWaitCount <= 4L)
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `./gradlew :profiler:compileFreshJvmTestKotlin`
Expected: FAIL (`assertContentionBudget` undefined).

- [ ] **Step 3: Implement `ContentionBudgetSpec.kt`, `ContentionBudgetRunner.kt`, and `TestProfiler.assertContentionBudget`**

Spawn `workers` dedicated platform worker threads (capturing each worker's OS `Tid` via `LinuxNative.snapshot().process.gettid()`), run `warmupIterations` synchronized via a `CyclicBarrier` (or non-futex spin-ready gate after barrier release!), send `CMD_SET_MODE(..., resetFutexCounts = true)` right before releasing the measured burst so barrier setup `futex` calls are excluded, record per-worker `ThreadMXBean.getThreadCpuTime` and `System.nanoTime()` deltas across `measuredIterations`, query `CMD_QUERY_FUTEX(workerTids)`, and throw `MazewallAssertionError(FUTEX_CONTENTION_BUDGET_EXCEEDED)` if `sum > maxFutexWaits`.

- [ ] **Step 4: Run focused fresh-JVM kernel test to verify pass**

Run: `./gradlew :profiler:freshJvmTestFocused --tests "dev.mazewall.profiler.testing.TestProfilerContentionKernelTest"`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit on `feat/testing-profiler`: `feat(profiler): implement BPF-filtered futex contention budget assertions`.

---

### Task 9: `:demos:cli-demo` Outreach Showcase, Architecture Docs, ABI/Atlas Sync & Full Quality Gate

**Files:**
- Create: `demos/cli-demo/src/main/kotlin/demo/ConcurrencyRaceExample.kt`
- Create: `demos/cli-demo/src/test/kotlin/demo/TestingProfilerPresentationTest.kt`
- Modify: `demos/cli-demo/build.gradle.kts` (register `runConcurrencyRaceExample` `JavaExec` task)
- Modify: `demos/README.md` (index `runConcurrencyRaceExample` and `TestingProfilerPresentationTest`)
- Modify: `docs/architecture/scoped-sbob-profiling.md` (document Layer 2 `TestProfiler` relationship & link `proposal-testing-profiler.md`)
- Modify: `docs/plans/IDEAS.md` (record deferred `withFault` negative-`errno` syscall fault injection idea)
- Regenerate: `profiler/api/profiler.api` and `docs/architecture/atlas.md`

**Interfaces:**
- Consumes: `TestProfiler`, `IoBoundarySpec`, `NonBlockingSpec`, `SyscallBarrier`, `SyscallMatchers`, `ContentionBudgetSpec`
- Produces: runnable `:demos:cli-demo:runConcurrencyRaceExample` CLI demo & `@Tag("presentation")` JUnit tour

- [ ] **Step 1: Add `ConcurrencyRaceExample.kt`, `TestingProfilerPresentationTest.kt` (`@Tag("presentation")` + non-tagged unit smoke test), and `runConcurrencyRaceExample` task**

Demonstrate side-by-side in `ConcurrencyRaceExample` and `TestingProfilerPresentationTest`: (1) naive 2-thread wallet withdrawal passing falsely without barrier vs. failing deterministically 5/5 times under `SyscallBarrier`, (2) FFM native `usleep` caught on a non-blocking worker, and (3) mid-transaction leaked socket + post-return orphaned file write caught with exact Java stack traces.

- [ ] **Step 2: Update `demos/README.md`, `docs/architecture/scoped-sbob-profiling.md`, and `docs/plans/IDEAS.md`, and add `// @ref: docs/architecture/proposal-testing-profiler.md` headers to core new classes**

Ensure blank line between `// @ref:` and KDoc per `ktlint` `no-consecutive-comments`.

- [ ] **Step 3: Regenerate Kotlin ABI dump and Architecture Atlas**

Run: `./gradlew updateKotlinAbi updateArchitectureAtlas`
Expected: `BUILD SUCCESSFUL`, updating `profiler/api/profiler.api` and `docs/architecture/atlas.md`.

- [ ] **Step 4: Run `:demos:cli-demo` verification, `:profiler` unit + kernel verification, and `unitCheck`**

Run:
1. `./gradlew :demos:cli-demo:check :demos:cli-demo:presentationTest --tests "*TestingProfilerPresentationTest" --console=plain`
2. `./gradlew :demos:cli-demo:runConcurrencyRaceExample --console=plain`
3. `./gradlew unitCheck`
4. `./gradlew :profiler:check`
Expected: All commands exit `0` with zero Detekt warnings, zero ktlint errors, `validateDocRefs` green, `checkKotlinAbi` green, `verifyArchitectureAtlas` green, and all 6 `ResourceLeakGuard` gates green.

- [ ] **Step 5: Commit final showcase, docs, and ABI/Atlas snapshots**

Commit on `feat/testing-profiler`: `docs(profiler,demos): add TestProfiler CLI/presentation showcase and update ABI/architecture docs`.
