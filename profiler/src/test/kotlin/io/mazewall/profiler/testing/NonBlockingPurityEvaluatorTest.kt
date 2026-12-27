@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.NonBlockingSpec
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.internal.testing.ActiveTaskRegistry
import io.mazewall.profiler.internal.testing.FdClassifierConfig
import io.mazewall.profiler.internal.testing.FdDescriptorTable
import io.mazewall.profiler.internal.testing.InspectedNotifContext
import io.mazewall.profiler.internal.testing.InternalSnapshotGuard
import io.mazewall.profiler.internal.testing.LiveStackCorrelator
import io.mazewall.profiler.internal.testing.NonBlockingEventMeta
import io.mazewall.profiler.internal.testing.NonBlockingObservation
import io.mazewall.profiler.internal.testing.NonBlockingPurityEvaluator
import io.mazewall.profiler.internal.testing.ObservedTestSyscall
import io.mazewall.profiler.internal.testing.PayloadMemoryReader
import io.mazewall.profiler.internal.testing.TaskCorrelation
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport

class NonBlockingPurityEvaluatorTest {
    @Test
    fun `ignores Poller, GC, compiler, mazewall helpers, and idle workers while flagging blocking syscalls on active carriers`() {
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("carrier-purity")
                .ignoreClasspathJars(true)
                .forbidContendedFutex(true)
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)

        val excludedNames = listOf("Read-Poller", "Write-Poller", "Poller", "G1 Young RemSet", "C2 CompilerThread0", "mazewall-test-inspector")
        for (name in excludedNames) {
            evaluator.evaluateSyscall(
                NonBlockingObservation(
                    syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                    syscallNumber = 230,
                    fdMeta = null,
                    pathOperand = null,
                    pollHasNonZeroTimeout = false,
                    correlation = corr(threadName = name, osThreadName = name, carrierName = null, active = true),
                ),
            )
        }
        // Idle worker (isTaskActive == false)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.FUTEX,
                syscallNumber = 202,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = corr(threadName = "ForkJoinPool-1-worker-1", osThreadName = "ForkJoinPool-1-", carrierName = "ForkJoinPool-1-worker-1", active = false),
            ),
        )
        // Classpath JAR read ignored when ignoreClasspathJars = true
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.OPENAT,
                syscallNumber = 257,
                fdMeta = null,
                pathOperand = "/opt/app/lib/demo.jar",
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
            ),
        )
        // Non-blocking socket allowed
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.READ,
                syscallNumber = 0,
                fdMeta = fdMeta(fd = 10, kind = FdKind.EXTERNAL_NETWORK_SOCKET, nonBlocking = true, peer = NetworkEndpoint("127.0.0.1", 8080)),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
            ),
        )
        // Event loop selector poll ignored
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.PPOLL,
                syscallNumber = 271,
                fdMeta = fdMeta(fd = 11, kind = FdKind.EVENT_LOOP_SELECTOR, nonBlocking = true),
                pathOperand = null,
                pollHasNonZeroTimeout = true,
                correlation = activeCarrier(),
            ),
        )
        assertTrue(evaluator.violations().isEmpty(), "Expected 0 violations for excluded/non-blocking events, got ${evaluator.violations()}")

        // Positive triggers on active ForkJoinPool carrier (with Linux 15-char truncated osThreadName)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.READ,
                syscallNumber = 0,
                fdMeta = fdMeta(fd = 12, kind = FdKind.REGULAR_FILE_APP, nonBlocking = false, path = "/data/secret.bin"),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 1L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.RECVFROM,
                syscallNumber = 45,
                fdMeta = fdMeta(fd = 13, kind = FdKind.DB_SOCKET, nonBlocking = false, peer = NetworkEndpoint("127.0.0.1", 5432)),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 2L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                syscallNumber = 230,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 3L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.PPOLL,
                syscallNumber = 271,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = true,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 4L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.FUTEX,
                syscallNumber = 202,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 5L),
            ),
        )
        // Stale notifId=6 must be discarded on commit(false)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.NANOSLEEP,
                syscallNumber = 35,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 6L),
            ),
        )

        // Nothing visible before commit
        assertTrue(evaluator.violations().isEmpty())
        for (id in 1L..5L) evaluator.onCommit(id, valid = true)
        evaluator.onCommit(6L, valid = false)

        val rules = evaluator.violations().map { it.rule }.toSet()
        assertEquals(
            setOf(
                ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD,
                ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD,
            ),
            rules,
        )
    }

    @Test
    fun `forbidContendedFutex zero-arg builder call defaults to true while unset stays false`() {
        val unset = NonBlockingSpec.builder().build()
        val enabled = NonBlockingSpec.builder().forbidContendedFutex().build()
        val disabled = NonBlockingSpec.builder().forbidContendedFutex(false).build()
        assertTrue(!unset.forbidContendedFutex)
        assertTrue(enabled.forbidContendedFutex)
        assertTrue(!disabled.forbidContendedFutex)
    }

    @Test
    fun `includeUnboundMatchingThreads flags blocking sleep without enterTask while ignoring idle futex park`() {
        val spec =
            NonBlockingSpec
                .builder()
                .includeUnboundMatchingThreads()
                .forbidContendedFutex()
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val unboundCarrier = corr(threadName = "ForkJoinPool-1-worker-2", osThreadName = "ForkJoinPool-1-", carrierName = null, active = false)

        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.FUTEX,
                syscallNumber = 202,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = unboundCarrier,
            ),
        )
        assertTrue(evaluator.violations().isEmpty(), "Idle unbound worker futex park must not trip forbidContendedFutex")

        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                syscallNumber = 230,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = unboundCarrier,
            ),
        )
        assertEquals(listOf(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD), evaluator.violations().map { it.rule })

        val truncatedOnly = corr(threadName = "ForkJoinPool-1-", osThreadName = "ForkJoinPool-1-", carrierName = null, active = false)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                syscallNumber = 230,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = truncatedOnly,
            ),
        )
        assertEquals(
            listOf(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD, ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD),
            evaluator.violations().map { it.rule },
        )
    }

    @Test
    fun `PATH_DISK_SYSCALLS with null pathOperand fail closed as BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD`() {
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("nb-null-path")
                .ignoreClasspathJars(true)
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        for (sc in listOf(ObservedTestSyscall.OPENAT, ObservedTestSyscall.OPENAT2, ObservedTestSyscall.STATX)) {
            evaluator.evaluateSyscall(
                NonBlockingObservation(
                    syscall = sc,
                    syscallNumber = 257,
                    fdMeta = null,
                    pathOperand = null,
                    pollHasNonZeroTimeout = false,
                    correlation = activeCarrier(),
                ),
            )
        }
        val fileViolations = evaluator.violations().filter { it.rule == ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD }
        assertEquals(3, fileViolations.size, "Expected null-path disk syscalls to fail closed: $fileViolations")
    }

    @Test
    fun `InternalSnapshotGuard suppresses nested proc self fd opens in inspectAndEvaluate`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val selfTid = native.process.gettid().value
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val fdTable = FdDescriptorTable(native)
        val config = FdClassifierConfig()
        val arch = Arch.current()
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("nb-snapshot-guard")
                .threadNameRegex(Regex(".*"))
                .excludedThreadNameRegex(Regex("^never-match$"))
                .captureStackTraces(false)
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val startNanos = AtomicLong(System.nanoTime())

        try {
            NativeArena.ofConfined().use { arena ->
                val procPathBytes = "/proc/self/fd\u0000".toByteArray(StandardCharsets.UTF_8)
                val procPathSeg = arena.allocate(procPathBytes.size.toLong())
                ManagedSegment.copy(procPathBytes, 0, procPathSeg, 0L, procPathBytes.size)
                val openArgs = longArrayOf(-100L, procPathSeg.address(), 0L)

                ActiveTaskRegistry.openScope().use {
                    InternalSnapshotGuard.guarded {
                        val guardedCtx =
                            InspectedNotifContext(
                                notifId = 1L,
                                tid = selfTid,
                                syscall = ObservedTestSyscall.OPENAT,
                                syscallNumber = ObservedTestSyscall.OPENAT.numberFor(arch),
                                args = openArgs,
                                native = native,
                                fdTable = fdTable,
                                payloadReader = reader,
                            )
                        NonBlockingPurityEvaluator.inspectAndEvaluate(guardedCtx, config, evaluator, spec, startNanos)
                        evaluator.onCommit(1L, valid = true)
                    }
                    assertTrue(evaluator.violations().isEmpty(), "Nested InternalSnapshotGuard must suppress /proc/self/fd")

                    val unguardedCtx =
                        InspectedNotifContext(
                            notifId = 2L,
                            tid = selfTid,
                            syscall = ObservedTestSyscall.OPENAT,
                            syscallNumber = ObservedTestSyscall.OPENAT.numberFor(arch),
                            args = openArgs,
                            native = native,
                            fdTable = fdTable,
                            payloadReader = reader,
                        )
                    NonBlockingPurityEvaluator.inspectAndEvaluate(unguardedCtx, config, evaluator, spec, startNanos)
                    evaluator.onCommit(2L, valid = true)
                    assertEquals(
                        listOf(ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD),
                        evaluator.violations().map { it.rule },
                    )
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `custom full-name regex matches 15-char truncated unbound pool via Phase 2 disambiguation and skips EPOLL_WAIT`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val fdTable = FdDescriptorTable(native)
        val config = FdClassifierConfig()
        val arch = Arch.current()
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("nb-custom-regex")
                .threadNameRegex("payment-worker-\\d+")
                .includeUnboundMatchingThreads(true)
                .captureStackTraces(false)
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val startNanos = AtomicLong(System.nanoTime())

        val ready = CountDownLatch(2)
        val stop = AtomicBoolean(false)
        val sleepingTid = AtomicInteger(-1)
        val parkedWorker =
            Thread.ofPlatform().name("payment-worker-1").start {
                ready.countDown()
                while (!stop.get()) {
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(50L))
                }
            }
        val sleepingWorker =
            Thread.ofPlatform().name("payment-worker-2").start {
                sleepingTid.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                ready.countDown()
                while (!stop.get()) {
                    try {
                        TimeUnit.SECONDS.sleep(2L)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }

        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            awaitState(parkedWorker, Thread.State.TIMED_WAITING)
            awaitState(sleepingWorker, Thread.State.TIMED_WAITING)

            val comm = LiveStackCorrelator.readOsThreadComm(sleepingTid.get())
            assertEquals("payment-worker-", comm)
            assertTrue(LiveStackCorrelator.hasMatchingUnboundThreadPrefix("payment-worker-", spec.threadNameRegex))

            val epollCtx =
                InspectedNotifContext(
                    notifId = 10L,
                    tid = sleepingTid.get(),
                    syscall = ObservedTestSyscall.EPOLL_WAIT,
                    syscallNumber = ObservedTestSyscall.EPOLL_WAIT.numberFor(arch),
                    args = LongArray(6),
                    native = native,
                    fdTable = fdTable,
                    payloadReader = reader,
                )
            NonBlockingPurityEvaluator.inspectAndEvaluate(epollCtx, config, evaluator, spec, startNanos)
            evaluator.onCommit(10L, valid = true)
            assertTrue(evaluator.violations().isEmpty(), "EPOLL_WAIT must be ignored immediately")

            val sleepCtx =
                InspectedNotifContext(
                    notifId = 11L,
                    tid = sleepingTid.get(),
                    syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                    syscallNumber = ObservedTestSyscall.CLOCK_NANOSLEEP.numberFor(arch),
                    args = LongArray(6),
                    native = native,
                    fdTable = fdTable,
                    payloadReader = reader,
                )
            NonBlockingPurityEvaluator.inspectAndEvaluate(sleepCtx, config, evaluator, spec, startNanos)
            evaluator.onCommit(11L, valid = true)

            val violation = evaluator.violations().single()
            assertEquals(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD, violation.rule)
            assertEquals("payment-worker-2", violation.threadName)
            assertTrue(violation.stackTrace.isEmpty(), "captureStackTraces=false must strip disambiguation stack")
        } finally {
            stop.set(true)
            sleepingWorker.interrupt()
            LockSupport.unpark(parkedWorker)
            parkedWorker.join(5_000L)
            sleepingWorker.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `DEFAULT_THREAD_NAME_REGEX matches Netty epoll and Vertx full and 15-char truncated event loop names`() {
        val regex = NonBlockingSpec.DEFAULT_THREAD_NAME_REGEX
        assertTrue(regex.matches("epollEventLoopGroup-1-1"))
        assertTrue(regex.matches("epollEventLoopG"))
        assertTrue(regex.matches("vert.x-eventloop-thread-0"))
        assertTrue(regex.matches("vert.x-eventloo"))
        assertTrue(regex.matches("nioEventLoopGroup-1-1"))
        assertTrue(regex.matches("nioEventLoopGro"))
        assertTrue(regex.matches("DefaultDispatcher-worker-1"))
        assertTrue(regex.matches("DefaultDispatch"))
        assertFalse(regex.matches("main"))
        assertFalse(regex.matches("payment-worker-1"))
    }

    @Test
    fun `fails closed on concurrent 15-char custom regex pool when all unbound threads are monitored`() {
        ActiveTaskRegistry.clearForTest()
        val ready = CountDownLatch(2)
        val stop = AtomicBoolean(false)
        val tid2 = AtomicInteger(-1)
        val w1 =
            Thread.ofPlatform().name("payment-conc-w-1").start {
                ready.countDown()
                while (!stop.get()) {
                    try {
                        TimeUnit.SECONDS.sleep(2L)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }
        val w2 =
            Thread.ofPlatform().name("payment-conc-w-2").start {
                tid2.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                ready.countDown()
                while (!stop.get()) {
                    try {
                        TimeUnit.SECONDS.sleep(2L)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            awaitState(w1, Thread.State.TIMED_WAITING)
            awaitState(w2, Thread.State.TIMED_WAITING)

            val native = LinuxNative.snapshot()
            val arch = Arch.current()
            val spec =
                NonBlockingSpec
                    .builder()
                    .scopeName("concurrent-15-char-fail-closed")
                    .threadNameRegex(Regex("payment-conc-w-\\d+"))
                    .includeUnboundMatchingThreads(true)
                    .captureStackTraces(false)
                    .build()
            val evaluator = NonBlockingPurityEvaluator(spec, scopeId = 1L)
            val ctx =
                InspectedNotifContext(
                    notifId = 21L,
                    tid = tid2.get(),
                    syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                    syscallNumber = ObservedTestSyscall.CLOCK_NANOSLEEP.numberFor(arch),
                    args = LongArray(6),
                    native = native,
                    fdTable = FdDescriptorTable(native),
                    payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native)),
                )
            NonBlockingPurityEvaluator.inspectAndEvaluate(ctx, FdClassifierConfig(), evaluator, spec, AtomicLong(System.nanoTime()))
            evaluator.onCommit(21L, valid = true)
            val violation = evaluator.violations().single()
            assertEquals(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD, violation.rule)
            assertEquals("payment-conc-w-", violation.threadName)
        } finally {
            stop.set(true)
            w1.interrupt()
            w2.interrupt()
            w1.join(5_000L)
            w2.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `InternalSnapshotGuard suppresses unbound 15-char pool thread by OS tid even without stack capture`() {
        ActiveTaskRegistry.clearForTest()
        val ready = CountDownLatch(2)
        val release = CountDownLatch(1)
        val guardedTid = AtomicInteger(-1)
        val peer =
            Thread.ofPlatform().name("DefaultDispatcher-worker-91").start {
                ready.countDown()
                release.await(5L, TimeUnit.SECONDS)
            }
        val guardedWorker =
            Thread.ofPlatform().name("DefaultDispatcher-worker-92").start {
                guardedTid.set(
                    LinuxNative
                        .snapshot()
                        .process
                        .gettid()
                        .value,
                )
                InternalSnapshotGuard.guarded {
                    ready.countDown()
                    release.await(5L, TimeUnit.SECONDS)
                }
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            val native = LinuxNative.snapshot()
            val arch = Arch.current()
            val spec =
                NonBlockingSpec
                    .builder()
                    .scopeName("unbound-tid-snapshot-guard")
                    .includeUnboundMatchingThreads(true)
                    .captureStackTraces(false)
                    .build()
            val evaluator = NonBlockingPurityEvaluator(spec, scopeId = 1L)
            val ctx =
                InspectedNotifContext(
                    notifId = 22L,
                    tid = guardedTid.get(),
                    syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                    syscallNumber = ObservedTestSyscall.CLOCK_NANOSLEEP.numberFor(arch),
                    args = LongArray(6),
                    native = native,
                    fdTable = FdDescriptorTable(native),
                    payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native)),
                )
            NonBlockingPurityEvaluator.inspectAndEvaluate(ctx, FdClassifierConfig(), evaluator, spec, AtomicLong(System.nanoTime()))
            evaluator.onCommit(22L, valid = true)
            assertTrue(evaluator.violations().isEmpty(), "InternalSnapshotGuard must suppress unbound 15-char thread by OS tid")
        } finally {
            release.countDown()
            peer.join(5_000L)
            guardedWorker.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    private fun awaitState(
        thread: Thread,
        expected: Thread.State,
    ) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
        while (System.nanoTime() < deadline) {
            if (thread.state == expected) return
            LockSupport.parkNanos(2_000_000L)
        }
    }

    private fun activeCarrier(): TaskCorrelation =
        corr(
            threadName = "vt-worker",
            osThreadName = "ForkJoinPool-1-",
            carrierName = "ForkJoinPool-1-worker-2",
            active = true,
        )

    private fun corr(
        threadName: String,
        osThreadName: String?,
        carrierName: String?,
        active: Boolean,
    ): TaskCorrelation =
        TaskCorrelation(
            scopeId = 1L,
            logicalThreadId = 77L,
            threadName = threadName,
            isVirtual = carrierName != null,
            isTaskActive = active,
            stackTrace = emptyList(),
            osThreadName = osThreadName,
            carrierThreadName = carrierName,
        )

    private fun fdMeta(
        fd: Int,
        kind: FdKind,
        nonBlocking: Boolean,
        path: String? = null,
        peer: NetworkEndpoint? = null,
    ): ObservedFdMetadata = ObservedFdMetadata(fd, kind, nonBlocking, path, peer, 123L, 1L, fd.toLong())
}
