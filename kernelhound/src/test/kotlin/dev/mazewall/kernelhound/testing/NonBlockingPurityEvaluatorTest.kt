@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
import dev.mazewall.kernelhound.internal.testing.NonBlockingEventMeta
import dev.mazewall.kernelhound.internal.testing.NonBlockingObservation
import dev.mazewall.kernelhound.internal.testing.NonBlockingPurityEvaluator
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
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
                    syscall = Syscall.CLOCK_NANOSLEEP,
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
                syscall = Syscall.FUTEX,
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
                syscall = Syscall.OPENAT,
                syscallNumber = 257,
                fdMeta = null,
                pathOperand = "${System.getProperty("java.home")}/lib/jrt-fs.jar",
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
            ),
        )
        // Non-blocking socket allowed
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = Syscall.READ,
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
                syscall = Syscall.PPOLL,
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
                syscall = Syscall.READ,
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
                syscall = Syscall.RECVFROM,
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
                syscall = Syscall.CLOCK_NANOSLEEP,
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
                syscall = Syscall.PPOLL,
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
                syscall = Syscall.FUTEX,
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
                syscall = Syscall.NANOSLEEP,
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
    fun `allowBlockingCallsInside validates inputs, keeps nested binary names, and returns immutable set`() {
        val spec =
            NonBlockingSpec
                .builder()
                .allowBlockingCallsInside(NestedAllowTarget::class.java, "loadConfig")
                .allowBlockingCallsInside("com.example.Other", "init")
                .build()
        assertEquals(2, spec.allowedBlockingCalls.size)
        assertTrue(
            spec.allowedBlockingCalls.contains(
                NonBlockingSpec.AllowedBlockingCall(NestedAllowTarget::class.java.name, "loadConfig"),
            ),
        )
        org.junit.jupiter.api.assertThrows<UnsupportedOperationException> {
            (spec.allowedBlockingCalls as MutableSet).clear()
        }
        org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
            NonBlockingSpec.builder().allowBlockingCallsInside("", "m")
        }
        org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
            NonBlockingSpec.builder().allowBlockingCallsInside(" com.example.Foo", "m")
        }
        org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
            NonBlockingSpec.builder().allowBlockingCallsInside("com/example/Foo", "m")
        }
        org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
            NonBlockingSpec.builder().allowBlockingCallsInside("com.example.Foo", " m ")
        }
        org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
            NonBlockingSpec.builder().allowBlockingCallsInside(Int::class.javaPrimitiveType!!, "m")
        }
        org.junit.jupiter.api.assertThrows<IllegalArgumentException> {
            NonBlockingSpec.builder().allowBlockingCallsInside(Array<String>::class.java, "m")
        }
    }

    @Test
    fun `allowBlockingCallsInside suppresses non-futex blocking frames, fails closed on empty stack, and never suppresses futex`() {
        val spec =
            NonBlockingSpec
                .builder()
                .forbidContendedFutex()
                .allowBlockingCallsInside("com.example.Allowed", "readMarker")
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val allowedFrame = StackTraceElement("com.example.Allowed", "readMarker", "Allowed.java", 42)
        val otherFrame = StackTraceElement("com.example.Other", "readMarker", "Other.java", 10)
        val wrongMethodFrame = StackTraceElement("com.example.Allowed", "otherMethod", "Allowed.java", 50)

        assertTrue(evaluator.isAllowedByCallSite(ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD, listOf(allowedFrame)))
        assertTrue(evaluator.isAllowedByCallSite(ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD, listOf(allowedFrame)))
        assertTrue(evaluator.isAllowedByCallSite(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD, listOf(allowedFrame)))
        assertTrue(evaluator.isAllowedByCallSite(ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD, listOf(allowedFrame)))
        assertFalse(evaluator.isAllowedByCallSite(ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD, listOf(allowedFrame)))
        assertFalse(evaluator.isAllowedByCallSite(ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD, emptyList()))
        assertFalse(evaluator.isAllowedByCallSite(ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD, listOf(otherFrame)))
        assertFalse(evaluator.isAllowedByCallSite(ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD, listOf(wrongMethodFrame)))
    }

    @Test
    fun `allowBlockingCallsInside works with captureStackTraces false and strips stacks on remaining violations`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("allowlist-no-stack")
                .threadNamePattern(".*")
                .excludedThreadNamePattern("^never-match$")
                .includeUnboundMatchingThreads(true)
                .captureStackTraces(false)
                .allowBlockingCallsInside(NonBlockingPurityEvaluatorTest::class.java, "invokeAllowlistedSleep")
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val startNanos = AtomicLong(System.nanoTime())
        val ready = CountDownLatch(1)
        val stop = AtomicBoolean(false)
        val tidRef = AtomicInteger(-1)
        val worker =
            Thread.ofPlatform().name("nb-allowlist-w").start {
                tidRef.set(native.process.gettid().value)
                invokeAllowlistedSleep(ready, stop)
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            awaitState(worker, Thread.State.TIMED_WAITING)
            ActiveTaskRegistry.openScope().use {
                val allowedCtx =
                    InspectedNotifContext(
                        notifId = 31L,
                        tid = tidRef.get(),
                        syscall = Syscall.CLOCK_NANOSLEEP,
                        syscallNumber = Syscall.CLOCK_NANOSLEEP.numberFor(arch),
                        args = LongArray(6),
                        native = native,
                        fdTable = FdDescriptorTable(native),
                        payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native)),
                    )
                NonBlockingPurityEvaluator.inspectAndEvaluate(allowedCtx, FdClassifierConfig(), evaluator, spec, startNanos)
                evaluator.onCommit(31L, valid = true)
                assertTrue(evaluator.violations().isEmpty(), "Expected allowlisted frame to suppress violation even with captureStackTraces=false")

                val unallowedSpec =
                    NonBlockingSpec
                        .builder()
                        .scopeName("unallowlisted-no-stack")
                        .threadNamePattern(".*")
                        .excludedThreadNamePattern("^never-match$")
                        .includeUnboundMatchingThreads(true)
                        .captureStackTraces(false)
                        .allowBlockingCallsInside("com.example.Never", "never")
                        .build()
                val unallowedEvaluator = NonBlockingPurityEvaluator(unallowedSpec)
                val deniedCtx =
                    InspectedNotifContext(
                        notifId = 32L,
                        tid = tidRef.get(),
                        syscall = Syscall.CLOCK_NANOSLEEP,
                        syscallNumber = Syscall.CLOCK_NANOSLEEP.numberFor(arch),
                        args = LongArray(6),
                        native = native,
                        fdTable = FdDescriptorTable(native),
                        payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native)),
                    )
                NonBlockingPurityEvaluator.inspectAndEvaluate(deniedCtx, FdClassifierConfig(), unallowedEvaluator, unallowedSpec, startNanos)
                unallowedEvaluator.onCommit(32L, valid = true)
                val v = unallowedEvaluator.violations().single()
                assertEquals(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD, v.rule)
                assertTrue(v.stackTrace.isEmpty(), "captureStackTraces=false must strip stacks from reported violations")
            }
        } finally {
            stop.set(true)
            worker.interrupt()
            worker.join(5_000L)
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    private fun invokeAllowlistedSleep(
        ready: CountDownLatch,
        stop: AtomicBoolean,
    ) {
        ready.countDown()
        while (!stop.get()) {
            try {
                TimeUnit.SECONDS.sleep(2L)
            } catch (_: InterruptedException) {
                break
            }
        }
    }

    private class NestedAllowTarget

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
                syscall = Syscall.FUTEX,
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
                syscall = Syscall.CLOCK_NANOSLEEP,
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
                syscall = Syscall.CLOCK_NANOSLEEP,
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
        for (sc in listOf(Syscall.OPENAT, Syscall.OPENAT2, Syscall.STATX)) {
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
                .threadNamePattern(".*")
                .excludedThreadNamePattern("^never-match$")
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
                                syscall = Syscall.OPENAT,
                                syscallNumber = Syscall.OPENAT.numberFor(arch),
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
                            syscall = Syscall.OPENAT,
                            syscallNumber = Syscall.OPENAT.numberFor(arch),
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
                .threadNamePattern("payment-worker-\\d+")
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
            assertTrue(LiveStackCorrelator.hasMatchingUnboundThreadPrefix("payment-worker-", spec.threadNamePattern.toRegex()))

            val epollCtx =
                InspectedNotifContext(
                    notifId = 10L,
                    tid = sleepingTid.get(),
                    syscall = Syscall.EPOLL_WAIT,
                    syscallNumber = Syscall.EPOLL_WAIT.numberFor(arch),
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
                    syscall = Syscall.CLOCK_NANOSLEEP,
                    syscallNumber = Syscall.CLOCK_NANOSLEEP.numberFor(arch),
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
    fun `DEFAULT_THREAD_NAME_PATTERN matches Netty epoll and Vertx full and 15-char truncated event loop names`() {
        val pattern = NonBlockingSpec.DEFAULT_THREAD_NAME_PATTERN
        assertTrue(pattern.matcher("epollEventLoopGroup-1-1").matches())
        assertTrue(pattern.matcher("epollEventLoopG").matches())
        assertTrue(pattern.matcher("vert.x-eventloop-thread-0").matches())
        assertTrue(pattern.matcher("vert.x-eventloo").matches())
        assertTrue(pattern.matcher("nioEventLoopGroup-1-1").matches())
        assertTrue(pattern.matcher("nioEventLoopGro").matches())
        assertTrue(pattern.matcher("DefaultDispatcher-worker-1").matches())
        assertTrue(pattern.matcher("DefaultDispatch").matches())
        assertFalse(pattern.matcher("main").matches())
        assertFalse(pattern.matcher("payment-worker-1").matches())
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
                    .threadNamePattern("payment-conc-w-\\d+")
                    .includeUnboundMatchingThreads(true)
                    .captureStackTraces(false)
                    .build()
            val evaluator = NonBlockingPurityEvaluator(spec, scopeId = 1L)
            val ctx =
                InspectedNotifContext(
                    notifId = 21L,
                    tid = tid2.get(),
                    syscall = Syscall.CLOCK_NANOSLEEP,
                    syscallNumber = Syscall.CLOCK_NANOSLEEP.numberFor(arch),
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
                    syscall = Syscall.CLOCK_NANOSLEEP,
                    syscallNumber = Syscall.CLOCK_NANOSLEEP.numberFor(arch),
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

    @Test
    fun `allowIoUring exempts anon_inode io_uring mmap only when enabled and AF_UNIX honors O_NONBLOCK`() {
        val ringMeta = fdMeta(fd = 20, kind = FdKind.OTHER, nonBlocking = false, path = "anon_inode:[io_uring]")
        val allowEval = NonBlockingPurityEvaluator(NonBlockingSpec.builder().allowIoUring(true).build())
        allowEval.evaluateSyscall(
            NonBlockingObservation(
                syscall = Syscall.MMAP,
                syscallNumber = Syscall.MMAP.numberFor(Arch.current()),
                fdMeta = ringMeta,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(mmapFlags = 0x1, mmapProt = 0x3),
            ),
        )
        assertTrue(allowEval.violations().isEmpty(), "Expected io_uring ring mmap exempt when allowIoUring=true: ${allowEval.violations()}")

        val denyEval = NonBlockingPurityEvaluator(NonBlockingSpec.builder().allowIoUring(false).build())
        denyEval.evaluateSyscall(
            NonBlockingObservation(
                syscall = Syscall.MMAP,
                syscallNumber = Syscall.MMAP.numberFor(Arch.current()),
                fdMeta = ringMeta,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(mmapFlags = 0x1, mmapProt = 0x3),
            ),
        )
        assertEquals(listOf(ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP), denyEval.violations().map { it.rule })

        val unixPeer = NetworkEndpoint("unix:/tmp/docker.sock", null)
        val blockingUnix =
            NonBlockingObservation(
                syscall = Syscall.READ,
                syscallNumber = Syscall.READ.numberFor(Arch.current()),
                fdMeta = fdMeta(fd = 21, kind = FdKind.EXTERNAL_NETWORK_SOCKET, nonBlocking = false, peer = unixPeer),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
            )
        val nonBlockingUnix =
            NonBlockingObservation(
                syscall = Syscall.READ,
                syscallNumber = Syscall.READ.numberFor(Arch.current()),
                fdMeta = fdMeta(fd = 22, kind = FdKind.EXTERNAL_NETWORK_SOCKET, nonBlocking = true, peer = unixPeer),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
            )
        val unixEval = NonBlockingPurityEvaluator(NonBlockingSpec.builder().build())
        unixEval.evaluateSyscall(nonBlockingUnix)
        assertTrue(unixEval.violations().isEmpty(), "Expected non-blocking AF_UNIX clean: ${unixEval.violations()}")
        unixEval.evaluateSyscall(blockingUnix)
        assertEquals(listOf(ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD), unixEval.violations().map { it.rule })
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
