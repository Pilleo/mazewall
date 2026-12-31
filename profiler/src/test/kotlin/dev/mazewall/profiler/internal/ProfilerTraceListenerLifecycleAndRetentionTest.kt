package dev.mazewall.profiler.internal
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import dev.mazewall.ffi.memory.*
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.PathResolutionQuality
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.compiler.BobCompiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame

class ProfilerTraceListenerLifecycleAndRetentionTest {
    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `close should close the socket exactly once on graceful drain`() {
        val closeCount = AtomicInteger(0)
        val readLatch = CountDownLatch(1)

        val mock = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closeCount.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
            memory = object : MockNativeMemory() {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    readLatch.await(5, TimeUnit.SECONDS)
                    return LinuxNative.SyscallResult.Success(0L)
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    readLatch.countDown()
                    return LinuxNative.SyscallResult.Success(count)
                }
            },
        )

        run {
            val socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(300)
            val listener = ProfilerTraceListener(
                socketFd = socketFd,
                accumulatedLogs = mutableListOf(),
                stackTracesMap = null,
                pathCache = mutableMapOf(),
                threadFor = { null },
                native = mock,
            )

            val readyLatch = CountDownLatch(1)
            listener.start { readyLatch.countDown() }

            // Close the listener, which unblocks the read latch and drains
            listener.retire()

            // Verify close was called exactly once
            assertEquals(1, closeCount.get())
        }
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `worker thread termination closes socket exactly once and prevents double close`() {
        val closeCount = AtomicInteger(0)
        val mock = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closeCount.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
            memory = object : MockNativeMemory() {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    // Simulate EOF immediately
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )

        run {
            val socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(301)
            val listener = ProfilerTraceListener(
                socketFd = socketFd,
                accumulatedLogs = mutableListOf(),
                stackTracesMap = null,
                pathCache = mutableMapOf(),
                threadFor = { null },
                native = mock,
            )

            val readyLatch = CountDownLatch(1)
            listener.start { readyLatch.countDown() }

            readyLatch.await(2, TimeUnit.SECONDS)
            val workerTerminated = listener.workerTerminatedLatch.await(2, TimeUnit.SECONDS)
            org.junit.jupiter.api.Assertions
                .assertTrue(workerTerminated, "Worker thread should terminate cleanly on EOF")

            // Verify worker thread has closed it exactly once
            assertEquals(1, closeCount.get())

            // Calling close on listener now should be a no-op and not close it again
            listener.retire()

            // Verify total close calls remains 1
            assertEquals(1, closeCount.get())
        }
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `test that trace events are successfully streamed into the channel and processed asynchronously`() {
        val accumulatedLogs = mutableListOf<TraceEvent>()
        val stackTracesMap = mutableMapOf<TraceEvent, MutableList<Array<StackTraceElement>>>()

        val mock = MockNativeEngine(
            memory = object : MockNativeMemory() {
                private var callCount = 0

                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (callCount == 0) {
                        buf.writeByte(0L, 0xAC.toByte())
                        callCount++
                        return LinuxNative.SyscallResult.Success(1L)
                    } else if (callCount == 1) {
                        var offset = 0L

                        buf.writeIntUnaligned(offset, java.lang.Integer.reverseBytes(42))
                        offset += 4

                        buf.writeIntUnaligned(offset, java.lang.Integer.reverseBytes(1))
                        offset += 4

                        buf.writeIntUnaligned(offset, java.lang.Integer.reverseBytes(4))
                        offset += 4

                        buf.writeByte(offset, 'O'.code.toByte())
                        buf.writeByte(offset + 1, 'P'.code.toByte())
                        buf.writeByte(offset + 2, 'E'.code.toByte())
                        buf.writeByte(offset + 3, 'N'.code.toByte())
                        offset += 4

                        buf.writeIntUnaligned(offset, java.lang.Integer.reverseBytes(0))
                        offset += 4

                        buf.writeIntUnaligned(offset, java.lang.Integer.reverseBytes(1))
                        offset += 4

                        buf.writeIntUnaligned(offset, java.lang.Integer.reverseBytes(5))
                        offset += 4

                        buf.writeByte(offset, 'h'.code.toByte())
                        buf.writeByte(offset + 1, 'e'.code.toByte())
                        buf.writeByte(offset + 2, 'l'.code.toByte())
                        buf.writeByte(offset + 3, 'l'.code.toByte())
                        buf.writeByte(offset + 4, 'o'.code.toByte())
                        offset += 5

                        buf.writeByte(offset, 1)
                        offset += 1
                        buf.writeIntUnaligned(offset, 0)
                        offset += 4

                        callCount++
                        return LinuxNative.SyscallResult.Success(offset)
                    } else {
                        return LinuxNative.SyscallResult.Success(0L)
                    }
                }
            },
        )

        run {
            val socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(302)
            val listener = ProfilerTraceListener(
                socketFd = socketFd,
                accumulatedLogs = accumulatedLogs,
                stackTracesMap = stackTracesMap,
                pathCache = mutableMapOf(),
                threadFor = { null },
                native = mock,
            )

            val eventCollectedLatch = CountDownLatch(1)
            listener.registerEventCallbackForTest { eventCollectedLatch.countDown() }

            val readyLatch = CountDownLatch(1)
            listener.start { readyLatch.countDown() }
            readyLatch.await(2, TimeUnit.SECONDS)

            val collected = eventCollectedLatch.await(5, TimeUnit.SECONDS)
            org.junit.jupiter.api.Assertions
                .assertTrue(collected, "Event should be collected by collector thread")

            listener.retire()
            val collectorTerminated = listener.collectorTerminatedLatch.await(2, TimeUnit.SECONDS)
            org.junit.jupiter.api.Assertions
                .assertTrue(collectorTerminated, "Collector thread should terminate cleanly on close")

            assertEquals(1, accumulatedLogs.size)
            assertEquals("OPEN", accumulatedLogs[0].syscallName)
            assertEquals(listOf("hello"), accumulatedLogs[0].paths)
        }
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `close should be safe and idempotent when called concurrently`() {
        val closeCount = AtomicInteger(0)
        val mock = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closeCount.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )

        run {
            val socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(303)
            val listener = ProfilerTraceListener(
                socketFd = socketFd,
                accumulatedLogs = mutableListOf(),
                stackTracesMap = null,
                pathCache = mutableMapOf(),
                threadFor = { null },
                native = mock,
            )

            // Concurrently invoke close() multiple times to ensure idempotency is strictly enforced
            val threads = List(10) {
                Thread {
                    listener.retire()
                }
            }
            threads.forEach { it.start() }
            threads.forEach { it.join() }

            // Double close on the listener directly should also be safe
            listener.retire()

            assertEquals(1, closeCount.get())
        }
    }

    @Test
    fun `idempotency guard prevents double close even under multiple sequential and asynchronous close attempts`() {
        val closeCount = AtomicInteger(0)
        val mock = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closeCount.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )

        run {
            val socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(304)
            val listener = ProfilerTraceListener(
                socketFd = socketFd,
                accumulatedLogs = mutableListOf(),
                stackTracesMap = null,
                pathCache = mutableMapOf(),
                threadFor = { null },
                native = mock,
            )

            // Trigger close across all possible sequences:
            // 1. Explicit listener.close()
            listener.retire()
            // 2. Sequential call to close()
            listener.retire()
            // 3. Sequential call to passThrough() which also closes the socket
            listener.passThrough()

            // Verify the native file system close was called exactly once
            assertEquals(1, closeCount.get())
        }
    }

    @Test
    @Timeout(10)
    fun `start rolls back arena and socket when createInputStream fails with exception or error`() {
        val failures = listOf(IllegalStateException("stream init boom"), OutOfMemoryError("stream oom"))
        failures.forEachIndexed { index, boom ->
            val arenaCloses = AtomicInteger(0)
            val socketCloses = AtomicInteger(0)
            val threadStarts = AtomicInteger(0)
            val startups = mutableListOf<SeccompListenerStartup>()
            val native = MockNativeEngine(
                fileSystem = object : MockNativeFileSystem() {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        socketCloses.incrementAndGet()
                        return LinuxNative.SyscallResult.Success(0L)
                    }
                },
            )
            val listener = ProfilerTraceListener(
                socketFd = TestFileDescriptors.replace(315 + index),
                accumulatedLogs = mutableListOf(),
                stackTracesMap = null,
                pathCache = mutableMapOf(),
                threadFor = { null },
                native = native,
                startupHooks = ListenerStartupHooks(
                    closeArena = { arena ->
                        arenaCloses.incrementAndGet()
                        arena.close()
                    },
                    createInputStream = { _, _, _ -> throw boom },
                    startThread = { name, task ->
                        threadStarts.incrementAndGet()
                        Thread(task, name)
                    },
                ),
            )

            val thrown = assertFailsWith<Throwable> {
                listener.start { startups += it }
            }

            assertSame(boom, thrown)
            assertEquals(1, arenaCloses.get(), "Allocated arena must be closed once on input-stream startup failure")
            assertEquals(0, threadStarts.get(), "No reader or collector threads may start after stream failure")
            assertEquals(1, socketCloses.get(), "Socket must be rolled back once on input-stream startup failure")
            val failedStartup = assertIs<SeccompListenerStartup.Failed>(startups.single())
            assertSame(boom, failedStartup.cause)
            listener.retire()
            assertEquals(1, arenaCloses.get(), "Subsequent close must never double-close arena")
        }
    }

    @Test
    @Timeout(10)
    fun `start rolls back arena and socket when reader thread startup throws`() {
        val arenaCloses = AtomicInteger(0)
        val socketCloses = AtomicInteger(0)
        val threadAttempts = AtomicInteger(0)
        val startups = mutableListOf<SeccompListenerStartup>()
        val boom = OutOfMemoryError("unable to allocate reader pthread")
        val native = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    socketCloses.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )
        val listener = ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace(317),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = mutableMapOf(),
            threadFor = { null },
            native = native,
            startupHooks = ListenerStartupHooks(
                closeArena = { arena ->
                    arenaCloses.incrementAndGet()
                    arena.close()
                },
                startThread = { _, _ ->
                    threadAttempts.incrementAndGet()
                    throw boom
                },
            ),
        )

        val thrown = assertFailsWith<OutOfMemoryError> {
            listener.start { startups += it }
        }

        assertSame(boom, thrown)
        assertEquals(1, threadAttempts.get(), "Collector thread must never be attempted if reader thread fails")
        assertEquals(1, arenaCloses.get())
        assertEquals(1, socketCloses.get())
        val failedStartup = assertIs<SeccompListenerStartup.Failed>(startups.single())
        assertSame(boom, failedStartup.cause)
        listener.retire()
        assertEquals(1, arenaCloses.get())
    }

    @Test
    @Timeout(10)
    fun `start retires started reader, arena, and socket when collector thread startup throws`() {
        val arenaCloses = AtomicInteger(0)
        val socketCloses = AtomicInteger(0)
        val readerEntered = CountDownLatch(1)
        val releaseReader = CountDownLatch(1)
        val startups = mutableListOf<SeccompListenerStartup>()
        val startedReader = AtomicReference<Thread>()
        val boom = IllegalStateException("collector thread creation failed")
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                private var handshake = false

                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (!handshake) {
                        handshake = true
                        buf.writeByte(0, 0xAC.toByte())
                        return LinuxNative.SyscallResult.Success(1L)
                    }
                    readerEntered.countDown()
                    releaseReader.await(5, TimeUnit.SECONDS)
                    return LinuxNative.SyscallResult.Success(0L)
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    releaseReader.countDown()
                    return LinuxNative.SyscallResult.Success(count)
                }
            },
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    socketCloses.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )
        val listener = ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace(318),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = mutableMapOf(),
            threadFor = { null },
            native = native,
            startupHooks = ListenerStartupHooks(
                closeArena = { arena ->
                    arenaCloses.incrementAndGet()
                    arena.close()
                },
                startThread = { threadName, task ->
                    if (threadName.startsWith("trace-collector-")) {
                        assertTrue(readerEntered.await(2, TimeUnit.SECONDS))
                        throw boom
                    }
                    Thread(task, threadName).apply {
                        isDaemon = true
                        start()
                        startedReader.set(this)
                    }
                },
            ),
        )

        val thrown = assertFailsWith<IllegalStateException> {
            listener.start { startups += it }
        }

        assertSame(boom, thrown)
        assertTrue(listener.workerTerminatedLatch.await(2, TimeUnit.SECONDS), "Rollback must stop and join started reader thread")
        assertFalse(startedReader.get()!!.isAlive, "Reader thread must not remain orphaned after collector failure")
        assertEquals(1, arenaCloses.get())
        assertEquals(1, socketCloses.get())
        assertTrue(startups.none { it is SeccompListenerStartup.Ready })
    }

    @Test
    @Timeout(10)
    fun `worker finally closes arena and signals termination latch even if socket close throws fatal error`() {
        val arenaCloses = AtomicInteger(0)
        val fatal = AssertionError("fatal socket close failure")
        val uncaught = AtomicReference<Throwable>()
        val uncaughtLatch = CountDownLatch(1)
        val readerThread = AtomicReference<Thread>()
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                private var reads = 0

                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    if (reads++ == 0) {
                        buf.writeByte(0, 0xAC.toByte())
                        LinuxNative.SyscallResult.Success(1L)
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
            },
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    throw fatal
                }
            },
        )
        val listener = ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace(319),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = mutableMapOf(),
            threadFor = { null },
            native = native,
            startupHooks = ListenerStartupHooks(
                closeArena = { arena ->
                    arenaCloses.incrementAndGet()
                    arena.close()
                },
                startThread = { threadName, task ->
                    Thread(task, threadName).apply {
                        isDaemon = true
                        uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, t ->
                            uncaught.set(t)
                            uncaughtLatch.countDown()
                        }
                        if (threadName.startsWith("trace-listener-")) {
                            readerThread.set(this)
                        }
                        start()
                    }
                },
            ),
        )
        val startup = java.util.concurrent.CompletableFuture<SeccompListenerStartup>()
        listener.start { startup.complete(it) }
        assertEquals(SeccompListenerStartup.Ready, startup.get(2, TimeUnit.SECONDS))
        assertTrue(
            listener.workerTerminatedLatch.await(2, TimeUnit.SECONDS),
            "workerTerminatedLatch must still be signaled after fatal socket close error",
        )
        assertTrue(listener.collectorTerminatedLatch.await(2, TimeUnit.SECONDS))
        assertEquals(1, arenaCloses.get(), "NativeArena must still be closed once even after fatal socket close error")
        readerThread.get()!!.join(2_000)
        assertTrue(uncaughtLatch.await(2, TimeUnit.SECONDS))
        assertSame(fatal, uncaught.get())
        val outcome = assertIs<SeccompCleanupOutcome.Incomplete>(listener.cleanupOutcome)
        assertTrue(outcome.failures.any { (it as Throwable) === fatal || it.cause === fatal })
    }

    @Test
    @Timeout(15)
    fun `continuously drained session bounds retained events bytes stacks and dedup entries while ACKing all frames`() {
        val limits = ProfilerRetentionLimits(
            maxRetainedEvents = 12,
            maxRetainedBytes = 4_096L,
            maxStackKeys = 5,
            maxStackSamplesPerKey = 2,
            maxTotalStackSamples = 6,
            maxDedupEntries = 6,
        )
        val evidence = BoundedSessionEvidence(limits = limits, captureStackTraces = true)
        val pathCache = mutableMapOf<String, Long>()
        val worker = Thread.currentThread()

        val repeatedEvents = (0 until 6).map { idx ->
            openAtEvent("/tmp/repeated-${idx % 2}", flags = 0L, tid = 77)
        }
        val uniqueEvents = (0 until 20).map { idx ->
            openAtEvent("/tmp/unique-$idx-${"x".repeat(40)}", flags = 0L, tid = 77)
        }
        val oversizedEvent = openAtEvent("/tmp/oversized-${"z".repeat(3_500)}", flags = 0L, tid = 77)
        val allEvents = repeatedEvents + uniqueEvents + listOf(oversizedEvent)

        val acks = streamFramesIntoListener(
            frames = allEvents.map { TraceEventEncoder.encode(it) },
            pathCache = pathCache,
            evidence = evidence,
            maxDedupEntries = limits.maxDedupEntries,
            threadFor = { tid -> if (tid.value == 77) worker else null },
        )

        assertEquals(allEvents.size, acks, "Reader must ACK every frame independently of downstream retention capacity")
        assertTrue(evidence.retainedEventCount <= limits.maxRetainedEvents, "Retained event count must respect cap")
        assertTrue(evidence.retainedBytes <= limits.maxRetainedBytes, "Retained byte footprint must respect cap")
        assertTrue(evidence.retainedStackKeyCount <= limits.maxStackKeys, "Stack key count must respect cap")
        assertTrue(evidence.retainedStackSampleCount <= limits.maxTotalStackSamples, "Total stack samples must respect cap")
        assertTrue(
            evidence.snapshotStackProfiles().values.all { it.size <= limits.maxStackSamplesPerKey },
            "Per-key stack samples must respect cap",
        )
        assertTrue(pathCache.size <= limits.maxDedupEntries, "Dedup cache size must respect maxDedupEntries")
        val dropped = (evidence.droppedEvents + evidence.droppedStackSamples).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        assertTrue(dropped > 0, "Dropped events or stack samples must be accounted for when caps trigger")
        val coverage = listenerCoverage(
            observations = evidence.snapshotLogs().map(ProfileObservation::fromTraceEvent),
            dropped = dropped,
            drained = true,
        )
        assertFalse(coverage.complete, "Coverage must never claim complete when retained evidence was discarded")
    }

    @Test
    @Timeout(15)
    fun `dedup cache eviction keeps pathCache bounded without counting cache eviction as observation loss`() {
        val limits = ProfilerRetentionLimits(
            maxRetainedEvents = 100,
            maxRetainedBytes = 1024L * 1024L,
            maxStackKeys = 100,
            maxStackSamplesPerKey = 16,
            maxTotalStackSamples = 200,
            maxDedupEntries = 8,
        )
        val evidence = BoundedSessionEvidence(limits = limits, captureStackTraces = false)
        val pathCache = mutableMapOf<String, Long>()
        val events = (0 until 40).map { idx -> openAtEvent("/tmp/cache-evict-$idx", flags = 0L, tid = 88) }

        val acks = streamFramesIntoListener(
            frames = events.map { TraceEventEncoder.encode(it) },
            pathCache = pathCache,
            evidence = evidence,
            maxDedupEntries = limits.maxDedupEntries,
        )

        assertEquals(40, acks)
        assertTrue(pathCache.size <= 8, "Expected pathCache <= 8 after evictions, got ${pathCache.size}")
        assertEquals(0L, evidence.droppedEvents, "Dedup cache eviction must not misreport observation loss")
        assertEquals(0L, evidence.droppedStackSamples)
        assertEquals(40, evidence.retainedEventCount)
        val coverage = listenerCoverage(
            observations = evidence.snapshotLogs().map(ProfileObservation::fromTraceEvent),
            dropped = 0,
            drained = true,
        )
        assertTrue(coverage.complete)
    }

    @Test
    @Timeout(15)
    fun `same-path mode transitions and incomplete open flags within 500ms window are preserved across single and shared caches`() {
        val readWriteSamePath = listOf(
            openAtEvent("/tmp/rw-target", flags = 0L),
            openAtEvent("/tmp/rw-target", flags = 1L),
            openAtEvent("/tmp/wr-target", flags = 1L),
            openAtEvent("/tmp/wr-target", flags = 0L),
            openAtEvent("/tmp/opath-read-target", flags = NativeConstants.O_PATH.toLong()),
            openAtEvent("/tmp/opath-read-target", flags = 0L),
        )
        val incompleteFlagsEvent = SyscallEvent.fromResolution<SyscallEventState.Resolved>(
            Tid(7),
            "OPENAT",
            listOf(-100L, 4096L),
            PathResolution.Resolved(listOf("/tmp/incomplete-target")),
        )
        val incompleteThenRead = listOf(
            incompleteFlagsEvent,
            openAtEvent("/tmp/incomplete-target", flags = 0L),
        )
        val identicalReads = listOf(
            openAtEvent("/tmp/dup-read-target", flags = 0L),
            openAtEvent("/tmp/dup-read-target", flags = 0L),
        )

        val sharedCache = java.util.concurrent.ConcurrentHashMap<String, Long>()
        val evidenceA = BoundedSessionEvidence(captureStackTraces = false)
        val acksA = streamFramesIntoListener(
            frames = (readWriteSamePath + incompleteThenRead + identicalReads).map { TraceEventEncoder.encode(it) },
            pathCache = sharedCache,
            evidence = evidenceA,
            maxDedupEntries = 32,
        )
        assertEquals(readWriteSamePath.size + incompleteThenRead.size + identicalReads.size, acksA)

        val logsA = evidenceA.snapshotLogs()
        assertTrue(logsA.size >= 9, "Distinct modes and incomplete-flags observations must not be deduplicated: $logsA")
        assertEquals(1, logsA.count { it.paths == listOf("/tmp/dup-read-target") }, "Identical read->read within window still deduplicates")
        val bob = BobCompiler.compile(
            logsA.filter { ev -> (ev as? TraceEvent.Open)?.openFlagsEvidence is OpenFlagsEvidence.Complete },
        )
        assertTrue("/tmp/rw-target" in bob.fsWritePaths, "read->write must retain write capability in BobCompiler")
        assertTrue("/tmp/wr-target" in bob.fsWritePaths, "write->read must retain write capability in BobCompiler")
        assertTrue("/tmp/opath-read-target" in bob.opens, "O_PATH->read must retain read capability in BobCompiler")
        assertTrue(
            logsA.any {
                it.paths == listOf("/tmp/incomplete-target") &&
                    (it as? TraceEvent.Open)?.openFlagsEvidence is OpenFlagsEvidence.Incomplete
            },
            "Incomplete open flags must never be suppressed",
        )

        // Second listener sharing the same pathCache after a read sees write as distinct and keeps cache bounded.
        val evidenceB = BoundedSessionEvidence(captureStackTraces = false)
        val acksB = streamFramesIntoListener(
            frames = listOf(TraceEventEncoder.encode(openAtEvent("/tmp/dup-read-target", flags = 1L))),
            pathCache = sharedCache,
            evidence = evidenceB,
            maxDedupEntries = 32,
        )
        assertEquals(1, acksB)
        assertTrue(sharedCache.size <= 32)
        val bobB = BobCompiler.compile(evidenceB.snapshotLogs())
        assertTrue("/tmp/dup-read-target" in bobB.fsWritePaths, "Shared cache must still preserve write distinction after prior read")
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `concurrent closeWithResult on started drained listener preserves drainComplete and zero droppedEvents`() {
        val passThroughSent = CountDownLatch(1)
        val terminalPayload = TraceStreamEndWire.encode(dev.mazewall.platform.seccomp.daemon.SeccompStreamEnd.PASS_THROUGH)
        val ack = byteArrayOf(0xAC.toByte())
        val stream =
            object : java.io.InputStream() {
                private var phase = 0
                private var pos = 0
                private var current: ByteArray = ack

                override fun read(): Int {
                    val buf = ByteArray(1)
                    val n = read(buf, 0, 1)
                    return if (n <= 0) -1 else buf[0].toInt() and 0xFF
                }

                override fun read(
                    b: ByteArray,
                    off: Int,
                    len: Int,
                ): Int {
                    while (true) {
                        if (pos < current.size) {
                            val count = minOf(len, current.size - pos)
                            System.arraycopy(current, pos, b, off, count)
                            pos += count
                            return count
                        }
                        when (phase) {
                            0 -> {
                                passThroughSent.await()
                                phase = 1
                                current = terminalPayload
                                pos = 0
                            }
                            else -> return -1
                        }
                    }
                }
            }
        val mockMemory =
            object : MockNativeMemory() {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, *>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (count == 1L && buf.readByte(0L) == dev.mazewall.profiler.internal.engine.PASS_THROUGH_COMMAND_BYTE) {
                        passThroughSent.countDown()
                    }
                    return LinuxNative.SyscallResult.Success(count)
                }
            }
        val mock = MockNativeEngine(memory = mockMemory)
        val listener =
            ProfilerTraceListener(
                socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(410),
                accumulatedLogs = java.util.concurrent.CopyOnWriteArrayList(),
                stackTracesMap = null,
                pathCache = java.util.concurrent.ConcurrentHashMap(),
                threadFor = { null },
                native = mock,
                startupHooks =
                    ListenerStartupHooks(
                        openArena = { NativeArena.ofShared() },
                        closeArena = { it.close() },
                        createInputStream = { _, _, _ -> stream },
                    ),
            )
        val ready = CountDownLatch(1)
        listener.start { status ->
            assertIs<SeccompListenerStartup.Ready>(status)
            ready.countDown()
        }
        assertTrue(ready.await(5, TimeUnit.SECONDS), "Listener must reach Ready")

        val startGate = CountDownLatch(1)
        val done = CountDownLatch(8)
        val failures = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
        val callers =
            List(8) { index ->
                Thread
                    .ofPlatform()
                    .name("concurrent-close-$index")
                    .start {
                        try {
                            startGate.await()
                            listener.closeWithResult()
                        } catch (failure: Throwable) {
                            failures.add(failure)
                        } finally {
                            done.countDown()
                        }
                    }
            }
        startGate.countDown()
        assertTrue(done.await(5, TimeUnit.SECONDS), "All concurrent closeWithResult callers must finish")
        callers.forEach { it.join(1_000L) }
        assertTrue(failures.isEmpty(), "Unexpected failures during concurrent closeWithResult: $failures")

        // Post-finishClose re-entry must also preserve drainComplete and zero droppedEvents.
        listener.closeWithResult()
        listener.joinThreadsForDrain()
        assertTrue(listener.drainComplete, "Expected drainComplete=true after concurrent drain")
        assertEquals(0, listener.droppedEvents, "Expected zero droppedEvents after concurrent drain")
    }
}
