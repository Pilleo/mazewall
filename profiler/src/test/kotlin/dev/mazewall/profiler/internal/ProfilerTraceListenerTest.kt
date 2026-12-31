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

class ProfilerTraceListenerTest {
    @Test
    @Timeout(10)
    fun `interrupted cleanup retains live reader ownership and retries joins without closing twice`() {
        val blocked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val closes = AtomicInteger()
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
                    blocked.countDown()
                    while (release.count > 0) {
                        try {
                            release.await()
                        } catch (_: InterruptedException) {
                            // Native blocking reads need not honor Java interruption.
                        }
                    }
                    return LinuxNative.SyscallResult.Success(0L)
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)
            },
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closes.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )
        val listener = ProfilerTraceListener(TestFileDescriptors.replace(313), mutableListOf(), null, mutableMapOf(), { null }, native)
        val result = java.util.concurrent.CompletableFuture<Pair<dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome, Boolean>>()
        val closer = Thread {
            Thread.currentThread().interrupt()
            result.complete(listener.closeWithResult() to Thread.currentThread().isInterrupted)
        }
        try {
            listener.start {}
            assertTrue(blocked.await(2, TimeUnit.SECONDS))
            closer.start()
            val (outcome, interrupted) = result.get(2, TimeUnit.SECONDS)
            kotlin.test.assertIs<dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Incomplete>(outcome)
            assertTrue(interrupted)
            assertTrue(listener.workerTerminatedLatch.count > 0)
            assertEquals(1, closes.get())
            release.countDown()
            assertTrue(listener.workerTerminatedLatch.await(2, TimeUnit.SECONDS))
            assertTrue(listener.collectorTerminatedLatch.await(2, TimeUnit.SECONDS))
            assertEquals(dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Complete, listener.closeWithResult())
            assertEquals(1, closes.get())
            assertFalse(listener.drainComplete, "Retrying resource cleanup cannot invent a normal stream terminal record")
        } finally {
            release.countDown()
            closer.join(2_000)
            listener.closeWithResult()
        }
    }

    @Test
    @Timeout(5)
    fun `a drained reader cannot certify a failed event collector`() {
        val event = dev.mazewall.profiler.api.SyscallEvent.fromResolution<dev.mazewall.profiler.api.SyscallEventState.Resolved>(
            dev.mazewall.platform.lifecycle
                .Tid(7),
            "GETPID",
            emptyList(),
            dev.mazewall.profiler.api.PathResolution.NotApplicable,
        )
        val end = java.nio.ByteBuffer
            .allocate(9)
            .putInt(Int.MIN_VALUE)
            .putInt(1)
            .put(1)
            .array()
        val input = java.io.ByteArrayInputStream(byteArrayOf(0xAC.toByte()) + TraceEventEncoder.encode(event) + end)
        val logs = object : ArrayList<TraceEvent>() {
            override fun add(element: TraceEvent): Boolean = error("collector storage failed")
        }
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val bytes = input.readNBytes(count.toInt())
                    bytes.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                    return LinuxNative.SyscallResult.Success(bytes.size.toLong())
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)
            },
        )
        ProfilerTraceListener(TestFileDescriptors.replace(312), logs, null, mutableMapOf(), { null }, native).retireAfter { listener ->
            listener.start {}
            assertTrue(listener.workerTerminatedLatch.await(3, TimeUnit.SECONDS))
            assertTrue(listener.collectorTerminatedLatch.await(3, TimeUnit.SECONDS))
            listener.retire()
            assertTrue(logs.isEmpty(), "The accepted event was not retained")
            assertFalse(listener.drainComplete, "Collector failure must refuse complete evidence even after a normal terminal record")
        }
    }

    @Test
    @Timeout(20)
    fun `only a complete producer terminal record proves an unsolicited stream drain`() {
        val end = java.nio.ByteBuffer
            .allocate(9)
            .putInt(Int.MIN_VALUE)
            .putInt(1)
            .put(1)
            .array()
        val streams = listOf(
            end to true,
            byteArrayOf() to false,
            end.copyOf(3) to false,
            end.copyOf(8) to false,
            end.copyOf().also { it[7] = 2 } to false,
            end.copyOf().also { it[8] = 0 } to false,
            end.copyOf().also { it[8] = 2 } to false,
        )
        for ((bytes, complete) in streams) {
            val input = java.io.ByteArrayInputStream(byteArrayOf(0xAC.toByte()) + bytes)
            val native = MockNativeEngine(
                memory = object : MockNativeMemory() {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        // Closing peers may reset the transport after the complete terminal record.
                        if (input.available() == 0) return LinuxNative.SyscallResult.Error(104, -1L)
                        val read = input.readNBytes(count.toInt())
                        read.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                        return LinuxNative.SyscallResult.Success(read.size.toLong())
                    }
                },
            )
            ProfilerTraceListener(TestFileDescriptors.replace(311), mutableListOf(), null, mutableMapOf(), { null }, native).retireAfter { listener ->
                listener.start {}
                assertTrue(listener.workerTerminatedLatch.await(3, TimeUnit.SECONDS))
                listener.retire()
                assertEquals(complete, listener.drainComplete, "terminal bytes=${bytes.toList()}")
            }
        }
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `invalid wire tid closes without publishing or acknowledging an event`() {
        val input = java.io.ByteArrayInputStream(byteArrayOf(0xAC.toByte(), 0, 0, 0, 0))
        val writes = AtomicInteger()
        val closes = AtomicInteger()
        val logs = mutableListOf<TraceEvent>()
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val bytes = input.readNBytes(count.toInt())
                    bytes.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                    return LinuxNative.SyscallResult.Success(bytes.size.toLong())
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    writes.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(count)
                }
            },
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closes.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )
        ProfilerTraceListener(TestFileDescriptors.replace(309), logs, null, mutableMapOf(), { null }, native).retireAfter { listener ->
            listener.start {}
            assertTrue(listener.workerTerminatedLatch.await(3, TimeUnit.SECONDS))
            assertEquals(0, writes.get())
            assertEquals(1, closes.get())
            assertTrue(logs.isEmpty())
            assertFalse(listener.drainComplete)
        }
        assertEquals(1, closes.get())
    }

    @Test
    fun `processing failure remains primary when ACK and close also fail`() {
        for (original in listOf(IllegalStateException("capture failed"), LinkageError("fatal capture"))) {
            val closes = AtomicInteger()
            val native = MockNativeEngine(
                memory = object : MockNativeMemory() {
                    override fun write(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(32, -1L)
                },
                fileSystem = object : MockNativeFileSystem() {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        closes.incrementAndGet()
                        return LinuxNative.SyscallResult.Error(5, -1L)
                    }
                },
            )
            val listener = ProfilerTraceListener(TestFileDescriptors.replace(308), mutableListOf(), mutableMapOf(), mutableMapOf(), { throw original }, native)
            val event = TraceEvent.fromSyscallEvent(
                dev.mazewall.profiler.api.SyscallEvent.fromResolution<dev.mazewall.profiler.api.SyscallEventState.Resolved>(
                dev.mazewall.platform.lifecycle
                    .Tid(7),
                    "GETPID",
                    emptyList(),
                    dev.mazewall.profiler.api.PathResolution.NotApplicable,
            ),
            )
            val thrown = org.junit.jupiter.api.Assertions
                .assertThrows(Throwable::class.java) { listener.processEvent(event, null) }
            org.junit.jupiter.api.Assertions
                .assertSame(original, thrown)
            assertEquals(1, original.suppressed.size)
            assertEquals(
                1,
                original.suppressed
                .single()
                .suppressed.size,
            )
            listener.closeWithResult()
            assertEquals(1, closes.get())
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(longs = [-1, 0, 2])
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `failed ACK closes endpoint before reading another event`(written: Long) {
        val frame = TraceEventEncoder.encode(
            dev.mazewall.profiler.api.SyscallEvent.fromResolution<dev.mazewall.profiler.api.SyscallEventState.Resolved>(
                dev.mazewall.platform.lifecycle
                    .Tid(7),
                "GETPID",
                emptyList(),
                dev.mazewall.profiler.api.PathResolution.NotApplicable,
            ),
        )
        val input = java.io.ByteArrayInputStream(byteArrayOf(0xAC.toByte()) + frame + frame)
        val ackAttempts = AtomicInteger()
        val closes = AtomicInteger()
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val bytes = input.readNBytes(count.toInt())
                    bytes.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                    return LinuxNative.SyscallResult.Success(bytes.size.toLong())
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    ackAttempts.incrementAndGet()
                    return if (written < 0) LinuxNative.SyscallResult.Error(32, -1L) else LinuxNative.SyscallResult.Success(written)
                }
            },
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closes.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
        )
        ProfilerTraceListener(TestFileDescriptors.replace(308), mutableListOf(), null, mutableMapOf(), { null }, native).retireAfter { listener ->
            listener.start {}
            assertTrue(listener.workerTerminatedLatch.await(3, TimeUnit.SECONDS))
            assertEquals(1, ackAttempts.get(), "ACK failure must stop before the second buffered frame")
            assertEquals(1, closes.get())
            assertTrue(listener.ackWriteFailure != null)
            assertFalse(listener.drainComplete)
        }
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `duplicate paths preserve distinct failed operands and ACK every event`() {
        val resolutions = listOf(
            dev.mazewall.profiler.api.PathResolution.Partial(
                listOf("/tmp/a"),
                listOf(
                    dev.mazewall.profiler.api
                        .PathResolutionFailure(1, dev.mazewall.profiler.api.PathResolutionFailure.Reason.VmReadDenied, "Yama denied"),
                ),
            ),
            dev.mazewall.profiler.api.PathResolution.Partial(
                listOf("/tmp/a"),
                listOf(
                    dev.mazewall.profiler.api
                        .PathResolutionFailure(0, dev.mazewall.profiler.api.PathResolutionFailure.Reason.Truncated, "no NUL in 16 bytes"),
                ),
            ),
        )
        val collected = collectPathEvidence(resolutions)
        assertEquals(2, collected.acknowledgements)
        assertEquals(resolutions, collected.logs.map { it.pathResolution })
        assertEquals(2, collected.stacks.size, "Distinct failures must survive the listener's stack-profile map")
        val coverage = listenerCoverage(collected.stacks.keys.map { ProfileObservation.fromTraceEvent(it) })
        assertEquals(PathResolutionQuality.MIXED, coverage.pathResolution)
        assertEquals(resolutions.flatMap { it.failures }, coverage.pathFailures)
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `resolved path cache preserves per-operand ordering`() {
        val paths = listOf(listOf("/tmp/a", "/tmp/b"), listOf("/tmp/b", "/tmp/a"))
        val collected = collectPathEvidence(
            paths.map {
            dev.mazewall.profiler.api.PathResolution
            .Resolved(it)
        },
        )
        assertEquals(2, collected.acknowledgements)
        assertEquals(paths, collected.logs.map { it.paths })
    }

    private data class CollectedPathEvidence(
        val logs: List<TraceEvent>,
        val stacks: Map<TraceEvent, MutableList<Array<StackTraceElement>>>,
        val acknowledgements: Int,
    )

    private fun collectPathEvidence(resolutions: List<dev.mazewall.profiler.api.PathResolution>): CollectedPathEvidence {
        val bytes = byteArrayOf(0xAC.toByte()) +
            resolutions
                .flatMap { resolution ->
            TraceEventEncoder
                .encode(
                dev.mazewall.profiler.api.SyscallEvent
                    .fromResolution<dev.mazewall.profiler.api.SyscallEventState.Resolved>(
                        dev.mazewall.platform.lifecycle
                        .Tid(7),
                            "RENAME",
                        listOf(100L, 200L),
                        resolution,
                    ),
            ).toList()
        }.toByteArray()
        val input = java.io.ByteArrayInputStream(bytes)
        val eof = CountDownLatch(1)
        val acknowledgements = AtomicInteger()
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val chunk = input.readNBytes(count.toInt())
                chunk.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                if (chunk.isEmpty()) eof.countDown()
                return LinuxNative.SyscallResult.Success(chunk.size.toLong())
            }

            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (count == 1L && buf.readByte(0L) == 0xAC.toByte()) acknowledgements.incrementAndGet()
                return LinuxNative.SyscallResult.Success(count)
            }
        },
        )
        val logs = java.util.concurrent.CopyOnWriteArrayList<TraceEvent>()
        val stacks = mutableMapOf<TraceEvent, MutableList<Array<StackTraceElement>>>()
        ProfilerTraceListener(
            socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(308),
            accumulatedLogs = logs,
            stackTracesMap = stacks,
            pathCache = mutableMapOf(),
            threadFor = { null },
            native = native,
        ).retireAfter { listener ->
            listener.start {}
            org.junit.jupiter.api.Assertions
                .assertTrue(eof.await(3, TimeUnit.SECONDS))
        }
        return CollectedPathEvidence(logs, stacks, acknowledgements.get())
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `unsupported event version ACKs before rejection during graceful close`() {
        assertRejectedEventSettled(malformedEvent(version = 99))
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `invalid resolution tag ACKs before rejection during graceful close`() {
        assertRejectedEventSettled(malformedEvent(tag = 99))
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `malformed diagnostic ACKs before rejection during graceful close`() {
        assertRejectedEventSettled(malformedEvent())
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    fun `invalid tid during graceful drain remains incomplete without an ACK`() {
        assertRejectedEventSettled(byteArrayOf(0, 0, 0, 0), expectedAck = false)
    }

    private fun malformedEvent(
        version: Int = 1,
        tag: Int = 3,
    ): ByteArray {
        val bytes = java.io.ByteArrayOutputStream()
        java.io.DataOutputStream(bytes).use { output ->
            output.writeInt(7)
            output.writeInt(version)
            output.writeInt(4)
            output.writeBytes("OPEN")
            output.writeInt(0)
            output.writeInt(0)
            output.writeByte(tag)
            output.writeInt(1)
            output.writeInt(0)
            output.writeByte(0)
            output.writeInt(1)
            output.writeByte('x'.code)
            output.writeByte(2) // Neither absent nor present: reject this diagnostic.
        }
        return bytes.toByteArray()
    }

    private fun assertRejectedEventSettled(
        frame: ByteArray,
        expectedAck: Boolean = true,
    ) {
        val timeline = java.util.concurrent.CopyOnWriteArrayList<String>()
        val drainRequested = CountDownLatch(1)
        val reads = AtomicInteger()
        val input = java.io.ByteArrayInputStream(frame)
        val native = MockNativeEngine(
            fileSystem = object : MockNativeFileSystem() {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    timeline.add("close")
                    return LinuxNative.SyscallResult.Success(0L)
                }
            },
            memory = object : MockNativeMemory() {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val chunk = if (reads.getAndIncrement() == 0) {
                        byteArrayOf(0xAC.toByte())
                    } else {
                        check(drainRequested.await(3, TimeUnit.SECONDS))
                        input.readNBytes(count.toInt())
                    }
                    chunk.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                    return LinuxNative.SyscallResult.Success(chunk.size.toLong())
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val command = buf.readByte(0L).toInt() and 0xff
                    timeline.add("write:$command")
                    if (command == 0x54) drainRequested.countDown()
                    return LinuxNative.SyscallResult.Success(count)
                }
            },
        )
        val logs = java.util.concurrent.CopyOnWriteArrayList<TraceEvent>()
        val listener = ProfilerTraceListener(
            TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(309),
            logs,
            null,
            mutableMapOf(),
            { null },
            native,
        )
        val ready = CountDownLatch(1)
        listener.start { ready.countDown() }
        assertTrue(ready.await(2, TimeUnit.SECONDS))
        listener.retire()
        val expectedTimeline = if (expectedAck) listOf("write:84", "write:172", "close") else listOf("write:84", "close")
        assertEquals(expectedTimeline, timeline)
        assertTrue(logs.isEmpty(), "Malformed evidence must not become an observation")
        assertFalse(listener.drainComplete, "A protocol rejection is not a completed drain")
        assertEquals(1, listener.droppedEvents)
        assertFalse(listenerCoverage(emptyList(), listener.droppedEvents, listener.drainComplete).complete)
        listener.retire()
        assertEquals(expectedTimeline, timeline, "Repeated cleanup must not acknowledge or close twice")
        assertEquals(1, listener.droppedEvents)
        assertFalse(listener.drainComplete)
    }

    @Test
    fun `droppedEvents includes eventQueue droppedCount`() {
        val native = MockNativeEngine()
        val listener =
            ProfilerTraceListener(
                TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(312),
                mutableListOf(),
                null,
                mutableMapOf(),
                { null },
                native,
            )
        val event = TraceEvent.Generic(Tid(1), "GETPID", emptyList())
        repeat(TraceEventQueue.DEFAULT_CAPACITY + 2) {
            listener.eventQueue.offer(event)
        }
        assertTrue(listener.eventQueue.droppedCount > 0)
        assertEquals(listener.eventQueue.droppedCount.toInt(), listener.droppedEvents)
        listener.retire()
    }

    @Test
    fun `distinct stacks opening same path within 500ms are not deduplicated when captureStackTraces is true`() {
        val stackA = arrayOf(
            StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
            StackTraceElement("com.example.CallerA", "readAllowed", "CallerA.java", 12),
        )
        val stackB = arrayOf(
            StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "openat0", "UnixNativeDispatcher.java", -2),
            StackTraceElement("com.example.CallerB", "readViaSecureDirectoryStream", "CallerB.java", 24),
        )
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)
            },
        )
        val evidence = BoundedSessionEvidence(captureStackTraces = true)
        val listener = ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(320),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = mutableMapOf(),
            threadFor = { tid ->
                when (tid.value) {
                    1 -> fakeThread(stackA)
                    2 -> fakeThread(stackB)
                    else -> null
                }
            },
            native = native,
            evidence = evidence,
        )
        val first = TraceEvent.fromSyscallEvent(openAtEvent("/tmp/shared-allowed.txt", flags = 0L, tid = 1))
        val second = TraceEvent.fromSyscallEvent(openAtEvent("/tmp/shared-allowed.txt", flags = 0L, tid = 2))
        listener.processEvent(first, null)
        listener.processEvent(second, null)
        listener.eventQueue.close()

        val queued = drainQueue(listener.eventQueue)
        assertEquals(2, queued.size, "Two distinct stacks opening the same path must both be retained")
        assertTrue(queued[0].jvmStackTrace.contentEquals(stackA))
        assertTrue(queued[1].jvmStackTrace.contentEquals(stackB))
        listener.retire()
    }

    @Test
    fun `identical stacks opening same path within 500ms are deduplicated when captureStackTraces is true`() {
        val stackA = arrayOf(
            StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
            StackTraceElement("com.example.CallerA", "readAllowed", "CallerA.java", 12),
        )
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)
            },
        )
        val evidence = BoundedSessionEvidence(captureStackTraces = true)
        val listener = ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(321),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = mutableMapOf(),
            threadFor = { tid ->
                when (tid.value) {
                    1 -> fakeThread(stackA)
                    2 -> fakeThread(stackA.copyOf())
                    else -> null
                }
            },
            native = native,
            evidence = evidence,
        )
        listener.processEvent(TraceEvent.fromSyscallEvent(openAtEvent("/tmp/shared-allowed.txt", flags = 0L, tid = 1)), null)
        listener.processEvent(TraceEvent.fromSyscallEvent(openAtEvent("/tmp/shared-allowed.txt", flags = 0L, tid = 2)), null)
        listener.eventQueue.close()

        val queued = drainQueue(listener.eventQueue)
        assertEquals(1, queued.size, "Identical stacks opening the same path within 500ms must deduplicate")
        assertTrue(queued[0].jvmStackTrace.contentEquals(stackA))
        listener.retire()
    }

    @Test
    fun `path-only deduplication runs without stack capture when captureStackTraces is false`() {
        val stackLookups = AtomicInteger(0)
        val native = MockNativeEngine(
            memory = object : MockNativeMemory() {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(count)
            },
        )
        val evidence = BoundedSessionEvidence(captureStackTraces = false)
        val listener = ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(322),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = mutableMapOf(),
            threadFor = {
                stackLookups.incrementAndGet()
                null
            },
            native = native,
            evidence = evidence,
        )
        listener.processEvent(TraceEvent.fromSyscallEvent(openAtEvent("/tmp/shared-allowed.txt", flags = 0L, tid = 1)), null)
        listener.processEvent(TraceEvent.fromSyscallEvent(openAtEvent("/tmp/shared-allowed.txt", flags = 0L, tid = 2)), null)
        listener.eventQueue.close()

        val queued = drainQueue(listener.eventQueue)
        assertEquals(1, queued.size, "Path-only dedup must suppress second event when captureStackTraces=false")
        assertEquals(0, stackLookups.get(), "Stack capture must not run when captureStackTraces=false")
        listener.retire()
    }

    private fun fakeThread(frames: Array<StackTraceElement>): Thread =
        object : Thread() {
            override fun getStackTrace(): Array<StackTraceElement> = frames
        }

    private fun drainQueue(queue: TraceEventQueue): List<TraceEvent> {
        val result = mutableListOf<TraceEvent>()
        while (true) {
            result.add(queue.takeOrNull() ?: break)
        }
        return result
    }
}
