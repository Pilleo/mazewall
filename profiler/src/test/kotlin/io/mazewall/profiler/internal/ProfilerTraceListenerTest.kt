package io.mazewall.profiler.internal
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeFileSystem
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import io.mazewall.ffi.memory.*
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import io.mazewall.platform.syscall.*
import io.mazewall.profiler.api.*
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.ObservationConstructorContract
import io.mazewall.profiler.api.PathResolutionQuality
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.internal.engine.SyscallEventConstructorContract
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
        val result = java.util.concurrent.CompletableFuture<Pair<io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome, Boolean>>()
        val closer = Thread {
            Thread.currentThread().interrupt()
            result.complete(listener.closeWithResult() to Thread.currentThread().isInterrupted)
        }
        try {
            listener.start {}
            assertTrue(blocked.await(2, TimeUnit.SECONDS))
            closer.start()
            val (outcome, interrupted) = result.get(2, TimeUnit.SECONDS)
            kotlin.test.assertIs<io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Incomplete>(outcome)
            assertTrue(interrupted)
            assertTrue(listener.workerTerminatedLatch.count > 0)
            assertEquals(1, closes.get())
            release.countDown()
            assertTrue(listener.workerTerminatedLatch.await(2, TimeUnit.SECONDS))
            assertTrue(listener.collectorTerminatedLatch.await(2, TimeUnit.SECONDS))
            assertEquals(io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Complete, listener.closeWithResult())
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
        val event = io.mazewall.profiler.api.SyscallEvent.fromResolution<io.mazewall.profiler.api.SyscallEventState.Resolved>(
            io.mazewall.platform.lifecycle
                .Tid(7),
            "GETPID",
            emptyList(),
            io.mazewall.profiler.api.PathResolution.NotApplicable,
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
        ProfilerTraceListener(TestFileDescriptors.replace(312), logs, null, mutableMapOf(), { null }, native).use { listener ->
            listener.start {}
            assertTrue(listener.workerTerminatedLatch.await(3, TimeUnit.SECONDS))
            assertTrue(listener.collectorTerminatedLatch.await(3, TimeUnit.SECONDS))
            listener.close()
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
            ProfilerTraceListener(TestFileDescriptors.replace(311), mutableListOf(), null, mutableMapOf(), { null }, native).use { listener ->
                listener.start {}
                assertTrue(listener.workerTerminatedLatch.await(3, TimeUnit.SECONDS))
                listener.close()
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
        ProfilerTraceListener(TestFileDescriptors.replace(309), logs, null, mutableMapOf(), { null }, native).use { listener ->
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
                io.mazewall.profiler.api.SyscallEvent.fromResolution<io.mazewall.profiler.api.SyscallEventState.Resolved>(
                io.mazewall.platform.lifecycle
                    .Tid(7),
                    "GETPID",
                    emptyList(),
                    io.mazewall.profiler.api.PathResolution.NotApplicable,
            ),
            )
            val process =
                ProfilerTraceListener::class.java
                    .getDeclaredMethod(
                        "processEvent",
                        TraceEvent::class.java,
                        BenchmarkRawSyscallDiagnostics.Record::class.java,
                    ).apply { isAccessible = true }
            val thrown = org.junit.jupiter.api.Assertions
                .assertThrows(java.lang.reflect.InvocationTargetException::class.java) { process.invoke(listener, event, null) }
            org.junit.jupiter.api.Assertions
                .assertSame(original, thrown.cause)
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
            io.mazewall.profiler.api.SyscallEvent.fromResolution<io.mazewall.profiler.api.SyscallEventState.Resolved>(
                io.mazewall.platform.lifecycle
                    .Tid(7),
                "GETPID",
                emptyList(),
                io.mazewall.profiler.api.PathResolution.NotApplicable,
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
        ProfilerTraceListener(TestFileDescriptors.replace(308), mutableListOf(), null, mutableMapOf(), { null }, native).use { listener ->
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
            io.mazewall.profiler.api.PathResolution.Partial(
                listOf("/tmp/a"),
                listOf(
                    io.mazewall.profiler.api
                        .PathResolutionFailure(1, io.mazewall.profiler.api.PathResolutionFailure.Reason.VmReadDenied, "Yama denied"),
                ),
            ),
            io.mazewall.profiler.api.PathResolution.Partial(
                listOf("/tmp/a"),
                listOf(
                    io.mazewall.profiler.api
                        .PathResolutionFailure(0, io.mazewall.profiler.api.PathResolutionFailure.Reason.Truncated, "no NUL in 16 bytes"),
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
            io.mazewall.profiler.api.PathResolution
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

    private fun collectPathEvidence(resolutions: List<io.mazewall.profiler.api.PathResolution>): CollectedPathEvidence {
        val bytes = byteArrayOf(0xAC.toByte()) +
            resolutions
                .flatMap { resolution ->
            TraceEventEncoder
                .encode(
                io.mazewall.profiler.api.SyscallEvent
                    .fromResolution<io.mazewall.profiler.api.SyscallEventState.Resolved>(
                        io.mazewall.platform.lifecycle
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
        ).use { listener ->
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
        listener.close()
        val expectedTimeline = if (expectedAck) listOf("write:84", "write:172", "close") else listOf("write:84", "close")
        assertEquals(expectedTimeline, timeline)
        assertTrue(logs.isEmpty(), "Malformed evidence must not become an observation")
        assertFalse(listener.drainComplete, "A protocol rejection is not a completed drain")
        assertEquals(1, listener.droppedEvents)
        assertFalse(listenerCoverage(emptyList(), listener.droppedEvents, listener.drainComplete).complete)
        listener.close()
        assertEquals(expectedTimeline, timeline, "Repeated cleanup must not acknowledge or close twice")
        assertEquals(1, listener.droppedEvents)
        assertFalse(listener.drainComplete)
    }

    private fun listenerCoverage(
        observations: List<ProfileObservation>,
        dropped: Int = 0,
        drained: Boolean = true,
    ): ProfilingCoverage =
        ProfilingCoverage.infer(
        ProfileStrategy.USER_NOTIF,
            "listener evidence",
            false,
            observations,
            StackAttribution.CAPTURED,
        dropped,
            drained,
            ProfileEnvironment("test", EbpfLoad.Denied("test")),
    )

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
            listener.close()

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
            listener.close()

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
            listener.onEventCollected = { eventCollectedLatch.countDown() }

            val readyLatch = CountDownLatch(1)
            listener.start { readyLatch.countDown() }
            readyLatch.await(2, TimeUnit.SECONDS)

            val collected = eventCollectedLatch.await(5, TimeUnit.SECONDS)
            org.junit.jupiter.api.Assertions
                .assertTrue(collected, "Event should be collected by collector thread")

            listener.close()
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
                    listener.close()
                }
            }
            threads.forEach { it.start() }
            threads.forEach { it.join() }

            // Double close on the listener directly should also be safe
            listener.close()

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
            listener.close()
            // 2. Sequential call to close()
            listener.close()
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
            listener.close()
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
        listener.close()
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

    private fun openAtEvent(
        path: String,
        flags: Long,
        tid: Int = 7,
    ): SyscallEvent<SyscallEventState.Resolved> =
        SyscallEvent.fromResolution(
            Tid(tid),
            "OPENAT",
            listOf(-100L, 4096L, flags, 0L),
            PathResolution.Resolved(listOf(path)),
        )

    private fun streamFramesIntoListener(
        frames: List<ByteArray>,
        pathCache: MutableMap<String, Long>,
        evidence: BoundedSessionEvidence,
        maxDedupEntries: Int,
        threadFor: (Tid) -> Thread? = { null },
    ): Int {
        val bytes = byteArrayOf(0xAC.toByte()) + frames.flatMap { it.toList() }.toByteArray()
        val input = java.io.ByteArrayInputStream(bytes)
        val eof = CountDownLatch(1)
        val acks = AtomicInteger(0)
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
                    if (count == 1L && buf.readByte(0L) == 0xAC.toByte()) acks.incrementAndGet()
                    return LinuxNative.SyscallResult.Success(count)
                }
            },
        )
        ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(325),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = pathCache,
            threadFor = threadFor,
            native = native,
            evidence = evidence,
            maxDedupEntries = maxDedupEntries,
        ).use { listener ->
            listener.start {}
            assertTrue(eof.await(5, TimeUnit.SECONDS))
        }
        return acks.get()
    }
}
