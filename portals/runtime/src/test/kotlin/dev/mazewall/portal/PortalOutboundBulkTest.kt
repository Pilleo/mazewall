@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.BrokerCallContext
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalWorkerLaunchHandle
import dev.mazewall.portal.internal.PortalWorkerOutput
import dev.mazewall.portal.internal.RecycleReason
import dev.mazewall.portal.internal.WorkerSlot
import dev.mazewall.portal.internal.callWithOutboundMemfd
import dev.mazewall.portal.internal.callWithOutboundPipe
import dev.mazewall.portal.internal.decodeOutboundBytesWritten
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class PortalOutboundBulkTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `sealOutboundMemfd seals before fstat and rejects EBUSY, other seal errors, bounds, and stat mismatches`() {
        assumeTrue(isLinux)
        val payload = ByteArray(4096) { (it * 13 + 3).toByte() }
        val order = mutableListOf<String>()
        val real = LinuxNative.snapshot()
        val orderedEngine =
            object : NativeEngine by real {
                override val fileSystem: NativeFileSystem =
                    object : NativeFileSystem by real.fileSystem {
                        override fun fcntlAddSeals(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            seals: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            order += "seal"
                            return real.fileSystem.fcntlAddSeals(fd, seals)
                        }

                        override fun fstat(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            statBuf: ManagedSegment,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            order += "fstat"
                            return real.fileSystem.fstat(fd, statBuf)
                        }

                        override fun mmap(
                            addr: Long,
                            length: Long,
                            prot: MmapProt,
                            flags: MmapFlags,
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            offset: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            order += "mmap"
                            return real.fileSystem.mmap(addr, length, prot, flags, fd, offset)
                        }
                    }
            }

        val fd = PortalBlob.createOutboundMemfd(orderedEngine)
        NativeArena.ofConfined().use { arena ->
            val scratch = arena.allocate(payload.size.toLong())
            ManagedSegment.copy(payload, 0, scratch, 0L, payload.size)
            orderedEngine.memory.write(fd, scratch, payload.size.toLong()).getOrThrow("write")
        }
        PortalBlob.sealOutboundMemfd(fd, payload.size.toLong(), 8192L, orderedEngine).use { blob ->
            assertEquals(listOf("seal", "fstat"), order)
            assertEquals(payload.size.toLong(), blob.sizeBytes)
            val actual = ByteArray(payload.size)
            blob.asReadOnlyByteBuffer().get(actual)
            assertContentEquals(payload, actual)
            assertEquals(listOf("seal", "fstat", "mmap"), order)
        }

        // Negative maxBulkOutputBytes and out-of-range bytesWritten fail closed.
        PortalBlob.createOutboundMemfd(real).use(real.fileSystem) { bad ->
            assertFailsWith<IllegalArgumentException> {
                PortalBlob.sealOutboundMemfd(bad, 0L, -1L, real)
            }
            assertFailsWith<PortalMalformedPayloadException> {
                PortalBlob.sealOutboundMemfd(bad, -1L, 1024L, real)
            }
            assertFailsWith<PortalMalformedPayloadException> {
                PortalBlob.sealOutboundMemfd(bad, 1025L, 1024L, real)
            }
        }

        // EBUSY before fstat.
        val ebusyEvents = mutableListOf<String>()
        val ebusyEngine = sealFailingEngine(real, errno = EBUSY_ERRNO, events = ebusyEvents)
        PortalBlob.createOutboundMemfd(real).use(real.fileSystem) { busyFd ->
            val ex =
                assertFailsWith<PortalMalformedPayloadException> {
                    PortalBlob.sealOutboundMemfd(busyFd, 0L, 1024L, ebusyEngine)
                }
            assertTrue(ex.message.orEmpty().contains("EBUSY"))
            assertEquals(listOf("seal"), ebusyEvents)
        }

        // Non-EBUSY seal error.
        val einvalEvents = mutableListOf<String>()
        val einvalEngine = sealFailingEngine(real, errno = NativeConstants.EINVAL, events = einvalEvents)
        PortalBlob.createOutboundMemfd(real).use(real.fileSystem) { einvalFd ->
            val ex =
                assertFailsWith<PortalMalformedPayloadException> {
                    PortalBlob.sealOutboundMemfd(einvalFd, 0L, 1024L, einvalEngine)
                }
            assertTrue(ex.message.orEmpty().contains("errno=${NativeConstants.EINVAL}"))
            assertEquals(listOf("seal"), einvalEvents)
        }

        // Post-seal size mismatch.
        PortalBlob.createOutboundMemfd(real).use(real.fileSystem) { mismatchFd ->
            assertFailsWith<PortalMalformedPayloadException> {
                PortalBlob.sealOutboundMemfd(mismatchFd, 16L, 1024L, real)
            }
        }
    }

    @Test
    fun `decodeOutboundBytesWritten enforces exact 8-byte payload`() {
        val valid = ByteBuffer.allocate(Long.SIZE_BYTES).putLong(123456L).array()
        assertEquals(123456L, decodeOutboundBytesWritten(valid))
        assertFailsWith<PortalMalformedPayloadException> { decodeOutboundBytesWritten(ByteArray(0)) }
        assertFailsWith<PortalMalformedPayloadException> { decodeOutboundBytesWritten(ByteArray(4)) }
        assertFailsWith<PortalMalformedPayloadException> { decodeOutboundBytesWritten(ByteArray(9)) }
    }

    @Test
    fun `callWithOutboundMemfd retires slot on EBUSY and transfers sealed blob on success`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val payload = ByteArray(1024) { it.toByte() }
        val real = LinuxNative.snapshot()

        // Happy path through real Unix socketpair + PortalChannel.
        withPairedBrokerContext(tempDir, "outbound-ok") { context, peer, _, recycled ->
            val worker =
                startPeerThread("peer-ok") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        caps.single().borrow { fd ->
                            val writeFlags = real.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("F_GETFL")
                            assertEquals(0L, writeFlags and NativeConstants.O_NONBLOCK)
                            NativeArena.ofConfined().use { arena ->
                                val scratch = arena.allocate(payload.size.toLong())
                                ManagedSegment.copy(payload, 0, scratch, 0L, payload.size)
                                real.memory.write(fd, scratch, payload.size.toLong()).getOrThrow("write")
                            }
                        }
                        val reply = ByteBuffer.allocate(Long.SIZE_BYTES).putLong(payload.size.toLong()).array()
                        peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(reply), 0))
                    } finally {
                        Capability.closeAll(caps)
                    }
                }
            callWithOutboundMemfd(
                context = context,
                method = PortalMethod.Echo,
                payload = ByteArray(0),
                deadline = Deadline.afterMillis(5_000L),
                maxBulkOutputBytes = 4096L,
                engine = real,
            ).use { blob ->
                assertEquals(payload.size.toLong(), blob.sizeBytes)
                val read = ByteArray(payload.size)
                blob.asReadOnlyByteBuffer().get(read)
                assertContentEquals(payload, read)
            }
            worker.join(2_000L)
            assertEquals(null, recycled.get())
        }

        // EBUSY retires worker immediately.
        val ebusyEngine = sealFailingEngine(real, errno = EBUSY_ERRNO, events = mutableListOf())
        withPairedBrokerContext(tempDir, "outbound-ebusy") { context, peer, _, recycled ->
            val worker =
                startPeerThread("peer-ebusy") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        val reply = ByteBuffer.allocate(Long.SIZE_BYTES).putLong(0L).array()
                        peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(reply), 0))
                    } finally {
                        Capability.closeAll(caps)
                    }
                }
            assertFailsWith<PortalMalformedPayloadException> {
                callWithOutboundMemfd(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(5_000L),
                    maxBulkOutputBytes = 4096L,
                    engine = ebusyEngine,
                )
            }
            worker.join(2_000L)
            assertEquals(RecycleReason.WORKER_FAILURE, recycled.get())
        }
    }

    @Test
    fun `callWithOutboundPipe drains concurrently, rejects overflow, and propagates poll and read errors`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val real = LinuxNative.snapshot()
        val data = ByteArray(256 * 1024) { (it * 7 + 1).toByte() }

        withPairedBrokerContext(tempDir, "pipe-ok") { context, peer, _, recycled ->
            val worker =
                startPeerThread("peer-pipe-ok") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        caps.single().borrow { fd ->
                            val writeFlags = real.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("F_GETFL")
                            assertEquals(0L, writeFlags and NativeConstants.O_NONBLOCK)
                            NativeArena.ofConfined().use { arena ->
                                val scratch = arena.allocate(data.size.toLong())
                                ManagedSegment.copy(data, 0, scratch, 0L, data.size)
                                writeAll(real, fd, scratch, data.size)
                            }
                        }
                    } finally {
                        Capability.closeAll(caps)
                    }
                    peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(42)), 0))
                }
            val sink = ByteArrayOutputStream()
            val outcome =
                callWithOutboundPipe(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(5_000L),
                    sink = sink,
                    maxBytes = data.size.toLong(),
                    engine = real,
                ) { it[0] }
            worker.join(2_000L)
            assertEquals(42.toByte(), outcome.reply)
            assertEquals(data.size.toLong(), outcome.bytesStreamed)
            assertContentEquals(data, sink.toByteArray())
            assertEquals(null, recycled.get())
        }

        // Overflow retires worker.
        withPairedBrokerContext(tempDir, "pipe-overflow") { context, peer, _, recycled ->
            val worker =
                startPeerThread("peer-pipe-overflow") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        caps.single().borrow { fd ->
                            val writeFlags = real.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("F_GETFL")
                            assertEquals(0L, writeFlags and NativeConstants.O_NONBLOCK)
                            NativeArena.ofConfined().use { arena ->
                                val scratch = arena.allocate(128L)
                                writeAll(real, fd, scratch, 128)
                            }
                        }
                    } finally {
                        Capability.closeAll(caps)
                    }
                    peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0))
                }
            assertFailsWith<PortalMalformedPayloadException> {
                callWithOutboundPipe(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(5_000L),
                    sink = ByteArrayOutputStream(),
                    maxBytes = 64L,
                    engine = real,
                ) { it }
            }
            worker.join(2_000L)
            assertEquals(RecycleReason.WORKER_FAILURE, recycled.get())
        }

        // Poll error propagates fail-closed.
        val pollErrEngine =
            object : NativeEngine by real {
                override val raw: RawSyscallOperations =
                    object : RawSyscallOperations by real.raw {
                        override fun poll(
                            fds: ManagedSegment,
                            nfds: Long,
                            timeout: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
                    }
            }
        withPairedBrokerContext(tempDir, "pipe-poll-err") { context, peer, _, recycled ->
            val worker =
                startPeerThread("peer-poll-err") {
                    val (_, caps) = peer.receive(5_000L)
                    Capability.closeAll(caps)
                    peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0))
                }
            assertFailsWith<PortalCallException> {
                callWithOutboundPipe(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(5_000L),
                    sink = ByteArrayOutputStream(),
                    maxBytes = 1024L,
                    engine = pollErrEngine,
                ) { it }
            }
            worker.join(2_000L)
            assertEquals(RecycleReason.WORKER_FAILURE, recycled.get())
        }

        // Read error propagates fail-closed.
        val readErrEngine =
            object : NativeEngine by real {
                override val memory: NativeMemory =
                    object : NativeMemory by real.memory {
                        override fun read(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            buf: ManagedSegment,
                            count: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
                    }
            }
        withPairedBrokerContext(tempDir, "pipe-read-err") { context, peer, _, recycled ->
            val worker =
                startPeerThread("peer-read-err") {
                    val (_, caps) = peer.receive(5_000L)
                    Capability.closeAll(caps)
                    peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0))
                }
            assertFailsWith<PortalCallException> {
                callWithOutboundPipe(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(5_000L),
                    sink = ByteArrayOutputStream(),
                    maxBytes = 1024L,
                    engine = readErrEngine,
                ) { it }
            }
            worker.join(2_000L)
            assertEquals(RecycleReason.WORKER_FAILURE, recycled.get())
        }
    }

    @Test
    fun `callWithOutboundPipe aborts fast on overflow past pipe buffer and validates before decodeReply and on RemoteError`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val real = LinuxNative.snapshot()

        // Overflow past maxBytes + 128 KiB (> 64 KiB pipe buffer) with a 30s deadline fails fast as WORKER_FAILURE,
        // never invoking caller decodeReply.
        withPairedBrokerContext(tempDir, "pipe-fast-overflow") { context, peer, _, recycled ->
            val maxBytes = 16 * 1024L
            val floodSize = (maxBytes + 128 * 1024L).toInt()
            val decodeCalled = AtomicBoolean(false)
            val worker =
                startPeerThread("peer-fast-overflow") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        caps.single().borrow { fd ->
                            val writeFlags = real.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("F_GETFL")
                            assertEquals(0L, writeFlags and NativeConstants.O_NONBLOCK)
                            NativeArena.ofConfined().use { arena ->
                                val scratch = arena.allocate(floodSize.toLong())
                                writeAllAllowingEpipe(real, fd, scratch, floodSize)
                            }
                        }
                    } finally {
                        Capability.closeAll(caps)
                    }
                    // Do not send a reply: broker must abort immediately on drain overflow rather than waiting 30s.
                }
            val startNanos = System.nanoTime()
            assertFailsWith<PortalMalformedPayloadException> {
                callWithOutboundPipe(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(30_000L),
                    sink = ByteArrayOutputStream(),
                    maxBytes = maxBytes,
                    engine = real,
                ) {
                    decodeCalled.set(true)
                    it
                }
            }
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
            worker.join(2_000L)
            assertFalse(decodeCalled.get(), "decodeReply must not run after outbound pipe overflow")
            assertTrue(elapsedMs < 5_000L, "Expected fast overflow abort (<5s), took ${elapsedMs}ms")
            assertEquals(RecycleReason.WORKER_FAILURE, recycled.get())
        }

        // RemoteError must still validate drain overflow and retire the worker.
        withPairedBrokerContext(tempDir, "pipe-remote-error-overflow") { context, peer, _, recycled ->
            val worker =
                startPeerThread("peer-remote-error-overflow") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        caps.single().borrow { fd ->
                            val writeFlags = real.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("F_GETFL")
                            assertEquals(0L, writeFlags and NativeConstants.O_NONBLOCK)
                            NativeArena.ofConfined().use { arena ->
                                val scratch = arena.allocate(128L)
                                writeAll(real, fd, scratch, 128)
                            }
                        }
                    } finally {
                        Capability.closeAll(caps)
                    }
                    val errBytes = PortalRemoteFailureCodec.encode(PortalRemoteFailure("java.lang.IllegalStateException", "boom"))
                    peer.send(PortalFrame(PortalKind.Error, 1, PortalMethod.Echo, PortalPayload.wrapOwned(errBytes), 0))
                }
            assertFailsWith<PortalMalformedPayloadException> {
                callWithOutboundPipe(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(5_000L),
                    sink = ByteArrayOutputStream(),
                    maxBytes = 64L,
                    engine = real,
                ) { it }
            }
            worker.join(2_000L)
            assertEquals(RecycleReason.WORKER_FAILURE, recycled.get())
        }
    }

    @Test
    fun `callWithOutboundPipe retries EAGAIN and rethrows fatal Error from reader thread`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val real = LinuxNative.snapshot()

        // EAGAIN on non-blocking readEnd retries cleanly without failing.
        val injectedEagain = AtomicBoolean(false)
        val eagainEngine =
            object : NativeEngine by real {
                override val memory: NativeMemory =
                    object : NativeMemory by real.memory {
                        override fun read(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            buf: ManagedSegment,
                            count: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                            if (injectedEagain.compareAndSet(false, true)) {
                                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                            } else {
                                real.memory.read(fd, buf, count)
                            }
                    }
            }
        withPairedBrokerContext(tempDir, "pipe-eagain") { context, peer, _, recycled ->
            val payload = byteArrayOf(1, 2, 3, 4)
            val worker =
                startPeerThread("peer-eagain") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        caps.single().borrow { fd ->
                            val writeFlags = real.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("F_GETFL")
                            assertEquals(0L, writeFlags and NativeConstants.O_NONBLOCK)
                            NativeArena.ofConfined().use { arena ->
                                val scratch = arena.allocate(payload.size.toLong())
                                ManagedSegment.copy(payload, 0, scratch, 0L, payload.size)
                                writeAll(real, fd, scratch, payload.size)
                            }
                        }
                    } finally {
                        Capability.closeAll(caps)
                    }
                    peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(7)), 0))
                }
            val sink = ByteArrayOutputStream()
            val outcome =
                callWithOutboundPipe(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = ByteArray(0),
                    deadline = Deadline.afterMillis(5_000L),
                    sink = sink,
                    maxBytes = 64L,
                    engine = eagainEngine,
                ) { it[0] }
            worker.join(2_000L)
            assertTrue(injectedEagain.get())
            assertEquals(7.toByte(), outcome.reply)
            assertContentEquals(payload, sink.toByteArray())
            assertEquals(null, recycled.get())
        }

        // Fatal Error from reader thread rethrows directly (not wrapped in PortalCallException).
        val fatalSink =
            object : OutputStream() {
                override fun write(b: Int): Unit = throw AssertionError("fatal sink failure")

                override fun write(
                    b: ByteArray,
                    off: Int,
                    len: Int,
                ): Unit = throw AssertionError("fatal sink failure")
            }
        withPairedBrokerContext(tempDir, "pipe-fatal-error") { context, peer, _, _ ->
            val worker =
                startPeerThread("peer-fatal-error") {
                    val (_, caps) = peer.receive(5_000L)
                    try {
                        caps.single().borrow { fd ->
                            val writeFlags = real.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("F_GETFL")
                            assertEquals(0L, writeFlags and NativeConstants.O_NONBLOCK)
                            NativeArena.ofConfined().use { arena ->
                                val scratch = arena.allocate(16L)
                                writeAll(real, fd, scratch, 16)
                            }
                        }
                    } finally {
                        Capability.closeAll(caps)
                    }
                    peer.send(PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0))
                }
            val thrown =
                assertFailsWith<AssertionError> {
                    callWithOutboundPipe(
                        context = context,
                        method = PortalMethod.Echo,
                        payload = ByteArray(0),
                        deadline = Deadline.afterMillis(5_000L),
                        sink = fatalSink,
                        maxBytes = 1024L,
                        engine = real,
                    ) { it }
                }
            worker.join(2_000L)
            assertEquals("fatal sink failure", thrown.message)
        }
    }

    private fun sealFailingEngine(
        delegate: NativeEngine,
        errno: Int,
        events: MutableList<String>,
    ): NativeEngine =
        object : NativeEngine by delegate {
            override val fileSystem: NativeFileSystem =
                object : NativeFileSystem by delegate.fileSystem {
                    override fun fcntlAddSeals(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        seals: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        events += "seal"
                        return LinuxNative.SyscallResult.Error(errno, -1L)
                    }

                    override fun fstat(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        statBuf: ManagedSegment,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        events += "fstat"
                        return delegate.fileSystem.fstat(fd, statBuf)
                    }
                }
        }

    private fun withPairedBrokerContext(
        tempDir: Path,
        name: String,
        block: (BrokerCallContext, PortalChannel, WorkerSlot, AtomicReference<RecycleReason?>) -> Unit,
    ) {
        val sockPath = tempDir.resolve("$name.sock").toString()
        val server = RealSocketManager.createUnixServer(sockPath)
        try {
            val clientFd = RealSocketManager.connect(sockPath)
            val serverFd = RealSocketManager.accept(server)
            PortalChannel(clientFd, RealSocketManager).retireAfter { brokerChannel ->
                PortalChannel(serverFd, RealSocketManager).retireAfter { peerChannel ->
                    val slot =
                        WorkerSlot(
                            process = StubLaunchHandle,
                            channel = brokerChannel,
                            server = null,
                            pump = PortalWorkerOutput(ByteArrayInputStream(ByteArray(0))),
                            direct = null,
                        )
                    val recycled = AtomicReference<RecycleReason?>()
                    val context =
                        BrokerCallContext(
                            broker = ProcessBroker(),
                            policy = PortalBrokerPolicy(),
                            nextId = AtomicInteger(1),
                            checkoutWorker = { slot },
                            returnToPoolOrDestroy = {},
                            scheduleRecycle = { _, reason -> recycled.set(reason) },
                            destroySlotNow = { true },
                            captureCrashReportNow = {},
                            recordTiming = {},
                        )
                    try {
                        block(context, peerChannel, slot, recycled)
                    } finally {
                        context.broker.close()
                    }
                }
            }
        } finally {
            server.close(LinuxNative.fileSystem)
            Files.deleteIfExists(Path.of(sockPath))
        }
    }

    private fun startPeerThread(
        name: String,
        action: () -> Unit,
    ): Thread =
        Thread
            .ofPlatform()
            .daemon(true)
            .name(name)
            .start(action)

    private fun writeAll(
        engine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        scratch: ManagedSegment,
        totalBytes: Int,
    ) {
        var written = 0
        while (written < totalBytes) {
            val remaining = (totalBytes - written).toLong()
            val slice = if (written == 0) scratch else scratch.asSlice(written.toLong(), remaining)
            val count =
                engine.memory
                    .write(fd, slice, remaining)
                    .getOrThrow("write")
                    .toInt()
            written += count
        }
    }

    private fun writeAllAllowingEpipe(
        engine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        scratch: ManagedSegment,
        totalBytes: Int,
    ): Boolean {
        var written = 0
        while (written < totalBytes) {
            val remaining = (totalBytes - written).toLong()
            val slice = if (written == 0) scratch else scratch.asSlice(written.toLong(), remaining)
            when (val result = engine.memory.write(fd, slice, remaining)) {
                is LinuxNative.SyscallResult.Success -> written += result.value.toInt()
                is LinuxNative.SyscallResult.Error -> {
                    if (result.errno == NativeConstants.EPIPE) return false
                    if (result.errno == NativeConstants.EINTR) continue
                    result.getOrThrow("write")
                }
            }
        }
        return true
    }

    private object StubLaunchHandle : PortalWorkerLaunchHandle {
        override val brokerPid: Long = 1L
        override val workerPid: Long = 1L
        override val isolatedIdentity: PortalIsolatedLaunchIdentity? = null
        override val isAlive: Boolean = true
        override val output: InputStream = ByteArrayInputStream(ByteArray(0))

        override fun exitCodeOrNull(): Int? = null

        override fun terminate(deadline: Deadline?) = Unit

        override fun awaitExit(
            timeout: Long,
            unit: TimeUnit,
        ): Boolean = true
    }

    private companion object {
        const val EBUSY_ERRNO = 16
    }
}
