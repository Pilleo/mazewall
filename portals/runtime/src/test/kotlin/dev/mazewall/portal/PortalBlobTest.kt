@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.encodeOutboundBlob
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.nio.ReadOnlyBufferException
import java.util.Locale
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PortalBlobTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `fromBytes round-trips read-only buffer and stream and enforces immutability seals`() {
        assumeTrue(isLinux)
        val payload = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 100) { (it * 31 + 7).toByte() }
        val requiredSeals =
            NativeConstants.F_SEAL_SEAL or
                NativeConstants.F_SEAL_SHRINK or
                NativeConstants.F_SEAL_GROW or
                NativeConstants.F_SEAL_WRITE
        val recorder = RecordingEngine()

        PortalBlob.fromBytes(payload, recorder).use { blob ->
            assertEquals(payload.size.toLong(), blob.sizeBytes)
            val buffer = blob.asReadOnlyByteBuffer()
            assertTrue(buffer.isReadOnly)
            assertFailsWith<ReadOnlyBufferException> { buffer.put(0, 0) }
            val actual = ByteArray(payload.size)
            buffer.get(actual)
            assertContentEquals(payload, actual)

            blob.asInputStream().use { stream ->
                assertContentEquals(payload, stream.readBytes())
            }

            val fd = FileDescriptor.memfd(recorder.lastMemfdInt)
            val seals = recorder.fileSystem
                .fcntlGetSeals(fd)
                .getOrThrow("F_GET_SEALS")
                .toInt()
            assertEquals(requiredSeals, seals and requiredSeals)

            NativeArena.ofConfined().use { arena ->
                val scratch = arena.allocate(4L)
                val writeResult = recorder.memory.write(fd, scratch, 4L)
                assertEquals(NativeConstants.EPERM, assertIs<LinuxNative.SyscallResult.Error<*>>(writeResult).errno)
            }
            val mmapWrite =
                recorder.fileSystem.mmap(
                    addr = 0L,
                    length = 4096L,
                    prot = MmapProt(NativeConstants.PROT_READ or NativeConstants.PROT_WRITE),
                    flags = MmapFlags(MAP_SHARED),
                    fd = fd,
                    offset = 0L,
                )
            assertEquals(NativeConstants.EPERM, assertIs<LinuxNative.SyscallResult.Error<*>>(mmapWrite).errno)
        }
    }

    @Test
    fun `empty blob stays inline with zero memfd and mmap syscalls`() {
        assumeTrue(isLinux)
        val recorder = RecordingEngine()

        PortalBlob.fromBytes(ByteArray(0), recorder).use { blob ->
            assertEquals(0L, blob.sizeBytes)
            assertTrue(blob.isInline)
            val buffer = blob.asReadOnlyByteBuffer()
            assertTrue(buffer.isReadOnly)
            assertEquals(0, buffer.remaining())
            assertEquals(0, recorder.mmapCount)

            blob.asInputStream().use { stream ->
                assertEquals(-1, stream.read())
                assertEquals(-1, stream.read(ByteArray(4), 0, 4))
            }
        }
        assertEquals(0, recorder.closeCount)
    }

    @OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
    @Test
    fun `fromStream inside supportsFdTransfer=false WorkerScope rejects exact MAX_PAYLOAD_BYTES + 1 bytes`() {
        val overByOne = ByteArray(PortalCodec.MAX_PAYLOAD_BYTES + 1)
        val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = false)
        try {
            PortalAuxiliaryDescriptors.withScope(scope) {
                val failure =
                    assertFailsWith<PortalCallException> {
                        PortalBlob
                            .fromStream(
                                ByteArrayInputStream(overByOne),
                                maxBytes = PortalCodec.MAX_PAYLOAD_BYTES.toLong() + 1_024L,
                            ).close()
                    }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
                assertTrue(failure.message.orEmpty().contains("${PortalCodec.MAX_PAYLOAD_BYTES}"))
            }
        } finally {
            scope.close()
        }
    }

    @OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
    @Test
    fun `encodeOutboundBlob fails closed on already-closed OutboundWritten PortalBlob`() {
        assumeTrue(isLinux)
        val payload = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 16) { it.toByte() }
        val masterFd = PortalBlob.createOutboundMemfd()
        try {
            val workerSlot =
                LinuxNative.raw
                    .fcntl(masterFd, NativeConstants.F_DUPFD_CLOEXEC, 0)
                    .getFdOrThrow("dup outbound memfd slot", FileDescriptorRole.Granted)
                    .let(Capability::readFd)
            workerSlot.use { slot ->
                val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = true)
                try {
                    scope.bindOutboundSlot(slot)
                    PortalAuxiliaryDescriptors.withScope(scope) {
                        val blob = PortalBlob.fromStream(ByteArrayInputStream(payload), payload.size.toLong())
                        assertTrue(blob.isOutboundWrittenTo(slot))
                        blob.close()
                        val failure =
                            assertFailsWith<IllegalStateException> {
                                encodeOutboundBlob(slot, blob)
                            }
                        assertTrue(failure.message.orEmpty().contains("closed"))
                    }
                } finally {
                    scope.close()
                }
            }
        } finally {
            LinuxNative.fileSystem.close(masterFd)
        }
    }

    @Test
    fun `fromStream handles zero maxBytes for empty and overflowing streams without leaking fd`() {
        assumeTrue(isLinux)
        val recorder = RecordingEngine()

        PortalBlob.fromStream(ByteArrayInputStream(ByteArray(0)), 0L, recorder).use { empty ->
            assertEquals(0L, empty.sizeBytes)
            assertTrue(empty.isInline)
        }
        assertEquals(0, recorder.closeCount)

        val failure =
            assertFailsWith<PortalCallException> {
                PortalBlob.fromStream(ByteArrayInputStream(byteArrayOf(1)), 0L, recorder)
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
        assertEquals(0, recorder.closeCount)
    }

    @Test
    fun `fromStream enforces exact limit, rejects overflow and negative limit, skips zero reads, and leaves source open`() {
        assumeTrue(isLinux)
        val recorder = RecordingEngine()

        assertFailsWith<IllegalArgumentException> {
            PortalBlob.fromStream(ByteArrayInputStream(ByteArray(0)), -1L, recorder)
        }

        val data = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 16) { (it * 7 + 3).toByte() }
        val source = ZeroReadCloseTrackingStream(data)
        PortalBlob.fromStream(source, data.size.toLong(), recorder).use { blob ->
            assertFalse(blob.isInline)
            assertEquals(data.size.toLong(), blob.sizeBytes)
            assertContentEquals(data, blob.asInputStream().use { it.readBytes() })
            assertFalse(source.closed)
        }

        val overflowSource = ZeroReadCloseTrackingStream(data + byteArrayOf(0x7f))
        val overflow =
            assertFailsWith<PortalCallException> {
                PortalBlob.fromStream(overflowSource, data.size.toLong(), recorder)
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, overflow.evidence)
        assertFalse(overflowSource.closed)
        assertEquals(2, recorder.closeCount)
    }

    @Test
    fun `asInputStream views maintain independent cursors and closing one preserves owner`() {
        assumeTrue(isLinux)
        val data = ByteArray(16) { it.toByte() }
        PortalBlob.fromBytes(data).use { blob ->
            val first = blob.asInputStream()
            val second = blob.asInputStream()

            assertEquals(0, first.read())
            assertEquals(2L, first.skip(2L))
            assertEquals(3, first.read())

            val head = ByteArray(5)
            assertEquals(5, second.read(head, 0, head.size))
            assertContentEquals(byteArrayOf(0, 1, 2, 3, 4), head)

            first.close()
            assertFailsWith<IOException> { first.read() }

            val rest = ByteArray(11)
            assertEquals(11, second.read(rest, 0, rest.size))
            assertContentEquals(data.copyOfRange(5, 16), rest)
            assertEquals(-1, second.read())
            second.close()
        }
    }

    @Test
    fun `close unmaps before closing fd, is idempotent, and invalidates views`() {
        assumeTrue(isLinux)
        val baseline = NativeMapping.snapshotLive().map { it.id }.toSet()
        val recorder = RecordingEngine()
        val payload = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 4) { (it + 10).toByte() }
        val blob = PortalBlob.fromBytes(payload, recorder)

        val buffer = blob.asReadOnlyByteBuffer()
        assertEquals(payload[0], buffer.get(0))
        val stream = blob.asInputStream()

        blob.close()
        blob.close()

        assertEquals(1, recorder.mmapCount)
        assertEquals(1, recorder.closeCount)
        val unmapIndex = recorder.events.indexOf("munmap")
        val closeIndex = recorder.events.indexOf("close")
        assertTrue(unmapIndex in 0 until closeIndex, "expected munmap before close, got ${recorder.events}")
        assertFailsWith<IllegalStateException> { blob.asReadOnlyByteBuffer() }
        assertFailsWith<IllegalStateException> { stream.read() }
        assertFailsWith<IllegalStateException> { buffer.get(0) }
        assertEquals(emptyList(), NativeMapping.snapshotLive().filter { it.id !in baseline })
    }

    @Test
    fun `constructor rejects negative sizeBytes`() {
        assumeTrue(isLinux)
        LinuxNative.fileSystem
            .memfdCreate("mazewall-blob-neg-size", NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING)
            .getFdOrThrow("memfd_create", FileDescriptorRole.Memfd)
            .use(LinuxNative.fileSystem) { fd ->
                assertFailsWith<IllegalArgumentException> {
                    PortalBlob(fd, -1L, LinuxNative)
                }
            }
    }

    private class RecordingEngine(
        private val delegate: NativeEngine = LinuxNative.snapshot(),
    ) : NativeEngine by delegate {
        private val munmapNr = Syscall.MUNMAP.numberFor(Arch.current()).toLong()
        val events = mutableListOf<String>()
        var mmapCount = 0
        var closeCount = 0
        var lastMemfdInt = -1

        override val raw: RawSyscallOperations =
            object : RawSyscallOperations by delegate.raw {
                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val result = delegate.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                    if (nr == munmapNr) events += "munmap"
                    return result
                }
            }

        override val fileSystem: NativeFileSystem =
            object : NativeFileSystem by delegate.fileSystem {
                override fun memfdCreate(
                    name: String,
                    flags: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    delegate.fileSystem.memfdCreate(name, flags).also { result ->
                        if (result is LinuxNative.SyscallResult.Success) {
                            lastMemfdInt = result.value.toInt()
                        }
                    }

                override fun mmap(
                    addr: Long,
                    length: Long,
                    prot: MmapProt,
                    flags: MmapFlags,
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    offset: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    mmapCount++
                    events += "mmap"
                    return delegate.fileSystem.mmap(addr, length, prot, flags, fd, offset)
                }

                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    closeCount++
                    events += "close"
                    return delegate.fileSystem.close(fd)
                }
            }
    }

    private class ZeroReadCloseTrackingStream(
        bytes: ByteArray,
    ) : ByteArrayInputStream(bytes) {
        private var emittedZero = false
        var closed = false

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            if (!emittedZero) {
                emittedZero = true
                return 0
            }
            return super.read(b, off, len)
        }

        override fun close() {
            closed = true
            super.close()
        }
    }

    private companion object {
        const val MAP_SHARED = 1
    }
}
