package dev.mazewall.portal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.portal.spi.openGrantedRead
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.ReadOnlyBufferException
import java.nio.channels.ClosedChannelException
import java.nio.channels.NonWritableChannelException
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CapabilityViewsTest {
    @Test
    fun `sizeBytes reports exact file length without moving descriptor offset`(
        @TempDir dir: Path,
    ) {
        val payload = ByteArray(70_000) { (it and 0xFF).toByte() }
        Files.write(dir.resolve("data.bin"), payload)
        Files.write(dir.resolve("empty.bin"), ByteArray(0))

        openGrantedRead(dir, "empty.bin").use { empty ->
            assertEquals(0L, empty.sizeBytes())
        }

        openGrantedRead(dir, "data.bin").use { grant ->
            val first = ByteArray(5)
            assertEquals(5, grant.read(first))
            assertEquals(payload.size.toLong(), grant.sizeBytes())
            val next = ByteArray(5)
            assertEquals(5, grant.read(next))
            assertContentEquals(payload.copyOfRange(0, 5), first)
            assertContentEquals(payload.copyOfRange(5, 10), next)
        }
    }

    @Test
    fun `asInputStream handles unsigned bytes, large buffers, skip, and minus-one EOF`(
        @TempDir dir: Path,
    ) {
        val payload = ByteArray(150_000) { index ->
            when (index) {
                0 -> 0x00.toByte()
                1 -> 0x7F.toByte()
                2 -> 0x80.toByte()
                3 -> 0xFF.toByte()
                else -> ((index * 31 + 7) and 0xFF).toByte()
            }
        }
        Files.write(dir.resolve("stream.bin"), payload)

        openGrantedRead(dir, "stream.bin").use { grant ->
            grant.asInputStream().use { stream ->
                assertEquals(0x00, stream.read())
                assertEquals(0x7F, stream.read())
                assertEquals(0x80, stream.read())
                assertEquals(0xFF, stream.read())
                assertEquals(0L, stream.skip(0L))
                assertEquals(0L, stream.skip(-10L))
                assertEquals(1_000L, stream.skip(1_000L))

                val largeBuf = ByteArray(128 * 1024)
                assertEquals(0, stream.read(largeBuf, 0, 0))
                val out = ByteArrayOutputStream()
                while (true) {
                    val count = stream.read(largeBuf, 0, largeBuf.size)
                    if (count == -1) break
                    assertTrue(count > 0, "InputStream.read must never return 0 for len > 0")
                    out.write(largeBuf, 0, count)
                }
                assertContentEquals(payload.copyOfRange(1_004, payload.size), out.toByteArray())
                assertEquals(-1, stream.read())
                assertEquals(-1, stream.read(largeBuf, 0, largeBuf.size))
                assertEquals(0L, stream.skip(128L))
            }
            // Closing the view must not close the owning ReadFd.
            assertEquals(payload.size.toLong(), grant.sizeBytes())
        }
    }

    @Test
    fun `asInputStream skip past EOF returns exact remaining bytes`(
        @TempDir dir: Path,
    ) {
        Files.write(dir.resolve("short.bin"), byteArrayOf(1, 2, 3, 4, 5))
        openGrantedRead(dir, "short.bin").use { grant ->
            grant.asInputStream().use { stream ->
                assertEquals(2, stream.read(ByteArray(2)))
                assertEquals(3L, stream.skip(100L))
                assertEquals(-1, stream.read())
            }
        }
    }

    @Test
    fun `asSeekableByteChannel reads zip EOCD at EOF via pread without moving host offset`(
        @TempDir dir: Path,
    ) {
        val zipPath = dir.resolve("archive.zip")
        val entryData = ByteArray(90_000) { (it and 0x7F).toByte() }
        ZipOutputStream(Files.newOutputStream(zipPath)).use { zip ->
            zip.putNextEntry(ZipEntry("payload.bin"))
            zip.write(entryData)
            zip.closeEntry()
        }
        val zipBytes = Files.readAllBytes(zipPath)

        openGrantedRead(dir, "archive.zip").use { grant ->
            // Advance shared kernel file offset to byte 2.
            val prefix = ByteArray(2)
            assertEquals(2, grant.read(prefix))
            assertContentEquals(byteArrayOf('P'.code.toByte(), 'K'.code.toByte()), prefix)

            grant.asSeekableByteChannel().use { channel ->
                assertTrue(channel.isOpen)
                assertEquals(zipBytes.size.toLong(), channel.size())
                assertEquals(0L, channel.position())

                // Seek to ZIP End-Of-Central-Directory record (last 22 bytes, no comment).
                val eocdPos = zipBytes.size.toLong() - 22L
                channel.position(eocdPos)
                assertEquals(eocdPos, channel.position())

                val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
                assertEquals(22, channel.read(eocd))
                eocd.flip()
                assertEquals(0x06054b50, eocd.int)
                assertEquals(zipBytes.size.toLong(), channel.position())
                assertEquals(-1, channel.read(ByteBuffer.allocate(8)))

                // Read backwards across > 64 KiB in a single channel.read call.
                channel.position(0L)
                val full = ByteBuffer.allocate(zipBytes.size)
                assertEquals(zipBytes.size, channel.read(full))
                assertContentEquals(zipBytes, full.array())

                // Read-only channel checks and edge cases.
                assertEquals(0, channel.read(ByteBuffer.allocate(0)))
                assertFailsWith<IllegalArgumentException> { channel.position(-1L) }
                assertFailsWith<ReadOnlyBufferException> { channel.read(ByteBuffer.allocate(4).asReadOnlyBuffer()) }
                assertFailsWith<NonWritableChannelException> { channel.write(ByteBuffer.allocate(4)) }
                assertFailsWith<NonWritableChannelException> { channel.truncate(0L) }

                channel.position(zipBytes.size.toLong() + 10L)
                assertEquals(-1, channel.read(ByteBuffer.allocate(4)))
            }

            // Host descriptor offset must still be at byte 2 (ZIP local header version bytes).
            val after = ByteArray(2)
            assertEquals(2, grant.read(after))
            assertContentEquals(zipBytes.copyOfRange(2, 4), after)
        }
    }

    @Test
    fun `asSeekableByteChannel reports closed when view or ReadFd closes`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("file.txt"), "hello")

        openGrantedRead(dir, "file.txt").use { grant ->
            val channel = grant.asSeekableByteChannel()
            channel.close()
            assertFalse(channel.isOpen)
            assertFailsWith<ClosedChannelException> { channel.position() }
            assertFailsWith<ClosedChannelException> { channel.position(0L) }
            assertFailsWith<ClosedChannelException> { channel.size() }
            assertFailsWith<ClosedChannelException> { channel.read(ByteBuffer.allocate(4)) }
            // ReadFd itself remains open after closing the view.
            assertEquals(5L, grant.sizeBytes())
        }

        val grant = openGrantedRead(dir, "file.txt")
        val channel = grant.asSeekableByteChannel()
        grant.close()
        assertFalse(channel.isOpen)
        assertFailsWith<ClosedChannelException> { channel.position() }
        assertFailsWith<ClosedChannelException> { channel.position(0L) }
        assertFailsWith<ClosedChannelException> { channel.size() }
        assertFailsWith<ClosedChannelException> { channel.read(ByteBuffer.allocate(0)) }
        assertFailsWith<ClosedChannelException> { channel.read(ByteBuffer.allocate(4)) }
    }

    @Test
    fun `asReadOnlyByteBuffer maps read-only bytes, skips mmap for empty files, and unmaps on close`(
        @TempDir dir: Path,
    ) {
        val payload = "mazewall-readonly-mmap-view".encodeToByteArray()
        Files.write(dir.resolve("mapped.bin"), payload)
        Files.write(dir.resolve("empty.bin"), ByteArray(0))

        val prevAudit = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        val baseline = NativeMapping.snapshotLive().map { it.id }.toSet()
        val arenaBaseline = NativeArena.snapshotLive().map { it.id }.toSet()
        try {
            val real = LinuxNative.snapshot()
            var mmapCalls = 0
            val spyEngine = object : NativeEngine by real {
                override val fileSystem = object : NativeFileSystem by real.fileSystem {
                    override fun mmap(
                        addr: Long,
                        length: Long,
                        prot: MmapProt,
                        flags: MmapFlags,
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        offset: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        mmapCalls++
                        return real.fileSystem.mmap(addr, length, prot, flags, fd, offset)
                    }
                }
            }

            openGrantedRead(dir, "empty.bin", provenance = null, engine = spyEngine).use { empty ->
                val buffer = empty.asReadOnlyByteBuffer()
                assertTrue(buffer.isReadOnly)
                assertEquals(0, buffer.remaining())
                assertEquals(0, mmapCalls, "0-byte file must never invoke mmap")
                assertFailsWith<ReadOnlyBufferException> { buffer.put(0) }
            }

            val exportedView: ByteBuffer
            openGrantedRead(dir, "mapped.bin", provenance = null, engine = spyEngine).use { grant ->
                val first = grant.asReadOnlyByteBuffer()
                val second = grant.asReadOnlyByteBuffer()
                exportedView = second
                assertEquals(1, mmapCalls, "repeated calls should reuse the single NativeMapping")
                assertTrue(first.isReadOnly)
                assertTrue(second.isReadOnly)
                assertFailsWith<ReadOnlyBufferException> { first.put(0) }
                val actual = ByteArray(first.remaining())
                first.get(actual)
                assertContentEquals(payload, actual)
                assertEquals(0, second.position(), "each view must have an independent cursor")
                assertEquals(payload.size, second.remaining())
                assertTrue(NativeMapping.snapshotLive().any { it.id !in baseline })
            }

            assertFailsWith<IllegalStateException>("reading ByteBuffer after ReadFd.close() must fail safely instead of SIGSEGV") {
                exportedView.get()
            }
            assertFailsWith<IllegalStateException> {
                exportedView.get(ByteArray(1))
            }

            val leaked = NativeMapping.snapshotLive().filter { it.id !in baseline }
            assertEquals(emptyList(), leaked, "closing ReadFd must unmap NativeMapping with zero leaks")
            val leakedArenas = NativeArena.snapshotLive().filter { it.id !in arenaBaseline }
            assertEquals(emptyList(), leakedArenas, "closing ReadFd must close view NativeArena with zero leaks")
        } finally {
            if (prevAudit == null) {
                System.clearProperty("mazewall.leakAudit")
            } else {
                System.setProperty("mazewall.leakAudit", prevAudit)
            }
        }
    }

    @Test
    fun `asReadOnlyByteBuffer rejects non-regular zero-sized file without calling mmap`(
        @TempDir dir: Path,
    ) {
        Files.write(dir.resolve("placeholder.bin"), ByteArray(0))
        val real = LinuxNative.snapshot()
        var reportFifo = false
        var mmapCalls = 0
        val spyEngine = object : NativeEngine by real {
            override val fileSystem = object : NativeFileSystem by real.fileSystem {
                override fun fstat(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    statBuf: ManagedSegment,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val result = real.fileSystem.fstat(fd, statBuf)
                    if (reportFifo && result is LinuxNative.SyscallResult.Success) {
                        statBuf.writeInt(Layouts.STAT_MODE_OFFSET, 0x1000 or 0b110_100_100) // S_IFIFO
                        statBuf.writeLong(Layouts.STAT_SIZE_OFFSET, 0L)
                    }
                    return result
                }

                override fun mmap(
                    addr: Long,
                    length: Long,
                    prot: MmapProt,
                    flags: MmapFlags,
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    offset: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    mmapCalls++
                    return real.fileSystem.mmap(addr, length, prot, flags, fd, offset)
                }
            }
        }

        openGrantedRead(dir, "placeholder.bin", provenance = null, engine = spyEngine).use { grant ->
            reportFifo = true
            assertFailsWith<IllegalArgumentException> { grant.asReadOnlyByteBuffer() }
            assertEquals(0, mmapCalls, "non-regular file must fail closed before mmap")
        }
    }

    @Test
    fun `failed munmap still closes fd and retries unmap without double-closing fd`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("retry.bin"), "retry-unmap")
        val prevAudit = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        val baseline = NativeMapping.snapshotLive().map { it.id }.toSet()
        try {
            val real = LinuxNative.snapshot()
            val munmapNr = Arch.current()[Syscall.MUNMAP].toLong()
            var munmapAttempts = 0
            var closeAttempts = 0
            val faultyEngine = object : NativeEngine by real {
                override val fileSystem = object : NativeFileSystem by real.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        closeAttempts++
                        return real.fileSystem.close(fd)
                    }
                }
                override val raw = object : RawSyscallOperations by real.raw {
                    override fun syscall(
                        nr: Long,
                        a1: NativeArg,
                        a2: NativeArg,
                        a3: NativeArg,
                        a4: NativeArg,
                        a5: NativeArg,
                        a6: NativeArg,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (nr == munmapNr && ++munmapAttempts == 1) {
                            return LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                        }
                        return real.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
                }
            }

            val grant = openGrantedRead(dir, "retry.bin", provenance = null, engine = faultyEngine)
            var grantClosed = false
            try {
                val grantFdNumber = grant.borrow { it.value }
                closeAttempts = 0
                val view = grant.asReadOnlyByteBuffer()
                assertEquals(11, view.remaining())
                assertFailsWith<RuntimeException> { grant.close() }
                assertFailsWith<IllegalStateException> { view.get() }
                assertEquals(1, munmapAttempts)
                assertEquals(1, closeAttempts, "grant fd $grantFdNumber must close once even if munmap fails")
                assertFalse(grant.isRetired)

                // Retry unmaps the mapping without re-closing the retired FD integer.
                grant.close()
                grantClosed = true
                assertEquals(2, munmapAttempts)
                assertEquals(1, closeAttempts)
                assertTrue(grant.isRetired)
                assertEquals(emptyList(), NativeMapping.snapshotLive().filter { it.id !in baseline })
            } finally {
                if (!grantClosed) {
                    grant.close()
                }
            }
        } finally {
            if (prevAudit == null) {
                System.clearProperty("mazewall.leakAudit")
            } else {
                System.setProperty("mazewall.leakAudit", prevAudit)
            }
        }
    }
}
