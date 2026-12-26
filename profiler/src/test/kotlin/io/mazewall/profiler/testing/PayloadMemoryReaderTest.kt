package io.mazewall.profiler.testing

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.internal.testing.ObservedTestSyscall
import io.mazewall.profiler.internal.testing.PayloadMemoryReader
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

class PayloadMemoryReaderTest {
    @Test
    fun `reassembles scatter-gather writev iovecs up to 512 bytes, reads sendmsg msghdr, and flags TLS 0x17 0x03 records`() {
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(LinuxNative.snapshot()))
        val selfTid =
            Tid(
                LinuxNative
                    .snapshot()
                    .process
                    .gettid()
                    .value,
            )

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val part1 = "UPDATE wallet ".toByteArray(StandardCharsets.UTF_8)
                val part2 = "SET balance = 20".toByteArray(StandardCharsets.UTF_8)
                val seg1 = arena.allocate(part1.size.toLong())
                val seg2 = arena.allocate(part2.size.toLong())
                ManagedSegment.copy(part1, 0, seg1, 0L, part1.size)
                ManagedSegment.copy(part2, 0, seg2, 0L, part2.size)

                val iovArray = arena.allocate(Layouts.IOVEC.byteSize() * 2L, 8L)
                val stride = Layouts.IOVEC.byteSize()
                iovArray.writeLong(Layouts.IOVEC_BASE_OFFSET, seg1.address())
                iovArray.writeLong(Layouts.IOVEC_LEN_OFFSET, part1.size.toLong())
                iovArray.writeLong(stride + Layouts.IOVEC_BASE_OFFSET, seg2.address())
                iovArray.writeLong(stride + Layouts.IOVEC_LEN_OFFSET, part2.size.toLong())

                val writevSample = reader.readWritePayload(selfTid, ObservedTestSyscall.WRITEV, longArrayOf(5L, iovArray.address(), 2L))
                assertNotNull(writevSample)
                assertEquals("UPDATE wallet SET balance = 20", String(writevSample!!.previewBytes, StandardCharsets.UTF_8))
                assertFalse(writevSample.looksLikeTlsAppData)

                val msghdr = arena.allocate(Layouts.MSGHDR.byteSize(), 8L)
                msghdr.writeLong(Layouts.MSGHDR_IOV_OFFSET, iovArray.address())
                msghdr.writeLong(Layouts.MSGHDR_IOVLEN_OFFSET, 2L)
                val sendmsgSample = reader.readWritePayload(selfTid, ObservedTestSyscall.SENDMSG, longArrayOf(5L, msghdr.address(), 0L))
                assertNotNull(sendmsgSample)
                assertEquals("UPDATE wallet SET balance = 20", String(sendmsgSample!!.previewBytes, StandardCharsets.UTF_8))
                assertFalse(sendmsgSample.looksLikeTlsAppData)

                val tlsBytes = byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x20, 0x11, 0x22, 0x33)
                val tlsSeg = arena.allocate(tlsBytes.size.toLong())
                ManagedSegment.copy(tlsBytes, 0, tlsSeg, 0L, tlsBytes.size)
                val tlsSample = reader.readWritePayload(selfTid, ObservedTestSyscall.SENDTO, longArrayOf(5L, tlsSeg.address(), tlsBytes.size.toLong()))
                assertNotNull(tlsSample)
                assertTrue(tlsSample!!.looksLikeTlsAppData)

                val tsZero = arena.allocate(16L, 8L)
                tsZero.writeLong(0L, 0L)
                tsZero.writeLong(8L, 0L)
                assertFalse(reader.readTimespecNonZero(selfTid, tsZero.address()))

                val tsNonZero = arena.allocate(16L, 8L)
                tsNonZero.writeLong(0L, 0L)
                tsNonZero.writeLong(8L, 500_000L)
                assertTrue(reader.readTimespecNonZero(selfTid, tsNonZero.address()))

                val pathBytes = "/tmp/test.txt\u0000".toByteArray(StandardCharsets.UTF_8)
                val pathSeg = arena.allocate(pathBytes.size.toLong())
                ManagedSegment.copy(pathBytes, 0, pathSeg, 0L, pathBytes.size)
                assertEquals("/tmp/test.txt", reader.readPathOperand(selfTid, ObservedTestSyscall.OPENAT, longArrayOf(-100L, pathSeg.address(), 0L)))
            }
        }
    }

    @Test
    fun `reads pollfd arrays, select fd_sets, and open write intent including openat2 open_how`() {
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(LinuxNative.snapshot()))
        val selfTid =
            Tid(
                LinuxNative
                    .snapshot()
                    .process
                    .gettid()
                    .value,
            )
        val arch = Arch.current()

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val pollBuf = arena.allocate(Layouts.POLLFD_SIZE * 3L, 8L)
                pollBuf.writeLong(0L, 7L)
                pollBuf.writeLong(Layouts.POLLFD_SIZE, -1L and 0xFFFFFFFFL)
                pollBuf.writeLong(Layouts.POLLFD_SIZE * 2L, 11L)
                assertEquals(listOf(7, 11), reader.readPollFds(selfTid, pollBuf.address(), 3L)?.toList())

                val readSet = arena.allocate(128L, 8L)
                val writeSet = arena.allocate(128L, 8L)
                readSet.writeLong(0L, (1L shl 3) or (1L shl 5))
                writeSet.writeLong(0L, 1L shl 9)
                assertEquals(listOf(3, 5, 9), reader.readSelectFds(selfTid, 16L, readSet.address(), writeSet.address(), 0L)?.toList())

                assertFalse(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPENAT, longArrayOf(-100L, 0L, 0L), arch))
                val writeFlags =
                    (
                        NativeConstants.O_WRONLY or
                            NativeConstants.O_CREAT or
                            NativeConstants.O_TRUNC
                    ).toLong()
                assertTrue(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPENAT, longArrayOf(-100L, 0L, writeFlags), arch))
                assertTrue(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.CREAT, longArrayOf(0L, 0x1A4L), arch))
                assertTrue(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.UNLINKAT, longArrayOf(-100L, 0L, 0L), arch))

                val openHowRead = arena.allocate(Layouts.OPEN_HOW_SIZE, 8L)
                openHowRead.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, 0L)
                assertFalse(
                    reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPENAT2, longArrayOf(-100L, 0L, openHowRead.address(), Layouts.OPEN_HOW_SIZE), arch),
                )
                val openHowWrite = arena.allocate(Layouts.OPEN_HOW_SIZE, 8L)
                openHowWrite.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, NativeConstants.O_RDWR.toLong())
                assertTrue(
                    reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPENAT2, longArrayOf(-100L, 0L, openHowWrite.address(), Layouts.OPEN_HOW_SIZE), arch),
                )
            }
        }
    }
}
