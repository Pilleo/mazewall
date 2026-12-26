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

    @Test
    fun `covers edge cases across path operands, socket targets, pwritev, openat2 bounds, poll, select, timespec, and TLS headers`() {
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
                // Path operand syscalls + null ptr
                val pathBytes = "/tmp/edge.tmp\u0000".toByteArray(StandardCharsets.UTF_8)
                val pathSeg = arena.allocate(pathBytes.size.toLong()).also { ManagedSegment.copy(pathBytes, 0, it, 0L, pathBytes.size) }
                assertEquals("/tmp/edge.tmp", reader.readPathOperand(selfTid, ObservedTestSyscall.OPEN, longArrayOf(pathSeg.address(), 0L)))
                assertEquals("/tmp/edge.tmp", reader.readPathOperand(selfTid, ObservedTestSyscall.CREAT, longArrayOf(pathSeg.address(), 0x1A4L)))
                assertEquals("/tmp/edge.tmp", reader.readPathOperand(selfTid, ObservedTestSyscall.UNLINK, longArrayOf(pathSeg.address())))
                assertEquals("/tmp/edge.tmp", reader.readPathOperand(selfTid, ObservedTestSyscall.STATX, longArrayOf(-100L, pathSeg.address())))
                assertEquals("/tmp/edge.tmp", reader.readPathOperand(selfTid, ObservedTestSyscall.NEWFSTATAT, longArrayOf(-100L, pathSeg.address())))
                assertEquals("/tmp/edge.tmp", reader.readPathOperand(selfTid, ObservedTestSyscall.UNLINKAT, longArrayOf(-100L, pathSeg.address())))
                assertEquals("/tmp/edge.tmp", reader.readPathOperand(selfTid, ObservedTestSyscall.OPENAT2, longArrayOf(-100L, pathSeg.address(), 0L, 0L)))
                assertEquals(null, reader.readPathOperand(selfTid, ObservedTestSyscall.READ, longArrayOf(0L, pathSeg.address())))
                assertEquals(null, reader.readPathOperand(selfTid, ObservedTestSyscall.OPENAT, longArrayOf(-100L, 0L, 0L)))

                // Socket targets: CONNECT, SENDTO, SENDMSG, null/invalid
                val sockaddr = ByteArray(16)
                sockaddr[0] = NativeConstants.AF_INET.toByte()
                sockaddr[2] = 0x15
                sockaddr[3] = 0x38
                sockaddr[4] = 127
                sockaddr[7] = 1
                val addrSeg = arena.allocate(16L).also { ManagedSegment.copy(sockaddr, 0, it, 0L, sockaddr.size) }
                assertEquals(5432, reader.readSocketTarget(selfTid, ObservedTestSyscall.CONNECT, longArrayOf(5L, addrSeg.address(), 16L))?.port)
                assertEquals(5432, reader.readSocketTarget(selfTid, ObservedTestSyscall.SENDTO, longArrayOf(5L, 0L, 0L, 0L, addrSeg.address(), 16L))?.port)
                val msghdr = arena.allocate(Layouts.MSGHDR.byteSize(), 8L)
                msghdr.writeLong(Layouts.MSGHDR_NAME_OFFSET, addrSeg.address())
                msghdr.writeLong(Layouts.MSGHDR_NAMELEN_OFFSET, 16L)
                assertEquals(5432, reader.readSocketTarget(selfTid, ObservedTestSyscall.SENDMSG, longArrayOf(5L, msghdr.address(), 0L))?.port)
                assertEquals(null, reader.readSocketTarget(selfTid, ObservedTestSyscall.CONNECT, longArrayOf(5L, 0L, 16L)))
                assertEquals(null, reader.readSocketTarget(selfTid, ObservedTestSyscall.CONNECT, longArrayOf(5L, addrSeg.address(), 1L)))
                assertEquals(null, reader.readSocketTarget(selfTid, ObservedTestSyscall.READ, longArrayOf(5L, addrSeg.address(), 16L)))
                assertEquals(null, reader.readSocketTarget(selfTid, ObservedTestSyscall.SENDMSG, longArrayOf(5L, 0L, 0L)))

                // Flat PWRITE64 + scatter-gather PWRITEV / PWRITEV2 + empty/null cases
                val data = "PING".toByteArray(StandardCharsets.UTF_8)
                val dataSeg = arena.allocate(data.size.toLong()).also { ManagedSegment.copy(data, 0, it, 0L, data.size) }
                val iov = arena.allocate(Layouts.IOVEC.byteSize(), 8L)
                iov.writeLong(Layouts.IOVEC_BASE_OFFSET, dataSeg.address())
                iov.writeLong(Layouts.IOVEC_LEN_OFFSET, data.size.toLong())
                assertEquals("PING", String(reader.readWritePayload(selfTid, ObservedTestSyscall.PWRITE64, longArrayOf(5L, dataSeg.address(), 4L))!!.previewBytes, StandardCharsets.UTF_8))
                assertEquals("PING", String(reader.readWritePayload(selfTid, ObservedTestSyscall.PWRITEV, longArrayOf(5L, iov.address(), 1L))!!.previewBytes, StandardCharsets.UTF_8))
                assertEquals("PING", String(reader.readWritePayload(selfTid, ObservedTestSyscall.PWRITEV2, longArrayOf(5L, iov.address(), 1L))!!.previewBytes, StandardCharsets.UTF_8))
                assertEquals(null, reader.readWritePayload(selfTid, ObservedTestSyscall.READ, longArrayOf(5L, dataSeg.address(), 4L)))
                assertEquals(null, reader.readWritePayload(selfTid, ObservedTestSyscall.WRITE, longArrayOf(5L, 0L, 4L)))
                assertEquals(null, reader.readWritePayload(selfTid, ObservedTestSyscall.WRITEV, longArrayOf(5L, iov.address(), 0L)))

                // Timespec null/sec!=0/unreadable
                assertTrue(reader.readTimespecNonZero(selfTid, 0L))
                val tsSec = arena.allocate(16L, 8L).also {
                    it.writeLong(0L, 2L)
                    it.writeLong(8L, 0L)
                }
                assertTrue(reader.readTimespecNonZero(selfTid, tsSec.address()))
                assertFalse(reader.readTimespecNonZero(selfTid, 0x10L))

                // Poll & Select edge cases
                assertEquals(null, reader.readPollFds(selfTid, 0L, 2L))
                assertEquals(null, reader.readPollFds(selfTid, addrSeg.address(), 0L))
                assertEquals(null, reader.readSelectFds(selfTid, 0L, 0L, 0L, 0L))
                val emptySet = arena.allocate(16L, 8L)
                assertEquals(emptyList<Int>(), reader.readSelectFds(selfTid, 8L, emptySet.address(), 0L, 0L)?.toList())

                // openat2 invalid/oversized + OPEN + UNLINK + STATX write-intent checks
                assertFalse(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPENAT2, longArrayOf(-100L, 0L, 0L, Layouts.OPEN_HOW_SIZE), arch))
                assertFalse(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPENAT2, longArrayOf(-100L, 0L, addrSeg.address(), 8L), arch))
                assertFalse(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPENAT2, longArrayOf(-100L, 0L, addrSeg.address(), 9999L), arch))
                assertTrue(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.OPEN, longArrayOf(0L, NativeConstants.O_WRONLY.toLong()), arch))
                assertTrue(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.UNLINK, longArrayOf(0L), arch))
                assertFalse(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.STATX, longArrayOf(-100L, 0L), arch))
                assertFalse(reader.hasPathWriteIntent(selfTid, ObservedTestSyscall.READ, longArrayOf(3L, 0L, 8L), arch))

                // Non-TLS headers
                assertFalse(PayloadMemoryReader.looksLikeTlsAppData(byteArrayOf(0x17, 0x03)))
                assertFalse(PayloadMemoryReader.looksLikeTlsAppData(byteArrayOf(0x16, 0x03, 0x03, 0x00, 0x10)))
                assertFalse(PayloadMemoryReader.looksLikeTlsAppData(byteArrayOf(0x17, 0x02, 0x03, 0x00, 0x10)))
                assertFalse(PayloadMemoryReader.looksLikeTlsAppData(byteArrayOf(0x17, 0x03, 0x09, 0x00, 0x10)))
            }
        }
    }
}
