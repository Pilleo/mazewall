package dev.mazewall.ffi.networking

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.enforcer.api.MockNativeNetworking
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.CmsghdrSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.MsghdrSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.engine.getFdPairOrThrow
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

internal class SeqpacketSocketTest {
    @Test
    fun `CmsghdrSegment helpers compute LP64 alignment lengths and indexed FDs`() {
        assertEquals(0L, CmsghdrSegment.align8(0L))
        assertEquals(8L, CmsghdrSegment.align8(1L))
        assertEquals(16L, CmsghdrSegment.align8(16L))
        assertEquals(24L, CmsghdrSegment.align8(20L))
        assertEquals(20L, CmsghdrSegment.cmsgLen(1))
        assertEquals(24L, CmsghdrSegment.cmsgSpace(1))
        assertEquals(32L, CmsghdrSegment.cmsgLen(4))
        assertEquals(32L, CmsghdrSegment.cmsgSpace(4))

        NativeArena.ofConfined().use { arena ->
            val seg = arena.allocate(CmsghdrSegment.cmsgSpace(3))
            val cmsg = CmsghdrSegment(seg.unwrap)
            cmsg.setDataFd(0, 10)
            cmsg.setDataFd(1, 20)
            cmsg.setDataFd(2, 30)
            assertEquals(10, cmsg.getDataFd(0))
            assertEquals(20, cmsg.getDataFd(1))
            assertEquals(30, cmsg.getDataFd(2))
        }
    }

    @Test
    fun `FdEpoch withLiveDescriptors pins sorted slots and rejects retired descriptors`() {
        assertEquals("ok", FdEpoch.withLiveDescriptors(emptyList()) { "ok" })
        val fd1 = TestFileDescriptors.adopt(70_511, FileDescriptorRole.Generic)
        val fd2 = TestFileDescriptors.adopt(70_512, FileDescriptorRole.Generic)
        val fs = MockNativeFileSystem()
        try {
            assertEquals("both", FdEpoch.withLiveDescriptors(listOf(fd2, fd1, fd2)) { "both" })
            fd1.close(fs)
            assertNull(FdEpoch.withLiveDescriptors(listOf(fd2, fd1)) { "unreachable" })
        } finally {
            if (fd1.isLiveForIo()) fd1.close(fs)
            if (fd2.isLiveForIo()) fd2.close(fs)
        }
    }

    @Test
    fun `SOCK_SEQPACKET writePacket sendPacket recvPacket and reject paths preserve boundaries and close leaked FDs`() {
        assumeTrue(isLinux())
        val engine = LinuxNative.snapshot()
        val (hostSock, helperSock) = SeqpacketSocket.createPair(engine)
        try {
            // 1. Plain write(2) preserves atomic record boundaries across two writes.
            SeqpacketSocket.writePacket(engine, hostSock, "alpha".toByteArray())
            SeqpacketSocket.writePacket(engine, hostSock, "beta".toByteArray())
            val m1 = checkNotNull(SeqpacketSocket.recvPacket(engine, helperSock, maxPayloadBytes = 64, maxFds = 0, rejectAnyAncillary = true))
            val m2 = checkNotNull(SeqpacketSocket.recvPacket(engine, helperSock, maxPayloadBytes = 64, maxFds = 0, rejectAnyAncillary = true))
            assertEquals("alpha", m1.payload.decodeToString())
            assertTrue(m1.descriptors.isEmpty())
            assertEquals("beta", m2.payload.decodeToString())
            assertTrue(m2.descriptors.isEmpty())

            // 2. Atomic multi-FD SCM_RIGHTS sendPacket/recvPacket (3 pipe descriptors).
            val pipes =
                (1..3).map {
                    NativeArena.ofConfined().use { arena ->
                        val fds = arena.allocate(2L * Int.SIZE_BYTES)
                        engine.subprocess.pipe2(fds, NativeConstants.O_CLOEXEC).getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe, engine.fileSystem)
                    }
                }
            try {
                val writeEnds = pipes.map { it.second }
                val readEnds = pipes.map { it.first }
                writeEnds.forEachIndexed { idx, w ->
                    NativeArena.ofConfined().use { arena ->
                        val msg = "p$idx".toByteArray()
                        val seg = arena.allocate(msg.size.toLong())
                        ManagedSegment.copy(msg, 0, seg, 0L, msg.size)
                        engine.memory.write(w, seg, msg.size.toLong()).getOrThrow("write pipe")
                    }
                }
                SeqpacketSocket.sendPacket(engine, helperSock, "spawn-ok".toByteArray(), readEnds)
                // Helper closes its own copies after sendmsg; close writeEnds after verifying host copies read cleanly.
                readEnds.forEach { it.close(engine.fileSystem) }

                val reply = checkNotNull(SeqpacketSocket.recvPacket(engine, hostSock, maxPayloadBytes = 64, maxFds = 4))
                assertEquals("spawn-ok", reply.payload.decodeToString())
                assertEquals(3, reply.descriptors.size)
                try {
                    reply.descriptors.forEachIndexed { idx, fd ->
                        NativeArena.ofConfined().use { arena ->
                            val buf = arena.allocate(8L)
                            val n = engine.memory
                                .read(fd, buf, 8L)
                                .getOrThrow("read transferred pipe")
                                .toInt()
                            val bytes = ByteArray(n)
                            ManagedSegment.copy(buf, 0L, bytes, 0, n)
                            assertArrayEquals("p$idx".toByteArray(), bytes)
                        }
                    }

                    // 3. Reject when maxFds is exceeded, truncated, or rejectAnyAncillary = true — closing all received FDs cleanly.
                    val openBefore = openFdCount()
                    SeqpacketSocket.sendPacket(engine, helperSock, "toolong-payload".toByteArray(), reply.descriptors)
                    assertThrows(IOException::class.java) {
                        SeqpacketSocket.recvPacket(engine, hostSock, maxPayloadBytes = 4, maxFds = 4)
                    }
                    assertEquals(openBefore, openFdCount(), "truncated recvPacket must close received descriptors")

                    SeqpacketSocket.sendPacket(engine, helperSock, "ok".toByteArray(), reply.descriptors)
                    assertThrows(IOException::class.java) {
                        SeqpacketSocket.recvPacket(engine, hostSock, maxPayloadBytes = 64, maxFds = 1)
                    }
                    assertEquals(openBefore, openFdCount(), "excess FDs in recvPacket must be closed")

                    SeqpacketSocket.sendPacket(engine, helperSock, "ok".toByteArray(), listOf(reply.descriptors.first()))
                    assertThrows(IOException::class.java) {
                        SeqpacketSocket.recvPacket(engine, hostSock, maxPayloadBytes = 64, maxFds = 4, rejectAnyAncillary = true)
                    }
                    assertEquals(openBefore, openFdCount(), "rejectAnyAncillary must close received descriptors")
                } finally {
                    reply.descriptors.forEach { if (it.isLiveForIo()) it.close(engine.fileSystem) }
                }
            } finally {
                pipes.forEach { (r, w) ->
                    if (r.isLiveForIo()) r.close(engine.fileSystem)
                    if (w.isLiveForIo()) w.close(engine.fileSystem)
                }
            }

            // 4. adoptInherited duplicates SOCK_SEQPACKET >= minDupFd and retires original.
            val (firstSock, secondSock) =
                NativeArena.ofConfined().use { arena ->
                    val sv = arena.allocate(2L * Int.SIZE_BYTES)
                    engine.networking
                        .socketpair(
                            NativeConstants.AF_UNIX,
                            NativeConstants.SOCK_SEQPACKET or NativeConstants.SOCK_CLOEXEC,
                            0,
                            sv,
                        ).getFdPairOrThrow("socketpair", FileDescriptorRole.UnixSocket, engine.fileSystem)
                }
            val rawInt = firstSock.value
            // Retire original wrapper from FdEpoch to simulate post-exec inherited integer without closing OS FD.
            FdEpoch.retire(rawInt, firstSock.generation)
            val minDup = rawInt + 10
            val adopted = SeqpacketSocket.adoptInherited(engine, rawInt, minDupFd = minDup)
            try {
                assertTrue(adopted.value >= minDup)
                assertNotEquals(rawInt, adopted.value)
                SeqpacketSocket.writePacket(engine, secondSock, "adopted".toByteArray())
                val msg = checkNotNull(SeqpacketSocket.recvPacket(engine, adopted, 64, 0, rejectAnyAncillary = true))
                assertEquals("adopted", msg.payload.decodeToString())
            } finally {
                if (secondSock.isLiveForIo()) secondSock.close(engine.fileSystem)
                if (adopted.isLiveForIo()) adopted.close(engine.fileSystem)
            }

            // 5. Peer close yields null.
            hostSock.close(engine.fileSystem)
            assertNull(SeqpacketSocket.recvPacket(engine, helperSock, 64, 0, rejectAnyAncillary = true))
        } finally {
            if (hostSock.isLiveForIo()) hostSock.close(engine.fileSystem)
            if (helperSock.isLiveForIo()) helperSock.close(engine.fileSystem)
        }
    }

    @Test
    fun `adoptInherited rejects non-seqpacket socket without closing underlying descriptor`() {
        var closedCount = 0
        val engine =
            MockNativeEngine(
                networking =
                    object : MockNativeNetworking() {
                        override fun getsockopt(
                            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            level: Int,
                            optname: Int,
                            optval: ManagedSegment,
                            optlen: ManagedSegment,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            val value = if (optname == NativeConstants.SO_DOMAIN) NativeConstants.AF_UNIX else NativeConstants.SOCK_STREAM
                            optval.writeInt(0L, value)
                            return LinuxNative.SyscallResult.Success(0L)
                        }
                    },
                fileSystem =
                    object : MockNativeFileSystem() {
                        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            closedCount++
                            return LinuxNative.SyscallResult.Success(0L)
                        }
                    },
            )
        assertThrows(IllegalStateException::class.java) {
            SeqpacketSocket.adoptInherited(engine, rawFd = 3, minDupFd = 4)
        }
        assertEquals(0, closedCount)
    }

    private fun openFdCount(): Int = Files.list(Path.of("/proc/self/fd")).use { it.count().toInt() }

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux")
}
