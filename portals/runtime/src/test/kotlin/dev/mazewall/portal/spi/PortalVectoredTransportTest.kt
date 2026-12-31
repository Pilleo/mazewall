package dev.mazewall.portal.spi

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.NativeNetworking
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.portal.spi.schema.RuntimeCodecClassGenerator
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import unit.vectored.BinaryScalarContract
import unit.vectored.BodyTransportEnum
import unit.vectored.UnsortedTransportEnum
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class PortalVectoredTransportTest {
    @Test
    fun `round trips frames with 0 to 8 FDs using a single vectored writev or sendmsg call per frame`(
        @TempDir dir: Path,
    ) {
        val grantFiles = (0 until 8).map { idx ->
            val name = "grant-$idx"
            Files.writeString(dir.resolve(name), ('a' + idx).toString())
            name
        }
        for (fdCount in 0..8) {
            val socketPath = dir.resolve("rpc-$fdCount.sock").toString()
            val server = RealSocketManager.createUnixServer(socketPath)
            val grants = grantFiles.take(fdCount).map { openGrantedRead(dir, it) }
            val writevCalls = AtomicInteger()
            val writeCalls = AtomicInteger()
            val sendmsgCalls = AtomicInteger()
            val recvmsgCalls = AtomicInteger()
            val base = LinuxNative.snapshot()
            try {
                val clientFd = RealSocketManager.connect(socketPath)
                val serverFd = RealSocketManager.accept(server)
                LinuxNative.setEngine(object : NativeEngine by base {
                    override val memory = object : NativeMemory by base.memory {
                        override fun writev(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            iov: ManagedSegment,
                            iovcnt: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            if (fd.value == clientFd.value) writevCalls.incrementAndGet()
                            return base.memory.writev(fd, iov, iovcnt)
                        }

                        override fun write(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            buf: ManagedSegment,
                            count: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            if (fd.value == clientFd.value) writeCalls.incrementAndGet()
                            return base.memory.write(fd, buf, count)
                        }
                    }

                    override val networking = object : NativeNetworking by base.networking {
                        override fun sendmsg(
                            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            msg: ManagedSegment,
                            flags: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            if (sockfd.value == clientFd.value) sendmsgCalls.incrementAndGet()
                            return base.networking.sendmsg(sockfd, msg, flags)
                        }

                        override fun recvmsg(
                            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            msg: ManagedSegment,
                            flags: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            if (sockfd.value == serverFd.value) recvmsgCalls.incrementAndGet()
                            return base.networking.recvmsg(sockfd, msg, flags)
                        }
                    }
                })
                PortalChannel(clientFd).retireAfter { sender ->
                    PortalChannel(serverFd).retireAfter { receiver ->
                        val payload = ByteArray(128) { (it + fdCount).toByte() }
                        val frame = PortalFrame(PortalKind.Request, fdCount + 1, PortalMethod.Echo, PortalPayload.wrapOwned(payload), fdCount)
                        if (fdCount == 0) {
                            sender.send(frame, Deadline.afterMillis(5_000))
                            assertEquals(1, writevCalls.get(), "fdCount=0 must coalesce header+payload into 1 writev call")
                            assertEquals(0, sendmsgCalls.get(), "fdCount=0 must never invoke sendmsg")
                        } else {
                            sender.sendCapabilities(frame, grants, Deadline.afterMillis(5_000))
                            assertEquals(1, sendmsgCalls.get(), "fdCount=$fdCount must coalesce header+payload+SCM_RIGHTS into 1 sendmsg call")
                            assertEquals(0, writevCalls.get(), "fdCount=$fdCount small frame should complete in single sendmsg")
                        }
                        assertEquals(0, writeCalls.get(), "frame write must not fall back to uncoalesced write(2)")
                        val (received, owners) = receiver.receive(5_000)
                        try {
                            assertEquals(frame, received)
                            assertEquals(fdCount, owners.size)
                            if (fdCount > 0) {
                                assertEquals(1, recvmsgCalls.get(), "fdCount=$fdCount must receive all batched FDs in 1 recvmsg call")
                            }
                            val contents = owners.map(::readSingleByte)
                            assertEquals((0 until fdCount).map { ('a' + it).code.toByte() }, contents)
                        } finally {
                            Capability.closeAll(owners)
                        }
                    }
                }
            } finally {
                LinuxNative.resetToDefault()
                Capability.closeAll(grants)
                RealSocketManager.close(server)
            }
        }
    }

    @Test
    fun `round trips 1 MiB payloads with 0 and 8 FDs and never duplicates SCM_RIGHTS on short sends`(
        @TempDir dir: Path,
    ) {
        val oneMib = ByteArray(1024 * 1024) { ((it * 31) and 0xFF).toByte() }
        val grants = (0 until 8).map { idx ->
            val name = "big-grant-$idx"
            Files.writeString(dir.resolve(name), ('0' + idx).toString())
            openGrantedRead(dir, name)
        }
        val executor = Executors.newSingleThreadExecutor()
        val base = LinuxNative.snapshot()
        try {
            for (fdCount in listOf(0, 8)) {
                val socketPath = dir.resolve("big-$fdCount.sock").toString()
                val server = RealSocketManager.createUnixServer(socketPath)
                val sendmsgCalls = AtomicInteger()
                val writevCalls = AtomicInteger()
                val clientFd = RealSocketManager.connect(socketPath)
                val serverFd = RealSocketManager.accept(server)
                LinuxNative.setEngine(object : NativeEngine by base {
                    override val memory = object : NativeMemory by base.memory {
                        override fun writev(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            iov: ManagedSegment,
                            iovcnt: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            if (fd.value == clientFd.value) writevCalls.incrementAndGet()
                            return base.memory.writev(fd, iov, iovcnt)
                        }
                    }

                    override val networking = object : NativeNetworking by base.networking {
                        override fun sendmsg(
                            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            msg: ManagedSegment,
                            flags: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            if (sockfd.value == clientFd.value) sendmsgCalls.incrementAndGet()
                            return base.networking.sendmsg(sockfd, msg, flags)
                        }
                    }
                })
                try {
                    PortalChannel(clientFd).retireAfter { sender ->
                        PortalChannel(serverFd).retireAfter { receiver ->
                            val frame = PortalFrame(PortalKind.Request, 100 + fdCount, PortalMethod.Echo, PortalPayload.wrapOwned(oneMib), fdCount)
                            val future = executor.submit<Pair<PortalFrame, List<Capability.ReadFd>>> { receiver.receive(10_000) }
                            if (fdCount == 0) {
                                sender.send(frame, Deadline.afterMillis(10_000))
                                assertEquals(0, sendmsgCalls.get())
                                assertTrue(writevCalls.get() >= 1)
                            } else {
                                sender.sendCapabilities(frame, grants, Deadline.afterMillis(10_000))
                                assertEquals(1, sendmsgCalls.get(), "short sendmsg must drain remainder with writev, never re-sending SCM_RIGHTS")
                            }
                            val (received, owners) = future.get(10, TimeUnit.SECONDS)
                            try {
                                assertArrayEquals(oneMib, received.payload.unsafeBytes())
                                assertEquals(fdCount, owners.size)
                                if (fdCount == 8) {
                                    assertEquals((0 until 8).map { ('0' + it).code.toByte() }, owners.map(::readSingleByte))
                                }
                            } finally {
                                Capability.closeAll(owners)
                            }
                        }
                    }
                } finally {
                    LinuxNative.resetToDefault()
                    RealSocketManager.close(server)
                }
            }
        } finally {
            Capability.closeAll(grants)
            executor.shutdownNow()
        }
    }

    @Test
    fun `sendmsg retries EAGAIN without falling back to writev`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("g"), "Z")
        val grant = openGrantedRead(dir, "g")
        val socketPath = dir.resolve("retry-sendmsg.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        val base = LinuxNative.snapshot()
        val sendmsgAttempt = AtomicInteger()
        val writevCalls = AtomicInteger()
        try {
            val clientFd = RealSocketManager.connect(socketPath)
            val serverFd = RealSocketManager.accept(server)
            LinuxNative.setEngine(object : NativeEngine by base {
                override val memory = object : NativeMemory by base.memory {
                    override fun writev(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        iov: ManagedSegment,
                        iovcnt: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == clientFd.value) writevCalls.incrementAndGet()
                        return base.memory.writev(fd, iov, iovcnt)
                    }
                }

                override val networking = object : NativeNetworking by base.networking {
                    override fun sendmsg(
                        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        msg: ManagedSegment,
                        flags: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (sockfd.value == clientFd.value) {
                            val attempt = sendmsgAttempt.incrementAndGet()
                            if (attempt == 1) return LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                            return base.networking.sendmsg(sockfd, msg, flags)
                        }
                        return base.networking.sendmsg(sockfd, msg, flags)
                    }
                }
            })
            PortalChannel(clientFd).retireAfter { sender ->
                PortalChannel(serverFd).retireAfter { receiver ->
                    val payload = byteArrayOf(1, 2, 3, 4, 5)
                    val frame = PortalFrame(PortalKind.Request, 9, PortalMethod.Echo, PortalPayload.wrapOwned(payload), 1)
                    sender.sendCapabilities(frame, listOf(grant), Deadline.afterMillis(5_000))
                    assertEquals(2, sendmsgAttempt.get())
                    assertEquals(0, writevCalls.get())
                    val (received, owners) = receiver.receive(5_000)
                    try {
                        assertEquals(frame, received)
                        assertEquals(listOf('Z'.code.toByte()), owners.map(::readSingleByte))
                    } finally {
                        Capability.closeAll(owners)
                    }
                }
            }
        } finally {
            LinuxNative.resetToDefault()
            grant.close()
            RealSocketManager.close(server)
        }
    }

    @Test
    fun `partial sendmsg drains mid-header and mid-payload remainders via single writev without repeating sendmsg`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("g1"), "X")
        Files.writeString(dir.resolve("g2"), "Y")
        val grants = listOf(openGrantedRead(dir, "g1"), openGrantedRead(dir, "g2"))
        val base = LinuxNative.snapshot()
        try {
            // Test both mid-header (10 B of 24 B header) and mid-payload (24 B header + 2 B of 32 B payload).
            for (shortBytes in listOf(10, 26)) {
                val socketPath = dir.resolve("short-sendmsg-$shortBytes.sock").toString()
                val server = RealSocketManager.createUnixServer(socketPath)
                val sendmsgCalls = AtomicInteger()
                val writevCalls = AtomicInteger()
                val payload = ByteArray(32) { (it * 7 + shortBytes).toByte() }
                val frame = PortalFrame(PortalKind.Request, shortBytes, PortalMethod.Echo, PortalPayload.wrapOwned(payload), grants.size)
                val header = frame.headerBytes()
                try {
                    val clientFd = RealSocketManager.connect(socketPath)
                    val serverFd = RealSocketManager.accept(server)
                    LinuxNative.setEngine(object : NativeEngine by base {
                        override val memory = object : NativeMemory by base.memory {
                            override fun writev(
                                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                                iov: ManagedSegment,
                                iovcnt: Int,
                            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                                if (fd.value == clientFd.value) writevCalls.incrementAndGet()
                                return base.memory.writev(fd, iov, iovcnt)
                            }
                        }

                        override val networking = object : NativeNetworking by base.networking {
                            override fun sendmsg(
                                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                                msg: ManagedSegment,
                                flags: Int,
                            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                                if (sockfd.value == clientFd.value) {
                                    sendmsgCalls.incrementAndGet()
                                    val firstHeader = header.copyOf(minOf(shortBytes, header.size))
                                    val firstPayload =
                                        if (shortBytes > header.size) payload.copyOf(shortBytes - header.size) else ByteArray(0)
                                    val sent =
                                        grants[0].borrow { fd0 ->
                                            grants[1].borrow { fd1 ->
                                                SupervisorSocketUtils.sendFrameWithDescriptors(
                                                    socketFd = clientFd,
                                                    header = firstHeader,
                                                    payload = firstPayload,
                                                    descriptors = listOf(fd0, fd1),
                                                    networking = base.networking,
                                                    flags = flags,
                                                )
                                            }
                                        }
                                    val success = sent as LinuxNative.SyscallResult.Success<*, *>
                                    assertEquals(shortBytes.toLong(), success.value)
                                    return sent
                                }
                                return base.networking.sendmsg(sockfd, msg, flags)
                            }
                        }
                    })
                    PortalChannel(clientFd).retireAfter { sender ->
                        PortalChannel(serverFd).retireAfter { receiver ->
                            sender.sendCapabilities(frame, grants, Deadline.afterMillis(5_000))
                            assertEquals(1, sendmsgCalls.get(), "shortBytes=$shortBytes must call sendmsg exactly once")
                            assertEquals(1, writevCalls.get(), "shortBytes=$shortBytes must drain remainder in a single writev")
                            val (received, owners) = receiver.receive(5_000)
                            try {
                                assertEquals(frame, received)
                                assertEquals(listOf('X'.code.toByte(), 'Y'.code.toByte()), owners.map(::readSingleByte))
                            } finally {
                                Capability.closeAll(owners)
                            }
                        }
                    }
                } finally {
                    LinuxNative.resetToDefault()
                    RealSocketManager.close(server)
                }
            }
        } finally {
            Capability.closeAll(grants)
        }
    }

    @Test
    fun `concurrent sendCapabilities with reversed capability orders never deadlocks and preserves caller FD order`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("o1"), "1")
        Files.writeString(dir.resolve("o2"), "2")
        val cap1 = openGrantedRead(dir, "o1")
        val cap2 = openGrantedRead(dir, "o2")
        val serverA = RealSocketManager.createUnixServer(dir.resolve("ord-a.sock").toString())
        val serverB = RealSocketManager.createUnixServer(dir.resolve("ord-b.sock").toString())
        val pool = Executors.newFixedThreadPool(2)
        try {
            PortalChannel(RealSocketManager.connect(dir.resolve("ord-a.sock").toString())).retireAfter { senderA ->
                PortalChannel(RealSocketManager.accept(serverA)).retireAfter { receiverA ->
                    PortalChannel(RealSocketManager.connect(dir.resolve("ord-b.sock").toString())).retireAfter { senderB ->
                        PortalChannel(RealSocketManager.accept(serverB)).retireAfter { receiverB ->
                            val frameA = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(1)), 2)
                            val frameB = PortalFrame(PortalKind.Request, 2, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(2)), 2)
                            val fA =
                                pool.submit {
                                    repeat(25) { senderA.sendCapabilities(frameA, listOf(cap1, cap2), Deadline.afterMillis(5_000)) }
                                }
                            val fB =
                                pool.submit {
                                    repeat(25) { senderB.sendCapabilities(frameB, listOf(cap2, cap1), Deadline.afterMillis(5_000)) }
                                }
                            repeat(25) {
                                val (_, ownersA) = receiverA.receive(5_000)
                                val (_, ownersB) = receiverB.receive(5_000)
                                try {
                                    assertEquals(listOf('1'.code.toByte(), '2'.code.toByte()), ownersA.map(::readSingleByte))
                                    assertEquals(listOf('2'.code.toByte(), '1'.code.toByte()), ownersB.map(::readSingleByte))
                                } finally {
                                    Capability.closeAll(ownersA + ownersB)
                                }
                            }
                            fA.get(5, TimeUnit.SECONDS)
                            fB.get(5, TimeUnit.SECONDS)
                        }
                    }
                }
            }
        } finally {
            pool.shutdownNow()
            Capability.closeAll(listOf(cap1, cap2))
            RealSocketManager.close(serverA)
            RealSocketManager.close(serverB)
        }
    }

    @Test
    fun `pipelined frames with batched SCM_RIGHTS stay strictly isolated per frame`(
        @TempDir dir: Path,
    ) {
        val grants = (0 until 5).map { idx ->
            val name = "pipe-$idx"
            Files.writeString(dir.resolve(name), ('A' + idx).toString())
            openGrantedRead(dir, name)
        }
        val socketPath = dir.resolve("pipeline.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        try {
            PortalChannel(RealSocketManager.connect(socketPath)).retireAfter { sender ->
                PortalChannel(RealSocketManager.accept(server)).retireAfter { receiver ->
                    val f1 = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(16) { it.toByte() }), 2)
                    val f2 = PortalFrame(PortalKind.Request, 2, PortalMethod.Checksum, PortalPayload.wrapOwned(ByteArray(0)), 3)
                    sender.sendCapabilities(f1, grants.subList(0, 2), Deadline.afterMillis(5_000))
                    sender.sendCapabilities(f2, grants.subList(2, 5), Deadline.afterMillis(5_000))
                    val (r1, o1) = receiver.receive(5_000)
                    val (r2, o2) = receiver.receive(5_000)
                    try {
                        assertEquals(f1, r1)
                        assertEquals(listOf('A'.code.toByte(), 'B'.code.toByte()), o1.map(::readSingleByte))
                        assertEquals(f2, r2)
                        assertEquals(listOf('C'.code.toByte(), 'D'.code.toByte(), 'E'.code.toByte()), o2.map(::readSingleByte))
                    } finally {
                        Capability.closeAll(o1 + o2)
                    }
                }
            }
        } finally {
            Capability.closeAll(grants)
            RealSocketManager.close(server)
        }
    }

    @Test
    fun `worker reply path uses writev only and never invokes sendmsg`(
        @TempDir dir: Path,
    ) {
        val socketPath = dir.resolve("worker-reply.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        val base = LinuxNative.snapshot()
        val sendmsgCalls = AtomicInteger()
        val writevCalls = AtomicInteger()
        val workerFd = RealSocketManager.connect(socketPath)
        val brokerFd = RealSocketManager.accept(server)
        try {
            LinuxNative.setEngine(object : NativeEngine by base {
                override val memory = object : NativeMemory by base.memory {
                    override fun writev(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        iov: ManagedSegment,
                        iovcnt: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == workerFd.value) writevCalls.incrementAndGet()
                        return base.memory.writev(fd, iov, iovcnt)
                    }
                }

                override val networking = object : NativeNetworking by base.networking {
                    override fun sendmsg(
                        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        msg: ManagedSegment,
                        flags: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (sockfd.value == workerFd.value) sendmsgCalls.incrementAndGet()
                        return base.networking.sendmsg(sockfd, msg, flags)
                    }
                }
            })
            PortalChannel(workerFd, useEpollWait = false).retireAfter { worker ->
                PortalChannel(brokerFd).retireAfter { broker ->
                    val reply = PortalFrame(PortalKind.Response, 42, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(7, 8, 9)), 0)
                    worker.send(reply, Deadline.afterMillis(5_000))
                    assertEquals(0, sendmsgCalls.get(), "workers deny sendmsg via seccomp")
                    assertEquals(1, writevCalls.get())
                    val received = broker.receiveReply(Deadline.afterMillis(5_000))
                    assertEquals(reply, received)
                }
            }
        } finally {
            LinuxNative.resetToDefault()
            RealSocketManager.close(server)
        }
    }

    @Test
    fun `rejects unexpected or partial batched SCM_RIGHTS attached to header and closes leaked FDs`(
        @TempDir dir: Path,
    ) {
        val grantFile = dir.resolve("unexpected-grant")
        Files.writeString(grantFile, "x")
        val grantPath = grantFile.toString()
        openGrantedRead(dir, "unexpected-grant").use { grant ->
            for (declaredFdCount in listOf(0, 2)) {
                val socketPath = dir.resolve("bad-batch-$declaredFdCount.sock").toString()
                val server = RealSocketManager.createUnixServer(socketPath)
                val senderFd = RealSocketManager.connect(socketPath)
                val receiverFd = RealSocketManager.accept(server)
                try {
                    PortalChannel(receiverFd).retireAfter { receiver ->
                        val header = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), declaredFdCount).headerBytes()
                        grant.borrow { fd ->
                            val sent = SupervisorSocketUtils.sendFrameWithDescriptors(senderFd, header, ByteArray(0), listOf(fd), LinuxNative.networking)
                            assertTrue(sent is LinuxNative.SyscallResult.Success<*, *>)
                        }
                        assertThrows(IllegalArgumentException::class.java) { receiver.receive(1_000) }
                        val surviving = Files.list(Path.of("/proc/self/fd")).use { fds ->
                            fds.filter { runCatching { Files.readSymbolicLink(it).toString() }.getOrNull() == grantPath }.count()
                        }
                        assertEquals(1L, surviving, "rejected batched FDs for declared=$declaredFdCount must be closed")
                    }
                } finally {
                    RealSocketManager.close(senderFd)
                    RealSocketManager.close(server)
                }
            }
        }
    }

    @Test
    fun `binary encodes UUID in 16 bytes, Instant in 12 bytes, and Enum as alphabetical wireNames varint ordinal`() {
        val uuid = UUID.fromString("01234567-89ab-cdef-fedc-ba9876543210")
        val uuidWriter = PortalRequestWriter()
        uuidWriter.uuid(uuid)
        val uuidBytes = uuidWriter.toByteArray()
        assertEquals(16, uuidBytes.size)
        val uuidBuf = ByteBuffer.wrap(uuidBytes).order(ByteOrder.BIG_ENDIAN)
        assertEquals(uuid.mostSignificantBits, uuidBuf.long)
        assertEquals(uuid.leastSignificantBits, uuidBuf.long)
        val uuidReader = PortalCodec.Reader(uuidBytes)
        assertEquals(uuid, uuidReader.uuid())
        uuidReader.requireExhausted()
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(ByteArray(15)).uuid()
        }

        val instant = Instant.ofEpochSecond(-12_345L, 999_999_999)
        val instantWriter = PortalRequestWriter()
        instantWriter.instant(instant)
        val instantBytes = instantWriter.toByteArray()
        assertEquals(12, instantBytes.size)
        val instantBuf = ByteBuffer.wrap(instantBytes).order(ByteOrder.BIG_ENDIAN)
        assertEquals(instant.epochSecond, instantBuf.long)
        assertEquals(instant.nano, instantBuf.int)
        val instantReader = PortalCodec.Reader(instantBytes)
        assertEquals(instant, instantReader.instant())
        instantReader.requireExhausted()
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(ByteArray(11)).instant()
        }
        val badNanoNeg =
            ByteBuffer
                .allocate(12)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(0L)
                .putInt(-1)
                .array()
        assertThrows(PortalMalformedPayloadException::class.java) { PortalCodec.Reader(badNanoNeg).instant() }
        val badNanoHigh =
            ByteBuffer
                .allocate(12)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(0L)
                .putInt(1_000_000_000)
                .array()
        assertThrows(PortalMalformedPayloadException::class.java) { PortalCodec.Reader(badNanoHigh).instant() }
        val badEpoch =
            ByteBuffer
                .allocate(12)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(Long.MAX_VALUE)
                .putInt(0)
                .array()
        assertThrows(PortalMalformedPayloadException::class.java) { PortalCodec.Reader(badEpoch).instant() }

        // Declaration order is ZEBRA(0), ALPHA(1), MIDDLE(2); sorted wireNames is ALPHA(0), MIDDLE(1), ZEBRA(2).
        val expectedWire = listOf(
            UnsortedTransportEnum.ALPHA to 0,
            UnsortedTransportEnum.MIDDLE to 1,
            UnsortedTransportEnum.ZEBRA to 2,
        )
        for ((value, wireOrdinal) in expectedWire) {
            val w = PortalRequestWriter()
            w.enumValue(value)
            val bytes = w.toByteArray()
            assertArrayEquals(byteArrayOf(wireOrdinal.toByte()), bytes)
            val r = PortalCodec.Reader(bytes)
            assertEquals(value, r.enumValue(UnsortedTransportEnum::class.java))
            r.requireExhausted()
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(byteArrayOf(3)).enumValue(UnsortedTransportEnum::class.java)
        }
        assertThrows(PortalMalformedPayloadException::class.java) {
            PortalCodec.Reader(byteArrayOf(0x80.toByte(), 0x00)).enumValue(UnsortedTransportEnum::class.java)
        }

        // Constant-specific enum subclass must resolve declaring enum class.
        val bodyWriter = PortalRequestWriter()
        bodyWriter.enumValue(BodyTransportEnum.Z)
        bodyWriter.enumValue(BodyTransportEnum.A)
        val bodyBytes = bodyWriter.toByteArray()
        assertArrayEquals(byteArrayOf(1, 0), bodyBytes)
        val bodyReader = PortalCodec.Reader(bodyBytes)
        assertEquals(BodyTransportEnum.Z, bodyReader.enumValue(BodyTransportEnum::class.java))
        assertEquals(BodyTransportEnum.A, bodyReader.enumValue(BodyTransportEnum::class.java))
        bodyReader.requireExhausted()

        // Verify synthesized runtime stub + dispatcher emit exact binary widths and codec-3 version.
        val schema = RuntimeSchemaCompiler.compile(BinaryScalarContract::class.java)
        assertTrue(PortalWireSchema.describe(schema.descriptor, workerEnabled = true).contains("codec=portal-codec-3"))
        val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(BinaryScalarContract::class.java, schema.fingerprint)
        val impl = object : BinaryScalarContract {
            override fun echoUuid(id: UUID): UUID = id

            override fun echoInstant(at: Instant): Instant = at

            override fun echoEnum(mode: UnsortedTransportEnum): UnsortedTransportEnum = mode
        }
        val capturedRequests = ArrayList<ByteArray>()
        val capturedReplies = ArrayList<ByteArray>()
        val broker = object : PortalWireBroker {
            override fun <T> invokeValidated(
                method: PortalMethod,
                payload: ByteArray,
                vararg granted: Capability.ReadFd,
                decodeReply: (ByteArray) -> T,
            ): T {
                capturedRequests.add(payload)
                val reply = dispatcher.dispatch(impl, method.wire, payload, granted.toList())
                capturedReplies.add(reply)
                return decodeReply(reply)
            }

            override fun <T> invokeEncoded(
                method: PortalMethod,
                vararg granted: Capability.ReadFd,
                encode: (PortalRequestWriter) -> Unit,
                decodeReply: (ByteArray) -> T,
            ): T {
                val w = PortalRequestWriter()
                encode(w)
                val req = w.toByteArray()
                capturedRequests.add(req)
                val reply = dispatcher.dispatch(impl, method.wire, req, granted.toList())
                capturedReplies.add(reply)
                return decodeReply(reply)
            }

            override fun <T> invokeReconstructed(
                method: PortalMethod,
                vararg granted: Capability.ReadFd,
                encode: ((PortalRequestWriter) -> Unit)?,
                decodeReply: (ByteArray) -> (() -> T),
            ): T = error("unused")
        }
        val stub = RuntimeCodecClassGenerator.instantiateStub(
            BinaryScalarContract::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            broker,
        )
        assertEquals(uuid, stub.echoUuid(uuid))
        assertEquals(16, capturedRequests.last().size)
        assertEquals(16, capturedReplies.last().size)
        assertEquals(instant, stub.echoInstant(instant))
        assertEquals(12, capturedRequests.last().size)
        assertEquals(12, capturedReplies.last().size)
        assertEquals(UnsortedTransportEnum.ZEBRA, stub.echoEnum(UnsortedTransportEnum.ZEBRA))
        assertArrayEquals(byteArrayOf(2), capturedRequests.last())
        assertArrayEquals(byteArrayOf(2), capturedReplies.last())
    }

    @Test
    fun `PortalPayload wrapOwned and unsafeBytes avoid defensive copy while constructor and copyToByteArray stay defensive`() {
        val raw = byteArrayOf(10, 20, 30)
        val wrapped = PortalPayload.wrapOwned(raw)
        assertSame(raw, wrapped.unsafeBytes())

        val copied = PortalPayload(raw)
        assertNotSame(raw, copied.unsafeBytes())
        assertNotSame(copied.unsafeBytes(), copied.copyToByteArray())
        raw[0] = 99
        assertEquals(10.toByte(), copied.copyToByteArray()[0])
    }

    @Test
    fun `Reader lazy context formats nested dotted path only on failure and restores after exceptions`() {
        val reader = PortalCodec.Reader(byteArrayOf(0, 1, 2), "Base")
        reader.inContext("ok") {
            assertEquals(0.toByte(), reader.byte())
        }
        val appBoom = IllegalStateException("boom")
        assertSame(
            appBoom,
            assertThrows(IllegalStateException::class.java) {
                reader.inContext("branch") { throw appBoom }
            },
        )
        val failure = assertThrows(PortalMalformedPayloadException::class.java) {
            reader.inContext("outer") {
                reader.inContext("inner") {
                    reader.byte()
                    reader.boolean()
                }
            }
        }
        assertEquals("Base.outer.inner", failure.context)
    }

    @Test
    fun `receiveReply completes coalesced writev frame in a single read syscall and reuses shared native staging buffers`(
        @TempDir dir: Path,
    ) {
        val socketPath = dir.resolve("buffered-single-read.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        val base = LinuxNative.snapshot()
        val readCalls = AtomicInteger()
        val writevIovAddresses = java.util.Collections.synchronizedList(mutableListOf<Long>())
        val readBufAddresses = java.util.Collections.synchronizedList(mutableListOf<Long>())
        val workerFd = RealSocketManager.connect(socketPath)
        val brokerFd = RealSocketManager.accept(server)
        try {
            LinuxNative.setEngine(object : NativeEngine by base {
                override val memory = object : NativeMemory by base.memory {
                    override fun writev(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        iov: ManagedSegment,
                        iovcnt: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == workerFd.value) writevIovAddresses += iov.address()
                        return base.memory.writev(fd, iov, iovcnt)
                    }

                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == brokerFd.value) {
                            readCalls.incrementAndGet()
                            readBufAddresses += buf.address()
                        }
                        return base.memory.read(fd, buf, count)
                    }
                }
            })
            PortalChannel(workerFd, useEpollWait = false).retireAfter { worker ->
                PortalChannel(brokerFd).retireAfter { broker ->
                    val payload1 = ByteArray(4_096) { (it * 13).toByte() }
                    val reply1 = PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(payload1), 0)
                    worker.send(reply1, Deadline.afterMillis(5_000))
                    val received1 = broker.receiveReply(Deadline.afterMillis(5_000))
                    assertEquals(reply1, received1)
                    assertEquals(1, readCalls.get(), "coalesced header+payload must complete in 1 read syscall when fdLimit == 0")

                    val payload2 = ByteArray(1_024) { (it * 7 + 1).toByte() }
                    val payload3 = ByteArray(512) { (it * 5 + 2).toByte() }
                    val reply2 = PortalFrame(PortalKind.Response, 2, PortalMethod.Echo, PortalPayload.wrapOwned(payload2), 0)
                    val reply3 = PortalFrame(PortalKind.Response, 3, PortalMethod.Echo, PortalPayload.wrapOwned(payload3), 0)
                    worker.send(reply2, Deadline.afterMillis(5_000))
                    worker.send(reply3, Deadline.afterMillis(5_000))
                    assertEquals(reply2, broker.receiveReply(Deadline.afterMillis(5_000)))
                    assertEquals(reply3, broker.receiveReply(Deadline.afterMillis(5_000)))
                    assertTrue(readCalls.get() <= 3, "buffered read must serve pipelined frames without splitting header/payload reads")
                    assertEquals(1, writevIovAddresses.toSet().size, "small writes must reuse shared writeIov buffer")
                    assertEquals(1, readBufAddresses.toSet().size, "small reads must reuse shared 64 KiB readBuffer")
                }
            }
        } finally {
            LinuxNative.resetToDefault()
            RealSocketManager.close(server)
        }
    }

    private fun readSingleByte(owner: Capability.ReadFd): Byte =
        owner.borrow { fd ->
            NativeArena.ofConfined().use { arena ->
                val buf = arena.allocate(1L)
                assertEquals(1L, LinuxNative.memory.pread(fd, buf, 1L, 0L).getOrThrow("pread grant byte"))
                buf.readByte(0L)
            }
        }
}
