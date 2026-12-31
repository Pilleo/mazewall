package dev.mazewall.portal.spi

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.Capability
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class PortalIoHotPathTest {
    @Test
    fun `pipelined control read and buffered reply transitioning to fdLimit greater than 0 SCM_RIGHTS preserve bytes and FDs`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("g0"), "A")
        Files.writeString(dir.resolve("g1"), "B")
        val g0 = openGrantedRead(dir, "g0")
        val g1 = openGrantedRead(dir, "g1")
        val socketPath = dir.resolve("transition-scm.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        try {
            PortalChannel(RealSocketManager.connect(socketPath)).retireAfter { sender ->
                PortalChannel(RealSocketManager.accept(server)).retireAfter { receiver ->
                    // Phase 1: pipelined 0-FD control frame followed immediately by a 2-FD SCM_RIGHTS frame.
                    // Control receive must stay exact and never over-read/discard queued SCM_RIGHTS FDs.
                    val ctrl = PortalFrame(PortalKind.Response, 0, PortalWorkerReady.METHOD, PortalPayload.wrapOwned(byteArrayOf(1, 2, 3)), 0)
                    val pipelinedTwoFd = PortalFrame(PortalKind.Request, 9, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(48) { it.toByte() }), 2)
                    sender.sendControl(ctrl, Deadline.afterMillis(5_000))
                    sender.sendCapabilities(pipelinedTwoFd, listOf(g0, g1), Deadline.afterMillis(5_000))

                    assertEquals(ctrl, receiver.receiveControl(Deadline.afterMillis(5_000)))
                    val (r1, fds1) = receiver.receive(5_000)
                    try {
                        assertEquals(pipelinedTwoFd, r1)
                        assertEquals(2, fds1.size)
                        assertEquals(listOf('A'.code.toByte(), 'B'.code.toByte()), fds1.map(::readSingleByte))
                    } finally {
                        Capability.closeAll(fds1)
                    }

                    // Phase 2: buffered receiveReply reads two pipelined 0-FD frames into BufferedReaderState,
                    // leaving zeroFdReq buffered; subsequent receive (fdLimit > 0) drains zeroFdReq cleanly
                    // before reading a newly sent 2-FD SCM_RIGHTS frame via unbuffered recvmsg.
                    val reply1 = PortalFrame(PortalKind.Response, 10, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(9, 8, 7)), 0)
                    val zeroFdReq = PortalFrame(PortalKind.Request, 11, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(128) { it.toByte() }), 0)
                    val twoFdReq = PortalFrame(PortalKind.Request, 12, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(64) { (it + 7).toByte() }), 2)

                    sender.send(reply1, Deadline.afterMillis(5_000))
                    sender.send(zeroFdReq, Deadline.afterMillis(5_000))
                    assertEquals(reply1, receiver.receiveReply(Deadline.afterMillis(5_000)))

                    sender.sendCapabilities(twoFdReq, listOf(g0, g1), Deadline.afterMillis(5_000))
                    val (r2, fds2) = receiver.receive(5_000)
                    try {
                        assertEquals(zeroFdReq, r2)
                        assertTrue(fds2.isEmpty())
                    } finally {
                        Capability.closeAll(fds2)
                    }

                    val (r3, fds3) = receiver.receive(5_000)
                    try {
                        assertEquals(twoFdReq, r3)
                        assertEquals(2, fds3.size)
                        assertEquals(listOf('A'.code.toByte(), 'B'.code.toByte()), fds3.map(::readSingleByte))
                    } finally {
                        Capability.closeAll(fds3)
                    }
                }
            }
        } finally {
            Capability.closeAll(listOf(g0, g1))
            RealSocketManager.close(server)
        }
    }

    @Test
    fun `payloads larger than 64 KiB fall back to confined arena cleanly on buffered and unbuffered paths`(
        @TempDir dir: Path,
    ) {
        val smallPayload = ByteArray(1_024) { (it * 3).toByte() }
        val largePayload = ByteArray(128 * 1024 + 37) { ((it * 19) and 0xFF).toByte() }
        val socketPath = dir.resolve("large-fallback.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        val base = LinuxNative.snapshot()
        val executor = Executors.newSingleThreadExecutor()
        val senderIovAddresses = Collections.synchronizedList(mutableListOf<Long>())
        val receiverReadAddresses = Collections.synchronizedList(mutableListOf<Long>())
        val clientFd = RealSocketManager.connect(socketPath)
        val serverFd = RealSocketManager.accept(server)
        try {
            LinuxNative.setEngine(object : NativeEngine by base {
                override val memory = object : NativeMemory by base.memory {
                    override fun writev(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        iov: ManagedSegment,
                        iovcnt: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == clientFd.value) senderIovAddresses += iov.address()
                        return base.memory.writev(fd, iov, iovcnt)
                    }

                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == serverFd.value) receiverReadAddresses += buf.address()
                        return base.memory.read(fd, buf, count)
                    }
                }
            })
            PortalChannel(clientFd).retireAfter { sender ->
                PortalChannel(serverFd).retireAfter { receiver ->
                    // Warm shared buffers with a <= 64 KiB frame first.
                    val smallFrame = PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(smallPayload), 0)
                    sender.send(smallFrame, Deadline.afterMillis(5_000))
                    assertEquals(smallFrame, receiver.receiveReply(Deadline.afterMillis(5_000)))
                    val sharedWriteIovAddr = senderIovAddresses.first()
                    val sharedReadBufAddr = receiverReadAddresses.first()

                    // Now send a > 64 KiB frame via buffered receiveReply (fdLimit == 0).
                    val largeBuffered = PortalFrame(PortalKind.Response, 2, PortalMethod.Echo, PortalPayload.wrapOwned(largePayload), 0)
                    val bufferedFuture = executor.submit<PortalFrame> { receiver.receiveReply(Deadline.afterMillis(10_000)) }
                    sender.send(largeBuffered, Deadline.afterMillis(10_000))
                    assertArrayEquals(largePayload, bufferedFuture.get(10, TimeUnit.SECONDS).payload.unsafeBytes())

                    assertTrue(
                        senderIovAddresses.any { it != sharedWriteIovAddr },
                        "writes > 64 KiB must fall back to a temporary confined arena",
                    )
                    assertTrue(
                        receiverReadAddresses.any { it != sharedReadBufAddr },
                        "reads > 64 KiB must fall back to a temporary confined arena",
                    )

                    // Also send a > 64 KiB frame via unbuffered receive (fdLimit > 0).
                    val largeUnbuffered = PortalFrame(PortalKind.Request, 3, PortalMethod.Echo, PortalPayload.wrapOwned(largePayload), 0)
                    val unbufferedFuture = executor.submit<Pair<PortalFrame, List<Capability.ReadFd>>> { receiver.receive(10_000) }
                    sender.send(largeUnbuffered, Deadline.afterMillis(10_000))
                    val (receivedUnbuffered, fds) = unbufferedFuture.get(10, TimeUnit.SECONDS)
                    assertTrue(fds.isEmpty())
                    assertArrayEquals(largePayload, receivedUnbuffered.payload.unsafeBytes())
                }
            }
        } finally {
            LinuxNative.resetToDefault()
            executor.shutdownNow()
            RealSocketManager.close(server)
        }
    }

    @Test
    fun `concurrent retire while watchdog polls pollPeerDisconnected never accesses closed shared arena`(
        @TempDir dir: Path,
    ) {
        val base = LinuxNative.snapshot()
        val pollAddresses = Collections.synchronizedList(mutableListOf<Long>())
        val pool = Executors.newSingleThreadExecutor()
        try {
            repeat(30) { iteration ->
                val socketPath = dir.resolve("watchdog-retire-$iteration.sock").toString()
                val server = RealSocketManager.createUnixServer(socketPath)
                val clientFd = RealSocketManager.connect(socketPath)
                val serverFd = RealSocketManager.accept(server)
                if (iteration == 0) {
                    LinuxNative.setEngine(object : NativeEngine by base {
                        override val raw = object : RawSyscallOperations by base.raw {
                            override fun poll(
                                fds: ManagedSegment,
                                nfds: Long,
                                timeout: Int,
                            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                                if (timeout == 0 && nfds == 1L) pollAddresses += fds.address()
                                return base.raw.poll(fds, nfds, timeout)
                            }
                        }
                    })
                }
                try {
                    val channel = PortalChannel(clientFd, useEpollWait = false)
                    PortalChannel(serverFd).retireAfter { peer ->
                        val stopPolling = AtomicBoolean(false)
                        val pollingStarted = CountDownLatch(1)
                        val failure = AtomicReference<Throwable?>()
                        val pollTask =
                            pool.submit {
                                try {
                                    while (!stopPolling.get()) {
                                        channel.pollPeerDisconnected()
                                        pollingStarted.countDown()
                                    }
                                } catch (unexpected: Throwable) {
                                    failure.compareAndSet(null, unexpected)
                                }
                            }
                        try {
                            assertTrue(pollingStarted.await(5, TimeUnit.SECONDS))
                            val frame = PortalFrame(PortalKind.Response, iteration + 1, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(42)), 0)
                            channel.send(frame, Deadline.afterMillis(5_000))
                            assertEquals(frame, peer.receiveReply(Deadline.afterMillis(5_000)))
                            channel.retire()
                            assertFalse(channel.pollPeerDisconnected(), "pollPeerDisconnected must return false after retire")
                        } finally {
                            stopPolling.set(true)
                            pollTask.get(5, TimeUnit.SECONDS)
                        }
                        assertEquals(null, failure.get(), "watchdog polling raced with retire(): ${failure.get()}")
                    }
                } finally {
                    if (iteration == 0) LinuxNative.resetToDefault()
                    RealSocketManager.close(server)
                }
            }
            assertTrue(pollAddresses.isNotEmpty(), "expected disconnect poll calls")
            assertEquals(1, pollAddresses.toSet().size, "pollPeerDisconnected must reuse one shared PollFdSegment")
        } finally {
            LinuxNative.resetToDefault()
            pool.shutdownNow()
        }
    }

    @Test
    fun `worker plain poll mode reuses shared readPollFd on EAGAIN`(
        @TempDir dir: Path,
    ) {
        val socketPath = dir.resolve("worker-plain-poll.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        val base = LinuxNative.snapshot()
        val pollAddresses = Collections.synchronizedList(mutableListOf<Long>())
        val workerFd = RealSocketManager.connect(socketPath)
        val brokerFd = RealSocketManager.accept(server)
        val readAttempt = AtomicInteger()
        try {
            LinuxNative.setEngine(object : NativeEngine by base {
                override val raw = object : RawSyscallOperations by base.raw {
                    override fun poll(
                        fds: ManagedSegment,
                        nfds: Long,
                        timeout: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (timeout > 0) pollAddresses += fds.address()
                        return base.raw.poll(fds, nfds, timeout)
                    }
                }

                override val memory = object : NativeMemory by base.memory {
                    override fun read(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == workerFd.value) {
                            val attempt = readAttempt.incrementAndGet()
                            if (attempt == 1 || attempt == 3) {
                                return LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                            }
                        }
                        return base.memory.read(fd, buf, count)
                    }
                }
            })
            PortalChannel(workerFd, useEpollWait = false).retireAfter { worker ->
                PortalChannel(brokerFd).retireAfter { broker ->
                    val f1 = PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(1, 2)), 0)
                    val f2 = PortalFrame(PortalKind.Response, 2, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(3, 4)), 0)
                    broker.send(f1, Deadline.afterMillis(5_000))
                    assertEquals(f1, worker.receiveReply(Deadline.afterMillis(5_000)))
                    broker.send(f2, Deadline.afterMillis(5_000))
                    assertEquals(f2, worker.receiveReply(Deadline.afterMillis(5_000)))
                    assertEquals(2, pollAddresses.size)
                    assertEquals(1, pollAddresses.toSet().size, "worker plain poll waits must reuse one shared readPollFd")
                    assertNotEquals(0L, pollAddresses.first())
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
