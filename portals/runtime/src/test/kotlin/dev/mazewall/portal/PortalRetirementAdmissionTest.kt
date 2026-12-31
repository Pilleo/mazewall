package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.internal.IsolatedPortalWorkerLaunch
import dev.mazewall.portal.internal.PortalAdmissionRetirement
import dev.mazewall.portal.internal.PortalInvocationRetirement
import dev.mazewall.portal.internal.PortalIsolatedLaunchReceipt
import dev.mazewall.portal.internal.PortalOperationOwner
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalIncompleteFrameException
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.openGrantedRead
import dev.mazewall.portal.spi.withRetirementDeadline
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Isolated
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

@Isolated
class PortalRetirementAdmissionTest {
    @Test
    fun `retirement lock expires while held and preserves interruption`() {
        val lock = ReentrantLock()
        Executors.newSingleThreadExecutor().use { executor ->
            lock.lock()
            try {
                val check = executor.submit<Boolean> {
                    val expired = lock.withRetirementDeadline(Deadline.afterMillis(20)) { error("retirement entered a held lock") }
                    assertNull(expired)
                    Thread.currentThread().interrupt()
                    assertThrows(InterruptedException::class.java) {
                        lock.withRetirementDeadline(Deadline.afterMillis(1_000)) { error("interrupted retirement entered a held lock") }
                    }
                    Thread.interrupted()
                }
                assertTrue(check.get(2, TimeUnit.SECONDS))
            } finally {
                lock.unlock()
            }
        }
        assertEquals("retried", lock.withRetirementDeadline(Deadline.afterMillis(0)) { "retried" })
    }

    @Test
    fun `operation owner await preserves interruption and returns false while dispatch is active`() {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(workers = 1, maxAdmissions = 1))
        val entered = CountDownLatch(1)
        val release = CompletableFuture<Unit>()
        owner.submit(
            Callable {
                PortalInvocationRetirement.dispatched(identity)
                entered.countDown()
                release.orTimeout(5, TimeUnit.SECONDS).join()
            },
        )
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        owner.stop()
        try {
            Thread.currentThread().interrupt()
            assertFalse(owner.await(Deadline.afterMillis(5_000)))
            assertTrue(Thread.interrupted(), "PortalOperationOwner.await must preserve interrupt status")
        } finally {
            release.complete(Unit)
        }
        assertTrue(owner.await(Deadline.afterMillis(5_000)))
    }

    @Test
    fun `isolated worker termination retries the same service channel after a pre-native failure`() {
        var attempts = 0
        val failure = IOException("before service channel close")
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (++attempts == 1) throw failure
                RealSocketManager.close(fd)
            }
        }
        withPair(sockets) { channel, socket, _ ->
            val digest = "a".repeat(64)
            val pid = ProcessHandle.current().pid()
            val receipt = PortalIsolatedLaunchReceipt(java.util.UUID.randomUUID(), pid, pid, PortalWorkerGeneration(digest, digest, digest), digest)
            val launch = IsolatedPortalWorkerLaunch(receipt, channel)
            assertSame(failure, assertThrows(IOException::class.java) { launch.terminate(Deadline.afterMillis(100)) })
            assertTrue(isLive(socket.value))
            launch.terminate(Deadline.afterMillis(100))
            launch.terminate(Deadline.afterMillis(100))
            assertEquals(2, attempts)
            assertFalse(isLive(socket.value))
        }
    }

    @Test
    fun `socket retirement retries a pre-native failure while admission stays closed`() {
        var attempts = 0
        val failure = IOException("before socket close")
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (++attempts == 1) throw failure
                RealSocketManager.close(fd)
            }
        }
        withPair(sockets) { channel, socket, _ ->
            assertSame(failure, assertThrows(IOException::class.java) { channel.retire() })
            assertTrue(isLive(socket.value))
            assertThrows(IllegalStateException::class.java) { channel.receive(10) }
            channel.retire()
            channel.retire()
            assertEquals(2, attempts)
            assertFalse(isLive(socket.value))
        }
    }

    @Test
    fun `terminal native socket close result is never dispatched a second time`() {
        withPair { channel, socket, _ ->
            val runtime = LinuxNative.snapshot()
            var attempts = 0
            LinuxNative.setEngine(object : NativeEngine by runtime {
                override val fileSystem = object : NativeFileSystem by runtime.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value != socket.value) return runtime.fileSystem.close(fd)
                        attempts++
                        runtime.fileSystem.close(fd).getOrThrow("fixture kernel close")
                        return LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1)
                    }
                }
            })
            try {
                assertThrows(IllegalStateException::class.java) { channel.retire() }
                channel.retire()
                assertEquals(1, attempts)
            } finally {
                LinuxNative.resetToDefault()
            }
        }
    }

    @Test
    fun `failed partial owners survive terminal receipt and drain on later close`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("grant"), "x")
        openGrantedRead(dir, "grant").use { source ->
            withPair { channel, socket, peer ->
                val sourceNumber = source.borrow { it.value }
                val runtime = LinuxNative.snapshot()
                val ordinary = IOException("first partial owner close failed")
                val fatal = AssertionError("second partial owner close failed")
                val received = linkedMapOf<Int, FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
                val attempts = mutableListOf<Int>()
                var failCloses = true
                LinuxNative.setEngine(object : NativeEngine by runtime {
                    override val fileSystem = object : NativeFileSystem by runtime.fileSystem {
                        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            if (fd.value !in setOf(socket.value, peer.value, sourceNumber)) {
                                received.putIfAbsent(fd.value, fd)
                                attempts.add(fd.value)
                                if (failCloses) {
                                    when (received.keys.indexOf(fd.value)) {
                                    0 -> throw ordinary
                                    1 -> throw fatal
                                }
                                }
                            }
                            return runtime.fileSystem.close(fd)
                        }
                    }
                })
                try {
                    val header = PortalFrame(PortalKind.Request, 1, PortalMethod.Checksum, PortalPayload(ByteArray(0)), 4).headerBytes()
                    source.borrow { fd ->
                        val sent =
                            dev.mazewall.ffi.networking.SupervisorSocketUtils.sendFrameWithDescriptors(
                                peer,
                                header,
                                ByteArray(0),
                                listOf(fd, fd, fd),
                                LinuxNative.networking,
                            )
                        assertTrue(sent is LinuxNative.SyscallResult.Success<*, *>)
                    }
                    assertSame(fatal, assertThrows(AssertionError::class.java) { channel.receive(500) })
                    assertEquals(3, received.size, "all independent close actions must be attempted")
                    assertTrue(fatal.suppressed.contains(ordinary))
                    assertTrue(fatal.suppressed.any { it is IllegalArgumentException })
                    val ids = received.keys.toList()
                    assertTrue(isLive(ids[0]))
                    assertTrue(isLive(ids[1]))
                    assertFalse(isLive(ids[2]))
                    assertFalse(isLive(socket.value), "fatal grant cleanup must not skip socket retirement")
                    failCloses = false
                    channel.retire()
                    channel.retire()
                    assertEquals(listOf(ids[0], ids[1], ids[2], ids[0], ids[1]), attempts)
                    ids.forEach { assertFalse(isLive(it)) }
                } finally {
                    failCloses = false
                    LinuxNative.resetToDefault()
                    channel.retire()
                    received.values.filter { it.isLiveForIo() }.forEach { RealSocketManager.close(it) }
                }
            }
        }
    }

    @Test
    fun `contended channel admission consumes the short callers deadline`() {
        withPair { channel, socket, _ ->
            val enteredWait = CountDownLatch(1)
            val runtime = LinuxNative.snapshot()
            LinuxNative.setEngine(object : NativeEngine by runtime {
                override val networking = object : dev.mazewall.platform.engine.NativeNetworking by runtime.networking {
                    override fun recvmsg(
                        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        msg: ManagedSegment,
                        flags: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                        runtime.networking.recvmsg(sockfd, msg, flags).also { result ->
                            if (sockfd.value == socket.value && result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EAGAIN) {
                                enteredWait.countDown()
                            }
                        }
                }
            })
            val executor = Executors.newFixedThreadPool(2)
            try {
                val active = executor.submit { assertThrows(IOException::class.java) { channel.receive(30_000) } }
                assertTrue(enteredWait.await(2, TimeUnit.SECONDS))
                val contended = executor.submit { assertThrows(IOException::class.java) { channel.receive(Deadline.afterMillis(75)) } }
                contended.get(1, TimeUnit.SECONDS)
                assertFalse(active.isDone, "failed admission must not terminate another caller's active frame")
                channel.retire()
                active.get(1, TimeUnit.SECONDS)
            } finally {
                channel.retire()
                executor.shutdownNow()
                executor.awaitTermination(2, TimeUnit.SECONDS)
                LinuxNative.resetToDefault()
            }
        }
    }

    @Test
    fun `channel cancellation interrupts capability admission without waiting for caller borrow`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("grant"), "x")
        openGrantedRead(dir, "grant").use { capability ->
            withPair { channel, _, peer ->
                val enteredBorrow = CountDownLatch(1)
                val releaseBorrow = CountDownLatch(1)
                val executor = Executors.newFixedThreadPool(3)
                try {
                    val borrower = executor.submit {
                        capability.borrow {
                        enteredBorrow.countDown()
                        assertTrue(releaseBorrow.await(5, TimeUnit.SECONDS))
                    }
                    }
                    assertTrue(enteredBorrow.await(2, TimeUnit.SECONDS))
                    val senderThread =
                        java.util.concurrent.atomic
                            .AtomicReference<Thread>()
                    val senderEntered = CountDownLatch(1)
                    val sender = executor.submit {
                        senderThread.set(Thread.currentThread())
                        senderEntered.countDown()
                        assertThrows(IOException::class.java) {
                            channel.sendCapabilities(PortalFrame(PortalKind.Request, 1, PortalMethod.Checksum, PortalPayload(ByteArray(0)), 1), listOf(capability), Deadline.afterMillis(30_000))
                        }
                    }
                    assertTrue(senderEntered.await(2, TimeUnit.SECONDS))
                    // Coalesced sendmsg borrows all capabilities before writing any frame header bytes.
                    val waitLimit = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
                    while (System.nanoTime() < waitLimit) {
                        val state = senderThread.get()?.state
                        if (state == Thread.State.WAITING || state == Thread.State.TIMED_WAITING) break
                        Thread.yield()
                    }
                    assertTrue(senderThread.get()?.state == Thread.State.WAITING || senderThread.get()?.state == Thread.State.TIMED_WAITING)
                    val closed = executor.submit { channel.retire() }
                    closed.get(1, TimeUnit.SECONDS)
                    sender.get(1, TimeUnit.SECONDS)
                    assertFalse(borrower.isDone)
                    releaseBorrow.countDown()
                    borrower.get(1, TimeUnit.SECONDS)
                } finally {
                    releaseBorrow.countDown()
                    channel.retire()
                    executor.shutdownNow()
                    executor.awaitTermination(2, TimeUnit.SECONDS)
                }
            }
        }
    }

    @Test
    fun `send rejects frames that carry file descriptors`() {
        withPair { channel, _, _ ->
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                channel.send(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload(ByteArray(0)), 1))
            }
        }
    }

    @Test
    fun `broker receive accepts descriptor-free responses and errors`() {
        withPair { channel, _, peer ->
            for (kind in listOf(PortalKind.Response, PortalKind.Error)) {
                val payload = byteArrayOf(42)
                val frame = PortalFrame(kind, 1, PortalMethod.Echo, payload, 0)
                write(peer, frame.headerBytes() + payload)
                assertEquals(frame, channel.receiveReply(Deadline.afterMillis(500)))
            }
        }
    }

    @Test
    fun `broker receive rejects the request direction before reading its body`() {
        withPair { channel, _, peer ->
            val request = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, byteArrayOf(42), 0)
            write(peer, request.headerBytes())

            val failure = assertThrows(PortalMalformedPayloadException::class.java) {
                channel.receiveReply(Deadline.afterMillis(500))
            }
            assertEquals("expected a Portal worker reply", failure.message)
            assertThrows(IllegalStateException::class.java) { channel.receiveReply(Deadline.afterMillis(500)) }
        }
    }

    private fun withPair(
        sockets: SocketManager = RealSocketManager,
        action: (PortalChannel, FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit,
    ) {
        NativeArena.ofConfined().use { arena ->
            val pair = arena.allocate(8)
            LinuxNative.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, pair).getOrThrow("socketpair")
            val socket = TestFileDescriptors
                .adopt(pair.readInt(0), FileDescriptorRole.UnixSocket)
            val peer = TestFileDescriptors
                .adopt(pair.readInt(4), FileDescriptorRole.UnixSocket)
            val channel = PortalChannel(socket, sockets)
            try {
                action(channel, socket, peer)
            } finally {
                channel.retire()
                if (socket.isLiveForIo()) RealSocketManager.close(socket)
                if (peer.isLiveForIo()) RealSocketManager.close(peer)
            }
        }
    }

    @Test
    fun `operation owner retire runs outside locks and preserves concurrent retry after incomplete retirement`() {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(workers = 1, maxAdmissions = 1))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val attempts = java.util.concurrent.atomic
            .AtomicInteger()
        val handle = owner.submitSnapshot(
            reserve = { Any() },
            retire = {
                val attempt = attempts.incrementAndGet()
                if (attempt == 1) {
                    entered.countDown()
                    assertTrue(release.await(5, TimeUnit.SECONDS))
                    PortalAdmissionRetirement(complete = false)
                } else {
                    PortalAdmissionRetirement(complete = true)
                }
            },
            encode = {
                Callable {
                    PortalInvocationRetirement.dispatched(identity)
                    "ok"
                }
            },
        )
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        // Must not deadlock on owner.lock while entry.retire() is paused.
        assertEquals(1, owner.unfinishedInvocations())
        owner.stop()
        val awaitFuture = CompletableFuture.supplyAsync { owner.await(Deadline.afterMillis(5_000)) }
        // Give await() a moment to hit retire() and register a concurrent retry request while attempt 1 is still running.
        val retryDeadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(150)
        while (!awaitFuture.isDone && System.nanoTime() < retryDeadline) {
            Thread.onSpinWait()
        }
        release.countDown()
        assertTrue(awaitFuture.get(5, TimeUnit.SECONDS))
        assertEquals(2, attempts.get())
        assertEquals(0, owner.unfinishedInvocations())
        assertEquals("ok", handle.result().toCompletableFuture().get(2, TimeUnit.SECONDS))
    }

    private fun isLive(fd: Int): Boolean = Files.exists(Path.of("/proc/self/fd", fd.toString()), java.nio.file.LinkOption.NOFOLLOW_LINKS)

    private fun write(
        peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        bytes: ByteArray,
    ) {
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(bytes.size.toLong())
            bytes.forEachIndexed { i, b -> buffer.writeByte(i.toLong(), b) }
            SocketIo.writeFully(LinuxNative.memory, peer, buffer, bytes.size.toLong()).getOrThrow("fixture write")
        }
    }

    private fun readHeader(peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        NativeArena.ofConfined().use { arena ->
            val pollfd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
            pollfd.setFd(peer.value)
            pollfd.setEvents(NativeConstants.POLLIN)
            val size = PortalFrame.HEADER_SIZE.toLong()
            SocketIo
                .readFully(
                LinuxNative.memory,
                peer,
                arena.allocate(size),
                size,
                Deadline.afterMillis(2_000),
                SocketPoll { LinuxNative.raw.poll(pollfd.managed, 1, it) },
            ).getOrThrow("fixture header read")
        }
    }
}
