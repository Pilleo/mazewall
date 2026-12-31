package dev.mazewall.platform.subprocess

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.EpollEventSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.io.InterruptedIOException
import java.nio.charset.StandardCharsets
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class SubprocessSocketStreamsTest {
    private class SocketPollerHarness {
        val engine = MockNativeEngine()
        val epollEvents = LinkedBlockingQueue<Pair<Long, Int>>()
        val ctlOps = CopyOnWriteArrayList<Triple<Int, Int, Int>>()
        val closedFds = CopyOnWriteArrayList<Int>()
        val shutdownCalls = CopyOnWriteArrayList<Pair<Int, Int>>()

        private val tokenFutures = ConcurrentHashMap<Int, CompletableFuture<Long>>()

        init {
            engine.subprocess.onEpollCtl = { _, op, fd, ev ->
                val mask = if (ev.address() == 0L) 0 else EpollEventSegment(ev).getEvents()
                ctlOps += Triple(op, fd, mask)
                if (ev.address() != 0L) {
                    tokenFutures.computeIfAbsent(fd) { CompletableFuture() }.complete(EpollEventSegment(ev).getData())
                }
                LinuxNative.SyscallResult.Success(0L)
            }
            engine.subprocess.onEpollWait = { _, events, _, _ ->
                val (token, revents) = epollEvents.take()
                val seg = EpollEventSegment(events)
                seg.setData(token, 0)
                seg.setEvents(revents, 0)
                LinuxNative.SyscallResult.Success(1L)
            }
            engine.memory.onWrite = { fd, _, count ->
                if (fd.value == 121) {
                    epollEvents.offer(0L to NativeConstants.EPOLLIN)
                }
                LinuxNative.SyscallResult.Success(count)
            }
            engine.fileSystem.onClose = { fd ->
                closedFds += fd.value
                LinuxNative.SyscallResult.Success(0L)
            }
            engine.networking.onShutdown = { fd, how ->
                shutdownCalls += fd.value to how
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        fun awaitToken(fd: Int): Long = tokenFutures.computeIfAbsent(fd) { CompletableFuture() }.get(5, TimeUnit.SECONDS)

        fun createPoller(): SubprocessEpollPoller = SubprocessEpollPoller(engine, Executor { it.run() }, threadName = "test-socket-epoll")
    }

    @Test
    fun `full-duplex EPOLLONESHOT rearms parked reader after EPOLLOUT fires without deadlocking`() {
        val harness = SocketPollerHarness()
        val readCalls = AtomicInteger(0)
        val writeCalls = AtomicInteger(0)
        val readerParkedInEpoll = CountDownLatch(1)
        val bothArmedSeen = CountDownLatch(1)

        harness.engine.memory.onRead = { fd, buf, _ ->
            if (fd.value == 121) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else if (readCalls.incrementAndGet() == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else {
                val reply = "pong".toByteArray(StandardCharsets.UTF_8)
                ManagedSegment.copy(reply, 0, buf, 0L, reply.size)
                LinuxNative.SyscallResult.Success(reply.size.toLong())
            }
        }
        val origEpollCtl = harness.engine.subprocess.onEpollCtl
        harness.engine.subprocess.onEpollCtl = { epfd, op, fd, ev ->
            val res = origEpollCtl(epfd, op, fd, ev)
            val mask = if (ev.address() == 0L) 0 else EpollEventSegment(ev).getEvents()
            if (fd == 60 && op == NativeConstants.EPOLL_CTL_ADD && (mask and NativeConstants.EPOLLIN) != 0) {
                readerParkedInEpoll.countDown()
            }
            if (fd == 60 && op == NativeConstants.EPOLL_CTL_MOD &&
                (mask and NativeConstants.EPOLLIN) != 0 &&
                (mask and NativeConstants.EPOLLOUT) != 0
            ) {
                bothArmedSeen.countDown()
            }
            res
        }
        harness.engine.memory.onWrite = { fd, buf, count ->
            if (fd.value == 121) {
                harness.epollEvents.offer(0L to NativeConstants.EPOLLIN)
                LinuxNative.SyscallResult.Success(count)
            } else if (writeCalls.incrementAndGet() == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else {
                assertEquals('X'.code.toByte(), buf.readByte(0L))
                LinuxNative.SyscallResult.Success(count)
            }
        }

        harness.createPoller().retireAfter { poller ->
            val sockFd = TestFileDescriptors.adopt(60, FileDescriptorRole.UnixSocket)
            val channel = SubprocessSocketChannel(harness.engine, poller, sockFd)

            val readerFuture =
                CompletableFuture.supplyAsync {
                    val buf = ByteArray(8)
                    val n = channel.inputStream.read(buf, 0, buf.size)
                    String(buf, 0, n, StandardCharsets.UTF_8)
                }
            assertTrue(readerParkedInEpoll.await(5, TimeUnit.SECONDS))

            val writerFuture =
                CompletableFuture.runAsync {
                    channel.outputStream.write('X'.code)
                }
            assertTrue(bothArmedSeen.await(5, TimeUnit.SECONDS))

            val token = harness.awaitToken(60)
            // First fire EPOLLOUT ONLY: writer must wake while reader stays parked and EPOLLIN is re-armed!
            harness.epollEvents.offer(token to NativeConstants.EPOLLOUT)
            writerFuture.get(5, TimeUnit.SECONDS)

            // Now fire EPOLLIN: reader must wake up from the re-armed EPOLLONESHOT!
            harness.epollEvents.offer(token to NativeConstants.EPOLLIN)
            assertEquals("pong", readerFuture.get(5, TimeUnit.SECONDS))

            // Closing outputStream calls SHUT_WR without closing the FD; closing inputStream then closes the FD.
            channel.outputStream.close()
            assertEquals(listOf(60 to NativeConstants.SHUT_WR), harness.shutdownCalls)
            assertTrue(harness.closedFds.isEmpty())

            channel.inputStream.close()
            assertEquals(listOf(60 to NativeConstants.SHUT_WR, 60 to NativeConstants.SHUT_RD), harness.shutdownCalls)
            assertEquals(listOf(60), harness.closedFds)
        }
    }

    @Test
    fun `tryRearm failure wakes remaining waiter and shutdown half-close ignores ENOTCONN`() {
        val harness = SocketPollerHarness()
        val readCalls = AtomicInteger(0)
        val writeCalls = AtomicInteger(0)
        val bothArmedSeen = CountDownLatch(1)
        val modCount = AtomicInteger(0)

        harness.engine.memory.onRead = { fd, buf, _ ->
            if (fd.value == 121) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else if (readCalls.incrementAndGet() == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else {
                val ok = "ok".toByteArray(StandardCharsets.UTF_8)
                ManagedSegment.copy(ok, 0, buf, 0L, ok.size)
                LinuxNative.SyscallResult.Success(ok.size.toLong())
            }
        }
        val origEpollCtl = harness.engine.subprocess.onEpollCtl
        harness.engine.subprocess.onEpollCtl = { epfd, op, fd, ev ->
            if (fd == 61 && op == NativeConstants.EPOLL_CTL_MOD && modCount.incrementAndGet() == 1) {
                bothArmedSeen.countDown()
                origEpollCtl(epfd, op, fd, ev)
            } else if (fd == 61 && op == NativeConstants.EPOLL_CTL_MOD && modCount.get() >= 2) {
                // Simulate rearm failure inside onEpollEvents!
                LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
            } else {
                origEpollCtl(epfd, op, fd, ev)
            }
        }
        harness.engine.memory.onWrite = { fd, _, count ->
            if (fd.value == 121) {
                harness.epollEvents.offer(0L to NativeConstants.EPOLLIN)
                LinuxNative.SyscallResult.Success(count)
            } else if (writeCalls.incrementAndGet() == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else {
                LinuxNative.SyscallResult.Success(count)
            }
        }
        harness.engine.networking.onShutdown = { fd, how ->
            harness.shutdownCalls += fd.value to how
            LinuxNative.SyscallResult.Error(NativeConstants.ENOTCONN, -1L)
        }

        harness.createPoller().retireAfter { poller ->
            val sockFd = TestFileDescriptors.adopt(61, FileDescriptorRole.UnixSocket)
            val channel = SubprocessSocketChannel(harness.engine, poller, sockFd)

            val reader =
                CompletableFuture.supplyAsync {
                    val buf = ByteArray(4)
                    val n = channel.inputStream.read(buf, 0, buf.size)
                    String(buf, 0, n, StandardCharsets.UTF_8)
                }
            val token = harness.awaitToken(61)
            val writer = CompletableFuture.runAsync { channel.outputStream.write(1) }
            assertTrue(bothArmedSeen.await(5, TimeUnit.SECONDS))

            // Only EPOLLOUT fires, then tryRearm fails with EBADF -> both writer AND reader wake safely!
            harness.epollEvents.offer(token to NativeConstants.EPOLLOUT)
            writer.get(5, TimeUnit.SECONDS)
            assertEquals("ok", reader.get(5, TimeUnit.SECONDS))

            channel.shutdownOutput()
            channel.shutdownOutput()
            assertEquals(listOf(61 to NativeConstants.SHUT_WR), harness.shutdownCalls)
            assertThrows(IOException::class.java) { channel.outputStream.write(1) }
            channel.retire()
            assertEquals(listOf(61), harness.closedFds)
        }
    }

    @Test
    fun `handles ECONNRESET EPIPE EINTR interruption and close waking both directions`() {
        val harness = SocketPollerHarness()
        val readStep = AtomicInteger(0)
        harness.engine.memory.onRead = { fd, _, _ ->
            if (fd.value == 121) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else {
                when (readStep.incrementAndGet()) {
                    1 -> LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                    2 -> LinuxNative.SyscallResult.Error(NativeConstants.ECONNRESET, -1L)
                    else -> LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                }
            }
        }
        harness.engine.memory.onWrite = { fd, _, count ->
            if (fd.value == 121) {
                harness.epollEvents.offer(0L to NativeConstants.EPOLLIN)
                LinuxNative.SyscallResult.Success(count)
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.EPIPE, -1L)
            }
        }

        harness.createPoller().retireAfter { poller ->
            val fd62 = TestFileDescriptors.adopt(62, FileDescriptorRole.UnixSocket)
            val ch = SubprocessSocketChannel(harness.engine, poller, fd62)

            assertEquals(0, ch.inputStream.read(ByteArray(2), 0, 0))
            val resetEx = assertThrows(IOException::class.java) { ch.inputStream.read() }
            assertEquals("Connection reset by peer", resetEx.message)

            val pipeEx = assertThrows(IOException::class.java) { ch.outputStream.write(1) }
            assertEquals("Broken pipe", pipeEx.message)

            Thread.currentThread().interrupt()
            try {
                assertThrows(InterruptedIOException::class.java) { ch.inputStream.read() }
            } finally {
                Thread.interrupted()
            }

            // Now park reader and close channel from outside -> must unpark cleanly.
            val parkedFailure = CompletableFuture<Throwable?>()
            val readerThread =
                Thread.ofPlatform().start {
                    try {
                        ch.inputStream.read()
                        parkedFailure.complete(null)
                    } catch (ex: IOException) {
                        parkedFailure.complete(ex)
                    }
                }
            harness.awaitToken(62)
            ch.retire()
            readerThread.join(2000)
            assertTrue(parkedFailure.get(2, TimeUnit.SECONDS) is IOException)
            assertEquals(listOf(62), harness.closedFds)
        }
    }

    @Test
    fun `closing socket channel on an interrupted thread closes FD and preserves interrupt status`() {
        val harness = SocketPollerHarness()
        harness.createPoller().retireAfter { poller ->
            val fd63 = TestFileDescriptors.adopt(63, FileDescriptorRole.UnixSocket)
            val ch = SubprocessSocketChannel(harness.engine, poller, fd63)
            Thread.currentThread().interrupt()
            try {
                ch.retire()
                assertTrue(Thread.currentThread().isInterrupted, "close() must preserve caller interrupt flag")
            } finally {
                Thread.interrupted()
            }
            assertEquals(listOf(63), harness.closedFds)
        }
    }
}
