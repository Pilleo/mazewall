package dev.mazewall.platform.subprocess

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.EpollEventSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.fill
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.io.InterruptedIOException
import java.nio.charset.StandardCharsets
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class SubprocessPipeStreamsTest {
    private class PollerHarness {
        val engine = MockNativeEngine()
        val epollEvents = LinkedBlockingQueue<Pair<Long, Int>>()
        val ctlOps = mutableListOf<Triple<Int, Int, Int>>()
        val closedFds = mutableListOf<Int>()

        private val tokenFutures = ConcurrentHashMap<Int, CompletableFuture<Long>>()

        init {
            engine.subprocess.onEpollCtl = { _, op, fd, ev ->
                ctlOps += Triple(op, fd, if (ev.address() == 0L) 0 else EpollEventSegment(ev).getEvents())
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
                    LinuxNative.SyscallResult.Success(count)
                } else {
                    LinuxNative.SyscallResult.Success(count)
                }
            }
            engine.fileSystem.onClose = { fd ->
                closedFds += fd.value
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        fun awaitToken(fd: Int): Long = tokenFutures.computeIfAbsent(fd) { CompletableFuture() }.get(5, TimeUnit.SECONDS)

        fun createPoller(executor: Executor = Executor { it.run() }): SubprocessEpollPoller = SubprocessEpollPoller(engine, completionExecutor = executor, threadName = "test-epoll-poller")
    }

    @Test
    fun `input stream handles EINTR EAGAIN EPOLLONESHOT wakeup EOF and close`() {
        val harness = PollerHarness()
        val attempts = AtomicInteger(0)
        harness.engine.memory.onRead = { fd, buf, _ ->
            if (fd.value == 121) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else {
                when (attempts.incrementAndGet()) {
                    1 -> LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                    2 -> LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    3 -> {
                        val payload = "hi".toByteArray(StandardCharsets.UTF_8)
                        ManagedSegment.copy(payload, 0, buf, 0L, payload.size)
                        LinuxNative.SyscallResult.Success(2L)
                    }
                    else -> LinuxNative.SyscallResult.Success(0L)
                }
            }
        }

        harness.createPoller().retireAfter { poller ->
            val readFd = TestFileDescriptors.adopt(50, FileDescriptorRole.Pipe)
            val stream = SubprocessPipeInputStream(harness.engine, poller, readFd)

            val wakeupTrigger = Thread.ofPlatform().start {
                harness.epollEvents.offer(harness.awaitToken(50) to NativeConstants.EPOLLIN)
            }

            val outBuf = ByteArray(8)
            assertEquals(2, stream.read(outBuf, 0, outBuf.size))
            assertEquals('h'.code.toByte(), outBuf[0])
            assertEquals('i'.code.toByte(), outBuf[1])
            assertEquals(-1, stream.read())
            wakeupTrigger.join(2000)

            assertTrue(
                harness.ctlOps.any { (op, fd, mask) ->
                    op == NativeConstants.EPOLL_CTL_ADD &&
                        fd == 50 &&
                        (mask and NativeConstants.EPOLLONESHOT) != 0
                },
            )
            stream.close()
            assertTrue(50 in harness.closedFds)
            assertThrows<IOException> { stream.read() }
        }
    }

    @Test
    fun `unread pipe never registers with epoll and interruption throws InterruptedIOException`() {
        val harness = PollerHarness()
        harness.createPoller().retireAfter { poller ->
            val pipeFd = TestFileDescriptors.adopt(51, FileDescriptorRole.Pipe)
            val stream = SubprocessPipeInputStream(harness.engine, poller, pipeFd)
            assertTrue(harness.ctlOps.none { (_, fd, _) -> fd == 51 })

            assertEquals(0, stream.read(ByteArray(4), 0, 0))
            Thread.currentThread().interrupt()
            try {
                assertThrows<InterruptedIOException> { stream.read() }
            } finally {
                Thread.interrupted()
            }
            stream.close()
        }
    }

    @Test
    fun `concurrent close unparks parked reader and output stream translates EPIPE`() {
        val harness = PollerHarness()
        harness.engine.memory.onRead = { fd, _, _ ->
            if (fd.value == 121) {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            }
        }

        harness.createPoller().retireAfter { poller ->
            val inFd = TestFileDescriptors.adopt(52, FileDescriptorRole.Pipe)
            val input = SubprocessPipeInputStream(harness.engine, poller, inFd)
            val parkedReader = CompletableFuture<Throwable?>()
            val t = Thread.ofPlatform().start {
                try {
                    input.read()
                    parkedReader.complete(null)
                } catch (failure: IOException) {
                    parkedReader.complete(failure)
                }
            }
            val token = harness.awaitToken(52)
            assertTrue(token > 0L)
            input.close()
            t.join(2000)
            assertTrue(parkedReader.get(2, TimeUnit.SECONDS) is IOException)
            assertTrue(52 in harness.closedFds)

            val outFd = TestFileDescriptors.adopt(53, FileDescriptorRole.Pipe)
            val writes = AtomicInteger(0)
            harness.engine.memory.onWrite = { fd, buf, count ->
                if (fd.value == 121) {
                    harness.epollEvents.offer(0L to NativeConstants.EPOLLIN)
                    LinuxNative.SyscallResult.Success(count)
                } else {
                    when (writes.incrementAndGet()) {
                        1 -> LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                        2 -> {
                            assertEquals('A'.code.toByte(), buf.readByte(0L))
                            LinuxNative.SyscallResult.Success(count)
                        }
                        else -> LinuxNative.SyscallResult.Error(NativeConstants.EPIPE, -1L)
                    }
                }
            }
            val output = SubprocessPipeOutputStream(harness.engine, poller, outFd)
            Thread.ofPlatform().start {
                harness.epollEvents.offer(harness.awaitToken(53) to NativeConstants.EPOLLOUT)
            }
            output.write("A".toByteArray())
            val broken = assertThrows<IOException> { output.write('B'.code) }
            assertEquals("Broken pipe", broken.message)
            output.close()
            assertThrows<IOException> { output.write(1) }
        }
    }

    @Test
    fun `decodeWaitidExitCode and SubprocessReaper lifecycle match OpenJDK contracts`() {
        assertEquals(0, decodeWaitidExitCode(NativeConstants.CLD_EXITED, 0))
        assertEquals(42, decodeWaitidExitCode(NativeConstants.CLD_EXITED, 0x12A))
        assertEquals(137, decodeWaitidExitCode(NativeConstants.CLD_KILLED, NativeConstants.SIGKILL))
        assertEquals(139, decodeWaitidExitCode(NativeConstants.CLD_DUMPED, 11))
        assertEquals(129, decodeWaitidExitCode(99, 1))

        val harness = PollerHarness()
        val signalsSent = mutableListOf<Pair<Int, Int>>()
        val killsSent = mutableListOf<Pair<Int, Int>>()
        val waitidCount = AtomicInteger(0)
        val firstWaitidObserved = CountDownLatch(1)
        harness.engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success(70L) }
        harness.engine.subprocess.onPidfdSendSignal = { pidfd, sig, _, _ ->
            signalsSent += pidfd.value to sig
            LinuxNative.SyscallResult.Success(0L)
        }
        harness.engine.process.onKill = { pidOrGroup, sig ->
            killsSent += pidOrGroup to sig
            LinuxNative.SyscallResult.Success(0L)
        }
        harness.engine.subprocess.onWaitidPidfd = { _, siginfo, _ ->
            if (waitidCount.incrementAndGet() == 1) {
                // Simulate spurious wakeup (si_pid == 0 -> re-arm).
                siginfo.fill(0)
                firstWaitidObserved.countDown()
            } else {
                siginfo.writeInt(Layouts.SIGINFO_T_SI_PID_OFFSET, 9001)
                siginfo.writeInt(Layouts.SIGINFO_T_SI_CODE_OFFSET, NativeConstants.CLD_KILLED)
                siginfo.writeInt(Layouts.SIGINFO_T_SI_STATUS_OFFSET, NativeConstants.SIGKILL)
            }
            LinuxNative.SyscallResult.Success(0L)
        }

        val callbackThread = CompletableFuture<String>()
        val executorDone = CountDownLatch(1)
        val completionExecutor = Executor { runnable ->
            Thread.ofPlatform().name("custom-reaper-completion").start {
                callbackThread.complete(Thread.currentThread().name)
                runnable.run()
                executorDone.countDown()
            }
        }

        harness.createPoller(completionExecutor).retireAfter { poller ->
            val reaper = SubprocessReaper.attach(harness.engine, poller, 9001) { Optional.empty() }
            assertEquals(9001L, reaper.pid)
            assertTrue(reaper.isAlive())
            assertFalse(reaper.waitFor(10, TimeUnit.MILLISECONDS))
            assertThrows<IllegalThreadStateException> { reaper.exitValue() }

            reaper.destroy()
            reaper.destroyForcibly()
            assertEquals(listOf(70 to NativeConstants.SIGTERM, 70 to NativeConstants.SIGKILL), signalsSent)
            assertEquals(listOf(-9001 to NativeConstants.SIGKILL), killsSent)

            // Trigger spurious wakeup then real reap.
            val pidfdToken = harness.awaitToken(70)
            harness.epollEvents.offer(pidfdToken to NativeConstants.EPOLLIN)
            assertTrue(firstWaitidObserved.await(5, TimeUnit.SECONDS))
            harness.epollEvents.offer(pidfdToken to NativeConstants.EPOLLIN)

            assertEquals(137, reaper.waitFor())
            assertTrue(reaper.waitFor(1, TimeUnit.SECONDS))
            assertFalse(reaper.isAlive())
            assertEquals(137, reaper.exitValue())
            assertTrue(70 in harness.closedFds)
            assertTrue(executorDone.await(2, TimeUnit.SECONDS))
            assertEquals("custom-reaper-completion", callbackThread.get())

            // Subsequent destroyForcibly after reap is a strict no-op (PGID reuse safe).
            reaper.destroy()
            reaper.destroyForcibly()
            assertEquals(2, signalsSent.size)
            assertEquals(1, killsSent.size)
            assertArrayEquals(intArrayOf(-9001), killsSent.map { it.first }.toIntArray())
        }
    }

    @Test
    fun `SubprocessReaper detach unregisters closes pidfd without signaling and is idempotent`() {
        val harness = PollerHarness()
        val signalsSent = mutableListOf<Pair<Int, Int>>()
        val killsSent = mutableListOf<Pair<Int, Int>>()
        val pidfdNumber = 71
        harness.engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success(pidfdNumber.toLong()) }
        harness.engine.subprocess.onPidfdSendSignal = { pidfd, sig, _, _ ->
            signalsSent += pidfd.value to sig
            LinuxNative.SyscallResult.Success(0L)
        }
        harness.engine.process.onKill = { pidOrGroup, sig ->
            killsSent += pidOrGroup to sig
            LinuxNative.SyscallResult.Success(0L)
        }

        harness.createPoller().retireAfter { poller ->
            val reaper = SubprocessReaper.attach(harness.engine, poller, 9002) { Optional.empty() }
            assertTrue(reaper.isAlive())
            assertTrue(FdEpoch.snapshotOwned().any { it.fd == pidfdNumber })

            reaper.detach()
            reaper.detach()

            assertFalse(reaper.isAlive())
            assertThrows<IllegalStateException> { reaper.exitValue() }
            assertThrows<IllegalStateException> { reaper.waitFor() }
            assertThrows<IllegalStateException> { reaper.waitFor(10, TimeUnit.MILLISECONDS) }
            assertTrue(reaper.onExitFuture().isCompletedExceptionally)

            val delCount = harness.ctlOps.count { it.first == NativeConstants.EPOLL_CTL_DEL && it.second == pidfdNumber }
            assertEquals(1, delCount)
            assertEquals(1, harness.closedFds.count { it == pidfdNumber })
            assertTrue(FdEpoch.snapshotOwned().none { it.fd == pidfdNumber })

            reaper.destroy()
            reaper.destroyForcibly()
            assertTrue(signalsSent.isEmpty(), "detach() and post-detach destroy must not signal child: $signalsSent")
            assertTrue(killsSent.isEmpty(), "detach() and post-detach destroyForcibly must not kill child: $killsSent")
        }
    }

    @Test
    fun `SubprocessReaper destroyForcibly collects and kills descendants outside reaperLock`() {
        val harness = PollerHarness()
        val pidfdNumber = 72
        val childPid = 9003
        val killsSent = mutableListOf<Pair<Int, Int>>()
        val collectorEntered = CountDownLatch(1)
        val allowCollectorExit = CountDownLatch(1)
        val reaped = CountDownLatch(1)

        harness.engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success(pidfdNumber.toLong()) }
        harness.engine.subprocess.onPidfdSendSignal = { _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
        harness.engine.process.onKill = { pidOrGroup, sig ->
            synchronized(killsSent) {
                killsSent += pidOrGroup to sig
            }
            if (pidOrGroup == 9901) {
                LinuxNative.SyscallResult.Error(NativeConstants.ESRCH, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        harness.engine.subprocess.onWaitidPidfd = { _, siginfo, _ ->
            siginfo.writeInt(Layouts.SIGINFO_T_SI_PID_OFFSET, childPid)
            siginfo.writeInt(Layouts.SIGINFO_T_SI_CODE_OFFSET, NativeConstants.CLD_KILLED)
            siginfo.writeInt(Layouts.SIGINFO_T_SI_STATUS_OFFSET, NativeConstants.SIGKILL)
            reaped.countDown()
            LinuxNative.SyscallResult.Success(0L)
        }

        harness.createPoller().retireAfter { poller ->
            val reaper =
                SubprocessReaper.attach(
                    engine = harness.engine,
                    poller = poller,
                    childPid = childPid,
                    handleLookup = { Optional.empty() },
                    descendantCollector = { pid ->
                        assertEquals(childPid, pid)
                        collectorEntered.countDown()
                        assertTrue(allowCollectorExit.await(5, TimeUnit.SECONDS))
                        listOf(9902, 9901)
                    },
                )
            val killerThread = Thread.ofPlatform().name("reaper-killer").start { reaper.destroyForcibly() }
            assertTrue(collectorEntered.await(5, TimeUnit.SECONDS))

            // onPidfdReadable must NOT be starved while descendantCollector is running.
            val pidfdToken = harness.awaitToken(pidfdNumber)
            harness.epollEvents.offer(pidfdToken to NativeConstants.EPOLLIN)
            assertTrue(reaped.await(2, TimeUnit.SECONDS), "onPidfdReadable was blocked by descendantCollector")
            assertEquals(137, reaper.waitFor(2, TimeUnit.SECONDS).let { reaper.exitValue() })

            allowCollectorExit.countDown()
            killerThread.join(5_000L)
            assertFalse(killerThread.isAlive)
            // Child was reaped before killer acquired reaperLock, so no post-reap kill was sent.
            assertTrue(killsSent.isEmpty(), "Expected no kills after reap, got $killsSent")
        }
    }

    @Test
    fun `SubprocessReaper destroyForcibly kills collected descendants and ignores ESRCH`() {
        val harness = PollerHarness()
        val pidfdNumber = 73
        val childPid = 9004
        val killsSent = mutableListOf<Pair<Int, Int>>()
        val signalsSent = mutableListOf<Pair<Int, Int>>()

        harness.engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success(pidfdNumber.toLong()) }
        harness.engine.subprocess.onPidfdSendSignal = { pidfd, sig, _, _ ->
            signalsSent += pidfd.value to sig
            LinuxNative.SyscallResult.Success(0L)
        }
        harness.engine.process.onKill = { pidOrGroup, sig ->
            killsSent += pidOrGroup to sig
            if (pidOrGroup == 9911) {
                LinuxNative.SyscallResult.Error(NativeConstants.ESRCH, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        harness.createPoller().retireAfter { poller ->
            val reaper =
                SubprocessReaper.attach(
                    engine = harness.engine,
                    poller = poller,
                    childPid = childPid,
                    handleLookup = { Optional.empty() },
                    descendantCollector = { listOf(9912, 9911) },
                )
            reaper.destroyForcibly()
            assertEquals(listOf(pidfdNumber to NativeConstants.SIGKILL), signalsSent)
            assertEquals(
                listOf(
                    -childPid to NativeConstants.SIGKILL,
                    9912 to NativeConstants.SIGKILL,
                    9911 to NativeConstants.SIGKILL,
                ),
                killsSent,
            )
            reaper.detach()
        }
    }
}
