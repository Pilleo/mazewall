@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readShort
import dev.mazewall.ffi.memory.writeIntUnaligned
import dev.mazewall.ffi.memory.writeLongUnaligned
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.kernelhound.internal.testing.CommitDecision
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InspectedNotifHandler
import dev.mazewall.kernelhound.internal.testing.NotifDecision
import dev.mazewall.kernelhound.internal.testing.SupervisorCommand
import dev.mazewall.kernelhound.internal.testing.SupervisorEvent
import dev.mazewall.kernelhound.internal.testing.TestInspectorBridge
import dev.mazewall.kernelhound.internal.testing.TestSupervisorProtocol
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.util.ArrayDeque
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutionException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.LockSupport

class TestInspectorBridgeTest {
    @Test
    fun `dispatches notifications, commit callbacks, futex queries, and partial IO with EINTR and EAGAIN`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val harness = BridgeHarness(arch, injectIoRetries = true)
        val seenCommits = CopyOnWriteArrayList<Pair<Long, Boolean>>()
        val seenNotifs = CopyOnWriteArrayList<Long>()

        harness.bridge.activeHandler.set(
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision {
                    seenNotifs += ctx.notifId
                    return if (ctx.notifId == 2L) NotifDecision.HoldBarrier(450) else NotifDecision.Continue
                }

                override fun onCommit(
                    notifId: Long,
                    valid: Boolean,
                ) {
                    seenCommits += notifId to valid
                }

                override fun onInspectionExpired(notifId: Long) = Unit
            },
        )

        harness.use { h ->
            h.enqueueEvent(SupervisorEvent.Notification(1L, 100, writeNr, LongArray(6)))
            h.enqueueEvent(SupervisorEvent.Notification(2L, 101, writeNr, LongArray(6)))
            h.enqueueEvent(SupervisorEvent.Notification(3L, 102, 999_999, LongArray(6)))
            h.enqueueEvent(SupervisorEvent.CommitOk(1L))
            h.enqueueEvent(SupervisorEvent.CommitStale(2L))
            val queryFuture = h.bridge.submitFutexQuery(77L, listOf(100, 101))
            h.enqueueEvent(SupervisorEvent.FutexCounts(77L, mapOf(100 to 4L, 101 to 1L)))

            val counts = queryFuture.get(5L, TimeUnit.SECONDS)
            assertEquals(mapOf(100 to 4L, 101 to 1L), counts)
            h.awaitCondition { h.commands.size >= 4 }
            assertEquals(listOf(1L, 2L), seenNotifs.toList())
            assertEquals(listOf(1L to true, 2L to false), seenCommits.toList())

            val commits = h.commands.filterIsInstance<SupervisorCommand.ValidateAndCommit>()
            assertEquals(CommitDecision.CONTINUE, commits.first { it.notifId == 1L }.decision)
            assertEquals(CommitDecision.HOLD_BARRIER, commits.first { it.notifId == 2L }.decision)
            assertEquals(450, commits.first { it.notifId == 2L }.timeoutMs)
            assertEquals(CommitDecision.CONTINUE_NO_ACK, commits.first { it.notifId == 3L }.decision)
            assertTrue(h.pollOutObserved.get(), "Expected POLLOUT wait after write EAGAIN")
        }
    }

    @Test
    fun `short-circuits internal wakeupFd writes to CONTINUE_NO_ACK without invoking activeHandler`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val harness = BridgeHarness(arch)
        val seenNotifs = CopyOnWriteArrayList<Long>()
        harness.bridge.activeHandler.set(
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision {
                    seenNotifs += ctx.notifId
                    return NotifDecision.Continue
                }

                override fun onInspectionExpired(notifId: Long) = Unit
            },
        )
        harness.use { h ->
            val hostPid = ProcessHandle.current().pid().toInt()
            h.enqueueEvent(SupervisorEvent.Notification(21L, hostPid, writeNr, longArrayOf(WAKEUP_FD.toLong(), 0L, 8L, 0L, 0L, 0L)))
            h.enqueueEvent(SupervisorEvent.Notification(22L, hostPid, writeNr, longArrayOf(99L, 0L, 8L, 0L, 0L, 0L)))
            h.awaitCondition {
                h.commands.count { it is SupervisorCommand.ValidateAndCommit } >= 2
            }
            val commits = h.commands.filterIsInstance<SupervisorCommand.ValidateAndCommit>()
            assertEquals(CommitDecision.CONTINUE_NO_ACK, commits.first { it.notifId == 21L }.decision)
            assertEquals(CommitDecision.CONTINUE, commits.first { it.notifId == 22L }.decision)
            assertEquals(listOf(22L), seenNotifs.toList(), "Internal wakeupFd write must never invoke activeHandler")
        }
    }

    @Test
    fun `coalesces repeated external enqueueCommand wakeups before drain`() {
        val arch = Arch.current()
        val harness = BridgeHarness(arch)
        harness.use { h ->
            val before = h.wakeupWrites.get()
            h.bridge.enqueueCommand(SupervisorCommand.RegisterBypassTid(10, true))
            h.bridge.enqueueCommand(SupervisorCommand.RegisterBypassTid(11, true))
            h.bridge.enqueueCommand(SupervisorCommand.RegisterBypassTid(12, true))
            h.awaitCondition { h.commands.count { it is SupervisorCommand.RegisterBypassTid } == 3 }
            assertTrue(h.wakeupWrites.get() > before, "Expected at least one wakeupFd write")
        }
    }

    @Test
    fun `defaults to CONTINUE_NO_ACK when activeHandler is null and fails queries immediately after stop or crash`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val harness = BridgeHarness(arch)

        harness.use { h ->
            h.bridge.activeHandler.set(null)
            h.enqueueEvent(SupervisorEvent.Notification(10L, 200, writeNr, LongArray(6)))
            h.awaitCondition { h.commands.any { it is SupervisorCommand.ValidateAndCommit && it.notifId == 10L } }
            val cmd = h.commands.filterIsInstance<SupervisorCommand.ValidateAndCommit>().first { it.notifId == 10L }
            assertEquals(CommitDecision.CONTINUE_NO_ACK, cmd.decision)
        }

        val postStop = harness.bridge.submitFutexQuery(88L, emptyList())
        val stopEx = assertThrows(ExecutionException::class.java) { postStop.get(1L, TimeUnit.SECONDS) }
        assertInstanceOf(IllegalStateException::class.java, stopEx.cause)

        val failedHarness = BridgeHarness(arch)
        val boom = IllegalStateException("loop-boom")
        val pending = failedHarness.bridge.submitFutexQuery(90L, emptyList())
        failedHarness.bridge.failLoopStateForTest(boom)
        val pendingEx = assertThrows(ExecutionException::class.java) { pending.get(1L, TimeUnit.SECONDS) }
        assertEquals(boom, pendingEx.cause)
        val afterCrash = failedHarness.bridge.submitFutexQuery(91L, emptyList())
        val afterCrashEx = assertThrows(ExecutionException::class.java) { afterCrash.get(1L, TimeUnit.SECONDS) }
        assertEquals(boom, afterCrashEx.cause)
        failedHarness.bridge.stopAndJoin()
    }

    @Test
    fun `handler failure fails pending queries and enqueues EnterPassThrough`() {
        val arch = Arch.current()
        val writeNr = Syscall.WRITE.numberFor(arch)
        val harness = BridgeHarness(arch)
        harness.bridge.activeHandler.set(
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision {
                    throw IllegalStateException("handler-crash")
                }

                override fun onInspectionExpired(notifId: Long) = Unit
            },
        )

        harness.use { h ->
            val pending = h.bridge.submitFutexQuery(12L, emptyList())
            h.enqueueEvent(SupervisorEvent.Notification(50L, 300, writeNr, LongArray(6)))
            val ex = assertThrows(ExecutionException::class.java) { pending.get(5L, TimeUnit.SECONDS) }
            assertEquals("handler-crash", ex.cause?.message)
            h.awaitCondition { h.commands.any { it is SupervisorCommand.EnterPassThrough } }
        }
    }

    @Test
    fun `stops cleanly on zero-byte read EOF, read error, POLLHUP, and write error`() {
        val arch = Arch.current()

        val eofHarness = BridgeHarness(arch, readBehavior = ReadBehavior.EOF)
        eofHarness.use { h ->
            h.awaitCondition { h.bridge.submitFutexQuery(2L, emptyList()).isCompletedExceptionally }
        }

        val errHarness = BridgeHarness(arch, readBehavior = ReadBehavior.ERRNO)
        errHarness.use { h ->
            h.awaitCondition { h.bridge.submitFutexQuery(3L, emptyList()).isCompletedExceptionally }
        }

        val hupHarness = BridgeHarness(arch, triggerPollHup = true)
        hupHarness.use { h ->
            h.awaitCondition { h.bridge.submitFutexQuery(4L, emptyList()).isCompletedExceptionally }
        }

        val writeErrHarness = BridgeHarness(arch, writeBehavior = WriteBehavior.ERRNO)
        writeErrHarness.use { h ->
            h.bridge.enqueueCommand(SupervisorCommand.EnterPassThrough)
            h.awaitCondition { h.bridge.submitFutexQuery(6L, emptyList()).isCompletedExceptionally }
        }

        val writeZeroHarness = BridgeHarness(arch, writeBehavior = WriteBehavior.ZERO)
        writeZeroHarness.use { h ->
            h.bridge.enqueueCommand(SupervisorCommand.EnterPassThrough)
            h.awaitCondition { h.bridge.submitFutexQuery(8L, emptyList()).isCompletedExceptionally }
        }
    }

    private enum class ReadBehavior { NORMAL, EOF, ERRNO }

    private enum class WriteBehavior { NORMAL, ERRNO, ZERO }

    private class BridgeHarness(
        arch: Arch,
        private val injectIoRetries: Boolean = false,
        private val readBehavior: ReadBehavior = ReadBehavior.NORMAL,
        private val writeBehavior: WriteBehavior = WriteBehavior.NORMAL,
        private val triggerPollHup: Boolean = false,
    ) : AutoCloseable {
        val commands = CopyOnWriteArrayList<SupervisorCommand>()
        val pollOutObserved = AtomicBoolean(false)
        val wakeupWrites = AtomicInteger(0)
        private val wakeupSignaled = AtomicBoolean(false)
        private val socketNr = arch[Syscall.SOCKET].toLong()
        private val lock = Any()
        private val toBridge = LinkedBlockingQueue<ByteArray>()
        private val bridgeReadBuf = ArrayDeque<Byte>()
        private val fromBridge = ByteArrayOutputStream()
        private val cmdDecoder = TestSupervisorProtocol.FrameStreamDecoder()
        private val writeCalls = AtomicInteger(0)
        private val readCalls = AtomicInteger(0)
        private val fs = MockNativeFileSystem()
        private val engine = MockNativeEngine(fileSystem = fs)
        private val clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            FileDescriptor.acquired(CLIENT_FD, FileDescriptorRole.UnixSocket)
        val bridge = TestInspectorBridge(engine, arch)

        init {
            engine.onSyscall = { nr, _, _, _, _, _, _ ->
                if (nr == socketNr) {
                    LinuxNative.SyscallResult.Success(WARM_SOCKET_FD)
                } else {
                    LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)
                }
            }
            engine.memory.onRead = { fd, buf, count ->
                when (fd.value) {
                    WAKEUP_FD -> {
                        wakeupSignaled.set(false)
                        LinuxNative.SyscallResult.Success(8L)
                    }
                    CLIENT_FD -> handleRead(buf, count)
                    else -> LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
                }
            }
            engine.memory.onWrite = { fd, buf, count ->
                when (fd.value) {
                    WAKEUP_FD -> {
                        wakeupWrites.incrementAndGet()
                        wakeupSignaled.set(true)
                        LinuxNative.SyscallResult.Success(count)
                    }
                    CLIENT_FD -> handleWrite(buf, count)
                    else -> LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
                }
            }
            engine.onPoll = { pfd, _, _ -> handlePoll(pfd) }
            engine.subprocess.onEpollCreate1 = { LinuxNative.SyscallResult.Success(EPOLL_FD.toLong()) }
            engine.subprocess.onEventfd = { _, _ -> LinuxNative.SyscallResult.Success(WAKEUP_FD.toLong()) }
            engine.subprocess.onEpollCtl = { _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
            engine.subprocess.onEpollWait = { _, events, maxEvents, _ -> handleEpollWait(events, maxEvents) }
            val tid = bridge.startAndCaptureTid()
            assertTrue(tid > 0)
            bridge.beginLoop(clientFd)
        }

        fun enqueueEvent(event: SupervisorEvent) {
            toBridge.add(TestSupervisorProtocol.encodeEvent(event))
        }

        fun awaitCondition(
            timeoutSec: Long = 5L,
            predicate: () -> Boolean,
        ) {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSec)
            while (System.nanoTime() < deadline) {
                drainCommands()
                if (predicate()) return
                LockSupport.parkNanos(2_000_000L)
            }
            drainCommands()
            throw AssertionError("Bridge harness timed out; commands=$commands")
        }

        override fun close() {
            bridge.stopAndJoin()
            drainCommands()
            if (clientFd.isLiveForIo()) {
                clientFd.close(fs)
            }
        }

        private fun handleEpollWait(
            events: ManagedSegment,
            maxEvents: Int,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            var count = 0
            val hasData = synchronized(lock) { bridgeReadBuf.isNotEmpty() || toBridge.isNotEmpty() }
            if (wakeupSignaled.get() && count < maxEvents) {
                val base = count.toLong() * Layouts.EPOLL_EVENT_SIZE
                events.writeIntUnaligned(base + Layouts.EPOLL_EVENT_EVENTS_OFFSET, NativeConstants.EPOLLIN)
                events.writeLongUnaligned(base + Layouts.EPOLL_EVENT_DATA_OFFSET, EPOLL_TOKEN_WAKEUP)
                count++
            }
            val clientRevents =
                when {
                    triggerPollHup -> NativeConstants.EPOLLHUP
                    hasData || readBehavior != ReadBehavior.NORMAL -> NativeConstants.EPOLLIN
                    else -> 0
                }
            if (clientRevents != 0 && count < maxEvents) {
                val base = count.toLong() * Layouts.EPOLL_EVENT_SIZE
                events.writeIntUnaligned(base + Layouts.EPOLL_EVENT_EVENTS_OFFSET, clientRevents)
                events.writeLongUnaligned(base + Layouts.EPOLL_EVENT_DATA_OFFSET, EPOLL_TOKEN_CLIENT)
                count++
            }
            if (count == 0) {
                LockSupport.parkNanos(2_000_000L)
            }
            return LinuxNative.SyscallResult.Success(count.toLong())
        }

        private fun handlePoll(pfd: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            val events = pfd.readShort(Layouts.POLLFD_EVENTS_OFFSET).toInt()
            if ((events and NativeConstants.POLLOUT.toInt()) != 0) {
                pollOutObserved.set(true)
                pfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, NativeConstants.POLLOUT)
                return LinuxNative.SyscallResult.Success(1L)
            }
            var revents = 0
            val hasData = synchronized(lock) { bridgeReadBuf.isNotEmpty() || toBridge.isNotEmpty() }
            if (triggerPollHup) {
                revents = NativeConstants.POLLHUP.toInt()
            } else if (hasData || readBehavior != ReadBehavior.NORMAL) {
                revents = NativeConstants.POLLIN.toInt()
            }
            pfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, revents.toShort())
            if (revents == 0) {
                LockSupport.parkNanos(2_000_000L)
            }
            return LinuxNative.SyscallResult.Success(if (revents != 0) 1L else 0L)
        }

        private fun handleRead(
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            if (readBehavior == ReadBehavior.EOF) return LinuxNative.SyscallResult.Success(0L)
            if (readBehavior == ReadBehavior.ERRNO) return LinuxNative.SyscallResult.Error(NativeConstants.ECONNRESET, -1L)
            return synchronized(lock) {
                while (true) {
                    val next = toBridge.poll() ?: break
                    next.forEach { bridgeReadBuf.addLast(it) }
                }
                if (bridgeReadBuf.isEmpty()) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    val cap = if (injectIoRetries && readCalls.incrementAndGet() % 2 == 1) 3 else count.toInt()
                    val n = minOf(cap, bridgeReadBuf.size)
                    val arr = ByteArray(n) { bridgeReadBuf.removeFirst() }
                    ManagedSegment.copy(arr, 0, buf, 0L, n)
                    LinuxNative.SyscallResult.Success(n.toLong())
                }
            }
        }

        private fun handleWrite(
            buf: ManagedSegment,
            count: Long,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            if (writeBehavior == WriteBehavior.ERRNO) return LinuxNative.SyscallResult.Error(NativeConstants.EPIPE, -1L)
            if (writeBehavior == WriteBehavior.ZERO) return LinuxNative.SyscallResult.Success(0L)
            if (injectIoRetries) {
                val call = writeCalls.incrementAndGet()
                if (call == 1) return LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                if (call == 2) return LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            }
            val n = if (injectIoRetries && count > 2L) 2 else count.toInt()
            val arr = ByteArray(n)
            ManagedSegment.copy(buf, 0L, arr, 0, n)
            synchronized(lock) {
                fromBridge.write(arr)
            }
            return LinuxNative.SyscallResult.Success(n.toLong())
        }

        private fun drainCommands() {
            val bytes = synchronized(lock) { fromBridge.toByteArray().also { fromBridge.reset() } }
            if (bytes.isEmpty()) return
            cmdDecoder.append(bytes, bytes.size)
            while (true) {
                val frame = cmdDecoder.nextFrame() ?: break
                commands += TestSupervisorProtocol.decodeCommand(frame.type, frame.payload)
            }
        }
    }

    private companion object {
        const val CLIENT_FD = 60
        const val WARM_SOCKET_FD = 61L
        const val EPOLL_FD = 62
        const val WAKEUP_FD = 63
        const val EPOLL_TOKEN_CLIENT = 1L
        const val EPOLL_TOKEN_WAKEUP = 2L
    }
}
