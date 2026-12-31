package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

@org.junit.jupiter.api.parallel.Isolated
class NotificationDeadlineTest {
    @Test
    fun `metrics count terminal outcomes once and do not count cleanup as expiry`() {
        val before = NotificationLivenessMetrics.snapshot()
        for (errno in listOf(0, NativeConstants.ENOENT, NativeConstants.EIO)) {
            Fixture().use { fixture ->
                fixture.ready = true
                fixture.replyErrno = errno
                fixture.tick()
                fixture.tick()
                fixture.handler.retire()
                fixture.handler.retire()
            }
        }
        Fixture().use { fixture ->
            fixture.tick()
            fixture.handler.retire()
        }
        val after = NotificationLivenessMetrics.snapshot()
        assertEquals(4, after.started - before.started)
        assertEquals(2, after.sent - before.sent)
        assertEquals(1, after.notificationGone - before.notificationGone)
        assertEquals(1, after.failed - before.failed)
        assertEquals(0, after.deadlineExpiries - before.deadlineExpiries)
        assertEquals(0, after.lateCompletions - before.lateCompletions)
    }

    @Test
    fun `metrics distinguish expired waiting work from a late ready completion`() {
        val before = NotificationLivenessMetrics.snapshot()
        for (ready in listOf(false, true)) {
            Fixture().use { fixture ->
                fixture.ready = ready
                fixture.duringPoll = { fixture.now = 30_000_000_000L }
                assertEquals(LoopAction.Break, fixture.tick())
                assertEquals(LoopAction.Break, fixture.tick())
                fixture.handler.retire()
            }
        }
        val after = NotificationLivenessMetrics.snapshot()
        assertEquals(2, after.started - before.started)
        assertEquals(2, after.deadlineExpiries - before.deadlineExpiries)
        assertEquals(1, after.lateCompletions - before.lateCompletions)
        assertEquals(2, after.sent - before.sent)
    }

    @Test
    fun `closing pending work denies before retiring reply buffers`() {
        Fixture().use { fixture ->
            fixture.tick()
            assertEquals(SeccompCleanupOutcome.Complete, fixture.handler.closeWithResult())
            assertEquals(listOf(-1), fixture.replies)
            assertEquals(LoopAction.Break, fixture.tick())
        }
    }

    @Test
    fun `successful reply is sent once across repeated reactor ticks`() {
        Fixture().use { fixture ->
            fixture.ready = true
            assertEquals(LoopAction.Continue, fixture.tick())
            assertEquals(LoopAction.Continue, fixture.tick())
            assertEquals(listOf(0), fixture.replies)
            assertEquals(1, fixture.closes)
        }
    }

    @Test
    fun `throwing terminal operation cannot enter denial recovery`() {
        val before = NotificationLivenessMetrics.snapshot()
        Fixture().use { fixture ->
            fixture.ready = true
            fixture.throwOnSend = true
            assertThrows<IllegalStateException> { fixture.tick() }
            assertEquals(LoopAction.Break, fixture.tick())
            assertEquals(listOf(0), fixture.replies)
        }
        assertEquals(1, NotificationLivenessMetrics.snapshot().failed - before.failed)
    }

    @Test
    fun `callback failure after delivery cannot count a second reply outcome`() {
        val before = NotificationLivenessMetrics.snapshot()
        Fixture().use { fixture ->
            fixture.ready = true
            fixture.onReply = { error("callback failed after send") }
            assertThrows<IllegalStateException> { fixture.tick() }
            assertEquals(LoopAction.Break, fixture.tick())
        }
        val after = NotificationLivenessMetrics.snapshot()
        assertEquals(1, after.sent - before.sent)
        assertEquals(0, after.failed - before.failed)
    }

    @ParameterizedTest
    @ValueSource(longs = [0L, -1_000_000_000L, Long.MAX_VALUE - 10_000_000_000L])
    fun `idle reactor expires pending work at thirty seconds and ignores late completion`(origin: Long) {
        val before = NotificationLivenessMetrics.snapshot()
        val fixture = Fixture()
        fixture.use {
            fixture.now = origin
            assertEquals(LoopAction.Continue, fixture.tick())
            fixture.now = origin + 29_999_999_999L
            assertEquals(LoopAction.Continue, fixture.tick())
            assertEquals(0, fixture.replies.size)
            fixture.now = origin + 30_000_000_000L
            assertEquals(LoopAction.Break, fixture.tick())
            assertEquals(listOf(-1), fixture.replies)
            assertEquals(1, fixture.closes)
            fixture.ready = true
            assertEquals(LoopAction.Break, fixture.tick())
            assertEquals(listOf(-1), fixture.replies)
            assertEquals(0, fixture.completions)
        }
        val after = NotificationLivenessMetrics.snapshot()
        assertEquals(1, after.deadlineExpiries - before.deadlineExpiries)
        assertEquals(0, after.lateCompletions - before.lateCompletions)
        assertEquals(1, after.deadlineNear - before.deadlineNear)
        assertEquals(1, after.replyLatencyCount - before.replyLatencyCount)
    }

    @ParameterizedTest
    @ValueSource(longs = [0L, -1_000_000_000L, Long.MAX_VALUE - 10_000_000_000L])
    fun `deadline wins over a completion returned at its boundary`(origin: Long) {
        Fixture().use { fixture ->
            var polled = false
            fixture.now = origin
            fixture.ready = true
            fixture.duringPoll = {
                polled = true
                fixture.now = origin + 30_000_000_000L
            }
            assertEquals(LoopAction.Break, fixture.tick())
            assertTrue(polled)
            assertEquals(listOf(-1), fixture.replies)
            assertEquals(0, fixture.completions)
        }
    }

    @Test
    fun `notification gone and hard failure are terminal without denial retry`() {
        for (errno in listOf(NativeConstants.ENOENT, NativeConstants.EIO)) {
            Fixture().use { fixture ->
                fixture.ready = true
                fixture.replyErrno = errno
                assertEquals(LoopAction.Break, fixture.tick())
                assertEquals(LoopAction.Break, fixture.tick())
                assertEquals(listOf(0), fixture.replies)
                assertEquals(1, fixture.completions)
            }
        }
    }

    @Test
    fun `timeout attempts denial once even when send is interrupted`() {
        Fixture().use { fixture ->
            fixture.tick()
            fixture.now = 30_000_000_000L
            fixture.replyErrno = NativeConstants.EINTR
            assertEquals(LoopAction.Break, fixture.tick())
            assertEquals(listOf(-1), fixture.replies)
        }
    }

    @Test
    fun `receive interruption yields until the listener is polled again`() {
        Fixture().use { fixture ->
            fixture.receiveInterrupted = true
            assertEquals(LoopAction.Continue, fixture.tick())
            assertEquals(1, fixture.receives)

            fixture.tick()
            assertEquals(1, fixture.receives)

            fixture.signalListener()
            assertEquals(LoopAction.Continue, fixture.tick())
            assertEquals(2, fixture.receives)
            assertTrue(fixture.replies.isEmpty())
        }
    }

    @Test
    fun `not-ready receive is benign and waits for fresh listener readiness`() {
        Fixture().use { fixture ->
            fixture.receiveErrno = NativeConstants.EAGAIN

            assertEquals(LoopAction.Continue, fixture.tick())
            assertEquals(1, fixture.receives)
            assertEquals(LoopAction.Continue, fixture.tick())
            assertEquals(1, fixture.receives)
            assertTrue(fixture.replies.isEmpty())
        }
    }

    @Test
    fun `reply failure remains primary when work cleanup also fails`() {
        val replyFailure = AssertionError("reply failed")
        val cleanupFailure = IllegalStateException("cleanup failed")
        Fixture().use { fixture ->
            fixture.ready = true
            fixture.sendFailure = replyFailure
            fixture.closeFailure = cleanupFailure

            val thrown = assertThrows<AssertionError> { fixture.tick() }

            assertSame(replyFailure, thrown)
            assertEquals(listOf(cleanupFailure), thrown.suppressed.toList())
            assertEquals(LoopAction.Break, fixture.tick())
            fixture.closeFailure = null
        }
    }

    @Test
    fun `timeout reply failure remains primary when cancellation cleanup also fails`() {
        val replyFailure = AssertionError("timeout reply failed")
        val cleanupFailure = IllegalStateException("cancellation failed")
        Fixture().use { fixture ->
            fixture.tick()
            fixture.now = 30_000_000_000L
            fixture.sendFailure = replyFailure
            fixture.closeFailure = cleanupFailure

            val thrown = assertThrows<AssertionError> { fixture.tick() }

            assertSame(replyFailure, thrown)
            assertEquals(listOf(cleanupFailure), thrown.suppressed.toList())
            assertEquals(listOf(-1), fixture.replies)
            fixture.closeFailure = null
        }
    }

    private class Fixture : AutoCloseable {
        var now = 0L
        var ready = false
        var receiveInterrupted = false
        var receiveErrno = 0
        var receives = 0
        var closes = 0
        var completions = 0
        var replyErrno = 0
        var throwOnSend = false
        var sendFailure: Throwable? = null
        var closeFailure: Throwable? = null
        var duringPoll: () -> Unit = {}
        var onReply: () -> Unit = {}
        val replies = mutableListOf<Int>()
        val arena = NativeArena.ofConfined()
        val pollFds = arena.allocate(Layouts.POLLFD, 2)
        val engine = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                        receives++
                        buffer.writeLong(0L, 42L)
                        if (receiveInterrupted) {
                            LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                        } else if (receiveErrno != 0) {
                            LinuxNative.SyscallResult.Error(receiveErrno, -1L)
                        } else {
                            LinuxNative.SyscallResult.Success(0L)
                        }
                    }
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                        replies += buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET)
                        sendFailure?.let { throw it }
                        if (throwOnSend) throw IllegalStateException("native reply failed")
                        if (replyErrno == 0) {
                            LinuxNative.SyscallResult.Success(0L)
                        } else {
                            LinuxNative.SyscallResult.Error(replyErrno, -1L)
                        }
                    }
                    else -> error("Unexpected ioctl")
                }
            }
        }
        val handler = SeccompSessionHandler(
            TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
            TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(11),
            object : SeccompNotifHandler {
                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: Deadline,
                ): NotificationWork =
                    object : NotificationWork {
                    context(arena: NativeArena)
                    override fun poll(): NotificationProgress {
                        duringPoll()
                        return if (ready) {
                            NotificationProgress.Ready(
                            reply = {
                                completions++
                                UserNotifReply.encodeContinue(resp, 42L)
                                UserNotifReply.send(engine.raw, listenerFd, resp)
                            },
                            onReply = { onReply() },
                        )
                        } else {
                            NotificationProgress.Await
                        }
                    }

                    override fun retire() {
                        closes++
                        closeFailure?.let { throw it }
                    }
                }
            },
            engine = engine,
            nanoTime = { now },
        )

        init {
            PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
        }

        fun tick(): LoopAction =
            with(arena) {
            val result = handler.handleActiveListener(pollFds)
            PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(0)
            result
        }

        fun signalListener() {
            PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
        }

        override fun close() {
            handler.retire()
            arena.close()
        }
    }
}
