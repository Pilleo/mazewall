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
import dev.mazewall.ffi.memory.SeccompSessionBuffers
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class SeccompSessionHandlerTest {
    @ParameterizedTest
    @ValueSource(ints = [NativeConstants.F_GETFL, NativeConstants.F_SETFL])
    fun `failed listener setup closes the wakeup and preserves the setup error`(failingCommand: Int) {
        val engine = object : MockNativeEngine() {
            override fun fcntl(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                cmd: Int,
                arg: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (cmd == failingCommand) LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1) else super.fcntl(fd, cmd, arg)
        }
        val cleanup = IllegalStateException("injected wakeup close failure")
        val wakeup = StartupWakeup(cleanup)

        val error = assertThrows<IllegalStateException> { startSession(engine, wakeup) }

        assertTrue(error.message.orEmpty().contains("errno=${NativeConstants.EACCES}"))
        assertEquals(1, wakeup.closes)
        assertEquals(listOf(cleanup), error.suppressed.toList())
    }

    @Test
    fun `failed session buffer acquisition closes the wakeup and preserves the allocation error`() {
        val allocation = IllegalStateException("injected buffer acquisition failure")
        val cleanup = IllegalStateException("injected wakeup close failure")
        val wakeup = StartupWakeup(cleanup)
        val engine = MockNativeEngine().apply {
            fileSystem.onClose = { error("the enclosing connection owns the socket and listener") }
        }

        val error = assertThrows<IllegalStateException> { startSession(engine, wakeup) { throw allocation } }

        kotlin.test.assertSame(allocation, error)
        assertEquals(1, wakeup.closes)
        assertEquals(listOf(cleanup), error.suppressed.toList())
    }

    private class StartupWakeup(
        private val cleanup: IllegalStateException,
    ) : SessionCompletionWakeup {
        override val pollFd: Int = -1
        var closes = 0
            private set

        override fun signal() = error("unused")

        override fun drain() = error("unused")

        override fun retire() {
            closes++
            throw cleanup
        }
    }

    private fun startSession(
        engine: NativeEngine,
        wakeup: SessionCompletionWakeup,
        acquireBuffers: () -> SeccompSessionBuffers = { SeccompSessionBuffers.acquire() },
    ): SeccompSessionHandler =
        SeccompSessionHandler(
            TestFileDescriptors.replace(10),
            TestFileDescriptors.replace(11),
            object : SeccompNotifHandler {
                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: Deadline,
                ): NotificationWork = error("unused")
            },
            engine = engine,
            socketManager = recordingSocketManager {},
            providedCompletionWakeup = wakeup,
            acquireBuffers = acquireBuffers,
        )

    @Test
    fun `fake wakeup unknown is retained and not closed again`() {
        val failure = IllegalStateException("controlled wakeup close failure")
        var closes = 0
        val wakeup = object : SessionCompletionWakeup {
            override val pollFd: Int = -1

            override fun signal() = Unit

            override fun drain() = Unit

            override fun retire() {
                closes++
                throw failure
            }
        }
        val handler = SeccompSessionHandler(
            TestFileDescriptors.replace(10),
            TestFileDescriptors.replace(11),
            object : SeccompNotifHandler {
                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: Deadline,
                ): NotificationWork = error("unused")
            },
            engine = MockNativeEngine(),
            socketManager = recordingSocketManager {},
            providedCompletionWakeup = wakeup,
        )
        val first = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(handler.closeWithResult())
        kotlin.test.assertSame(failure, first.failures.single())
        val second = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(handler.closeWithResult())
        kotlin.test.assertSame(failure, second.failures.single())
        assertEquals(1, closes)
    }

    @Test
    fun `only a lone kernel producer HUP certifies normal stream completion`() {
        val hup = NativeConstants.POLLHUP.toInt()
        val errors = listOf(NativeConstants.POLLERR.toInt(), NativeConstants.POLLNVAL.toInt(), hup or NativeConstants.POLLERR.toInt(), hup or NativeConstants.POLLIN.toInt())
        for ((revents, expected) in listOf(hup to listOf(SeccompStreamEnd.PRODUCER_EXIT)) + errors.map { it to emptyList() }) {
            val ended = mutableListOf<SeccompStreamEnd>()
            val handler = SeccompSessionHandler(
                TestFileDescriptors.replace(10),
                TestFileDescriptors.replace(11),
                object : SeccompNotifHandler {
                    override fun endStream(reason: SeccompStreamEnd) {
                        ended += reason
                    }

                    context(arena: NativeArena)
                    override fun beginNotification(
                        notif: ManagedSegment,
                        resp: ManagedSegment,
                        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                        deadline: Deadline,
                    ): NotificationWork = error("Terminal listener must not start a notification")
                },
                engine = MockNativeEngine(),
                socketManager = recordingSocketManager {},
            )
            handler.retireAfter {
                NativeArena.ofConfined().use { arena ->
                    val fds = arena.allocate(Layouts.POLLFD_SIZE * 2)
                    PollFdSegment.of(fds).setRevents(revents.toShort())
                    assertEquals(LoopAction.Break, with(arena) { handler.handleActiveListener(fds) })
                    assertEquals(expected, ended)
                }
            }
        }
    }

    @Test
    fun `completion wakeup advances pending work before its fallback poll`() {
        var replyAttempts = 0
        var readyReplies = 0
        var completionWakeup: NotificationCompletionWakeup? = null
        val wakeup = object : SessionCompletionWakeup {
            override val pollFd: Int = 12
            var drainCount: Int = 0

            override fun signal() = Unit

            override fun drain() {
                drainCount += 1
            }

            override fun retire() = Unit
        }
        val engine = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 1L)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                        replyAttempts += 1
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> error("unexpected ioctl command: $command")
                }
            }
        }
        val handler = SeccompSessionHandler(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
            listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(11),
            notifHandler = object : SeccompNotifHandler {
                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: dev.mazewall.platform.lifecycle.Deadline,
                ): NotificationWork =
                    object : NotificationWork {
                    private var polls = 0

                    override fun bindCompletionWakeup(wakeup: NotificationCompletionWakeup) {
                        completionWakeup = wakeup
                    }

                    context(arena: NativeArena)
                    override fun poll(): NotificationProgress =
                        if (++polls == 1) {
                            NotificationProgress.Await
                        } else {
                            NotificationProgress.Ready(
                            reply = {
                                readyReplies += 1
                                dev.mazewall.platform.seccomp.UserNotifReplyResult.Sent
                            },
                        )
                        }
                }
            },
            engine = engine,
            socketManager = recordingSocketManager {},
            nanoTime = { 0L },
            providedCompletionWakeup = wakeup,
        )

        NativeArena.ofConfined().use { arena ->
            val pollFds = arena.allocate(Layouts.POLLFD_SIZE * 3)
            val listenerPollFd = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
            val socketPollFd = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
            val wakeupPollFd = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE * 2, Layouts.POLLFD_SIZE))
            listenerPollFd.setFd(11)
            listenerPollFd.setEvents(NativeConstants.POLLIN)
            socketPollFd.setFd(10)
            socketPollFd.setEvents(NativeConstants.POLLIN)
            wakeupPollFd.setFd(wakeup.pollFd)
            wakeupPollFd.setEvents(NativeConstants.POLLIN)
            listenerPollFd.setRevents(NativeConstants.POLLIN)

            assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
            assertEquals(50, handler.pollTimeoutMillis())
            checkNotNull(completionWakeup).signal()

            listenerPollFd.setRevents(0)
            wakeupPollFd.setRevents(NativeConstants.POLLIN)
            assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
        }

        kotlin.test.assertFalse(completionWakeup is SessionCompletionWakeup, "work receives only signal authority")
        assertEquals(1, wakeup.drainCount)
        assertEquals(0, replyAttempts)
        assertEquals(1, readyReplies)
        assertEquals(SeccompCleanupOutcome.Complete, handler.closeWithResult())
    }

    @Test
    fun `canceled receive repolls and processes the next notification without retiring the listener`() {
        var receives = 0
        var replies = 0
        var closedSockets = 0
        val engine = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                        if (++receives == 1) {
                            LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                        } else {
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 2L)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                    }
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                        replies++
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> error("unexpected ioctl command: $command")
                }
            }
        }
        val handler = SeccompSessionHandler(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
            listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(11),
            notifHandler = object : SeccompNotifHandler {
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
                        override fun poll(): NotificationProgress =
                            NotificationProgress.Ready({
                                UserNotifReply.encodeError(resp, notif.readLong(Layouts.SECCOMP_NOTIF_ID_OFFSET), NativeConstants.EPERM)
                                UserNotifReply.send(engine.raw, listenerFd, resp)
                            }, NotifResult.HANDLED)
                    }
            },
            engine = engine,
            socketManager = recordingSocketManager { closedSockets++ },
        )
        handler.retireAfter {
            NativeArena.ofConfined().use { arena ->
                val pollFds = arena.allocate(Layouts.POLLFD_SIZE * 2)
                val listener = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
                listener.setFd(11)
                PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setFd(10)

                listener.setRevents(NativeConstants.POLLIN)
                assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
                assertFalse(handler.isTerminated)
                assertEquals(1, receives)
                assertEquals(0, replies)
                assertEquals(0, closedSockets)

                listener.setRevents(NativeConstants.POLLIN)
                assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
                assertFalse(handler.isTerminated)
                assertEquals(2, receives)
                assertEquals(1, replies)
            }
        }
    }

    @Test
    fun `expired pass-through notification terminates the session without another reply`() {
        var receiveAttempts = 0
        var replyAttempts = 0
        var notificationHandlerCalls = 0
        var closedSockets = 0
        val engine = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                        receiveAttempts += 1
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, receiveAttempts.toLong())
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                        replyAttempts += 1
                        LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                    }
                    else -> error("unexpected ioctl command: $command")
                }
            }
        }
        val handler = SeccompSessionHandler(
            socketFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(10),
            listenerFd = TestFileDescriptors
                .replace<FileDescriptorRole.SeccompNotif>(11),
            notifHandler = object : SeccompNotifHandler {
                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: dev.mazewall.platform.lifecycle.Deadline,
                ): NotificationWork {
                    notificationHandlerCalls += 1
                    return object : NotificationWork {
                        context(arena: NativeArena)
                        override fun poll(): NotificationProgress =
                            NotificationProgress.Ready(
                            { dev.mazewall.platform.seccomp.UserNotifReplyResult.Sent },
                            NotifResult.PASS_THROUGH,
                        )
                    }
                }
            },
            engine = engine,
            socketManager = recordingSocketManager { closedSockets += 1 },
        )

        NativeArena.ofConfined().use { arena ->
            val pollFds = arena.allocate(Layouts.POLLFD_SIZE * 2)
            val listenerPollFd = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
            listenerPollFd.setFd(11)
            listenerPollFd.setRevents(NativeConstants.POLLIN)
            PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setFd(10)

            assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
            assertFalse(handler.isTerminated)
            assertEquals(1, notificationHandlerCalls)
            assertEquals(1, closedSockets)

            assertEquals(LoopAction.Break, with(arena) { handler.handleActiveListener(pollFds) })
            assertTrue(handler.isTerminated)
            assertEquals(2, receiveAttempts)
            assertEquals(1, replyAttempts)
            assertEquals(1, notificationHandlerCalls)

            assertEquals(LoopAction.Break, with(arena) { handler.handleActiveListener(pollFds) })
            assertEquals(2, receiveAttempts)
            assertEquals(1, replyAttempts)
        }

        assertEquals(SeccompCleanupOutcome.Complete, handler.closeWithResult())
        assertEquals(SeccompCleanupOutcome.Complete, handler.closeWithResult())
    }

    @Test
    fun `fatal Error during notification work close promotes over earlier reply Exception`() {
        val replyFailure = IllegalStateException("reply failed")
        val fatalCloseError = AssertionError("fatal close error")
        val engine = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 7L)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> error("unexpected ioctl command: $command")
                }
            }
        }
        val handler = SeccompSessionHandler(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
            listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(11),
            notifHandler = object : SeccompNotifHandler {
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
                        override fun poll(): NotificationProgress = NotificationProgress.Ready({ throw replyFailure }, NotifResult.HANDLED)

                        override fun retire() {
                            throw fatalCloseError
                        }
                    }
            },
            engine = engine,
            socketManager = recordingSocketManager {},
        )

        NativeArena.ofConfined().use { arena ->
            val pollFds = arena.allocate(Layouts.POLLFD_SIZE * 2)
            val listenerPollFd = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
            listenerPollFd.setFd(11)
            listenerPollFd.setRevents(NativeConstants.POLLIN)
            PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setFd(10)

            val thrown = org.junit.jupiter.api.assertThrows<AssertionError> {
                with(arena) { handler.handleActiveListener(pollFds) }
            }
            kotlin.test.assertSame(fatalCloseError, thrown)
            assertEquals(listOf(replyFailure), thrown.suppressed.toList())
        }
        handler.closeWithResult()
    }

    @Test
    fun `concurrent handler keeps listener armed until full and finishes fast notification while slow awaits`() {
        val receivedIds = ArrayDeque(listOf(1L, 2L))
        val repliedIds = mutableListOf<Long>()
        var slowReady = false
        var socketClosedOnShutdown = false
        val engine = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                        val id = receivedIds.removeFirstOrNull()
                        if (id != null) {
                            buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, id)
                            LinuxNative.SyscallResult.Success(0L)
                        } else {
                            LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                        }
                    }
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                        repliedIds += buffer.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> error("unexpected ioctl command: $command")
                }
            }
        }
        val handler = SeccompSessionHandler(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
            listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(11),
            notifHandler = object : SeccompNotifHandler {
                override val maxConcurrentNotifications: Int = 2

                context(arena: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: Deadline,
                ): NotificationWork {
                    val id = notif.readLong(Layouts.SECCOMP_NOTIF_ID_OFFSET)
                    return object : NotificationWork {
                        context(arena: NativeArena)
                        override fun poll(): NotificationProgress =
                            if (id == 1L && !slowReady) {
                                NotificationProgress.Await
                            } else {
                                NotificationProgress.Ready(
                                    reply = {
                                        UserNotifReply.encodeContinue(resp, id)
                                        UserNotifReply.send(engine.raw, listenerFd, resp)
                                    },
                                    result = NotifResult.HANDLED,
                                )
                            }
                    }
                }
            },
            engine = engine,
            socketManager = recordingSocketManager { socketClosedOnShutdown = true },
        )

        handler.retireAfter {
            NativeArena.ofConfined().use { arena ->
                val pollFds = arena.allocate(Layouts.POLLFD_SIZE * 2)
                val listener = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
                val socket = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
                listener.setFd(11)
                socket.setFd(10)

                // Notification 1 arrives and awaits; listener stays armed because 1 < 2.
                listener.setRevents(NativeConstants.POLLIN)
                socket.setRevents(NativeConstants.POLLHUP)
                assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
                assertEquals(11, listener.getFd())
                assertTrue(repliedIds.isEmpty())
                assertFalse(handler.isTerminated)

                // Notification 2 arrives while 1 is pending, completes immediately, and listener stays armed.
                listener.setRevents(NativeConstants.POLLIN)
                assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
                assertEquals(listOf(2L), repliedIds)
                assertEquals(11, listener.getFd())
                assertFalse(handler.isTerminated, "control socket must not be processed while notification 1 is pending")

                // Notification 1 becomes ready; once both complete, control socket HUP terminates the session.
                slowReady = true
                listener.setRevents(0)
                assertEquals(LoopAction.Break, with(arena) { handler.handleActiveListener(pollFds) })
                assertEquals(listOf(2L, 1L), repliedIds)
                assertTrue(handler.isTerminated)
                assertFalse(socketClosedOnShutdown)
            }
        }
    }

    @Test
    fun `close denies all concurrent pending notifications`() {
        val receivedIds = ArrayDeque(listOf(10L, 11L))
        val deniedIds = mutableListOf<Long>()
        val engine = MockNativeEngine().apply {
            onIoctl = { _, command, buffer ->
                when (command) {
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                        buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, receivedIds.removeFirst())
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                        deniedIds += buffer.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> error("unexpected ioctl command: $command")
                }
            }
        }
        val handler = SeccompSessionHandler(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
            listenerFd = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(11),
            notifHandler = object : SeccompNotifHandler {
                override val maxConcurrentNotifications: Int = 2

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
                        override fun poll(): NotificationProgress = NotificationProgress.Await
                    }
            },
            engine = engine,
            socketManager = recordingSocketManager {},
        )

        NativeArena.ofConfined().use { arena ->
            val pollFds = arena.allocate(Layouts.POLLFD_SIZE * 2)
            val listener = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
            listener.setFd(11)
            PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setFd(10)

            listener.setRevents(NativeConstants.POLLIN)
            assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
            assertEquals(11, listener.getFd())

            listener.setRevents(NativeConstants.POLLIN)
            assertEquals(LoopAction.Continue, with(arena) { handler.handleActiveListener(pollFds) })
            assertEquals(-1, listener.getFd(), "listener must be disarmed when maxConcurrentNotifications is reached")
        }

        assertEquals(SeccompCleanupOutcome.Complete, handler.closeWithResult())
        assertEquals(listOf(10L, 11L), deniedIds)
    }

    private fun recordingSocketManager(onClose: () -> Unit): SocketManager =
        object : SocketManager {
        override fun createUnixServer(socketPath: String) = error("unused")

        override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) = error("unused")

        override fun connect(socketPath: String) = error("unused")

        override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = error("unused")

        override fun sendDescriptor(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
        ) = error("unused")

        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) = onClose()
    }
}
