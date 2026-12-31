package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.socket.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SeccompDaemonEngineLifecycleTest {
    @Test
    fun `direct admission at capacity leaves caller owned socket untouched`() {
        val native = LinuxNative.snapshot()
        val first = native.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("first socket", FileDescriptorRole.UnixSocket)
        val second = native.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("second socket", FileDescriptorRole.UnixSocket)
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val calls = java.util.concurrent.atomic
            .AtomicInteger()
        val daemon = SeccompDaemonEngine(
            "/unused/capacity.sock",
            notifHandlerFactory = { _, _ -> error("unused") },
            maxConnections = 1,
            engine = native,
            hooks = SeccompConnectionHooks(beforeListener = { _, _ ->
                if (calls.incrementAndGet() == 1) {
                    entered.countDown()
                    check(release.await(5, java.util.concurrent.TimeUnit.SECONDS))
                }
                PreludeOutcome.Handled
            }),
        )
        val worker = Thread.ofPlatform().start { daemon.handleConnection(first) }
        try {
            check(entered.await(5, java.util.concurrent.TimeUnit.SECONDS))
            daemon.clientSockets.clear() // This compatibility list is not admission authority.
            daemon.handleConnection(second)
            assertEquals(1, calls.get())
            assertTrue(second.isLiveForIo())
        } finally {
            release.countDown()
            worker.join(5000)
            check(!worker.isAlive)
            if (first.isLiveForIo()) first.close(native.fileSystem)
            if (second.isLiveForIo()) second.close(native.fileSystem)
        }
    }

    @Test
    fun `handled prelude never receives listener and closes its accepted socket`() = preludeCase(PreludeOutcome.Handled, null)

    @Test
    fun `legacy prelude proceeds to listener receive before closing its accepted socket`() = preludeCase(PreludeOutcome.LegacyListener, null)

    @Test
    fun `prelude failure retains accepted socket cleanup and original fatal identity`() {
        for (failure in listOf(java.io.IOException("prelude failure"), LinkageError("prelude fatal"), java.util.concurrent.CancellationException("prelude cancel"))) {
            preludeCase(PreludeOutcome.Handled, failure)
        }
    }

    @Test
    fun `targeted connection cleanup retries the original failed owner without closing another live socket`() {
        val native = LinuxNative.snapshot()
        val failed = native.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("failed close socket", FileDescriptorRole.UnixSocket)
        val other = native.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("unrelated live socket", FileDescriptorRole.UnixSocket)
        val failure = java.io.IOException("controlled pre-dispatch close")
        var attempts = 0
        val published = mutableListOf<SeccompCleanupOutcome>()
        val sockets = object : SocketManager by RealSocketManager.capture(native) {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                kotlin.test.assertSame(failed, fd)
                if (++attempts == 1) throw failure
                native.fileSystem.close(fd).getOrThrow("retry original socket close")
            }
        }
        val daemon = SeccompDaemonEngine(
            "/unused/targeted-cleanup.sock",
            notifHandlerFactory = { _, _ -> error("No notification listener") },
            engine = native,
            socketManager = sockets,
            hooks = SeccompConnectionHooks(
                beforeListener = { _, _ -> PreludeOutcome.Handled },
                afterConnectionClosed = { socket, outcome ->
                    kotlin.test.assertSame(failed, socket)
                    published += outcome
                },
            ),
        )
        try {
            daemon.clientSockets.add(other)
            daemon.handleConnection(failed)
            val incomplete = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(published.single())
            kotlin.test.assertSame(failure, incomplete.failures.single())
            assertTrue(failed.isLiveForIo())
            daemon.retryConnectionCleanup(failed)
            assertEquals(listOf(published.first(), SeccompCleanupOutcome.Complete), published)
            kotlin.test.assertFalse(failed.isLiveForIo())
            assertTrue(other.isLiveForIo())
            daemon.retryConnectionCleanup(failed)
            assertEquals(2, attempts)
            val historical = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(daemon.cleanupOutcome)
            assertTrue(historical.failures.contains(failure))
        } finally {
            if (failed.isLiveForIo()) failed.close(native.fileSystem)
            if (other.isLiveForIo()) other.close(native.fileSystem)
        }
    }

    @Test
    fun `connection release observer receives failed close outcome before cancellation or fatal propagation`() {
        for (failure in listOf(NativeCloseFailure("close failure"), LinkageError("close fatal"), java.util.concurrent.CancellationException("close cancel"))) {
            preludeCase(PreludeOutcome.Handled, null, failure)
        }
    }

    private fun preludeCase(
        outcome: PreludeOutcome,
        failure: Throwable?,
        closeFailure: Throwable? = null,
    ) {
        val real = LinuxNative.snapshot()
        val socket = real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("prelude fixture socket", FileDescriptorRole.UnixSocket)
        val events = mutableListOf<String>()
        val sockets = object : SocketManager by RealSocketManager.capture(real) {
            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? {
                events += "listener"
                return null
            }

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                events += "close"
                if (closeFailure != null && closeFailure !is NativeCloseFailure) throw closeFailure
                real.fileSystem.close(fd).getOrThrow("close prelude fixture")
                if (closeFailure != null) throw closeFailure
            }
        }
        val native = MockNativeEngine().apply {
            onPoll = { fds, _, _ ->
                val pollFd = PollFdSegment.of(fds)
                pollFd.setRevents(pollFd.getEvents())
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        val daemon = SeccompDaemonEngine(
            socketPath = "/unused-prelude.sock",
            notifHandlerFactory = { _, _ -> error("No listener was transferred") },
            engine = native,
            socketManager = sockets,
            hooks = SeccompConnectionHooks(
                beforeListener = { actual, deadline ->
                    kotlin.test.assertSame(socket, actual)
                    assertTrue(socket.isLiveForIo())
                    assertTrue(deadline.remainingMillis() in 1..5000)
                    events += "prelude"
                    if (failure != null) throw failure
                    outcome
                },
                afterConnectionClosed = { actual, cleanup ->
                    kotlin.test.assertSame(socket, actual)
                    val retained = closeFailure != null && closeFailure !is NativeCloseFailure
                    assertEquals(retained, socket.isLiveForIo())
                    if (closeFailure == null) {
                        assertEquals(SeccompCleanupOutcome.Complete, cleanup)
                    } else {
                        val incomplete = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(cleanup)
                        assertTrue(incomplete.failures.any { it === closeFailure || it.cause === closeFailure })
                        assertEquals(if (retained) listOf(socket) else emptyList(), incomplete.retryableOwnership)
                    }
                    events += "released"
                },
            ),
        )
        daemon.clientSockets += socket
        try {
            val propagated = closeFailure ?: failure
            if (propagated is Error || propagated is java.util.concurrent.CancellationException) {
                kotlin.test.assertSame(propagated, kotlin.test.assertFails { daemon.handleConnection(socket) })
            } else {
                daemon.handleConnection(socket)
            }
            val expected = if (failure == null && outcome == PreludeOutcome.LegacyListener) listOf("prelude", "listener", "close", "released") else listOf("prelude", "close", "released")
            assertEquals(expected, events)
            val retained = closeFailure != null && closeFailure !is NativeCloseFailure
            assertEquals(retained, socket.isLiveForIo())
            assertEquals(if (retained) listOf(socket) else emptyList(), daemon.clientSockets.toList())
        } finally {
            if (socket.isLiveForIo()) real.fileSystem.close(socket).getOrThrow("retire prelude fixture")
        }
    }

    @Test
    fun `accepted control socket is requested nonblocking`() {
        var acceptedFlags = 0
        val engine = MockNativeEngine().apply {
            networking.onAccept4 = { _, _, _, flags ->
                acceptedFlags = flags
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            }
        }
        val daemon = SeccompDaemonEngine(
            socketPath = "/tmp/test.sock",
            notifHandlerFactory = { _, _ -> error("unused") },
            engine = engine,
        )

        daemon.handleNewConnection(TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(9))

        assertTrue((acceptedFlags and NativeConstants.O_NONBLOCK.toInt()) != 0)
    }

    @Test
    fun `handshake acknowledgement makes one attempt after each poll`() {
        var writes = 0
        val nativeEngine = MockNativeEngine()
        val daemon = SeccompDaemonEngine(
            socketPath = "/tmp/test.sock",
            notifHandlerFactory = { _, _ -> error("unused") },
            engine = nativeEngine,
            handshakeWriter = { _, _, _ ->
                writes++
                LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(NativeConstants.EINTR, -1L)
            },
        )
        val socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)

        NativeArena.ofConfined().use { arena ->
            val result = daemon.writeHandshakeAck(
                socketFd,
                arena.allocate(1),
                Deadline.afterMillis(10_000),
            )
            assertEquals(HandshakeWriteOutcome.RetryAfterPoll, result)
        }
        assertEquals(1, writes)
    }

    @Test
    fun `short handshake acknowledgement fails closed`() {
        val daemon = SeccompDaemonEngine(
            socketPath = "/tmp/test.sock",
            notifHandlerFactory = { _, _ -> error("unused") },
            handshakeWriter = { _, _, _ ->
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
            },
        )
        NativeArena.ofConfined().use { arena ->
            assertEquals(
                HandshakeWriteOutcome.Failed(NativeConstants.EIO),
                daemon.writeHandshakeAck(
                    TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10),
                    arena.allocate(1),
                    Deadline.afterMillis(10_000),
                ),
            )
        }
    }

    @Test
    fun `handshake deadlines distinguish connections that reuse an fd number`() {
        val deadlines = HandshakeDeadlineRegistry()
        val socket = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val first = SeccompConnection.Accepted(socket)
        val second = SeccompConnection.Accepted(socket)

        val firstDeadline = deadlines.getOrCreate(first) { Deadline(100) }
        val secondDeadline = deadlines.getOrCreate(second) { Deadline(200) }
        deadlines.remove(first)

        assertEquals(100, firstDeadline.nanoTime)
        assertEquals(200, secondDeadline.nanoTime)
        assertEquals(1, deadlines.size)
    }

    @Test
    fun `expired handshake acknowledgement does not invoke writer`() {
        var writes = 0
        val daemon = SeccompDaemonEngine(
            socketPath = "/tmp/test.sock",
            notifHandlerFactory = { _, _ -> error("unused") },
            handshakeWriter = { _, _, _ ->
                writes++
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(1)
            },
        )
        val socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)

        NativeArena.ofConfined().use { arena ->
            val result = daemon.writeHandshakeAck(
                socketFd,
                arena.allocate(1),
                Deadline(System.nanoTime() - 1),
            )
            assertEquals(HandshakeWriteOutcome.TimedOut, result)
        }
        assertEquals(0, writes)
    }

    @Test
    fun `session reactor closes factory-created notification handler`() {
        var notificationHandlerClosed = false
        val real = LinuxNative.snapshot()
        val socket = real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("actual socket", FileDescriptorRole.UnixSocket)
        val listener = NativeArena.ofConfined().use { arena ->
            real.fileSystem.open(arena.allocateFrom("/dev/null"), OpenFlags.RDONLY).getFdOrThrow("actual mock listener", FileDescriptorRole.SeccompNotif)
        }
        var polls = 0
        lateinit var daemon: SeccompDaemonEngine
        val nativeEngine = MockNativeEngine().apply {
            onPoll = { fds, _, _ ->
                if (++polls <= 2) {
                    val pollFd = PollFdSegment.of(fds)
                    pollFd.setRevents(pollFd.getEvents())
                    LinuxNative.SyscallResult.Success(1L)
                } else {
                    daemon.triggerGlobalShutdown("test stop")
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }
        val sockets = object : SocketManager by RealSocketManager.capture(real) {
            override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = listener
        }
        daemon = SeccompDaemonEngine(
            socketPath = "/tmp/test.sock",
            notifHandlerFactory = { _, _ ->
                object : SeccompNotifHandler, AutoCloseable {
                    context(arena: NativeArena)
                    override fun beginNotification(
                        notif: ManagedSegment,
                        resp: ManagedSegment,
                        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                        deadline: Deadline,
                    ): NotificationWork = error("no notification expected")

                    override fun close() {
                        notificationHandlerClosed = true
                    }
                }
            },
            engine = nativeEngine,
            socketManager = sockets,
            handshakeWriter = { _, _, _ -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(1L) },
        )
        try {
            daemon.handleConnection(socket)
            assertTrue(notificationHandlerClosed)
            kotlin.test.assertFalse(socket.isLiveForIo())
            kotlin.test.assertFalse(listener.isLiveForIo())
        } finally {
            if (socket.isLiveForIo()) socket.close(real.fileSystem)
            if (listener.isLiveForIo()) listener.close(real.fileSystem)
        }
    }

    @Test
    fun `unadmitted active step refuses before session and leaves caller socket open`() {
        val real = LinuxNative.snapshot()
        val socket = real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("actual socket", FileDescriptorRole.UnixSocket)
        val listener = NativeArena.ofConfined().use { arena ->
            real.fileSystem.open(arena.allocateFrom("/dev/null"), OpenFlags.RDONLY).getFdOrThrow("actual mock listener", FileDescriptorRole.SeccompNotif)
        }
        var factories = 0
        val daemon = SeccompDaemonEngine("/unused/refuse.sock", notifHandlerFactory = { _, _ ->
            factories++
            error("must not run")
        }, engine = MockNativeEngine())
        try {
            val connection = SeccompConnection.Active(socket, listener)
            NativeArena.ofConfined().use { arena -> kotlin.test.assertFailsWith<IllegalStateException> { daemon.processConnectionStep(arena, connection, socket, arena.allocate(8L)) } }
            assertEquals(0, factories)
            assertTrue(socket.isLiveForIo())
            assertTrue(listener.isLiveForIo())
        } finally {
            socket.close(real.fileSystem)
            listener.close(real.fileSystem)
        }
    }

    @Test
    fun `accept poll failure closes the listener and exits with the errno`() {
        val sockets = MockSocketManager()
        val engine = MockNativeEngine().apply {
            onPoll = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L) }
        }
        val daemon = SeccompDaemonEngine(
            "/unused/accept-poll.sock",
            notifHandlerFactory = { _, _ -> error("unused") },
            engine = engine,
            socketManager = sockets,
        )

        val failure = kotlin.test.assertFailsWith<IllegalStateException> { daemon.run() }

        assertTrue(failure.message!!.contains("errno=${NativeConstants.EBADF}"))
        assertTrue(daemon.state is dev.mazewall.platform.daemon.UnixListenDaemonState.Terminated)
        val outcome = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(daemon.cleanupOutcome)
        assertTrue(outcome.failures.any { it.message?.contains("errno=${NativeConstants.EBADF}") == true })
        assertEquals(1, sockets.closeCalledCount.get())
    }

    @Test
    fun `session poll failure is recorded before the handler closes`() {
        var notificationHandlerClosed = false
        val real = LinuxNative.snapshot()
        val socket = real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("actual socket", FileDescriptorRole.UnixSocket)
        val listener = NativeArena.ofConfined().use { arena ->
            real.fileSystem.open(arena.allocateFrom("/dev/null"), OpenFlags.RDONLY).getFdOrThrow("actual mock listener", FileDescriptorRole.SeccompNotif)
        }
        var polls = 0
        val nativeEngine = MockNativeEngine().apply {
            onPoll = { fds, _, _ ->
                if (++polls <= 2) {
                    val pollFd = PollFdSegment.of(fds)
                    pollFd.setRevents(pollFd.getEvents())
                    LinuxNative.SyscallResult.Success(1L)
                } else {
                    LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
                }
            }
        }
        val sockets = object : SocketManager by RealSocketManager.capture(real) {
            override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = listener
        }
        val daemon = SeccompDaemonEngine(
            socketPath = "/unused/session-poll.sock",
            notifHandlerFactory = { _, _ ->
                object : SeccompNotifHandler, AutoCloseable {
                    context(arena: NativeArena)
                    override fun beginNotification(
                        notif: ManagedSegment,
                        resp: ManagedSegment,
                        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                        deadline: Deadline,
                    ): NotificationWork = error("no notification expected")

                    override fun close() {
                        notificationHandlerClosed = true
                    }
                }
            },
            engine = nativeEngine,
            socketManager = sockets,
            handshakeWriter = { _, _, _ -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(1L) },
        )
        try {
            daemon.handleConnection(socket)
            assertTrue(notificationHandlerClosed)
            assertTrue(daemon.state is dev.mazewall.platform.daemon.UnixListenDaemonState.ShuttingDown)
            val outcome = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(daemon.cleanupOutcome)
            assertTrue(outcome.failures.any { it.message?.contains("errno=${NativeConstants.EBADF}") == true })
        } finally {
            if (socket.isLiveForIo()) socket.close(real.fileSystem)
            if (listener.isLiveForIo()) listener.close(real.fileSystem)
        }
    }

    @Test
    fun `session poll failure stops the daemon and exits run with the errno`() {
        var notificationHandlerClosed = false
        val real = LinuxNative.snapshot()
        val server = real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("actual server", FileDescriptorRole.UnixSocket)
        val socket = real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("actual socket", FileDescriptorRole.UnixSocket)
        val listener = NativeArena.ofConfined().use { arena ->
            real.fileSystem.open(arena.allocateFrom("/dev/null"), OpenFlags.RDONLY).getFdOrThrow("actual mock listener", FileDescriptorRole.SeccompNotif)
        }
        val accepted = java.util.concurrent.atomic
            .AtomicBoolean(false)
        val sessionClosed = java.util.concurrent.CountDownLatch(1)
        val nativeEngine = MockNativeEngine().apply {
            onPoll = { fds, nfds, _ ->
                if (nfds == 3L) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
                } else if (nfds == 1L && PollFdSegment.of(fds).getFd() == server.value) {
                    if (accepted.compareAndSet(false, true)) {
                        PollFdSegment.of(fds).setRevents(NativeConstants.POLLIN)
                        LinuxNative.SyscallResult.Success(1L)
                    } else {
                        assertTrue(sessionClosed.await(5, java.util.concurrent.TimeUnit.SECONDS))
                        LinuxNative.SyscallResult.Success(0L)
                    }
                } else {
                    val pollFd = PollFdSegment.of(fds)
                    pollFd.setRevents(pollFd.getEvents())
                    LinuxNative.SyscallResult.Success(1L)
                }
            }
        }
        val sockets = object : SocketManager by RealSocketManager.capture(real) {
            override fun createUnixServer(socketPath: String) = server

            override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = listener
        }
        val daemon = SeccompDaemonEngine(
            socketPath = "/unused/session-run-poll.sock",
            notifHandlerFactory = { _, _ ->
                object : SeccompNotifHandler, AutoCloseable {
                    context(arena: NativeArena)
                    override fun beginNotification(
                        notif: ManagedSegment,
                        resp: ManagedSegment,
                        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                        deadline: Deadline,
                    ): NotificationWork = error("no notification expected")

                    override fun close() {
                        notificationHandlerClosed = true
                        sessionClosed.countDown()
                    }
                }
            },
            engine = nativeEngine,
            socketManager = sockets,
            hooks = SeccompConnectionHooks(connectionAcceptor = { socket }),
            handshakeWriter = { _, _, _ -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(1L) },
        )
        try {
            val failure = kotlin.test.assertFailsWith<IllegalStateException> { daemon.run() }

            assertTrue(failure.message!!.contains("session poll failed with errno=${NativeConstants.EBADF}"))
            assertTrue(notificationHandlerClosed)
            assertTrue(daemon.state is dev.mazewall.platform.daemon.UnixListenDaemonState.Terminated)
            val outcome = kotlin.test.assertIs<SeccompCleanupOutcome.Incomplete>(daemon.cleanupOutcome)
            assertTrue(outcome.failures.any { it.message?.contains("errno=${NativeConstants.EBADF}") == true })
        } finally {
            if (server.isLiveForIo()) server.close(real.fileSystem)
            if (socket.isLiveForIo()) socket.close(real.fileSystem)
            if (listener.isLiveForIo()) listener.close(real.fileSystem)
        }
    }
}
