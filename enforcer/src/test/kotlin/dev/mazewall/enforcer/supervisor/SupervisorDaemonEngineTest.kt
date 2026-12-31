package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.enforcer.api.MockNativeNetworking
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.*
import dev.mazewall.testing.awaitCondition
import dev.mazewall.testing.awaitOrFail
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Isolated
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

@Isolated
class SupervisorDaemonEngineTest {
    @Test
    fun `startup failure retains helper shutdown failure`() {
        val startup = java.io.IOException("bind failed")
        val shutdown = java.io.IOException("helper shutdown failed")
        assertDaemonStartupCleanupFailure(startup, shutdown, startup, shutdown)
    }

    @Test
    fun `fatal helper shutdown retains startup failure`() {
        val startup = java.io.IOException("bind failed")
        val shutdown = AssertionError("fatal helper shutdown")
        assertDaemonStartupCleanupFailure(startup, shutdown, shutdown, startup)
    }

    private fun assertDaemonStartupCleanupFailure(
        startup: Throwable,
        shutdown: Throwable,
        primary: Throwable,
        suppressed: Throwable,
    ) {
        val retirements = AtomicInteger()
        val helpers = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Startup must not execute helper requests")

                override fun retire() {
                    if (retirements.incrementAndGet() == 1) throw shutdown
                }
            }
        }
        val sockets = object : SocketManager by RealSocketManager {
            override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = throw startup
        }
        SupervisorDaemonEngine("/unused/startup-failure.sock", socketManager = sockets, socketHelpers = helpers).retireAfter { daemon ->
            try {
                val reported = assertThrows(Throwable::class.java) { daemon.run() }
                assertSame(primary, reported)
                assertEquals(listOf(suppressed), reported.suppressed.toList())
                assertEquals(1, retirements.get())
            } finally {
                helpers.retire()
            }
        }
        assertEquals(2, retirements.get(), "A failed helper close remains retryable")
    }

    @Test
    fun `daemon supervisor recycle leaves original control close to connection owner`() = controlSocketRetirement(false)

    @Test
    fun `daemon retains unknown original control after actual close without closing reused socket`() = controlSocketRetirement(true)

    private fun controlSocketRetirement(unknown: Boolean) {
        val real = LinuxNative.snapshot()
        val socket = real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("actual daemon control socket", FileDescriptorRole.UnixSocket)
        val listener = NativeArena.ofConfined().use { arena ->
            real.fileSystem.open(arena.allocateFrom("/dev/null"), OpenFlags.RDONLY).getFdOrThrow("actual mock listener", FileDescriptorRole.SeccompNotif)
        }
        val closes = AtomicInteger()
        val replacement = AtomicReference<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?>()
        var polls = 0
        val engine = object : NativeEngine by real {
            override val raw = object : RawSyscallOperations by real.raw {
                override fun poll(
                    fds: dev.mazewall.ffi.memory.ManagedSegment,
                    nfds: Long,
                    timeout: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    if (++polls <= 2) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
            }
            override val memory = object : NativeMemory by real.memory {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: dev.mazewall.ffi.memory.ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = if (fd === socket) LinuxNative.SyscallResult.Success(count) else real.memory.write(fd, buf, count)
            }
        }
        val sockets = object : SocketManager by RealSocketManager.capture(real) {
            override fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>) = listener

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (fd === socket) closes.incrementAndGet()
                RealSocketManager.capture(real).close(fd)
                if (fd === socket && unknown) {
                    replacement.set(real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("reused socket", FileDescriptorRole.UnixSocket))
                    throw NativeCloseFailure("close succeeded but result is unknown")
                }
            }
        }
        val daemon = SupervisorDaemonEngine("/unused/control-owner.sock", engine, sockets)
        try {
            daemon.handleConnection(socket)
            assertEquals(1, closes.get(), "the actual outer connection must close its original socket once")
            kotlin.test.assertFalse(socket.isLiveForIo())
            if (unknown) {
                val newer = checkNotNull(replacement.get())
                assertEquals(socket.value, newer.value)
                kotlin.test.assertIs<dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Incomplete>(daemon.retryCleanupForTest())
                assertEquals(1, closes.get())
                assertTrue(newer.isLiveForIo())
            }
        } finally {
            daemon.retire()
            replacement.get()?.let { if (it.isLiveForIo()) it.close(real.fileSystem) }
            if (socket.isLiveForIo()) socket.close(real.fileSystem)
            if (listener.isLiveForIo()) listener.close(real.fileSystem)
        }
    }

    @TempDir
    lateinit var directory: Path

    @Test
    fun `private daemon routes authenticated retirement through its prewarmed control before listener receive`() {
        val native = LinuxNative.snapshot()
        val pid = Pid(ProcessHandle.current().pid().toInt())
        val observed = HelperSecurityObservation().observeAncestry(pid, native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        var starts = 0
        val reaps = AtomicInteger()
        val child = ProcessIdentity(Pid(7001), 91)
        val helpers = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
            starts++
            object : SocketHelper {
                override val confinedIdentity = child

                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Legacy work")

                override fun retire() {
                    reaps.incrementAndGet()
                }
            }
        }
        val closed = LinkedBlockingQueue<Int>()
        val listenerReads = AtomicInteger()
        val sockets = object : SocketManager by RealSocketManager {
            override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                assertEquals(1, starts, "Helper prewarm must precede sentinel/listening")
                return RealSocketManager.createUnixServer(socketPath)
            }

            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? {
                listenerReads.incrementAndGet()
                return null
            }

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                RealSocketManager.close(fd)
                closed.add(fd.value)
            }
        }
        val path = directory.resolve("daemon.sock").toString()
        val daemon = SupervisorDaemonEngine(path, native, sockets, helpers, SocketHelperProcess.ConfinedStartup(observed, observed))
        val finished = java.util.concurrent.CompletableFuture<Unit>()
        val thread = Thread.ofPlatform().start {
            try {
                daemon.run()
                finished.complete(Unit)
            } catch (failure: Throwable) {
                finished.completeExceptionally(failure)
            }
        }
        try {
            val binding = ConfinedHelperTestData.manifest().binding.let { it.copy(owner = it.owner.copy(ownerPid = pid, ownerStartTicks = observed.identity.startTimeTicks)) }
            repeat(2) {
                val socket = RealSocketManager.connect(path)
                SupervisorOwnedFd(socket, native.fileSystem).retireAfter {
                    val channel = ConfinedHelperChannel(native, socket, { false }, { true })
                    val deadline = ConfinedDeadline.mint(native) { 5_000_000_000 }
                    channel.send(byteArrayOf(0xe4.toByte()), deadline)
                    channel.sendFrame(ConfinedHelperProtocol.Frame.Control(ConfinedHelperProtocol.ControlTag.Retire, binding, deadline))
                    assertEquals(ConfinedHelperProtocol.Frame.Retired(binding, StopReason.Normal, child.pid, child.startTimeTicks, deadline), channel.receiveFrame(deadline).frame)
                    assertNotNull(closed.poll(2, TimeUnit.SECONDS), "Platform accepted socket owner must close control connection")
                }
            }
            assertEquals(0, listenerReads.get())
            assertEquals(1, reaps.get())
        } finally {
            try {
                daemon.triggerGlobalShutdown("confined test")
                thread.join(10_000)
                kotlin.test.assertFalse(thread.isAlive)
                finished.get(1, TimeUnit.SECONDS)
            } finally {
                daemon.retire()
            }
        }
    }

    @Test
    fun `processConnectionStep retries on EINTR during ACK write`() {
        val originalEngine = LinuxNative.engineIdentity
        var writeCalls = 0
        val mockEngine = MockNativeEngine()
        mockEngine.memory.onWrite = { _, _, _ ->
            assertSame(originalEngine, LinuxNative.engineIdentity, "ACK fixture must preserve the process native engine")
            writeCalls++
            if (writeCalls == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            } else {
                LinuxNative.SyscallResult.Success(1L)
            }
        }

        val (socketFd, listenerFd) = NativeArena.ofConfined().use { arena ->
            with(arena) {
                val path = arena.allocateFrom("/dev/null")
                val socket = (RealNativeEngine.fileSystem.open(path, OpenFlags.RDONLY) as LinuxNative.SyscallResult.Success).value.toInt()
                val listener = (RealNativeEngine.fileSystem.open(path, OpenFlags.RDONLY) as LinuxNative.SyscallResult.Success).value.toInt()
                TestFileDescriptors
                    .adopt(socket, FileDescriptorRole.UnixSocket) to
                    TestFileDescriptors
                        .adopt(listener, FileDescriptorRole.SeccompNotif)
            }
        }
        try {
            assertEquals("/dev/null", Files.readSymbolicLink(Path.of("/proc/self/fd/${socketFd.value}")).toString())
            assertEquals("/dev/null", Files.readSymbolicLink(Path.of("/proc/self/fd/${listenerFd.value}")).toString())
            val socketManager = TestSocketManager()
            SupervisorDaemonEngine("/tmp/test.sock", engine = mockEngine, socketManager = socketManager).retireAfter { engine ->
                val connection = dev.mazewall.ffi.networking.SeccompConnection
                    .FdAttached(socketFd, listenerFd)
                    .also { it.socketManager = socketManager }
                NativeArena.ofConfined().use { arena ->
                    val pollFd = PollFdSegment.of(arena.allocate(8))
                    mockEngine.onPoll = { fds, _, _ ->
                        PollFdSegment.of(fds).setRevents(NativeConstants.POLLOUT)
                        LinuxNative.SyscallResult.Success(1L)
                    }

                    val result = engine.processConnectionStep(arena, connection, socketFd, pollFd.managed)

                    assertNotNull(result, "processConnectionStep should return non-null on successful retry")
                    assertEquals(1, writeCalls)
                }
            }
        } finally {
            assertTrue(RealNativeEngine.fileSystem.close(socketFd) is LinuxNative.SyscallResult.Success, "owned ACK socket closed")
            assertTrue(RealNativeEngine.fileSystem.close(listenerFd) is LinuxNative.SyscallResult.Success, "owned ACK listener closed")
        }
    }

    @Test
    fun `handleNewConnection retries EINTR but does not replace another accept error with a blocking accept`() {
        var acceptCalls = 0
        var socketManagerAcceptCalls = 0
        val mockEngine = MockNativeEngine()
        mockEngine.networking.onAccept4 = { _, _, _, _ ->
            acceptCalls++
            if (acceptCalls == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            } else {
                // Fail with something else to stop the loop after success if we don't want to deal with executor
                LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
            }
        }

        val socketManager = object : TestSocketManager() {
            override fun accept(
                serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                socketManagerAcceptCalls++
                return super.accept(serverFd)
            }
        }
        SupervisorDaemonEngine("/tmp/test.sock", engine = mockEngine, socketManager = socketManager).retireAfter { engine ->
            val serverFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(5)

            engine.handleNewConnection(serverFd)

            assertEquals(2, acceptCalls)
            assertEquals(0, socketManagerAcceptCalls)
        }
    }

    @Test
    fun `handleNewConnection retries on EINTR and then successfully accepts client connection`() {
        var acceptCalls = 0
        val mockEngine = MockNativeEngine()
        mockEngine.networking.onAccept4 = { _, _, _, _ ->
            acceptCalls++
            if (acceptCalls == 1) {
                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            } else {
                LinuxNative.SyscallResult.Success(12L) // Client socket FD 12
            }
        }
        // Force processConnectionStep to fail and return null to immediately exit handleConnection thread
        mockEngine.onPoll = { _, _, _ ->
            LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
        }

        SupervisorDaemonEngine("/tmp/test.sock", engine = mockEngine, socketManager = TestSocketManager()).retireAfter { engine ->
            val serverFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(5)

            engine.handleNewConnection(serverFd)

            assertEquals(2, acceptCalls)
        }
    }

    @Test
    fun `handleNewConnection accepts file descriptor zero without falling back`() {
        var fallbackAcceptCalls = 0
        val mockEngine = MockNativeEngine()
        mockEngine.networking.onAccept4 = { _, _, _, _ ->
            LinuxNative.SyscallResult.Success(0L)
        }
        mockEngine.onPoll = { _, _, _ ->
            LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
        }
        val mockSocket = object : TestSocketManager(5) {
            override fun accept(
                serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                fallbackAcceptCalls++
                return TestFileDescriptors
                    .replace(11)
            }
        }
        SupervisorDaemonEngine("/tmp/test.sock", engine = mockEngine, socketManager = mockSocket, socketHelpers = noopHelperPool()).retireAfter { engine ->
            val serverFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(5)

            engine.handleNewConnection(serverFd)

            assertEquals(0, fallbackAcceptCalls, "accept4 file descriptor zero is a successful result")
        }
    }

    @Test
    fun `handleNewConnection safely closes client socket if executor submit throws Error`() {
        var acceptCalls = 0
        val mockEngine = MockNativeEngine()
        mockEngine.networking.onAccept4 = { _, _, _, _ ->
            acceptCalls++
            if (acceptCalls == 1) {
                LinuxNative.SyscallResult.Success(12L) // Client socket FD 12
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
            }
        }

        val mockSocket = object : TestSocketManager(5) {}
        val throwingExecutor =
            object : java.util.concurrent.ExecutorService {
                override fun execute(command: Runnable) {
                    throw OutOfMemoryError("Simulated OOM")
                }

                override fun submit(task: Runnable): java.util.concurrent.Future<*> {
                    throw OutOfMemoryError("Simulated OOM")
                }

                override fun <T> submit(task: java.util.concurrent.Callable<T>): java.util.concurrent.Future<T> {
                    throw OutOfMemoryError("Simulated OOM")
                }

                override fun <T> submit(
                    task: Runnable,
                    result: T,
                ): java.util.concurrent.Future<T> {
                    throw OutOfMemoryError("Simulated OOM")
                }

                override fun shutdown() {}

                override fun shutdownNow(): List<Runnable> = emptyList()

                override fun isShutdown(): Boolean = false

                override fun isTerminated(): Boolean = false

                override fun awaitTermination(
                    timeout: Long,
                    unit: java.util.concurrent.TimeUnit,
                ): Boolean = true

                override fun <T> invokeAll(tasks: Collection<java.util.concurrent.Callable<T>>): List<java.util.concurrent.Future<T>> = emptyList()

                override fun <T> invokeAll(
                    tasks: Collection<java.util.concurrent.Callable<T>>,
                    timeout: Long,
                    unit: java.util.concurrent.TimeUnit,
                ): List<java.util.concurrent.Future<T>> = emptyList()

                override fun <T> invokeAny(tasks: Collection<java.util.concurrent.Callable<T>>): T = throw UnsupportedOperationException()

                override fun <T> invokeAny(
                    tasks: Collection<java.util.concurrent.Callable<T>>,
                    timeout: Long,
                    unit: java.util.concurrent.TimeUnit,
                ): T = throw UnsupportedOperationException()
            }
        SupervisorDaemonEngine("/tmp/test.sock", engine = mockEngine, socketManager = mockSocket, connectionExecutor = throwingExecutor).retireAfter { engine ->
            val serverFd = TestFileDescriptors
                .replace<FileDescriptorRole.UnixSocket>(5)

            var caughtError = false
            try {
                engine.handleNewConnection(serverFd)
            } catch (e: OutOfMemoryError) {
                caughtError = true
                assertEquals("Simulated OOM", e.message)
            }

            assertTrue(caughtError, "OutOfMemoryError should bubble up")
            assertTrue(mockSocket.closedFds.contains(12), "Client socket 12 should be closed when thread creation fails")
            assertEquals(0, engine.clientSockets.size, "Client socket should be removed from tracking list")
        }
    }

    internal open class TestSocketManager(
        val serverFdVal: Int = 5,
    ) : SocketManager {
        val closedFds = CopyOnWriteArrayList<Int>()

        override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            TestFileDescriptors
            .replace(serverFdVal)

        override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            TestFileDescriptors
                .replace(11)

        override fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
            TestFileDescriptors
            .replace(12)

        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
            closedFds.add(fd.value)
        }

        override fun recvDescriptor(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? =
            TestFileDescriptors
            .replace(20)

        override fun sendDescriptor(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
        ): Boolean = true
    }

    @Test
    fun `run closes client sockets and active listeners on exception or break`() {
        val nextEventFd = AtomicInteger(900)
        val mockEngine = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (nr == 290L || nr == 19L) {
                    LinuxNative.SyscallResult.Success(nextEventFd.getAndIncrement().toLong())
                } else {
                    super.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
        }
        val expectedCloses = CountDownLatch(2)

        val mockSocket = object : TestSocketManager(5) {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                super.close(fd)
                if (fd.value == 5 || fd.value == 12) {
                    expectedCloses.countDown()
                }
            }
        }

        // Mock accept4: first call accepts client FD 12, subsequent calls return EINTR
        var acceptCount = 0
        mockEngine.networking.onAccept4 = { _, _, _, _ ->
            acceptCount++
            if (acceptCount == 1) {
                LinuxNative.SyscallResult.Success(12L)
            } else {
                LinuxNative.SyscallResult.Error(11, -1L) // Fix to EAGAIN (11) to break loop if needed, but not strictly necessary here
            }
        }

        var pollCount = 0
        mockEngine.onPoll = { fds, nfds, _ ->
            pollCount++
            if (pollCount == 1) {
                // Outer poll, only server — set POLLIN so handleNewConnection fires
                PollFdSegment.of(fds).setRevents(NativeConstants.POLLIN)
                LinuxNative.SyscallResult.Success(1L)
            } else {
                // Throw to break the loop on second iteration
                throw IllegalStateException("Simulated loop interrupt")
            }
        }

        SupervisorDaemonEngine("/tmp/test.sock", engine = mockEngine, socketManager = mockSocket, socketHelpers = noopHelperPool()).retireAfter { engine ->
            try {
                engine.run()
            } catch (e: RuntimeException) {
                assertEquals("Simulated loop interrupt", e.message)
            }
        }

        assertTrue(expectedCloses.await(1, TimeUnit.SECONDS), "Server and client sockets should close")

        assertTrue(mockSocket.closedFds.contains(5), "Server socket 5 should be closed")
        assertTrue(mockSocket.closedFds.contains(12), "Client socket 12 should be closed")
    }

    @Test
    fun `daemon remains resilient and accepts consecutive client connections after previous session disconnects`() {
        val client1Accepted = CountDownLatch(1)
        val client1Finished = CountDownLatch(1)
        val client2Accepted = CountDownLatch(1)
        val client2Finished = CountDownLatch(1)
        val shutdownAllowed = CountDownLatch(1)

        val nextEventFd = AtomicInteger(910)
        val mockEngine = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (nr == 290L || nr == 19L) {
                    LinuxNative.SyscallResult.Success(nextEventFd.getAndIncrement().toLong())
                } else {
                    super.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
        }
        val mockSocket = object : TestSocketManager(5) {
            override fun recvDescriptor(
                socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? {
                return if (socketFd.value == 12) {
                    TestFileDescriptors
                        .replace(20)
                } else if (socketFd.value == 13) {
                    TestFileDescriptors
                        .replace(21)
                } else {
                    null
                }
            }

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                super.close(fd)
                if (fd.value == 12) {
                    client1Finished.countDown()
                } else if (fd.value == 13) {
                    client2Finished.countDown()
                }
            }
        }

        var acceptCount = 0
        mockEngine.networking.onAccept4 = { _, _, _, _ ->
            acceptCount++
            if (acceptCount == 1) {
                client1Accepted.countDown()
                LinuxNative.SyscallResult.Success(12L) // Client 1 socket FD 12
            } else if (acceptCount == 2) {
                client2Accepted.countDown()
                LinuxNative.SyscallResult.Success(13L) // Client 2 socket FD 13
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
            }
        }

        mockEngine.memory.onWrite = { _, _, _ ->
            LinuxNative.SyscallResult.Success(1L)
        }

        // Single-threaded multi-FD reactor poll mock.
        // We distinguish calls by nfds:
        //   nfds==1, fd==5  → initial outer poll (server only); set POLLIN on server slot to trigger accept
        //   nfds==2, fd==5  → outer poll server + one client; set POLLIN ONLY on CLIENT slot (index 1)
        //                     so the client connection progresses without triggering another accept4
        //   nfds==1, fd==12 or 13 → INNER poll inside processConnectionStep(Accepted)
        //   nfds==2, fd==20 or 21 → handleSession poll; set POLLIN on socket slot (index 1) to trigger Shutdown
        mockEngine.onPoll = { fds, nfds, _ ->
            val firstFd = PollFdSegment.of(fds).getFd()

            when {
                firstFd == 5 && nfds == 1L -> {
                    if (acceptCount < 2) {
                        PollFdSegment.of(fds).setRevents(NativeConstants.POLLIN)
                        LinuxNative.SyscallResult.Success(1L)
                    } else {
                        shutdownAllowed.awaitOrFail("test releases idle reactor after both clients finish")
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                firstFd == 5 && nfds == 2L -> {
                    // Outer poll, server + active client: set POLLIN only on CLIENT slot so connection advances
                    // Do NOT set POLLIN on server slot — that would trigger another accept4 prematurely
                    PollFdSegment.of(fds.asSlice(8L, 8L)).setRevents(NativeConstants.POLLIN)
                    LinuxNative.SyscallResult.Success(1L)
                }
                (firstFd == 12 || firstFd == 13) && nfds == 1L -> {
                    // Accepted connections wait for POLLIN; attached handshakes wait for POLLOUT.
                    val requested = PollFdSegment.of(fds).getEvents().toInt()
                    PollFdSegment.of(fds).setRevents(
                        if ((requested and NativeConstants.POLLOUT.toInt()) != 0) NativeConstants.POLLOUT else NativeConstants.POLLIN,
                    )
                    LinuxNative.SyscallResult.Success(1L)
                }
                (firstFd == 20 || firstFd == 21) && nfds == 2L -> {
                    // handleSession: set POLLIN on socket slot (index 1) to trigger Shutdown
                    PollFdSegment.of(fds.asSlice(8L, 8L)).setRevents(NativeConstants.POLLIN)
                    LinuxNative.SyscallResult.Success(1L)
                }
                else -> {
                    error("Unexpected reactor poll: firstFd=$firstFd, nfds=$nfds")
                }
            }
        }

        val engine = SupervisorDaemonEngine("/tmp/test_resilient.sock", engine = mockEngine, socketManager = mockSocket, socketHelpers = noopHelperPool())

        // Run the engine in a background thread
        val failure = AtomicReference<Throwable?>()
        val engineThread = Thread {
            try {
                engine.run()
            } catch (caught: Throwable) {
                failure.set(caught)
                }
        }.apply {
            name = "test-supervisor-engine"
            start()
        }

        try {
            // Wait for both clients to be accepted and then finished
            assertTrue(client1Accepted.await(5, TimeUnit.SECONDS), "Client 1 should be accepted")
            assertTrue(client1Finished.await(5, TimeUnit.SECONDS), "Client 1 session should finish and close socket")

            assertTrue(client2Accepted.await(5, TimeUnit.SECONDS), "Client 2 should be accepted")
            assertTrue(client2Finished.await(5, TimeUnit.SECONDS), "Client 2 session should finish and close socket")
        } finally {
            engine.triggerGlobalShutdown("test teardown")
            shutdownAllowed.countDown()
            awaitCondition(description = "supervisor reactor terminated after shutdown") { !engineThread.isAlive }
            engine.retire()
        }
        failure.get()?.let { throw it }

        // Verify both sockets and their listeners were closed
        assertTrue(mockSocket.closedFds.contains(12), "Client socket 12 should be closed")
        assertTrue(mockSocket.closedFds.contains(20), "Listener socket 20 should be closed")
        assertTrue(mockSocket.closedFds.contains(13), "Client socket 13 should be closed")
        assertTrue(mockSocket.closedFds.contains(21), "Listener socket 21 should be closed")
    }

    @Test
    fun `SupervisorDaemon runEngine drains stdin waits for cleanup and returns zero on Complete`() {
        assertRunEngineCleanupOutcome(failServerClose = false, expectedExitCode = 0)
    }

    @Test
    fun `SupervisorDaemon runEngine fails closed and returns one on Incomplete cleanupOutcome`() {
        assertRunEngineCleanupOutcome(failServerClose = true, expectedExitCode = 1)
    }

    private fun assertRunEngineCleanupOutcome(
        failServerClose: Boolean,
        expectedExitCode: Int,
    ) {
        val stdinOut = java.io.PipedOutputStream()
        val stdinIn = java.io.PipedInputStream(stdinOut)
        val pollEntered = CountDownLatch(1)
        val byteDrained = CountDownLatch(1)
        val releasePoll = CountDownLatch(1)
        val stdin = object : java.io.InputStream() {
            private var reads = 0

            override fun read(): Int =
                when (reads++) {
                    0 -> 0x41
                    1 -> {
                        byteDrained.countDown()
                        stdinIn.read()
                    }
                    else -> stdinIn.read()
                }
        }
        val registeredHooks = mutableListOf<Thread>()
        val removedHooks = mutableListOf<Thread>()
        val real = LinuxNative.snapshot()
        val serverSocket =
            real.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("test server socket", FileDescriptorRole.UnixSocket)

        val mockEngine = object : NativeEngine by real {
            override val raw = object : RawSyscallOperations by real.raw {
                override fun poll(
                    fds: dev.mazewall.ffi.memory.ManagedSegment,
                    nfds: Long,
                    timeout: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    pollEntered.countDown()
                    releasePoll.await(5, TimeUnit.SECONDS)
                    return LinuxNative.SyscallResult.Success(0L)
                }
            }
        }
        val mockSocket = object : SocketManager by RealSocketManager {
            override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = serverSocket

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (failServerClose && fd === serverSocket) {
                    throw NativeCloseFailure("injected EBADF on server close")
                }
                RealSocketManager.close(fd)
            }
        }

        val engine = SupervisorDaemonEngine("/unused/run-engine.sock", engine = mockEngine, socketManager = mockSocket, socketHelpers = noopHelperPool())
        val resultRef = AtomicReference<Int?>()
        val runFailure = AtomicReference<Throwable?>()
        val runner = Thread {
            try {
                resultRef.set(
                    SupervisorDaemon.runEngine(
                        engine = engine,
                        stdin = stdin,
                        registerShutdownHook = { registeredHooks += it },
                        removeShutdownHook = { removedHooks += it },
                    ),
                )
            } catch (caught: Throwable) {
                runFailure.set(caught)
            }
        }.apply {
            name = "test-supervisor-run-engine"
            start()
        }

        try {
            assertTrue(pollEntered.await(5, TimeUnit.SECONDS), "daemon accept loop should enter poll")
            assertTrue(byteDrained.await(5, TimeUnit.SECONDS), "stdin-monitor should drain non-EOF byte and keep reading")
            assertTrue(runner.isAlive, "non-EOF stdin byte must not exit daemon")
            assertTrue(
                engine.state is dev.mazewall.platform.daemon.UnixListenDaemonState.Active,
                "daemon must stay Active while stdin remains open",
            )

            stdinOut.close()
            awaitCondition(description = "daemon transitioned to ShuttingDown on stdin EOF") {
                engine.state is dev.mazewall.platform.daemon.UnixListenDaemonState.ShuttingDown
            }
            releasePoll.countDown()
            awaitCondition(description = "SupervisorDaemon.runEngine finished cleanup") { !runner.isAlive }
            runFailure.get()?.let { throw it }

            assertEquals(expectedExitCode, resultRef.get())
            assertTrue(
                engine.state is dev.mazewall.platform.daemon.UnixListenDaemonState.Terminated,
                "engine must finish AcceptLoopFinished before runEngine returns",
            )
            assertEquals(1, registeredHooks.size)
            assertEquals(registeredHooks, removedHooks)
            if (failServerClose) {
                assertTrue(
                    engine.cleanupOutcome is dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Incomplete,
                    "injected close failure must surface as Incomplete cleanupOutcome",
                )
            } else {
                assertEquals(dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome.Complete, engine.cleanupOutcome)
            }
        } finally {
            releasePoll.countDown()
            engine.retire()
            stdinOut.close()
            if (failServerClose && serverSocket.isLiveForIo()) {
                RealSocketManager.close(serverSocket)
            }
        }
    }

    private fun noopHelperPool(): SocketHelperPool =
        SocketHelperPool(1, 1) {
            object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = SocketHelperResult.Connected

                override fun retire() = Unit
            }
        }
}
