package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readShort
import io.mazewall.ffi.memory.writeByte
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeShort
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.ffi.networking.UnixServerSocket
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.daemon.DaemonLivenessConfig
import io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import io.mazewall.platform.seccomp.daemon.SeccompDaemonMainShell
import io.mazewall.platform.socket.NonblockingUnixStream
import io.mazewall.platform.socket.SocketIo
import io.mazewall.platform.subprocess.ParentPidfd
import io.mazewall.profiler.internal.testing.TestSupervisorDaemonMode
import io.mazewall.profiler.internal.testing.TestSupervisorHello
import io.mazewall.profiler.internal.testing.TestSupervisorProtocol
import java.io.IOException

internal interface DaemonRunner {
    fun runDaemon(args: Array<String>)
}

internal class RealDaemonRunner(
    private val exitFn: (Int) -> Unit = { kotlin.system.exitProcess(it) },
    // SUPPRESSION-RATIONALE: [host-boundary] Non-owning default reader over daemon stdin; closing it would close System.in.
    @Suppress("MissingUseCall")
    private val stdinReader: java.io.Reader = System.`in`.reader(),
    private val engineFactory: ((String) -> ProfilerDaemonEngine)? = null,
    private val registerShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::addShutdownHook,
    private val removeShutdownHook: (Thread) -> Unit = Runtime.getRuntime()::removeShutdownHook,
) : DaemonRunner {
    override fun runDaemon(args: Array<String>) {
        if (args.isEmpty()) {
            System.err.println("Usage: ProfilerDaemon <socket_path>")
            exitFn(1)
            return
        }
        if (args[0] == TEST_SUPERVISOR_FLAG && args.size >= 2) {
            SeccompDaemonMainShell.run(
                args = args,
                onExit = exitFn,
                execute = { cliArgs, _ -> runTestSupervisor(cliArgs[1]) },
            )
            return
        }
        val socketPath = args[0]
        val customFactory = engineFactory
        if (customFactory != null) {
            runConfiguredEngine(customFactory(socketPath))
            return
        }
        SeccompDaemonMainShell.run(
            args = args,
            onExit = exitFn,
            execute = { _, _ ->
                val native = LinuxNative.snapshot()
                val pinnedParent = ParentPidfd.pinCurrentParent(native)
                try {
                    runConfiguredEngine(createProductionEngine(socketPath, native, pinnedParent))
                } finally {
                    pinnedParent.close(native)
                }
            },
        )
    }

    private fun runTestSupervisor(socketPath: String) {
        val native = LinuxNative.snapshot()
        val pinnedParent = ParentPidfd.pinCurrentParent(native)
        try {
            val serverFd = UnixServerSocket.open(socketPath, native)
            try {
                val parentPgid =
                    native.process
                        .getpgid(pinnedParent.pid)
                        .getOrThrow("getpgid(parent=${pinnedParent.pid})")
                        .toInt()
                io.mazewall.seccomp.DaemonSecurityAttestation.lockAndInstall(
                    engine = native,
                    arch =
                        io.mazewall.platform.syscall.Arch
                            .current(),
                    role = io.mazewall.seccomp.UserNotifDaemonRole.ProfilerDaemon,
                    hostTargetPid = pinnedParent.pid,
                    hostTargetPgid = parentPgid,
                )
                println(DAEMON_READY_SENTINEL)
                System.out.flush()
                acceptAndRunTestSupervisor(native, serverFd, pinnedParent)
            } finally {
                if (serverFd.isLiveForIo()) serverFd.close(native.fileSystem)
            }
        } finally {
            pinnedParent.close(native)
        }
    }

    private fun acceptAndRunTestSupervisor(
        native: NativeEngine,
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        pinnedParent: ParentPidfd.PinnedParent,
    ) {
        if (!awaitServerReadable(native, serverFd, pinnedParent.pidfd)) return
        val clientFd = acceptTestClientWithEintrRetry(native, serverFd)
        try {
            UnixPeerCredentials.verifyPeer(native, clientFd, pinnedParent.pid.toLong())
            val hello = readTestHello(native, clientFd)
            if (serverFd.isLiveForIo()) serverFd.close(native.fileSystem)
            val daemonMode = TestSupervisorDaemonMode(native)
            val listenerFd =
                checkNotNull(SupervisorSocketUtils.recvDescriptor(clientFd, FileDescriptorRole.SeccompNotif, native)) {
                    "Failed to receive seccomp listener FD in --test-supervisor mode"
                }
            try {
                setNonBlocking(native, listenerFd)
                daemonMode.runLoop(
                    socketFd = clientFd,
                    listenerFd = listenerFd,
                    parentPidfd = pinnedParent.pidfd.value,
                    initialBypassTids = setOf(hello.inspectorTid, hello.samplerTid),
                    onLoopReady = {
                        writeReadyAck(native, clientFd)
                        setNonBlocking(native, clientFd)
                    },
                )
            } finally {
                if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
            }
        } finally {
            if (clientFd.isLiveForIo()) clientFd.close(native.fileSystem)
        }
    }

    private fun acceptTestClientWithEintrRetry(
        native: NativeEngine,
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        while (true) {
            val res =
                native.networking.accept4(
                    serverFd,
                    io.mazewall.ffi.memory.ManagedSegment.NULL,
                    io.mazewall.ffi.memory.ManagedSegment.NULL,
                    NativeConstants.SOCK_CLOEXEC,
                )
            if (res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EINTR) continue
            return res.getFdOrThrow("accept4(test-supervisor)", FileDescriptorRole.UnixSocket)
        }
    }

    private fun awaitServerReadable(
        native: NativeEngine,
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        parentPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            val pfds = arena.allocate(Layouts.POLLFD_SIZE * 2L, POLL_ALIGN)
            pfds.writeInt(Layouts.POLLFD_FD_OFFSET, serverFd.value)
            pfds.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            pfds.writeInt(Layouts.POLLFD_SIZE + Layouts.POLLFD_FD_OFFSET, parentPidfd.value)
            pfds.writeShort(Layouts.POLLFD_SIZE + Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            var accepted: Boolean? = null
            while (accepted == null) {
                pfds.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
                pfds.writeShort(Layouts.POLLFD_SIZE + Layouts.POLLFD_REVENTS_OFFSET, 0)
                val res = native.raw.poll(pfds, 2L, HANDSHAKE_POLL_MS)
                if (res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EINTR) continue
                if (res is LinuxNative.SyscallResult.Error) res.throwErrno("poll(test-supervisor accept)")
                if (pfds.readShort(Layouts.POLLFD_SIZE + Layouts.POLLFD_REVENTS_OFFSET).toInt() != 0) {
                    accepted = false
                } else if (pfds.readShort(Layouts.POLLFD_REVENTS_OFFSET).toInt() != 0) {
                    accepted = true
                }
            }
            accepted
        }

    private fun readTestHello(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): TestSupervisorHello =
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong())
            val pfd = arena.allocate(Layouts.POLLFD_SIZE, POLL_ALIGN)
            pfd.writeInt(Layouts.POLLFD_FD_OFFSET, clientFd.value)
            pfd.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            SocketIo
                .readFully(native.memory, clientFd, buf, TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong(), Deadline.afterMillis(HANDSHAKE_TIMEOUT_MS)) { timeoutMs ->
                    pfd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
                    native.raw.poll(pfd, 1L, timeoutMs)
                }.getOrThrow("read test-supervisor HELLO")
            val bytes = ByteArray(TestSupervisorProtocol.HELLO_SIZE_BYTES)
            io.mazewall.ffi.memory.ManagedSegment
                .copy(buf, 0L, bytes, 0, bytes.size)
            TestSupervisorProtocol.decodeHello(bytes)
        }

    private fun writeReadyAck(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        NativeArena.ofConfined().use { arena ->
            val ack = arena.allocate(1L)
            ack.writeByte(0L, TestSupervisorProtocol.READY_ACK_BYTE)
            SocketIo.writeFully(native.memory, clientFd, ack, 1L).getOrThrow("write test-supervisor READY_ACK")
        }
    }

    private fun setNonBlocking(
        native: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
    ) {
        val _ = NonblockingUnixStream.setNonblocking(native.raw, fd).getOrThrow("fcntl(F_SETFL, O_NONBLOCK)")
    }

    private companion object {
        const val TEST_SUPERVISOR_FLAG = "--test-supervisor"
        const val HANDSHAKE_TIMEOUT_MS = 30_000L
        const val HANDSHAKE_POLL_MS = 100
        const val POLL_ALIGN = 8L
    }

    private fun createProductionEngine(
        socketPath: String,
        native: NativeEngine,
        pinnedParent: ParentPidfd.PinnedParent,
    ): ProfilerDaemonEngine {
        val parentPidInt = pinnedParent.pid
        val parentPid = parentPidInt.toLong()
        val parentPgid =
            native.process
                .getpgid(parentPidInt)
                .getOrThrow("getpgid(parent=$parentPidInt)")
                .toInt()
        return ProfilerDaemonEngine(
            socketPath = socketPath,
            prewarmPreparation = true,
            peerAuthenticator = { socket -> UnixPeerCredentials.verifyPeer(native, socket, parentPid) },
            beforeReady = {
                io.mazewall.seccomp.DaemonSecurityAttestation.lockAndInstall(
                    engine = native,
                    arch =
                        io.mazewall.platform.syscall.Arch
                            .current(),
                    role = io.mazewall.seccomp.UserNotifDaemonRole.ProfilerDaemon,
                    hostTargetPid = parentPidInt,
                    hostTargetPgid = parentPgid,
                )
            },
            liveness = DaemonLivenessConfig(parentPidfd = pinnedParent.pidfd, enableEventfdWakeup = true),
        )
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Daemon main boundary must fail closed on any uncaught startup/run error.
    @Suppress("TooGenericExceptionCaught")
    private fun runConfiguredEngine(engine: ProfilerDaemonEngine) {
        val hook = Thread { engine.triggerGlobalShutdown("JVM Shutdown Hook") }
        registerShutdownHook(hook)

        Thread {
            try {
                while (stdinReader.read() != -1) {
                    // Drain stdin until parent closes its write end before initiating EOF shutdown.
                }
                engine.triggerGlobalShutdown("Stdin EOF")
            } catch (e: IOException) {
                engine.triggerGlobalShutdown("Stdin Error: ${e.message ?: e.javaClass.simpleName}")
            }
        }.apply {
            isDaemon = true
            name = "stdin-monitor"
        }.start()

        val exitCode =
            try {
                engine.run()
                evaluateCleanupOutcome(engine.cleanupOutcome)
            } catch (e: InterruptedException) {
                System.err.println("[DAEMON] Main loop interrupted: ${e.message ?: e.javaClass.simpleName}")
                Thread.currentThread().interrupt()
                1
            } catch (e: java.nio.channels.ClosedByInterruptException) {
                System.err.println("[DAEMON] Main loop channel closed by interrupt: ${e.message ?: e.javaClass.simpleName}")
                Thread.currentThread().interrupt()
                1
            } catch (fatalFailure: Error) {
                System.err.println("[DAEMON] Fatal error in ProfilerDaemon: ${fatalFailure.message ?: fatalFailure.javaClass.simpleName}")
                throw fatalFailure
            } catch (fatalFailure: Exception) {
                System.err.println("[DAEMON] Fatal error in ProfilerDaemon: ${fatalFailure.message ?: fatalFailure.javaClass.simpleName}")
                1
            } finally {
                unregisterShutdownHook(hook, removeShutdownHook)
            }
        if (exitCode != 0) exitFn(exitCode)
    }

    private fun evaluateCleanupOutcome(outcome: SeccompCleanupOutcome): Int =
        when (outcome) {
            SeccompCleanupOutcome.Complete -> 0
            is SeccompCleanupOutcome.Incomplete -> {
                System.err.println(
                    "[DAEMON] Incomplete cleanup: ${outcome.failures.size} failure(s), " +
                        "${outcome.retryableOwnership.size} unretired descriptor(s)",
                )
                1
            }
        }

    private fun unregisterShutdownHook(
        hook: Thread,
        removeShutdownHook: (Thread) -> Unit,
    ) {
        try {
            removeShutdownHook(hook)
        } catch (_: IllegalStateException) {
            // Shutdown already in progress; JVM is running the hook.
        }
    }
}
