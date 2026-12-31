package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readShort
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.ffi.networking.UnixPeerCredentials
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.seccomp.daemon.SeccompDaemonMainShell
import dev.mazewall.platform.socket.NonblockingUnixStream
import dev.mazewall.platform.socket.SocketIo
import dev.mazewall.platform.subprocess.InheritedFdChildProcess
import dev.mazewall.platform.subprocess.ParentPidfd
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.seccomp.DaemonSecurityAttestation
import dev.mazewall.seccomp.UserNotifDaemonRole

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Out-of-process `seccomp_unotify` daemon entrypoint for Layer 2 `KernelHound`.
 * Expects inherited FD 3 under pre-exec read-only Landlock strictly prior to `PR_SET_DUMPABLE=0`,
 * or explicit `--bpf-only-no-landlock` opt-in mode confined with `UserNotifDaemonRole.ProfilerDaemonBpfReadOnly`
 * and verified via `verifyBpfReadOnlyOpen` before emitting `MAZEWALL_DAEMON_READY`.
 */
internal object TestSupervisorDaemonMain {
    internal const val FD3_FLAG: String = "--fd3"
    internal const val BPF_ONLY_NO_LANDLOCK_FLAG: String = "--bpf-only-no-landlock"
    internal const val DAEMON_READY_SENTINEL: String = "MAZEWALL_DAEMON_READY"
    private const val PROC_SELF_COMM: String = "/proc/self/comm"
    private const val HANDSHAKE_TIMEOUT_MS: Long = 30_000L
    private const val POLL_ALIGN: Long = 8L

    internal enum class DaemonConfinementMode {
        PRE_EXEC_LANDLOCK,
        SECCOMP_BPF_ONLY,
    }

    internal fun parseDaemonConfinementMode(args: Array<String>): DaemonConfinementMode? =
        when {
            args.size == 1 && args[0] == FD3_FLAG -> DaemonConfinementMode.PRE_EXEC_LANDLOCK
            args.size == 2 && args[0] == FD3_FLAG && args[1] == BPF_ONLY_NO_LANDLOCK_FLAG ->
                DaemonConfinementMode.SECCOMP_BPF_ONLY
            else -> null
        }

    @JvmStatic
    fun main(args: Array<String>) {
        run(args)
    }

    internal fun run(
        args: Array<String>,
        onExit: (Int) -> Unit = { kotlin.system.exitProcess(it) },
    ) {
        val mode = parseDaemonConfinementMode(args)
        if (mode == null) {
            System.err.println("Usage: TestSupervisorDaemonMain $FD3_FLAG [$BPF_ONLY_NO_LANDLOCK_FLAG]")
            onExit(1)
            return
        }
        SeccompDaemonMainShell.run(
            args = args,
            onExit = onExit,
            execute = { _, _ -> runTestSupervisor(mode) },
        )
    }

    private fun runTestSupervisor(confinementMode: DaemonConfinementMode) {
        val native = LinuxNative.snapshot()
        val pinnedParent = ParentPidfd.pinCurrentParent(native)
        try {
            val clientFd =
                SeqpacketSocket.adoptInheritedStream(
                    native,
                    InheritedFdChildProcess.INHERITED_FD,
                    InheritedFdChildProcess.MIN_UNRESERVED_FD,
                )
            try {
                UnixPeerCredentials.verifyPeer(native, clientFd, pinnedParent.pid.toLong())
                val parentPgid =
                    native.process
                        .getpgid(pinnedParent.pid)
                        .getOrThrow("getpgid(parent=${pinnedParent.pid})")
                        .toInt()
                when (confinementMode) {
                    DaemonConfinementMode.PRE_EXEC_LANDLOCK -> {
                        // Verify pre-exec read-only Landlock strictly BEFORE PR_SET_DUMPABLE=0.
                        verifyPreExecReadOnlyLandlock(native)
                        DaemonSecurityAttestation.lockAndInstall(
                            engine = native,
                            arch = Arch.current(),
                            role = UserNotifDaemonRole.ProfilerDaemon,
                            hostTargetPid = pinnedParent.pid,
                            hostTargetPgid = parentPgid,
                            installReadOnlyLandlock = false,
                            lockNonDumpable = true,
                            verifyProcTaskStatus = true,
                        )
                    }
                    DaemonConfinementMode.SECCOMP_BPF_ONLY -> {
                        DaemonSecurityAttestation.lockAndInstall(
                            engine = native,
                            arch = Arch.current(),
                            role = UserNotifDaemonRole.ProfilerDaemonBpfReadOnly,
                            hostTargetPid = pinnedParent.pid,
                            hostTargetPgid = parentPgid,
                            installReadOnlyLandlock = false,
                            lockNonDumpable = true,
                            verifyProcTaskStatus = true,
                        )
                        verifyBpfReadOnlyOpen(native)
                    }
                }
                println(DAEMON_READY_SENTINEL)
                System.out.flush()
                val hello = readTestHello(native, clientFd, pinnedParent.pidfd) ?: return
                val daemonMode =
                    TestSupervisorDaemonMode(
                        native = native,
                        parentPid = pinnedParent.pid,
                        initialJimageFd = hello.jimageFd,
                    )
                val listenerFd =
                    checkNotNull(SupervisorSocketUtils.recvDescriptor(clientFd, FileDescriptorRole.SeccompNotif, native)) {
                        "Failed to receive seccomp listener FD in TestSupervisorDaemonMain"
                    }
                try {
                    configureNonBlocking(native, listenerFd)
                    daemonMode.runLoop(
                        socketFd = clientFd,
                        listenerFd = listenerFd,
                        parentPidfd = pinnedParent.pidfd.value,
                        initialBypassTids = setOf(hello.inspectorTid, hello.samplerTid),
                        onLoopReady = {
                            writeReadyAck(native, clientFd)
                            configureNonBlocking(native, clientFd)
                        },
                        onEnterPassThrough = ::closeStandardStreams,
                    )
                } finally {
                    if (listenerFd.isLiveForIo()) listenerFd.close(native.fileSystem)
                }
            } finally {
                if (clientFd.isLiveForIo()) clientFd.close(native.fileSystem)
            }
        } finally {
            pinnedParent.close(native)
        }
    }

    private fun closeStandardStreams() {
        try {
            try {
                System.out.flush()
            } finally {
                System.out.close()
            }
        } finally {
            try {
                System.err.flush()
            } finally {
                System.err.close()
            }
        }
    }

    private fun readTestHello(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        parentPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    ): TestSupervisorHello? =
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong())
            val pfds = arena.allocate(Layouts.POLLFD_SIZE * 2L, POLL_ALIGN)
            pfds.writeInt(Layouts.POLLFD_FD_OFFSET, clientFd.value)
            pfds.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            pfds.writeInt(Layouts.POLLFD_SIZE + Layouts.POLLFD_FD_OFFSET, parentPidfd.value)
            pfds.writeShort(Layouts.POLLFD_SIZE + Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            var parentExited = false
            SocketIo
                .readFully(native.memory, clientFd, buf, TestSupervisorProtocol.HELLO_SIZE_BYTES.toLong(), Deadline.afterMillis(HANDSHAKE_TIMEOUT_MS)) { timeoutMs ->
                    pfds.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
                    pfds.writeShort(Layouts.POLLFD_SIZE + Layouts.POLLFD_REVENTS_OFFSET, 0)
                    val res = native.raw.poll(pfds, 2L, timeoutMs)
                    if (res is LinuxNative.SyscallResult.Success &&
                        pfds.readShort(Layouts.POLLFD_SIZE + Layouts.POLLFD_REVENTS_OFFSET).toInt() != 0
                    ) {
                        parentExited = true
                        return@readFully LinuxNative.SyscallResult.Error(NativeConstants.EPIPE, rawValue = -1L)
                    }
                    res
                }.let { result ->
                    if (parentExited) return@use null
                    result.getOrThrow("read TestSupervisorDaemonMain HELLO")
                }
            val bytes = ByteArray(TestSupervisorProtocol.HELLO_SIZE_BYTES)
            ManagedSegment.copy(buf, 0L, bytes, 0, bytes.size)
            TestSupervisorProtocol.decodeHello(bytes)
        }

    private fun writeReadyAck(
        native: NativeEngine,
        clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        NativeArena.ofConfined().use { arena ->
            val ack = arena.allocate(1L)
            ack.writeByte(0L, TestSupervisorProtocol.READY_ACK_BYTE)
            SocketIo.writeFully(native.memory, clientFd, ack, 1L).getOrThrow("write TestSupervisorDaemonMain READY_ACK")
        }
    }

    private fun configureNonBlocking(
        native: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
    ) {
        val _ = NonblockingUnixStream.setNonblocking(native.raw, fd).getOrThrow("fcntl(F_SETFL, O_NONBLOCK)")
    }

    /**
     * Fails closed unless pre-exec read-only Landlock is already active on this process:
     * `PR_GET_NO_NEW_PRIVS == 1` and `open("/proc/self/comm", O_WRONLY | O_CLOEXEC) == EACCES`.
     */
    internal fun verifyPreExecReadOnlyLandlock(native: NativeEngine) {
        verifyWriteProbeDenied(native, NativeConstants.EACCES, "Pre-exec Landlock attestation")
    }

    /**
     * Fails closed unless Seccomp-BPF read-only open confinement is already active on this process:
     * `PR_GET_NO_NEW_PRIVS == 1` and `open("/proc/self/comm", O_WRONLY | O_CLOEXEC) == EPERM`.
     */
    internal fun verifyBpfReadOnlyOpen(native: NativeEngine) {
        verifyWriteProbeDenied(native, NativeConstants.EPERM, "Seccomp-BPF read-only attestation")
    }

    private fun verifyWriteProbeDenied(
        native: NativeEngine,
        expectedErrno: Int,
        label: String,
    ) {
        val nnp = native.process.prctl(PrctlCommand.GetNoNewPrivs)
        check(nnp is LinuxNative.SyscallResult.Success && nnp.value == 1L) {
            "$label failed: PR_GET_NO_NEW_PRIVS is not 1 ($nnp)"
        }
        val result =
            NativeArena.ofConfined().use { arena ->
                native.fileSystem.open(
                    arena.allocateFrom(PROC_SELF_COMM),
                    OpenFlags(NativeConstants.O_WRONLY or NativeConstants.O_CLOEXEC),
                    0,
                )
            }
        when (result) {
            is LinuxNative.SyscallResult.Success -> {
                result.getFdOrThrow("proc self comm write_file probe", FileDescriptorRole.Generic).close(native.fileSystem)
                error("$label failed: write probe unexpectedly succeeded on $PROC_SELF_COMM")
            }
            is LinuxNative.SyscallResult.Error -> {
                check(result.errno == expectedErrno) {
                    "$label failed: expected errno=$expectedErrno on $PROC_SELF_COMM but got errno=${result.errno}"
                }
            }
        }
    }
}
