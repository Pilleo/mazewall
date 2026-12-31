package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.subprocess.InheritedFdChildProcess
import dev.mazewall.platform.subprocess.ParentPidfd
import dev.mazewall.platform.subprocess.SeqpacketSidecarLoop
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.seccomp.DaemonSecurityAttestation
import dev.mazewall.seccomp.UserNotifDaemonRole

/** Independently terminable remote-memory reader over inherited FD 3 `SOCK_SEQPACKET` + `pidfd` `epoll`. */
internal object ProfilerPreparationMain {
    const val FD3_SEQPACKET_ARG: String = "--fd3-seqpacket"

    private const val WAIT_FOREVER = -1

    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 1 && args[0] == FD3_SEQPACKET_ARG) {
            "ProfilerPreparationMain requires '$FD3_SEQPACKET_ARG'"
        }
        val engine = LinuxNative.snapshot()
        val arch = Arch.current()
        // Pin parent pidfd and adopt FD 3 strictly BEFORE Seccomp denies pidfd_open(2).
        val parent = ParentPidfd.pinCurrentParent(engine)
        try {
            val controlSocket =
                SeqpacketSocket.adoptInherited(
                    engine = engine,
                    rawFd = InheritedFdChildProcess.INHERITED_FD,
                    minDupFd = InheritedFdChildProcess.MIN_UNRESERVED_FD,
                )
            try {
                val parentPgid =
                    engine.process
                        .getpgid(parent.pid)
                        .getOrThrow("getpgid(parent=${parent.pid})")
                        .toInt()
                // Linux Landlock's hook_ptrace_access_check forbids a Landlocked task from reading a
                // non-Landlocked tracee via process_vm_readv (-EPERM). Enforce read-only filesystem
                // access via BPF (open/openat write-flag denial + openat2 and FS-mutation EPERM) instead,
                // while keeping PR_SET_DUMPABLE=0 and full /proc/self/task/*/status attestation.
                DaemonSecurityAttestation.lockAndInstall(
                    engine = engine,
                    arch = arch,
                    role = UserNotifDaemonRole.ProfilerPreparation,
                    hostTargetPid = parent.pid,
                    hostTargetPgid = parentPgid,
                    installReadOnlyLandlock = false,
                    lockNonDumpable = true,
                    verifyProcTaskStatus = true,
                )
                runEventLoop(engine, controlSocket, parent.pidfd)
            } finally {
                if (controlSocket.isLiveForIo()) {
                    controlSocket.close(engine.fileSystem)
                }
            }
        } finally {
            parent.close(engine)
        }
    }

    private fun runEventLoop(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        parentPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    ) {
        SeqpacketSidecarLoop.run(
            engine = engine,
            controlFd = controlSocket.value,
            hostPidfd = parentPidfd,
            defaultTimeoutMs = WAIT_FOREVER,
            enforceDeadlinesAndNextTimeoutMs = { it },
            onControlReadable = { handleControlReady(engine, controlSocket) },
            label = "profiler-preparation",
        )
    }

    private fun handleControlReady(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): Boolean {
        val message =
            SeqpacketSocket.recvPacket(
                engine = engine,
                socket = controlSocket,
                maxPayloadBytes = ProfilerPreparationProtocol.MAX_REQUEST_PACKET_BYTES,
                maxFds = 0,
                rejectAnyAncillary = true,
            ) ?: return false
        val request = ProfilerPreparationProtocol.decodeRequest(message.payload)
        val event =
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val notification = request.notification
                    val tid = Tid(notification.pid)
                    val reader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine))
                    val rawEvent = SyscallEvent<SyscallEventState.Raw>(tid, request.syscallName, notification.args.toList())
                    SyscallPathResolver(reader, SessionEventLedger()).resolve(rawEvent)
                }
            }
        val responseBytes = ProfilerPreparationProtocol.encodeResponse(request, event)
        // Use plain write(2) because UserNotifDaemonRole.ProfilerPreparation sets allowSendMsg = false.
        SeqpacketSocket.writePacket(engine, controlSocket, responseBytes)
        return true
    }
}
