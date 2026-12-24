package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.EpollEventSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.subprocess.InheritedFdChildProcess
import io.mazewall.platform.subprocess.ParentPidfd
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.seccomp.DaemonSecurityAttestation
import io.mazewall.seccomp.UserNotifDaemonRole

/** Independently terminable remote-memory reader over inherited FD 3 `SOCK_SEQPACKET` + `pidfd` `epoll`. */
internal object ProfilerPreparationMain {
    const val FD3_SEQPACKET_ARG: String = "--fd3-seqpacket"

    private const val CONTROL_EVENT_TOKEN = 1L
    private const val PARENT_PIDFD_TOKEN = 2L
    private const val EPOLL_EVENT_CAPACITY = 4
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
        val epfd =
            engine.subprocess
                .epollCreate1(NativeConstants.EPOLL_CLOEXEC)
                .getFdOrThrow("epoll_create1(profiler-preparation)", FileDescriptorRole.Epoll)
        epfd.use(engine.fileSystem) { loopEpoll ->
            addEpollInterest(
                engine,
                loopEpoll,
                controlSocket.value,
                CONTROL_EVENT_TOKEN,
                NativeConstants.EPOLLIN or NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR,
            )
            addEpollInterest(engine, loopEpoll, parentPidfd.value, PARENT_PIDFD_TOKEN, NativeConstants.EPOLLIN)
            NativeArena.ofConfined().use { arena ->
                val events = EpollEventSegment.allocateArray(arena, EPOLL_EVENT_CAPACITY)
                loopUntilExit(engine, loopEpoll, events, controlSocket)
            }
        }
    }

    private fun loopUntilExit(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: EpollEventSegment,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        var keepRunning = true
        while (keepRunning) {
            val readyCount = pollOnce(engine, epfd, events)
            for (i in 0 until readyCount) {
                val token = events.getData(i)
                val revents = events.getEvents(i)
                if (token == PARENT_PIDFD_TOKEN) {
                    keepRunning = false
                } else if (token == CONTROL_EVENT_TOKEN && !handleControlReady(engine, controlSocket, revents)) {
                    keepRunning = false
                }
            }
        }
    }

    private fun handleControlReady(
        engine: NativeEngine,
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        revents: Int,
    ): Boolean {
        if ((revents and NativeConstants.EPOLLIN) == 0) {
            return (revents and (NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR)) == 0
        }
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

    private fun addEpollInterest(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        fd: Int,
        token: Long,
        eventsMask: Int,
    ) {
        NativeArena.ofConfined().use { arena ->
            val ev = EpollEventSegment.allocate(arena)
            ev.setEvents(eventsMask)
            ev.setData(token)
            engine.subprocess.epollCtl(epfd, NativeConstants.EPOLL_CTL_ADD, fd, ev.managed).getOrThrow("epoll_ctl(ADD)")
        }
    }

    private fun pollOnce(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: EpollEventSegment,
    ): Int {
        while (true) {
            when (val res = engine.subprocess.epollWait(epfd, events.managed, EPOLL_EVENT_CAPACITY, WAIT_FOREVER)) {
                is LinuxNative.SyscallResult.Success -> return res.value.toInt()
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    res.throwErrno("epoll_wait(profiler-preparation)")
                }
            }
        }
    }
}
