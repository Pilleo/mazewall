package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.EpollEventSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Shared `epoll(7)` sidecar event loop monitoring a `SOCK_SEQPACKET` control descriptor
 * and a pinned parent `pidfd`, replacing duplicated loops in `SealedSpawnerMain` and
 * `ProfilerPreparationMain`.
 */
@MazewallInternal
public object SeqpacketSidecarLoop {
    public const val DEFAULT_POLL_TIMEOUT_MS: Int = 250
    private const val CONTROL_EVENT_TOKEN: Long = 1L
    private const val HOST_PIDFD_TOKEN: Long = 2L
    private const val EPOLL_EVENT_CAPACITY: Int = 8

    public fun run(
        engine: NativeEngine,
        controlFd: Int,
        hostPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>,
        defaultTimeoutMs: Int = DEFAULT_POLL_TIMEOUT_MS,
        enforceDeadlinesAndNextTimeoutMs: (defaultTimeoutMs: Int) -> Int,
        onControlReadable: () -> Boolean,
        label: String = "sidecar",
    ) {
        val epfd =
            engine.subprocess
                .epollCreate1(NativeConstants.EPOLL_CLOEXEC)
                .getFdOrThrow("epoll_create1($label)", FileDescriptorRole.Epoll)
        epfd.use(engine.fileSystem) { loopEpoll ->
            registerLoopDescriptors(engine, loopEpoll, controlFd, hostPidfd.value)
            NativeArena.ofConfined().use { arena ->
                val events = EpollEventSegment.allocateArray(arena, EPOLL_EVENT_CAPACITY)
                loopUntilExit(
                    engine = engine,
                    epfd = loopEpoll,
                    events = events,
                    defaultTimeoutMs = defaultTimeoutMs,
                    enforceDeadlinesAndNextTimeoutMs = enforceDeadlinesAndNextTimeoutMs,
                    onControlReadable = onControlReadable,
                    label = label,
                )
            }
        }
    }

    private fun registerLoopDescriptors(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        controlFd: Int,
        hostPidFd: Int,
    ) {
        addEpollInterest(
            engine,
            epfd,
            controlFd,
            CONTROL_EVENT_TOKEN,
            NativeConstants.EPOLLIN or NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR,
        )
        addEpollInterest(engine, epfd, hostPidFd, HOST_PIDFD_TOKEN, NativeConstants.EPOLLIN)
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
            engine.subprocess
                .epollCtl(epfd, NativeConstants.EPOLL_CTL_ADD, fd, ev.managed)
                .getOrThrow("epoll_ctl(ADD)")
        }
    }

    private fun loopUntilExit(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: EpollEventSegment,
        defaultTimeoutMs: Int,
        enforceDeadlinesAndNextTimeoutMs: (Int) -> Int,
        onControlReadable: () -> Boolean,
        label: String,
    ) {
        var keepRunning = true
        while (keepRunning) {
            val timeoutMs = enforceDeadlinesAndNextTimeoutMs(defaultTimeoutMs)
            val readyCount = pollOnce(engine, epfd, events, timeoutMs, label)
            val _ = enforceDeadlinesAndNextTimeoutMs(defaultTimeoutMs)
            for (i in 0 until readyCount) {
                val token = events.getData(i)
                val revents = events.getEvents(i)
                if (token == HOST_PIDFD_TOKEN) {
                    keepRunning = false
                } else if (token == CONTROL_EVENT_TOKEN && !handleControlReady(revents, onControlReadable)) {
                    keepRunning = false
                }
            }
        }
    }

    private fun pollOnce(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: EpollEventSegment,
        timeoutMs: Int,
        label: String,
    ): Int {
        while (true) {
            when (val res = engine.subprocess.epollWait(epfd, events.managed, EPOLL_EVENT_CAPACITY, timeoutMs)) {
                is LinuxNative.SyscallResult.Success -> return res.value.toInt()
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    res.throwErrno("epoll_wait($label)")
                }
            }
        }
    }

    private fun handleControlReady(
        revents: Int,
        onControlReadable: () -> Boolean,
    ): Boolean {
        if ((revents and NativeConstants.EPOLLIN) != 0) {
            return onControlReadable()
        }
        return (revents and (NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR)) == 0
    }
}
