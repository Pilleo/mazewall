package io.mazewall.platform.seccomp.daemon

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.networking.SeccompConnection
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.recover
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.MazewallInternal

@MazewallInternal
public object SeccompSessionReactor {
    private const val SESSION_POLL_FD_COUNT = 3
    private const val POLLFD_STRUCT_SIZE = 8L

    public fun run(
        sessionHandler: SeccompSessionHandler,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        raw: RawSyscallOperations,
        isGlobalShutdown: () -> Boolean,
        failPoll: (String, Int) -> Nothing,
        triggerGlobalShutdown: (String) -> Unit,
    ) {
        NativeArena.ofConfined().use { sessionArena ->
            val pollFds = allocateSessionPollFds(sessionArena, listenerFd.value, socketFd.value, sessionHandler.completionWakeupPollFd)
            val slots = List(SESSION_POLL_FD_COUNT) { index ->
                PollFdSegment.of(pollFds.asSlice(POLLFD_STRUCT_SIZE * index, Layouts.POLLFD_SIZE))
            }
            while (!isGlobalShutdown()) {
                // Expiration and helper completions are reactor events even on idle/EINTR polls.
                slots.forEach { it.setRevents(0) }
                val pollRes = raw.poll(pollFds, SESSION_POLL_FD_COUNT.toLong(), sessionHandler.pollTimeoutMillis())
                val count = pollRes.recover { errno, _ ->
                    if (errno != NativeConstants.EINTR) failPoll("session", errno)
                    0L
                }
                if (count <= 0) slots.forEach { it.setRevents(0) }
                if (stepSessionReactor(sessionHandler, pollFds, triggerGlobalShutdown) || isGlobalShutdown()) break
            }
        }
    }

    private fun allocateSessionPollFds(
        sessionArena: NativeArena,
        listenerRawFd: Int,
        socketRawFd: Int,
        wakeupRawFd: Int,
    ): ManagedSegment {
        val pollFds = sessionArena.allocate(Layouts.POLLFD, SESSION_POLL_FD_COUNT.toLong())
        listOf(listenerRawFd, socketRawFd, wakeupRawFd).forEachIndexed { index, rawFd ->
            PollFdSegment.of(pollFds.asSlice(POLLFD_STRUCT_SIZE * index, Layouts.POLLFD_SIZE)).apply {
                setFd(rawFd)
                setEvents(NativeConstants.POLLIN)
            }
        }
        return pollFds
    }

    private fun stepSessionReactor(
        sessionHandler: SeccompSessionHandler,
        pollFds: ManagedSegment,
        triggerGlobalShutdown: (String) -> Unit,
    ): Boolean =
        NativeArena.ofConfined().use { iterationArena ->
            when (with(iterationArena) { sessionHandler.handleActiveListener(pollFds) }) {
                is LoopAction.Shutdown -> {
                    triggerGlobalShutdown("session reactor shutdown action")
                    true
                }
                is LoopAction.Break -> true
                is LoopAction.Continue -> false
            }
        }
}
