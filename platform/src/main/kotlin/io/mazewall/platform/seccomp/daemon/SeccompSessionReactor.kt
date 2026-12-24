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
    private const val SESSION_POLL_FD_COUNT_WITH_SHUTDOWN = 4
    private const val SHUTDOWN_WAKEUP_SLOT_INDEX = 3
    private const val POLLFD_STRUCT_SIZE = 8L
    private val FATAL_POLL_MASK =
        NativeConstants.POLLERR.toInt() or
            NativeConstants.POLLHUP.toInt() or
            NativeConstants.POLLNVAL.toInt()

    public fun run(
        sessionHandler: SeccompSessionHandler,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        raw: RawSyscallOperations,
        isGlobalShutdown: () -> Boolean,
        failPoll: (String, Int) -> Nothing,
        triggerGlobalShutdown: (String) -> Unit,
        shutdownWakeupFd: Int = -1,
    ) {
        val hasShutdownWakeup = shutdownWakeupFd >= 0
        val slotCount = if (hasShutdownWakeup) SESSION_POLL_FD_COUNT_WITH_SHUTDOWN else SESSION_POLL_FD_COUNT
        NativeArena.ofConfined().use { sessionArena ->
            val pollFds = allocateSessionPollFds(
                sessionArena,
                listenerFd.value,
                socketFd.value,
                sessionHandler.completionWakeupPollFd,
                shutdownWakeupFd,
            )
            val slots = List(slotCount) { index ->
                PollFdSegment.of(pollFds.asSlice(POLLFD_STRUCT_SIZE * index, Layouts.POLLFD_SIZE))
            }
            while (!isGlobalShutdown()) {
                val shouldBreak = pollAndStep(sessionHandler, pollFds, slots, raw, isGlobalShutdown, failPoll, triggerGlobalShutdown, hasShutdownWakeup)
                if (shouldBreak) break
            }
        }
    }

    private fun pollAndStep(
        sessionHandler: SeccompSessionHandler,
        pollFds: ManagedSegment,
        slots: List<PollFdSegment>,
        raw: RawSyscallOperations,
        isGlobalShutdown: () -> Boolean,
        failPoll: (String, Int) -> Nothing,
        triggerGlobalShutdown: (String) -> Unit,
        hasShutdownWakeup: Boolean,
    ): Boolean {
        // Expiration and helper completions are reactor events even on idle/EINTR polls.
        slots.forEach { it.setRevents(0) }
        val count =
            raw.poll(pollFds, slots.size.toLong(), sessionHandler.pollTimeoutMillis()).recover { errno, _ ->
                if (errno != NativeConstants.EINTR) failPoll("session", errno)
                0L
            }
        if (count <= 0) slots.forEach { it.setRevents(0) }
        val wakeupBroken = isShutdownWakeupBroken(slots, hasShutdownWakeup)
        val stopped = stepSessionReactor(sessionHandler, pollFds, triggerGlobalShutdown) || isGlobalShutdown()
        if (!stopped && wakeupBroken) {
            triggerGlobalShutdown("session shutdown wakeup poll error")
        }
        return stopped || wakeupBroken
    }

    private fun isShutdownWakeupBroken(
        slots: List<PollFdSegment>,
        hasShutdownWakeup: Boolean,
    ): Boolean = hasShutdownWakeup && (slots[SHUTDOWN_WAKEUP_SLOT_INDEX].getRevents().toInt() and FATAL_POLL_MASK) != 0

    private fun allocateSessionPollFds(
        sessionArena: NativeArena,
        listenerRawFd: Int,
        socketRawFd: Int,
        wakeupRawFd: Int,
        shutdownWakeupRawFd: Int,
    ): ManagedSegment {
        val fds =
            if (shutdownWakeupRawFd >= 0) {
                listOf(listenerRawFd, socketRawFd, wakeupRawFd, shutdownWakeupRawFd)
            } else {
                listOf(listenerRawFd, socketRawFd, wakeupRawFd)
            }
        val pollFds = sessionArena.allocate(Layouts.POLLFD, fds.size.toLong())
        fds.forEachIndexed { index, rawFd ->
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
