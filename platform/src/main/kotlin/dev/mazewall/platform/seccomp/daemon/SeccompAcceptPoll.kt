package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.engine.recover
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport

/**
 * Sticky one-shot broadcast `eventfd` used to wake the daemon accept loop and all active
 * [SeccompSessionReactor] loops immediately on shutdown.
 *
 * Callers must never call `drain()` on this descriptor so every concurrent poller observes
 * `POLLIN` until shutdown finishes.
 */
internal class SeccompAcceptWakeup(
    private val engine: NativeEngine,
    private val enabled: Boolean,
) {
    private val wakeupRef = AtomicReference<EventFdCompletionWakeup?>(null)

    fun open(): Int {
        if (!enabled) return -1
        val created = EventFdCompletionWakeup.create(engine)
        wakeupRef.set(created)
        return created.pollFd
    }

    fun pollFdOrMinusOne(): Int = wakeupRef.get()?.pollFd ?: -1

    fun signal() {
        wakeupRef.get()?.signal()
    }

    fun retire(
        workersTerminated: Boolean,
        recordCleanup: (SeccompCleanupOutcome) -> Unit,
    ) {
        if (wakeupRef.get() == null) return
        if (!workersTerminated) {
            recordCleanup(
                SeccompCleanupOutcome.Incomplete(
                    listOf(IllegalStateException("Shutdown wakeup eventfd retained because connection workers did not terminate")),
                    emptyList(),
                ),
            )
            return
        }
        val wakeup = wakeupRef.getAndSet(null) ?: return
        when (val outcome = awaitRetirement(wakeup)) {
            SessionRetirement.Complete -> Unit
            SessionRetirement.Pending ->
                recordCleanup(
                    SeccompCleanupOutcome.Incomplete(
                        listOf(IllegalStateException("Shutdown wakeup eventfd retirement still pending")),
                        emptyList(),
                    ),
                )
            is SessionRetirement.Unknown -> {
                val failure = outcome.failure as? Exception
                    ?: IllegalStateException("Shutdown wakeup eventfd retirement failed", outcome.failure)
                recordCleanup(SeccompCleanupOutcome.Incomplete(listOf(failure), emptyList()))
            }
        }
    }

    private fun awaitRetirement(wakeup: EventFdCompletionWakeup): SessionRetirement {
        val deadline = Deadline.afterMillis(RETIRE_WAIT_MS)
        while (true) {
            val outcome = wakeup.retireWithStatus()
            if (outcome !== SessionRetirement.Pending || deadline.isExpired()) return outcome
            LockSupport.parkNanos(RETIRE_POLL_NANOS)
            Thread.onSpinWait()
        }
    }

    companion object {
        private const val RETIRE_WAIT_MS = 100L
        private const val RETIRE_POLL_NANOS = 1_000_000L
    }
}

internal data class AcceptLoopCallbacks(
    val isAdmissionPaused: () -> Boolean,
    val isGlobalShutdown: () -> Boolean,
    val failPoll: (String, Int) -> Nothing,
    val onParentExited: () -> Unit,
    val onShutdownWakeupError: () -> Unit,
    val onServerReadable: () -> Unit,
)

internal object SeccompAcceptPoll {
    private const val POLLFD_STRUCT_SIZE = 8L
    private val FATAL_POLL_MASK =
        NativeConstants.POLLERR.toInt() or
            NativeConstants.POLLHUP.toInt() or
            NativeConstants.POLLNVAL.toInt()

    private class PollLayout(
        val slotCount: Int,
        val wakeupSlotIndex: Int,
        val parentSlotIndex: Int,
    )

    private fun computeLayout(
        shutdownWakeupFd: Int,
        parentPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>?,
    ): PollLayout {
        val hasWakeup = shutdownWakeupFd >= 0
        val hasParent = parentPidfd != null
        val slotCount = 1 + (if (hasWakeup) 1 else 0) + (if (hasParent) 1 else 0)
        val wakeupSlotIndex = if (hasWakeup) 1 else -1
        val parentSlotIndex =
            when {
                !hasParent -> -1
                hasWakeup -> 2
                else -> 1
            }
        return PollLayout(slotCount, wakeupSlotIndex, parentSlotIndex)
    }

    private fun initPollSlots(
        slots: List<PollFdSegment>,
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        shutdownWakeupFd: Int,
        parentPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>?,
        layout: PollLayout,
    ) {
        slots[0].setFd(serverFd.value)
        slots[0].setEvents(NativeConstants.POLLIN)
        if (layout.wakeupSlotIndex >= 0) {
            slots[layout.wakeupSlotIndex].setFd(shutdownWakeupFd)
            slots[layout.wakeupSlotIndex].setEvents(NativeConstants.POLLIN)
        }
        if (layout.parentSlotIndex >= 0 && parentPidfd != null) {
            slots[layout.parentSlotIndex].setFd(parentPidfd.value)
            slots[layout.parentSlotIndex].setEvents(NativeConstants.POLLIN)
        }
    }

    fun runAcceptLoop(
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        raw: RawSyscallOperations,
        pollTimeoutMs: Int,
        shutdownWakeupFd: Int,
        parentPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>?,
        callbacks: AcceptLoopCallbacks,
    ) {
        val layout = computeLayout(shutdownWakeupFd, parentPidfd)
        NativeArena.ofConfined().use { arena ->
            val pollFds = arena.allocate(Layouts.POLLFD, layout.slotCount.toLong())
            val slots = List(layout.slotCount) { index ->
                PollFdSegment.of(pollFds.asSlice(POLLFD_STRUCT_SIZE * index, Layouts.POLLFD_SIZE))
            }
            initPollSlots(slots, serverFd, shutdownWakeupFd, parentPidfd, layout)
            while (!callbacks.isGlobalShutdown()) {
                val shouldStop = pollOnce(pollFds, slots, serverFd, raw, pollTimeoutMs, layout, callbacks)
                if (shouldStop) break
            }
        }
    }

    private fun pollOnce(
        pollFds: dev.mazewall.ffi.memory.ManagedSegment,
        slots: List<PollFdSegment>,
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        raw: RawSyscallOperations,
        pollTimeoutMs: Int,
        layout: PollLayout,
        callbacks: AcceptLoopCallbacks,
    ): Boolean {
        slots[0].setFd(if (callbacks.isAdmissionPaused()) -1 else serverFd.value)
        slots.forEach { it.setRevents(0) }
        val count =
            raw.poll(pollFds, layout.slotCount.toLong(), pollTimeoutMs).recover { errno, _ ->
                if (errno != NativeConstants.EINTR) callbacks.failPoll("accept", errno)
                0L
            }
        return count > 0L && dispatchReadySlots(slots, layout, callbacks)
    }

    private fun dispatchReadySlots(
        slots: List<PollFdSegment>,
        layout: PollLayout,
        callbacks: AcceptLoopCallbacks,
    ): Boolean =
        when {
            layout.parentSlotIndex >= 0 && slots[layout.parentSlotIndex].getRevents().toInt() != 0 -> {
                callbacks.onParentExited()
                true
            }
            layout.wakeupSlotIndex >= 0 && (slots[layout.wakeupSlotIndex].getRevents().toInt() and FATAL_POLL_MASK) != 0 -> {
                callbacks.onShutdownWakeupError()
                true
            }
            callbacks.isGlobalShutdown() -> true
            (slots[0].getRevents().toInt() and NativeConstants.POLLIN.toInt()) != 0 -> {
                callbacks.onServerReadable()
                false
            }
            else -> false
        }
}

internal fun publishFatalCleanup(
    afterConnectionClosed: ((FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, SeccompCleanupOutcome) -> Unit)?,
    connection: SeccompConnection,
    fatal: Error,
    published: Boolean,
    publish: (SeccompCleanupOutcome) -> Unit,
) {
    if (published || afterConnectionClosed == null) return
    val cleanup = ResourceRetirement()
    cleanup.record(fatal)
    cleanup.attempt {
        publish(SeccompCleanupOutcome.Incomplete(listOf(IllegalStateException("Fatal connection cleanup", fatal)), connection.retryableOwnership()))
    }
}

internal fun handleAcceptFailure(failure: Exception) {
    when (failure) {
        is InterruptedException, is java.nio.channels.ClosedByInterruptException -> Thread.currentThread().interrupt()
        is CancellationException -> throw failure
        else -> Unit
    }
}
