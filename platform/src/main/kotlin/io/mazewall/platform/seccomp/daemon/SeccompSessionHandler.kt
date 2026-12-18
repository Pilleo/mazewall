package io.mazewall.platform.seccomp.daemon

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.SeccompSessionBuffers
import io.mazewall.ffi.memory.fill
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.UserNotifReply
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager

/**
 * Unified reactor handler for active seccomp user notifications and UNIX domain control sockets.
 * Owns its buffer leases and pending notification work. The enclosing connection retains
 * listener/socket ownership; this handler only closes the control socket through the supplied
 * ownership callback on terminal failure. Close drains work and releases buffers idempotently;
 * a reported pre-retirement failure requires retaining this handler for cleanup retry.
 */
@Suppress("UseCheckOrError")
internal class SeccompSessionHandler(
    private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    private val notifHandler: SeccompNotifHandler,
    private val onShutdown: (String) -> Unit = {},
    private val onSocketClosed: () -> Unit = {},
    private val engine: NativeEngine = LinuxNative,
    private val socketManager: SocketManager = RealSocketManager,
    private val nanoTime: () -> Long = System::nanoTime,
    providedCompletionWakeup: SessionCompletionWakeup? = null,
    acquireBuffers: () -> SeccompSessionBuffers = { SeccompSessionBuffers.acquire() },
) : AutoCloseable {
    private val buffers: SeccompSessionBuffers
    private val completionWakeup: SessionCompletionWakeup = providedCompletionWakeup ?: EventFdCompletionWakeup.create(engine)

    private class WakeupSignal(
        private val wakeup: SessionCompletionWakeup,
    ) : NotificationCompletionWakeup {
        override fun signal() = wakeup.signal()
    }

    private val completionSignal: NotificationCompletionWakeup = WakeupSignal(completionWakeup)
    private val retirementGate = Any()
    private var completionRetirement: SessionRetirement? = null
    private var retirementInFlight = false
    private val closeGate = Any()
    private var closeInFlight = false

    internal fun completionRetirementSnapshot(): SessionRetirement? = synchronized(retirementGate) { completionRetirement }

    @Suppress("TooGenericExceptionCaught") // retain any fake or native wakeup failure as unknown
    internal fun retireCompletion(): SessionRetirement {
        synchronized(retirementGate) {
            when (val current = completionRetirement) {
                SessionRetirement.Complete, is SessionRetirement.Unknown -> return current
                SessionRetirement.Pending, null -> Unit
            }
            if (retirementInFlight) return SessionRetirement.Pending
            retirementInFlight = true
        }
        val outcome = try {
            completionWakeup.retire()
        } catch (failure: Throwable) {
            SessionRetirement.Unknown(failure)
        }
        synchronized(retirementGate) {
            completionRetirement = outcome
            retirementInFlight = false
        }
        return outcome
    }

    init {
        buffers = ResourceRetirement.runWithRollback(
            action = {
                configureListenerNonblocking()
                acquireBuffers()
            },
            rollback = completionWakeup::close,
        )
    }

    private val ackBuf: ManagedSegment get() = buffers.ack
    private val notif: ManagedSegment get() = buffers.notif
    private val resp: ManagedSegment get() = buffers.resp

    private var isPassThrough = false
    private var pending: PendingNotification? = null

    /** Completion wakeups are prompt, while periodic polls retain control-exchange progress. */
    public fun pollTimeoutMillis(): Int = pending?.let { pendingDeadlinePollTimeoutMillis(it.deadline.remainingMillis(nanoTime())) } ?: IDLE_POLL_MS

    internal val completionWakeupPollFd: Int get() = completionWakeup.pollFd

    internal val completionWakeupForTest: SessionCompletionWakeup get() = completionWakeup

    private class PendingNotification(
        val id: Long,
        val deadline: Deadline,
        val startedAtNanos: Long,
        val lease: NotificationReplyLease = NotificationReplyLease(),
        var work: NotificationWork? = null,
    ) {
        var deadlineNearObserved: Boolean = false
        var finished: Boolean = false
    }

    public var isTerminated: Boolean = false
        private set

    override fun close() {
        when (val outcome = closeWithResult()) {
            SeccompCleanupOutcome.Complete -> Unit
            is SeccompCleanupOutcome.Incomplete -> {
                val failure = IllegalStateException("Incomplete seccomp session cleanup")
                outcome.failures.forEach(failure::addSuppressed)
                throw failure
            }
        }
    }

    @io.mazewall.platform.lifecycle.MazewallInternal
    public fun closeWithResult(): SeccompCleanupOutcome = closeWithResult { }

    internal fun closeWithResult(recordOutcome: (SeccompCleanupOutcome) -> Unit): SeccompCleanupOutcome {
        synchronized(closeGate) {
            if (closeInFlight) return SeccompCleanupOutcome.Incomplete(emptyList(), emptyList())
            closeInFlight = true
        }
        try {
        var pendingRetirement = false

        fun withPending(outcome: SeccompCleanupOutcome): SeccompCleanupOutcome =
            if (pendingRetirement && outcome is SeccompCleanupOutcome.Complete) SeccompCleanupOutcome.Incomplete(emptyList(), emptyList()) else outcome
        val outcome = SeccompCleanupInterpreter.closeResources(
            listOf(
                {
                    isTerminated = true
                    val current = pending
                    if (current != null) denyAndTerminate(current)
                },
                {
                    when (val retirement = retireCompletion()) {
                        SessionRetirement.Complete -> Unit
                        SessionRetirement.Pending -> pendingRetirement = true
                        is SessionRetirement.Unknown -> throw retirement.failure
                    }
                },
                { buffers.close() },
            ),
            { recordOutcome(withPending(it)) },
        )
        return withPending(outcome)
        } finally {
            synchronized(closeGate) { closeInFlight = false }
        }
    }

    @Suppress("UseCheckOrError")
    context(arena: NativeArena)
    public fun handleActiveListener(pollFds: ManagedSegment): LoopAction {
        NotificationLivenessMetrics.counters.reactorPoll()
        if (isTerminated) return LoopAction.Break
        drainCompletionWakeup(pollFds)
        return when {
            isTerminated -> LoopAction.Break
            pending != null -> advancePending(pollFds)
            else -> pollIdleSession(pollFds)
        }
    }

    context(arena: NativeArena)
    private fun pollIdleSession(pollFds: ManagedSegment): LoopAction {
        // Process pending seccomp notifications BEFORE checking for shutdown.
        // This ensures a blocked tracee always gets a response even if a shutdown
        // command arrives on the control socket at the same time.
        val errorOrHup = NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt() or NativeConstants.POLLNVAL.toInt()
        val pfd1 = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
        val listenerRevents = pfd1.getRevents().toInt()
        return when {
            (listenerRevents and errorOrHup) != 0 -> {
                // Linux seccomp_notify_poll emits lone HUP only when no filter users remain.
                if (listenerRevents == NativeConstants.POLLHUP.toInt()) notifHandler.endStream(SeccompStreamEnd.PRODUCER_EXIT)
                isTerminated = true
                LoopAction.Break
            }
            (listenerRevents and NativeConstants.POLLIN.toInt()) != 0 -> receiveAndAdvanceNotification(pollFds, pfd1)
            else -> handleControlSocket(pollFds)
        }
    }

    context(arena: NativeArena)
    private fun receiveAndAdvanceNotification(
        pollFds: ManagedSegment,
        pfd1: PollFdSegment,
    ): LoopAction {
        notif.fill(0)
        when (UserNotifReceive.receiveOne(engine.raw, listenerFd, notif)) {
            ReceiveOutcome.Received -> Unit
            ReceiveOutcome.RetryAfterPoll,
            ReceiveOutcome.NotReady,
            -> return LoopAction.Continue
            ReceiveOutcome.Closed,
            is ReceiveOutcome.Failed,
            -> {
                isTerminated = true
                return LoopAction.Break
            }
        }
        val startedAtNanos = nanoTime()
        val current = PendingNotification(
            notif.readLong(0L),
            Deadline.afterMillis(NOTIFICATION_TIMEOUT_MS, startedAtNanos),
            startedAtNanos,
        )
        pending = current
        NotificationLivenessMetrics.counters.started()
        // Queued tracees must not turn a pending helper wait into a busy listener poll.
        pfd1.setFd(-1)
        beginNotificationWork(current)
        return advancePending(pollFds)
    }

    @Suppress("TooGenericExceptionCaught")
    context(arena: NativeArena)
    private fun beginNotificationWork(current: PendingNotification) {
        try {
            current.work = if (isPassThrough) passThroughWork(current.id) else notifHandler.beginNotification(notif, resp, listenerFd, socketFd, current.deadline)
            checkNotNull(current.work).bindCompletionWakeup(completionSignal)
        } catch (expectedNotificationFailure: Throwable) {
            terminateAfterFailure(current, expectedNotificationFailure)
        }
    }

    private fun passThroughWork(notificationId: Long): NotificationWork =
        object : NotificationWork {
            context(arena: NativeArena)
            override fun poll(): NotificationProgress =
                NotificationProgress.Ready({
                    UserNotifReply.encodeContinue(resp, notificationId)
                    UserNotifReply.send(engine.raw, listenerFd, resp)
                })
        }

    private fun handleControlSocket(pollFds: ManagedSegment): LoopAction {
        val errorOrHup = NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt() or NativeConstants.POLLNVAL.toInt()
        // Only check for shutdown after any pending notification has been handled.
        val pfd2 = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
        val socketRevents = pfd2.getRevents().toInt()
        if (!isPassThrough && (socketRevents and (NativeConstants.POLLIN.toInt() or errorOrHup)) != 0) {
            val isDeadOrShutdown = (socketRevents and errorOrHup) != 0 || handleShutdownRequest(ackBuf, pollFds)
            if (isDeadOrShutdown) {
                isTerminated = true
                return LoopAction.Break
            }
        }

        return LoopAction.Continue
    }

    private fun drainCompletionWakeup(pollFds: ManagedSegment) {
        // Direct handler fixtures predating the reactor-owned wakeup descriptor use two slots.
        if (pollFds.byteSize() < Layouts.POLLFD_SIZE * POLL_SLOTS_WITH_WAKEUP) return
        val wakeupPollFd = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE * WAKEUP_POLL_SLOT_INDEX, Layouts.POLLFD_SIZE))
        val revents = wakeupPollFd.getRevents().toInt()
        val errorOrHup = NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt() or NativeConstants.POLLNVAL.toInt()
        if ((revents and errorOrHup) != 0) {
            isTerminated = true
            return
        }
        if ((revents and NativeConstants.POLLIN.toInt()) != 0) completionWakeup.drain()
    }

    // SUPPRESSION-RATIONALE: Terminal claim, timeout and Await paths must return independently so a notification cannot reach a second reply branch.
    @Suppress("TooGenericExceptionCaught")
    context(arena: NativeArena)
    private fun advancePending(pollFds: ManagedSegment): LoopAction {
        val current = checkNotNull(pending)
        observePending(current)
        if (current.deadline.isExpired(nanoTime())) return denyAndTerminate(current, expired = true)
        val progress = try {
            checkNotNull(current.work).poll()
        } catch (expectedNotificationFailure: Throwable) {
            terminateAfterFailure(current, expectedNotificationFailure)
        }
        // Local preparation may consume the last deadline tick. A late completion never wins.
        if (current.deadline.isExpired(nanoTime())) {
            return denyAndTerminate(current, expired = true, lateCompletion = progress is NotificationProgress.Ready)
        }
        return when (progress) {
            NotificationProgress.Await -> LoopAction.Continue
            is NotificationProgress.Ready -> completeReadyNotification(current, progress, pollFds)
        }
    }

    @Suppress("TooGenericExceptionCaught")
    private fun completeReadyNotification(
        current: PendingNotification,
        progress: NotificationProgress.Ready,
        pollFds: ManagedSegment,
    ): LoopAction {
        if (!current.lease.claim()) return LoopAction.Break
        var primaryFailure: Throwable? = null
        try {
            val outcome = recordReply(current, progress.reply)
            if (outcome != UserNotifReplyResult.Sent) isTerminated = true
            progress.onReply(outcome)
            handleReadyPostReply(progress.result, pollFds)
        } catch (expectedReplyFailure: Throwable) {
            isTerminated = true
            primaryFailure = expectedReplyFailure
        } finally {
            pending = null
            PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setFd(listenerFd.value)
            finish(current)
            val cleanup = CleanupCollector(primaryFailure)
            cleanup.attempt { current.work?.close() }
            cleanup.throwIfFailed()
        }
        return if (isTerminated) LoopAction.Break else handleControlSocket(pollFds)
    }

    private fun handleReadyPostReply(
        result: NotifResult,
        pollFds: ManagedSegment,
    ) {
        when (result) {
            NotifResult.HANDLED -> Unit
            NotifResult.TERMINATE -> isTerminated = true
            NotifResult.PASS_THROUGH -> if (!isTerminated) enterPassThrough(pollFds)
        }
    }

    private fun enterPassThrough(pollFds: ManagedSegment) {
        notifHandler.endStream(SeccompStreamEnd.PASS_THROUGH)
        isPassThrough = true
        PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setFd(-1)
        closeControlSocket()
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Terminal notification denial must still finish metrics and close work in finally.
    @Suppress("TooGenericExceptionCaught")
    private fun denyAndTerminate(
        current: PendingNotification,
        expired: Boolean = false,
        lateCompletion: Boolean = false,
    ): LoopAction {
        isTerminated = true
        pending = null
        var primaryFailure: Throwable? = null
        try {
            if (current.lease.claim()) {
                if (expired) NotificationLivenessMetrics.counters.expired(lateCompletion)
                UserNotifReply.encodeError(resp, current.id, NativeConstants.EPERM)
                // Deadline exhaustion permits one best-effort terminal attempt, no retry loop.
                recordReply(current) { UserNotifReply.send(engine.raw, listenerFd, resp, maxAttempts = 1) }
            }
        } catch (expectedReplyFailure: Throwable) {
            primaryFailure = expectedReplyFailure
        } finally {
            finish(current)
            val cleanup = CleanupCollector(primaryFailure)
            cleanup.attempt { current.work?.close() }
            cleanup.throwIfFailed()
        }
        return LoopAction.Break
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Preserves reply failure telemetry while rethrowing the exact reply exception.
    @Suppress("TooGenericExceptionCaught")
    private fun recordReply(
        current: PendingNotification,
        reply: () -> UserNotifReplyResult,
    ): UserNotifReplyResult {
        val outcome = try {
            reply()
        } catch (expectedReplyFailure: Throwable) {
            NotificationLivenessMetrics.counters.replyThrew()
            throw expectedReplyFailure
        } finally {
            NotificationLivenessMetrics.counters.replyLatency(nanoTime() - current.startedAtNanos)
        }
        NotificationLivenessMetrics.counters.reply(outcome)
        return outcome
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Best-effort terminal denial attaches secondary failure as suppressed and rethrows primary failure.
    @Suppress("TooGenericExceptionCaught")
    private fun terminateAfterFailure(
        current: PendingNotification,
        failure: Throwable,
    ): Nothing {
        try {
            denyAndTerminate(current)
        } catch (expectedCleanupFailure: Throwable) {
            if (expectedCleanupFailure !== failure) failure.addSuppressed(expectedCleanupFailure)
        }
        throw failure
    }

    private fun observePending(current: PendingNotification) {
        val now = nanoTime()
        val deadlineNear = !current.deadlineNearObserved && current.deadline.remainingMillis(now) <= DEADLINE_NEAR_MILLIS
        if (deadlineNear) current.deadlineNearObserved = true
        NotificationLivenessMetrics.counters.observePending(now - current.startedAtNanos, deadlineNear)
    }

    private fun finish(current: PendingNotification) {
        if (current.finished) return
        current.finished = true
        NotificationLivenessMetrics.counters.finished()
    }

    private fun configureListenerNonblocking() {
        val flags = engine.raw.fcntl(listenerFd, NativeConstants.F_GETFL, 0)
        val current = when (flags) {
            is LinuxNative.SyscallResult.Success -> flags.value
            is LinuxNative.SyscallResult.Error -> throw IllegalStateException(
                "Unable to read seccomp listener flags: errno=${flags.errno}",
            )
        }
        when (val configured = engine.raw.fcntl(listenerFd, NativeConstants.F_SETFL, current or NativeConstants.O_NONBLOCK)) {
            is LinuxNative.SyscallResult.Success -> Unit
            is LinuxNative.SyscallResult.Error -> throw IllegalStateException(
                "Unable to make seccomp listener nonblocking: errno=${configured.errno}",
            )
        }
    }

    private fun handleShutdownRequest(
        ackBuf: ManagedSegment,
        pollFds: ManagedSegment,
    ): Boolean {
        var res: LinuxNative.SyscallResult<Long, *>
        var attempts = 0
        do {
            attempts++
            res = engine.memory.read(socketFd, ackBuf, 1L)
        } while (res is LinuxNative.SyscallResult.Error<*> && res.errno == NativeConstants.EINTR && attempts < MAX_ATTEMPTS)
        return when (res) {
            is LinuxNative.SyscallResult.Success -> {
                val value = res.value
                if (value > 0) {
                    val command = ackBuf.readByte(0L)
                    if (command == SHUTDOWN_COMMAND_BYTE) {
                        onShutdown("Parent Command")
                        true
                    } else if (command == PASS_THROUGH_COMMAND_BYTE) {
                        notifHandler.endStream(SeccompStreamEnd.PASS_THROUGH)
                        isPassThrough = true
                        // Disable polling on socketFd by setting its fd to -1
                        val pfd2 = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
                        pfd2.setFd(-1)
                        closeControlSocket()
                        false
                    } else {
                        false
                    }
                } else {
                    !isPassThrough
                }
            }
            is LinuxNative.SyscallResult.Error -> res.errno != NativeConstants.EAGAIN
        }
    }

    private fun closeControlSocket() {
        try {
            socketManager.close(socketFd)
        } catch (failure: NativeCloseFailure) {
            onSocketClosed()
            throw failure
        }
        onSocketClosed()
    }

    public companion object {
        private const val NOTIFICATION_TIMEOUT_MS = 30_000L
        private const val MAX_ATTEMPTS = 8
        private const val WORK_POLL_MS = 50

        private const val DEADLINE_NEAR_MILLIS = 5_000
        private const val IDLE_POLL_MS = 1000
        private const val WAKEUP_POLL_SLOT_INDEX = 2
        private const val POLL_SLOTS_WITH_WAKEUP = 3
        private const val SHUTDOWN_COMMAND_BYTE: Byte = 0x53.toByte()
        private const val PASS_THROUGH_COMMAND_BYTE: Byte = 0x54.toByte()

        internal fun pendingDeadlinePollTimeoutMillis(remainingMillis: Int): Int = minOf(WORK_POLL_MS, maxOf(0, remainingMillis))
    }
}

/** Collect one primary operation failure and suppress all later cleanup failures onto it. */
private class CleanupCollector(
    primary: Throwable? = null,
) {
    private var failure: Throwable? = primary

    @Suppress("TooGenericExceptionCaught")
    fun attempt(action: () -> Unit) {
        try {
            action()
        } catch (cleanupFailure: Throwable) {
            val current = failure
            if (current == null) {
                failure = cleanupFailure
            } else if (current !== cleanupFailure && current.suppressed.none { it === cleanupFailure }) {
                current.addSuppressed(cleanupFailure)
            }
        }
    }

    fun throwIfFailed() {
        failure?.let { throw it }
    }
}
