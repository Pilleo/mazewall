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
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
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
@MazewallInternal
public class SeccompSessionHandler(
    private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    private val notifHandler: SeccompNotifHandler,
    private val onShutdown: (String) -> Unit = {},
    private val onSocketClosed: () -> Unit = {},
    private val engine: NativeEngine = LinuxNative.snapshot(),
    private val socketManager: SocketManager = RealSocketManager,
    private val nanoTime: () -> Long = System::nanoTime,
    providedCompletionWakeup: SessionCompletionWakeup? = null,
    acquireBuffers: () -> SeccompSessionBuffers = { SeccompSessionBuffers.acquire() },
) : Retireable {
    private val buffers: SeccompSessionBuffers
    private val completionWakeup: SessionCompletionWakeup = providedCompletionWakeup ?: EventFdCompletionWakeup.create(engine)

    private class WakeupSignal(
        private val wakeup: SessionCompletionWakeup,
    ) : NotificationCompletionWakeup {
        override fun signal() = wakeup.signal()
    }

    private sealed interface RetirementState {
        data object NotStarted : RetirementState

        data object PendingRetry : RetirementState

        data class InFlight(
            val priorSnapshot: SessionRetirement?,
        ) : RetirementState

        data class Terminal(
            val outcome: SessionRetirement,
        ) : RetirementState
    }

    private sealed interface SessionPhase {
        data object ActiveIdle : SessionPhase

        data class ActivePending(
            val notification: PendingNotification,
        ) : SessionPhase

        data object PassThroughIdle : SessionPhase

        data class PassThroughPending(
            val notification: PendingNotification,
        ) : SessionPhase

        data object Terminated : SessionPhase
    }

    private sealed interface CloseState {
        data object Idle : CloseState

        data object InFlight : CloseState
    }

    private val completionSignal: NotificationCompletionWakeup = WakeupSignal(completionWakeup)
    private val retirementGate = Any()
    private var retirementState: RetirementState = RetirementState.NotStarted
    private val closeGate = Any()
    private var closeState: CloseState = CloseState.Idle

    public fun completionRetirementSnapshot(): SessionRetirement? =
        synchronized(retirementGate) {
            when (val current = retirementState) {
                RetirementState.NotStarted -> null
                RetirementState.PendingRetry -> SessionRetirement.Pending
                is RetirementState.InFlight -> current.priorSnapshot
                is RetirementState.Terminal -> current.outcome
            }
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain any fake or native wakeup failure as unknown.
    @Suppress("TooGenericExceptionCaught")
    public fun retireCompletion(): SessionRetirement {
        synchronized(retirementGate) {
            when (val current = retirementState) {
                is RetirementState.Terminal -> return current.outcome
                is RetirementState.InFlight -> return SessionRetirement.Pending
                RetirementState.NotStarted -> retirementState = RetirementState.InFlight(null)
                RetirementState.PendingRetry -> retirementState = RetirementState.InFlight(SessionRetirement.Pending)
            }
        }
        val outcome = try {
            completionWakeup.retireWithStatus()
        } catch (failure: Error) {
            synchronized(retirementGate) {
                retirementState = RetirementState.Terminal(SessionRetirement.Unknown(failure))
            }
            throw failure
        } catch (failure: Exception) {
            SessionRetirement.Unknown(failure)
        }
        synchronized(retirementGate) {
            retirementState = when (outcome) {
                SessionRetirement.Pending -> RetirementState.PendingRetry
                SessionRetirement.Complete, is SessionRetirement.Unknown -> RetirementState.Terminal(outcome)
            }
        }
        return outcome
    }

    init {
        buffers = ResourceRetirement.runWithRollback(
            action = {
                configureListenerNonblocking()
                acquireBuffers()
            },
            rollback = completionWakeup::retire,
        )
    }

    private val ackBuf: ManagedSegment get() = buffers.ack
    private val notif: ManagedSegment get() = buffers.notif
    private val resp: ManagedSegment get() = buffers.resp

    private var phase: SessionPhase = SessionPhase.ActiveIdle

    private val isPassThrough: Boolean
        get() = phase is SessionPhase.PassThroughIdle || phase is SessionPhase.PassThroughPending

    private val pending: PendingNotification?
        get() =
            when (val current = phase) {
                is SessionPhase.ActivePending -> current.notification
                is SessionPhase.PassThroughPending -> current.notification
                SessionPhase.ActiveIdle, SessionPhase.PassThroughIdle, SessionPhase.Terminated -> null
            }

    private fun clearPendingKeepingMode() {
        phase = when (phase) {
            is SessionPhase.ActivePending -> SessionPhase.ActiveIdle
            is SessionPhase.PassThroughPending -> SessionPhase.PassThroughIdle
            SessionPhase.ActiveIdle, SessionPhase.PassThroughIdle, SessionPhase.Terminated -> phase
        }
    }

    /** Completion wakeups are prompt, while periodic polls retain control-exchange progress. */
    public fun pollTimeoutMillis(): Int = pending?.let { pendingDeadlinePollTimeoutMillis(it.deadline.remainingMillis(nanoTime())) } ?: IDLE_POLL_MS

    public val completionWakeupPollFd: Int get() = completionWakeup.pollFd
    public val completionWakeupForTest: SessionCompletionWakeup get() = completionWakeup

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

    public val isTerminated: Boolean
        get() = phase is SessionPhase.Terminated

    override fun retire() {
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
    @IgnorableReturnValue
    public fun closeWithResult(): SeccompCleanupOutcome = closeWithResult { }

    @IgnorableReturnValue
    public fun closeWithResult(recordOutcome: (SeccompCleanupOutcome) -> Unit): SeccompCleanupOutcome {
        synchronized(closeGate) {
            if (closeState is CloseState.InFlight) return SeccompCleanupOutcome.Incomplete(emptyList(), emptyList())
            closeState = CloseState.InFlight
        }
        try {
        var pendingRetirement = false

        fun withPending(outcome: SeccompCleanupOutcome): SeccompCleanupOutcome =
            if (pendingRetirement && outcome is SeccompCleanupOutcome.Complete) SeccompCleanupOutcome.Incomplete(emptyList(), emptyList()) else outcome
        val outcome = SeccompCleanupInterpreter.closeResources(
            listOf(
                {
                    val current = pending
                    phase = SessionPhase.Terminated
                    if (current != null) denyAndTerminate(current)
                },
                {
                    when (val retirement = retireCompletion()) {
                        SessionRetirement.Complete -> Unit
                        SessionRetirement.Pending -> pendingRetirement = true
                        is SessionRetirement.Unknown -> throw retirement.failure
                    }
                },
                { buffers.retire() },
            ),
            { recordOutcome(withPending(it)) },
        )
        return withPending(outcome)
        } finally {
            synchronized(closeGate) { closeState = CloseState.Idle }
        }
    }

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
                phase = SessionPhase.Terminated
                LoopAction.Break
            }
            (listenerRevents and NativeConstants.POLLIN.toInt()) != 0 -> receiveAndAdvanceNotification(pollFds, pfd1.managed)
            else -> handleControlSocket(pollFds)
        }
    }

    context(arena: NativeArena)
    private fun receiveAndAdvanceNotification(
        pollFds: ManagedSegment,
        pfd1Segment: ManagedSegment,
    ): LoopAction {
        val pfd1 = PollFdSegment.of(pfd1Segment)
        notif.fill(0)
        when (UserNotifReceive.receiveOne(engine.raw, listenerFd, notif)) {
            ReceiveOutcome.Received -> Unit
            ReceiveOutcome.RetryAfterPoll,
            ReceiveOutcome.NotReady,
            -> return LoopAction.Continue
            ReceiveOutcome.Closed,
            is ReceiveOutcome.Failed,
            -> {
                phase = SessionPhase.Terminated
                return LoopAction.Break
            }
        }
        val startedAtNanos = nanoTime()
        val current = PendingNotification(
            notif.readLong(0L),
            Deadline.afterMillis(NOTIFICATION_TIMEOUT_MS, startedAtNanos),
            startedAtNanos,
        )
        phase = if (isPassThrough) SessionPhase.PassThroughPending(current) else SessionPhase.ActivePending(current)
        NotificationLivenessMetrics.counters.started()
        // Queued tracees must not turn a pending helper wait into a busy listener poll.
        pfd1.setFd(-1)
        beginNotificationWork(current)
        return advancePending(pollFds)
    }

    context(arena: NativeArena)
    private fun beginNotificationWork(current: PendingNotification) {
        ResourceRetirement.runWithRollback(
            action = {
                current.work = if (isPassThrough) passThroughWork(current.id) else notifHandler.beginNotification(notif, resp, listenerFd, socketFd, current.deadline)
                checkNotNull(current.work).bindCompletionWakeup(completionSignal)
            },
            rollback = { denyAndTerminate(current) },
        )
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
                phase = SessionPhase.Terminated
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
            phase = SessionPhase.Terminated
            return
        }
        if ((revents and NativeConstants.POLLIN.toInt()) != 0) completionWakeup.drain()
    }

    context(arena: NativeArena)
    private fun advancePending(pollFds: ManagedSegment): LoopAction {
        val current = checkNotNull(pending)
        observePending(current)
        if (current.deadline.isExpired(nanoTime())) {
            denyAndTerminate(current, expired = true)
            return LoopAction.Break
        }
        val progress = ResourceRetirement.runWithRollback(
            action = { checkNotNull(current.work).poll() },
            rollback = { denyAndTerminate(current) },
        )
        // Local preparation may consume the last deadline tick. A late completion never wins.
        if (current.deadline.isExpired(nanoTime())) {
            denyAndTerminate(current, expired = true, lateCompletion = progress is NotificationProgress.Ready)
            return LoopAction.Break
        }
        return when (progress) {
            NotificationProgress.Await -> LoopAction.Continue
            is NotificationProgress.Ready -> completeReadyNotification(current, progress, pollFds)
        }
    }

    private fun completeReadyNotification(
        current: PendingNotification,
        progress: NotificationProgress.Ready,
        pollFds: ManagedSegment,
    ): LoopAction {
        if (!current.lease.claim()) return LoopAction.Break
        var completed = false
        ResourceRetirement.runWithCleanup(
            action = {
                val outcome = recordReply(current, progress.reply)
                if (outcome is UserNotifReplyResult.Failed) phase = SessionPhase.Terminated
                val effectiveResult = progress.onReplyResult(outcome)
                handleReadyPostReply(effectiveResult, pollFds)
                completed = true
            },
            cleanup = {
                if (!completed) {
                    phase = SessionPhase.Terminated
                } else {
                    clearPendingKeepingMode()
                }
                PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setFd(listenerFd.value)
                finish(current)
                attempt { current.work?.retire() }
            },
        )
        return if (isTerminated) LoopAction.Break else handleControlSocket(pollFds)
    }

    private fun handleReadyPostReply(
        result: NotifResult,
        pollFds: ManagedSegment,
    ) {
        when (result) {
            NotifResult.HANDLED -> Unit
            NotifResult.TERMINATE -> phase = SessionPhase.Terminated
            NotifResult.PASS_THROUGH -> if (!isTerminated) enterPassThrough(pollFds)
        }
    }

    private fun enterPassThrough(pollFds: ManagedSegment) {
        notifHandler.endStream(SeccompStreamEnd.PASS_THROUGH)
        val current = pending
        phase = if (current != null) SessionPhase.PassThroughPending(current) else SessionPhase.PassThroughIdle
        PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setFd(-1)
        closeControlSocket()
    }

    private fun denyAndTerminate(
        current: PendingNotification,
        expired: Boolean = false,
        lateCompletion: Boolean = false,
    ) {
        phase = SessionPhase.Terminated
        ResourceRetirement.runWithCleanup(
            action = {
                if (current.lease.claim()) {
                    if (expired) NotificationLivenessMetrics.counters.expired(lateCompletion)
                    UserNotifReply.encodeError(resp, current.id, NativeConstants.EPERM)
                    // Deadline exhaustion permits one best-effort terminal attempt, no retry loop.
                    val _ = recordReply(current) { UserNotifReply.send(engine.raw, listenerFd, resp, maxAttempts = 1) }
                }
            },
            cleanup = {
                finish(current)
                attempt { current.work?.retire() }
            },
        )
    }

    private fun recordReply(
        current: PendingNotification,
        reply: () -> UserNotifReplyResult,
    ): UserNotifReplyResult {
        var threw = true
        val completed =
            try {
                reply().also { threw = false }
            } finally {
                if (threw) NotificationLivenessMetrics.counters.replyThrew()
                NotificationLivenessMetrics.counters.replyLatency(nanoTime() - current.startedAtNanos)
            }
        NotificationLivenessMetrics.counters.reply(completed)
        return completed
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
            is LinuxNative.SyscallResult.Error -> error(
                "Unable to read seccomp listener flags: errno=${flags.errno}",
            )
        }
        when (val configured = engine.raw.fcntl(listenerFd, NativeConstants.F_SETFL, current or NativeConstants.O_NONBLOCK)) {
            is LinuxNative.SyscallResult.Success -> Unit
            is LinuxNative.SyscallResult.Error -> error(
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
                        enterPassThrough(pollFds)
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

        public fun pendingDeadlinePollTimeoutMillis(remainingMillis: Int): Int = minOf(WORK_POLL_MS, maxOf(0, remainingMillis))
    }
}
