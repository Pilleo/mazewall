package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.SeccompSessionBuffers
import dev.mazewall.ffi.memory.fill
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager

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
        val pending: List<PendingNotification>

        data class Active(
            override val pending: List<PendingNotification> = emptyList(),
        ) : SessionPhase

        data class PassThrough(
            override val pending: List<PendingNotification> = emptyList(),
        ) : SessionPhase

        data object Terminated : SessionPhase {
            override val pending: List<PendingNotification> = emptyList()
        }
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

    private val maxInFlight: Int = notifHandler.maxConcurrentNotifications.coerceIn(1, MAX_CONCURRENT_NOTIFICATIONS)
    private val slotPool: NotificationSlotPool

    init {
        var acquiredBuffers: SeccompSessionBuffers? = null
        var allocatedExtraArena: NativeArena? = null
        var pool: NotificationSlotPool? = null
        buffers = ResourceRetirement.runWithRollback(
            action = {
                configureListenerNonblocking()
                val acquired = acquireBuffers().also { acquiredBuffers = it }
                pool = if (maxInFlight > 1) {
                    // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back on failure via ResourceRetirement; otherwise owned by NotificationSlotPool and closed in retire().
                    @Suppress("MissingUseCall")
                    val extra = NativeArena.ofShared()
                    allocatedExtraArena = extra
                    val notifs = Array(maxInFlight) { idx ->
                        if (idx == 0) acquired.notif else extra.allocate(Layouts.SECCOMP_NOTIF)
                    }
                    val resps = Array(maxInFlight) { idx ->
                        if (idx == 0) acquired.resp else extra.allocate(Layouts.SECCOMP_NOTIF_RESP)
                    }
                    NotificationSlotPool(maxInFlight, extra, notifs, resps)
                } else {
                    NotificationSlotPool(1, null, arrayOf(acquired.notif), arrayOf(acquired.resp))
                }
                acquired
            },
            rollback = {
                val cleanup = ResourceRetirement()
                cleanup.attempt { allocatedExtraArena?.close() }
                cleanup.attempt { acquiredBuffers?.retire() }
                cleanup.attempt(completionWakeup::retire)
                cleanup.finish()
            },
        )
        slotPool = checkNotNull(pool)
    }

    private val ackBuf: ManagedSegment get() = buffers.ack

    private var phase: SessionPhase = SessionPhase.Active()

    private val activePending: List<PendingNotification>
        get() = phase.pending

    private fun updatePending(next: List<PendingNotification>) {
        phase = when (phase) {
            is SessionPhase.Active -> SessionPhase.Active(next)
            is SessionPhase.PassThrough -> SessionPhase.PassThrough(next)
            SessionPhase.Terminated -> SessionPhase.Terminated
        }
    }

    private val isPassThrough: Boolean
        get() = phase is SessionPhase.PassThrough

    /** Completion wakeups are prompt, while periodic polls retain control-exchange progress. */
    public fun pollTimeoutMillis(): Int {
        if (activePending.isEmpty()) return IDLE_POLL_MS
        val now = nanoTime()
        var minRemaining = Int.MAX_VALUE
        for (item in activePending) {
            val remaining = item.deadline.remainingMillis(now)
            if (remaining < minRemaining) minRemaining = remaining
        }
        return pendingDeadlinePollTimeoutMillis(minRemaining)
    }

    public val completionWakeupPollFd: Int get() = completionWakeup.pollFd
    public val completionWakeupForTest: SessionCompletionWakeup get() = completionWakeup

    private class PendingNotification(
        val id: Long,
        val slotIndex: Int,
        val notif: ManagedSegment,
        val resp: ManagedSegment,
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

    @dev.mazewall.platform.lifecycle.MazewallInternal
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
                { denyAllAndTerminate(activePending) },
                {
                    when (val retirement = retireCompletion()) {
                        SessionRetirement.Complete -> Unit
                        SessionRetirement.Pending -> pendingRetirement = true
                        is SessionRetirement.Unknown -> throw retirement.failure
                    }
                },
                { slotPool.closeExtraArena() },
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
        return if (isTerminated) LoopAction.Break else dispatchListenerPoll(pollFds)
    }

    context(arena: NativeArena)
    private fun dispatchListenerPoll(pollFds: ManagedSegment): LoopAction {
        val errorOrHup = NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt() or NativeConstants.POLLNVAL.toInt()
        val pfd1 = PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE))
        val listenerRevents = pfd1.getRevents().toInt()
        val preAction = maybeReceiveListenerEvent(pfd1.managed, listenerRevents, errorOrHup)
        return when {
            preAction != null -> preAction
            activePending.isNotEmpty() -> advanceAllPending(pollFds)
            (listenerRevents and errorOrHup) != 0 -> terminateForListenerHup(listenerRevents)
            else -> handleControlSocket(pollFds)
        }
    }

    context(arena: NativeArena)
    private fun maybeReceiveListenerEvent(
        pfd1Segment: ManagedSegment,
        listenerRevents: Int,
        errorOrHup: Int,
    ): LoopAction? =
        when {
            activePending.size >= maxInFlight -> null
            (listenerRevents and errorOrHup) != 0 && activePending.isEmpty() -> terminateForListenerHup(listenerRevents)
            (listenerRevents and NativeConstants.POLLIN.toInt()) == 0 -> null
            else ->
                when (receiveAndBeginNotification(pfd1Segment)) {
                    LoopAction.Break -> LoopAction.Break
                    LoopAction.Shutdown -> LoopAction.Shutdown
                    LoopAction.Continue -> if (activePending.isEmpty()) LoopAction.Continue else null
                }
        }

    private fun terminateForListenerHup(listenerRevents: Int): LoopAction {
        // Linux seccomp_notify_poll emits lone HUP only when no filter users remain.
        if (listenerRevents == NativeConstants.POLLHUP.toInt()) notifHandler.endStream(SeccompStreamEnd.PRODUCER_EXIT)
        phase = SessionPhase.Terminated
        return LoopAction.Break
    }

    context(arena: NativeArena)
    private fun receiveAndBeginNotification(pfd1Segment: ManagedSegment): LoopAction {
        val pfd1 = PollFdSegment.of(pfd1Segment)
        val slotIndex = slotPool.acquire()
        val slotNotif = slotPool.notifAt(slotIndex)
        val slotResp = slotPool.respAt(slotIndex)
        slotNotif.fill(0)
        when (UserNotifReceive.receiveOne(engine.raw, listenerFd, slotNotif)) {
            ReceiveOutcome.Received -> Unit
            ReceiveOutcome.RetryAfterPoll,
            ReceiveOutcome.NotReady,
            -> {
                slotPool.release(slotIndex)
                return LoopAction.Continue
            }
            ReceiveOutcome.Closed,
            is ReceiveOutcome.Failed,
            -> {
                slotPool.release(slotIndex)
                denyAllAndTerminate(activePending)
                return LoopAction.Break
            }
        }
        val startedAtNanos = nanoTime()
        val current = PendingNotification(
            id = slotNotif.readLong(0L),
            slotIndex = slotIndex,
            notif = slotNotif,
            resp = slotResp,
            deadline = Deadline.afterMillis(NOTIFICATION_TIMEOUT_MS, startedAtNanos),
            startedAtNanos = startedAtNanos,
        )
        updatePending(activePending + current)
        NotificationLivenessMetrics.counters.started()
        // Queued tracees must not turn a full pending pool into a busy listener poll.
        pfd1.setFd(if (activePending.size < maxInFlight) listenerFd.value else -1)
        beginNotificationWork(current)
        return LoopAction.Continue
    }

    context(arena: NativeArena)
    private fun beginNotificationWork(current: PendingNotification) {
        ResourceRetirement.runWithRollback(
            action = {
                current.work = if (isPassThrough) passThroughWork(current) else notifHandler.beginNotification(current.notif, current.resp, listenerFd, socketFd, current.deadline)
                checkNotNull(current.work).bindCompletionWakeup(completionSignal)
            },
            rollback = { denyAndTerminate(current) },
        )
    }

    private fun passThroughWork(current: PendingNotification): NotificationWork =
        object : NotificationWork {
            context(arena: NativeArena)
            override fun poll(): NotificationProgress =
                NotificationProgress.Ready({
                    UserNotifReply.encodeContinue(current.resp, current.id)
                    UserNotifReply.send(engine.raw, listenerFd, current.resp)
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
    private fun advanceAllPending(pollFds: ManagedSegment): LoopAction {
        var idx = 0
        var broken = false
        while (!broken && !isTerminated && idx < activePending.size) {
            val current = activePending[idx]
            val beforeSize = activePending.size
            val action = advanceOnePending(current, pollFds)
            if (action is LoopAction.Break) {
                broken = true
            } else if (activePending.size == beforeSize) {
                idx++
            }
        }
        return if (broken || isTerminated) {
            LoopAction.Break
        } else {
            PollFdSegment.of(pollFds.asSlice(0L, Layouts.POLLFD_SIZE)).setFd(if (activePending.size < maxInFlight) listenerFd.value else -1)
            if (activePending.isEmpty()) handleControlSocket(pollFds) else LoopAction.Continue
        }
    }

    context(arena: NativeArena)
    private fun advanceOnePending(
        current: PendingNotification,
        pollFds: ManagedSegment,
    ): LoopAction {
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
        val otherPending = activePending - current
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
                    updatePending(otherPending)
                }
                slotPool.release(current.slotIndex)
                finish(current)
                val workCleanup = ResourceRetirement()
                workCleanup.attempt { current.work?.retire() }
                if (isTerminated) {
                    workCleanup.attempt { denyAllAndTerminate(otherPending) }
                }
                workCleanup.finish()
            },
        )
        return if (isTerminated) LoopAction.Break else LoopAction.Continue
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
        phase = SessionPhase.PassThrough(activePending)
        PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setFd(-1)
        closeControlSocket()
    }

    private fun denyAndTerminate(
        current: PendingNotification,
        expired: Boolean = false,
        lateCompletion: Boolean = false,
    ) {
        val remaining = activePending - current
        phase = SessionPhase.Terminated
        val cleanup = ResourceRetirement()
        cleanup.attempt { denyOneAndCleanup(current, expired, lateCompletion) }
        cleanup.attempt { denyAllAndTerminate(remaining) }
        cleanup.finish()
    }

    private fun denyAllAndTerminate(remaining: List<PendingNotification>) {
        phase = SessionPhase.Terminated
        if (remaining.isEmpty()) return
        val cleanup = ResourceRetirement()
        for (item in remaining) {
            cleanup.attempt { denyOneAndCleanup(item) }
        }
        cleanup.finish()
    }

    private fun denyOneAndCleanup(
        current: PendingNotification,
        expired: Boolean = false,
        lateCompletion: Boolean = false,
    ) {
        ResourceRetirement.runWithCleanup(
            action = {
                if (current.lease.claim()) {
                    if (expired) NotificationLivenessMetrics.counters.expired(lateCompletion)
                    UserNotifReply.encodeError(current.resp, current.id, NativeConstants.EPERM)
                    // Deadline exhaustion permits one best-effort terminal attempt, no retry loop.
                    val _ = recordReply(current) { UserNotifReply.send(engine.raw, listenerFd, current.resp, maxAttempts = 1) }
                }
            },
            cleanup = {
                slotPool.release(current.slotIndex)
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
        public const val MAX_CONCURRENT_NOTIFICATIONS: Int = 32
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

private class NotificationSlotPool(
    val capacity: Int,
    extraArena: NativeArena?,
    private val notifs: Array<ManagedSegment>,
    private val resps: Array<ManagedSegment>,
) {
    private val busy = BooleanArray(capacity)
    private val extraArenaRef = java.util.concurrent.atomic
        .AtomicReference(extraArena)

    fun acquire(): Int {
        for (i in 0 until capacity) {
            if (!busy[i]) {
                busy[i] = true
                return i
            }
        }
        error("No free notification slot available (capacity=$capacity)")
    }

    fun release(index: Int) {
        busy[index] = false
    }

    fun notifAt(index: Int): ManagedSegment = notifs[index]

    fun respAt(index: Int): ManagedSegment = resps[index]

    fun closeExtraArena() {
        val extra = extraArenaRef.getAndSet(null)
        extra?.close()
    }
}
