package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.seccomp.NotifValidated
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.UserNotifValidation
import dev.mazewall.platform.seccomp.daemon.ControlSocketExchange
import dev.mazewall.platform.seccomp.daemon.ControlSocketFailure
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationCompletionWakeup
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.seccomp.daemon.NotificationWork
import dev.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import dev.mazewall.platform.seccomp.daemon.SeccompStreamEnd
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.profiler.ffi.NativeIoOperations
import dev.mazewall.profiler.ffi.ProfilerNativeCommandWriter
import dev.mazewall.profiler.ffi.controlMemory
import dev.mazewall.profiler.internal.ProfilerBypassPaths

// @ref: docs/architecture/profiler-usernotif.md — Profiler USER_NOTIF handshake, ACK loop, and event attribution

/**
 * Copies syscall evidence before ACK/CONTINUE; malformed protocol terminates rather than authorizing work.
 */
internal class ProfilerSessionHandler(
    private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    private val ioOps: NativeIoOperations,
    private val syscallMap: Map<Int, String>,
    private val preparation: ProfilerPreparation,
    private val parser: SeccompNotificationParser = RealSeccompNotificationParser,
    private val onShutdown: (String) -> Unit,
) : SeccompNotifHandler {
    override val maxConcurrentNotifications: Int = MAX_CONCURRENT_NOTIFICATIONS

    val ledger = SessionEventLedger()

    var state: ProfilerState = ProfilerState.ActiveSession(socketFd, listenerFd)
        private set

    private var controlSocketOwnerId: Long? = null
    private var waitingForControlSocketCount: Int = 0

    override fun endStream(reason: SeccompStreamEnd) {
        ProfilerNativeCommandWriter.writeStreamEnd(ioOps, socketFd, reason)
    }

    // SUPPRESSION-RATIONALE: [protocol-boundary] Accepted notifications must be settled even when an injected parser or reader fails.
    @Suppress("TooGenericExceptionCaught")
    context(arena: NativeArena)
    override fun beginNotification(
        notif: ManagedSegment,
        resp: ManagedSegment,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: Deadline,
    ): NotificationWork {
        val notification = try {
            parser.readNotif(notif)
        } catch (failure: Exception) {
            logSessionFailure("Malformed notification", failure)
            terminateSession()
            return malformedNotificationWork(notif, resp, listenerFd)
        }
        return ActiveNotificationWork(notification, resp, listenerFd, socketFd, deadline)
    }

    private fun malformedNotificationWork(
        notif: ManagedSegment,
        resp: ManagedSegment,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    ): NotificationWork =
        object : NotificationWork {
            context(arena: NativeArena)
            override fun poll(): NotificationProgress =
                NotificationProgress.Ready(
                    reply = {
                        UserNotifReply.encodeError(resp, notif.readLong(Layouts.SECCOMP_NOTIF_ID_OFFSET), NativeConstants.EPERM)
                        UserNotifReply.send(ioOps.raw, listenerFd, resp)
                    },
                    result = NotifResult.TERMINATE,
                )
        }

    private inner class ActiveNotificationWork(
        private val notification: SeccompNotification,
        private val resp: ManagedSegment,
        private val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        private val deadline: Deadline,
    ) : NotificationWork {
        private var workPhase: NotificationWorkPhase = NotificationWorkPhase.Idle
        private var pendingJob: ProfilerPreparationJob? = null
        private var preReadValidation: NotifValidated.PreRead? = null
        private var pendingEvent: SyscallEvent<SyscallEventState.Resolved>? = null
        private var postReadValidation: NotifValidated.PostRead? = null
        private var ackExchange: ControlSocketExchange? = null
        private var completionWakeup: NotificationCompletionWakeup? = null

        override fun bindCompletionWakeup(wakeup: NotificationCompletionWakeup) {
            completionWakeup = wakeup
        }

        // SUPPRESSION-RATIONALE: [protocol-boundary] Preparation or parser failures must terminate cleanly via a single reply.
        @Suppress("TooGenericExceptionCaught")
        context(arena: NativeArena)
        override fun poll(): NotificationProgress {
            check(workPhase !is NotificationWorkPhase.Completed) { "Notification work is already terminal" }
            return try {
                advance()
            } catch (failure: Exception) {
                logSessionFailure("Notification preparation failed", failure)
                terminateSession()
                reply(NativeConstants.EPERM, NotifResult.TERMINATE)
            }
        }

        override fun retire() {
            val transition = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.Retire)
            val jobToRetire = pendingJob
            workPhase = transition.phase
            clearTransientHandles()
            if (transition.decrementWaiterCount) {
                waitingForControlSocketCount--
            }
            releaseControlSocketOwner(notification.id, completionWakeup)
            if (transition.terminateSession) terminateSession()
            if (transition.retirePreparationJob) jobToRetire?.retire()
        }

        private fun clearTransientHandles() {
            pendingJob = null
            preReadValidation = null
            pendingEvent = null
            postReadValidation = null
            ackExchange = null
        }

        context(arena: NativeArena)
        private fun advance(): NotificationProgress =
            when (val current = workPhase) {
                NotificationWorkPhase.Idle -> advanceIdle()
                NotificationWorkPhase.Preparing -> advancePreparing()
                NotificationWorkPhase.WaitingForControlSocket -> advanceWaitingForControlSocket()
                is NotificationWorkPhase.AwaitingAck -> advanceAck(current)
                NotificationWorkPhase.Completed -> error("Notification work is already terminal")
            }

        context(arena: NativeArena)
        private fun advanceIdle(): NotificationProgress {
            if (state is ProfilerState.Terminated || state is ProfilerState.PassThrough) {
                return reply(NativeConstants.ECONNRESET, NotifResult.TERMINATE)
            }
            val preRead = UserNotifValidation.validatePreRead(ioOps.raw, listenerFd, notification.id)
                ?: return notificationGoneProgress()
            val job = submitPreparation()
            pendingJob = job
            preReadValidation = preRead
            workPhase = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.BeginPrepare).phase
            return if (!job.result.isDone) {
                NotificationProgress.Await
            } else {
                completePreparation(job.result.join(), preRead)
            }
        }

        context(arena: NativeArena)
        private fun advancePreparing(): NotificationProgress {
            if (state is ProfilerState.Terminated || state is ProfilerState.PassThrough) {
                return reply(NativeConstants.ECONNRESET, NotifResult.TERMINATE)
            }
            val job = checkNotNull(pendingJob) { "Missing preparation job in Preparing phase" }
            val preRead = checkNotNull(preReadValidation) { "Missing pre-read validation in Preparing phase" }
            return if (!job.result.isDone) {
                NotificationProgress.Await
            } else {
                completePreparation(job.result.join(), preRead)
            }
        }

        context(arena: NativeArena)
        private fun acquireControlSocketAndSend(
            event: SyscallEvent<SyscallEventState.Resolved>,
            postRead: NotifValidated.PostRead,
        ): NotificationProgress {
            val current = state as? ProfilerState.ActiveSession
                ?: return reply(NativeConstants.ECONNRESET, NotifResult.TERMINATE)
            controlSocketOwnerId = notification.id
            return encodeAndSendEvent(current, event, postRead)
        }

        context(arena: NativeArena)
        private fun completePreparation(
            event: SyscallEvent<SyscallEventState.Resolved>,
            preRead: NotifValidated.PreRead,
        ): NotificationProgress {
            pendingJob = null
            preReadValidation = null
            val postRead = UserNotifValidation.validatePostRead(ioOps.raw, listenerFd, preRead)
                ?: return notificationGoneProgress()
            return when {
                isNoisePath(notification.nr, event) -> {
                    state = ProfilerSessionMachine.evaluate(state, ProfilerSessionEvent.NoisePathBypassed).state
                    reply(0, NotifResult.HANDLED)
                }
                controlSocketOwnerId != null -> {
                    waitingForControlSocketCount++
                    pendingEvent = event
                    postReadValidation = postRead
                    workPhase = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.WaitForControlSocket).phase
                    NotificationProgress.Await
                }
                else -> acquireControlSocketAndSend(event, postRead)
            }
        }

        context(arena: NativeArena)
        private fun advanceWaitingForControlSocket(): NotificationProgress =
            when {
                state is ProfilerState.Terminated || state is ProfilerState.PassThrough -> {
                    val transition = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.Complete)
                    if (transition.decrementWaiterCount) waitingForControlSocketCount--
                    workPhase = transition.phase
                    clearTransientHandles()
                    reply(NativeConstants.ECONNRESET, NotifResult.TERMINATE)
                }
                controlSocketOwnerId != null -> NotificationProgress.Await
                else -> {
                    val event = checkNotNull(pendingEvent) { "Missing event in WaitingForControlSocket phase" }
                    val postRead = checkNotNull(postReadValidation) { "Missing post-read validation in WaitingForControlSocket phase" }
                    pendingEvent = null
                    postReadValidation = null
                    acquireControlSocketAndSend(event, postRead)
                }
            }

        context(arena: NativeArena)
        private fun encodeAndSendEvent(
            current: ProfilerState.ActiveSession,
            event: SyscallEvent<SyscallEventState.Resolved>,
            postRead: NotifValidated.PostRead,
        ): NotificationProgress {
            val frame = dev.mazewall.profiler.internal.TraceEventEncoder
                .encode(event)
            val newExchange = ControlSocketExchange(ioOps.raw, ioOps.controlMemory(), socketFd, frame, ACK_BUF_SIZE.toInt(), deadline, minimumResponseSize = 1)
            val transition = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.BeginAckWait)
            if (transition.decrementWaiterCount) waitingForControlSocketCount--
            ackExchange = newExchange
            val awaiting = transition.phase as NotificationWorkPhase.AwaitingAck
            workPhase = awaiting
            state = transitionToAckWait(current, postRead.notificationId, event)
            // Completing preparation creates a locally runnable control exchange. Drive its
            // first nonblocking write now; otherwise an eventfd wakeup would be consumed
            // before the exchange is armed and the reactor would sleep until the deadline.
            return advanceAck(awaiting)
        }

        private fun submitPreparation(): ProfilerPreparationJob {
            val wakeup = checkNotNull(completionWakeup) { "Notification completion wakeup was not bound" }
            ledger.record(SessionEvent.Notified(System.nanoTime(), notification.pid.toLong(), notification.nr.toLong(), notification.arch))
            return preparation
                .submit(notification, syscallMap[notification.nr] ?: "SYSCALL_${notification.nr}")
                .also {
                    it.result.whenComplete { _, _ -> wakeup.signal() }
                }
        }

        context(arena: NativeArena)
        private fun advanceAck(awaiting: NotificationWorkPhase.AwaitingAck): NotificationProgress {
            val exchange = checkNotNull(ackExchange) { "Missing control socket exchange in AwaitingAck phase" }
            val waiting = checkNotNull(state as? ProfilerState.WaitingForAck)
            val bytes = try {
                val received = exchange.poll()
                if (exchange.requestSent && !awaiting.sentRecorded) {
                    workPhase = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.AckSentRecorded).phase
                    ledger.record(SessionEvent.EventSent(System.nanoTime(), notification.pid.toLong()))
                }
                received ?: return NotificationProgress.Await
            } catch (failure: ControlSocketFailure) {
                logSessionFailure("ACK transport failed", failure)
                state = ProfilerSessionMachine.evaluate(waiting, ProfilerSessionEvent.HandshakeFailed).state
                releaseControlSocketOwner(notification.id, completionWakeup)
                return reply(NativeConstants.ECONNRESET, NotifResult.TERMINATE)
            }
            return handleAckOutcome(waiting, exchange, ProfilerAckOutcome.decode(bytes))
        }

        private fun handleAckOutcome(
            waiting: ProfilerState.WaitingForAck,
            exchange: ControlSocketExchange,
            ack: ProfilerAckOutcome,
        ): NotificationProgress =
            when (ack) {
                ProfilerAckOutcome.PassThroughRequested -> {
                    state = ProfilerSessionMachine.evaluate(waiting, ProfilerSessionEvent.PassThroughRequested).state
                    exchange.awaitNextResponse()
                    NotificationProgress.Await
                }
                is ProfilerAckOutcome.Acknowledged -> {
                    ledger.record(SessionEvent.AckReceived(System.nanoTime(), notification.pid.toLong()))
                    val transition = ProfilerSessionMachine.evaluate(waiting, ProfilerSessionEvent.AckSucceeded(ack.action))
                    state = transition.state
                    releaseControlSocketOwner(notification.id, completionWakeup)
                    val result = when (transition.directive) {
                        SessionDirective.EnterPassThrough -> NotifResult.PASS_THROUGH
                        SessionDirective.Continue, SessionDirective.BypassNoise -> NotifResult.HANDLED
                        is SessionDirective.Terminate -> NotifResult.TERMINATE
                    }
                    reply(0, result, ack.action == ProfilerAckOutcome.Action.Shutdown)
                }
                is ProfilerAckOutcome.Rejected -> {
                    ledger.record(SessionEvent.ReplyFailed(System.nanoTime(), notification.pid.toLong(), ack.reason.name, null))
                    state = ProfilerSessionMachine.evaluate(waiting, ProfilerSessionEvent.HandshakeFailed).state
                    releaseControlSocketOwner(notification.id, completionWakeup)
                    reply(NativeConstants.ECONNRESET, NotifResult.TERMINATE, ack.reason == ProfilerHandshakeFailure.Shutdown)
                }
            }

        private fun notificationGoneProgress(): NotificationProgress {
            ledger.record(SessionEvent.ReplyFailed(System.nanoTime(), notification.pid.toLong(), "notification-gone", null))
            terminateSession()
            return NotificationProgress.Ready(
                reply = { UserNotifReplyResult.NotificationGone },
                result = NotifResult.TERMINATE,
                onReply = {
                    val transition = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.Complete)
                    if (transition.decrementWaiterCount) waitingForControlSocketCount--
                    workPhase = transition.phase
                    clearTransientHandles()
                },
            )
        }

        private fun reply(
            errno: Int,
            result: NotifResult,
            shutdown: Boolean = false,
        ): NotificationProgress =
            NotificationProgress.Ready(
                reply = {
                    if (errno == 0) {
                        UserNotifReply.encodeContinue(resp, notification.id)
                    } else {
                        UserNotifReply.encodeError(resp, notification.id, errno)
                    }
                    UserNotifReply.send(ioOps.raw, listenerFd, resp)
                },
                result = result,
                onReply = { outcome -> recordReplyOutcome(errno, shutdown, outcome) },
            )

        private fun recordReplyOutcome(
            errno: Int,
            shutdown: Boolean,
            outcome: UserNotifReplyResult,
        ) {
            val transition = ProfilerSessionMachine.evaluateWork(workPhase, NotificationWorkEvent.Complete)
            if (transition.decrementWaiterCount) waitingForControlSocketCount--
            workPhase = transition.phase
            clearTransientHandles()
            releaseControlSocketOwner(notification.id, completionWakeup)
            when (outcome) {
                UserNotifReplyResult.Sent -> {
                    if (errno == 0) {
                        ledger.record(SessionEvent.ContinueReplied(System.nanoTime(), notification.pid.toLong(), 0))
                    } else {
                        ledger.record(SessionEvent.ErrorReplied(System.nanoTime(), notification.pid.toLong(), errno))
                    }
                    if (shutdown) onShutdown("Parent Command (deferred, ACK took priority)")
                }
                UserNotifReplyResult.NotificationGone -> {
                    ledger.record(SessionEvent.ReplyFailed(System.nanoTime(), notification.pid.toLong(), "notification-gone", null))
                    terminateSession()
                }
                is UserNotifReplyResult.Failed -> {
                    ledger.record(SessionEvent.ReplyFailed(System.nanoTime(), notification.pid.toLong(), "SECCOMP_IOCTL_NOTIF_SEND", outcome.errno))
                    terminateSession()
                }
            }
        }
    }

    private fun releaseControlSocketOwner(
        notificationId: Long,
        wakeup: NotificationCompletionWakeup?,
    ) {
        if (controlSocketOwnerId == notificationId) {
            controlSocketOwnerId = null
            if (waitingForControlSocketCount > 0) {
                wakeup?.signal()
            }
        }
    }

    private fun terminateSession() {
        state = ProfilerSessionMachine.evaluate(state, ProfilerSessionEvent.TransportFailed).state
    }

    private fun logSessionFailure(
        category: String,
        failure: Throwable,
    ) {
        if (failure is InterruptedException || failure is java.nio.channels.ClosedByInterruptException) Thread.currentThread().interrupt()
        // Exceptions may contain tracee-controlled paths or data. Keep only the type and bounded numeric ledger.
        ledger.record(SessionEvent.ReplyFailed(System.nanoTime(), 0, failure.javaClass.simpleName.take(MAX_SESSION_DIAGNOSTIC_TYPE_LENGTH), (failure as? ControlSocketFailure)?.errno))
        logger.severe { "$category (${failure.javaClass.simpleName.take(MAX_SESSION_DIAGNOSTIC_TYPE_LENGTH)}); recent events=${ledger.dump().takeLast(MAX_RECENT_SESSION_EVENTS).joinToString("; ")}" }
    }

    private fun transitionToAckWait(
        currentState: ProfilerState.ActiveSession,
        notificationId: Long,
        event: SyscallEvent<SyscallEventState.Resolved>,
    ): ProfilerState =
        ProfilerSessionMachine
        .evaluate(currentState, ProfilerSessionEvent.NotificationReceived(notificationId, event))
        .let { ProfilerSessionMachine.evaluate(it.state, ProfilerSessionEvent.EventDelivered).state }

    /**
     * Noise filter bypass logic helper.
     */
    private fun isNoisePath(
        nr: Int,
        resolvedEvent: SyscallEvent<SyscallEventState.Resolved>,
    ): Boolean {
        val kind =
            dev.mazewall.platform.seccomp.SupervisedKind.classify(
                dev.mazewall.platform.lifecycle
                    .SyscallNumber(nr),
                dev.mazewall.platform.syscall.Arch
                    .current(),
            )
        if (kind !is dev.mazewall.platform.seccomp.SupervisedKind.Open || resolvedEvent.paths.isEmpty()) {
            return false
        }
        val openFlags =
            when (resolvedEvent.syscallName.uppercase(java.util.Locale.ROOT)) {
                "OPEN" -> resolvedEvent.args.getOrNull(1)
                "OPENAT" -> resolvedEvent.args.getOrNull(2)
                "OPENAT2" -> resolvedEvent.openHowFlags
                else -> null
            }
        val pathStr = resolvedEvent.paths.first()
        return try {
            val normalizedPathStr = PathNormalizerHelper.normalizePath(pathStr)
            val path =
                java.nio.file.Paths
                    .get(normalizedPathStr)
            ProfilerNoiseClassifier.isNoise(kind, path, ProfilerBypassPaths.safePaths, openFlags)
        } catch (_: java.nio.file.InvalidPathException) {
            false
        }
    }

    companion object {
        private const val MAX_CONCURRENT_NOTIFICATIONS = 32
        private val logger = java.util.logging.Logger
            .getLogger(ProfilerSessionHandler::class.java.name)
    }
}
