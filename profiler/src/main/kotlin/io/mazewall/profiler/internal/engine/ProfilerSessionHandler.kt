package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.fill
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.ffi.memory.readShort
import io.mazewall.ffi.memory.unwrap
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.map
import io.mazewall.platform.engine.onSuccess
import io.mazewall.platform.engine.recover
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.UserNotifReply
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.daemon.ControlSocketExchange
import io.mazewall.platform.seccomp.daemon.ControlSocketFailure
import io.mazewall.platform.seccomp.daemon.LoopAction
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.NotificationCompletionWakeup
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.seccomp.daemon.NotificationWork
import io.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import io.mazewall.platform.seccomp.daemon.SeccompStreamEnd
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.PathResolutionCause
import io.mazewall.profiler.api.PathResolutionFailure
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.api.combinePathResolution
import io.mazewall.profiler.ffi.HandshakeSession
import io.mazewall.profiler.ffi.NativeIoOperations
import io.mazewall.profiler.ffi.ProfilerNativeCommandWriter
import io.mazewall.profiler.ffi.SeccompReplyResult
import io.mazewall.profiler.ffi.SeccompResponder
import io.mazewall.profiler.ffi.TraceEventPublisher
import io.mazewall.profiler.ffi.controlMemory
import io.mazewall.profiler.internal.ProfilerBypassPaths
import java.io.IOException

// @ref: docs/architecture/profiler-usernotif.md — Profiler USER_NOTIF handshake, ACK loop, and event attribution

/**
 * Copies syscall evidence before ACK/CONTINUE; malformed protocol terminates rather than authorizing work.
 */
internal class ProfilerSessionHandler(
    private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    private val publisher: TraceEventPublisher,
    private val responder: SeccompResponder,
    private val ioOps: NativeIoOperations,
    memoryReader: ProfilerMemoryReader,
    private val syscallMap: Map<Int, String>,
    private val parser: SeccompNotificationParser = RealSeccompNotificationParser,
    private val preparation: ProfilerPreparation? = null,
    private val onShutdown: (String) -> Unit,
) : AutoCloseable,
    SeccompNotifHandler {
    val ledger = SessionEventLedger()

    private val sessionArena = NativeArena.ofShared()
    val ackBuf: ManagedSegment = sessionArena.allocate(ACK_BUF_SIZE)
    val socketPollFd: ManagedSegment = sessionArena.allocate(Layouts.POLLFD)

    private val resolver = SyscallPathResolver(memoryReader, ledger)

    var state: ProfilerState = ProfilerState.ActiveSession(socketFd, listenerFd)
        private set

    override fun endStream(reason: SeccompStreamEnd) {
        ProfilerNativeCommandWriter.writeStreamEnd(ioOps, socketFd, reason)
    }

    override fun close() {
        sessionArena.close()
    }

    @Suppress("TooGenericExceptionCaught") // Accepted notifications must be settled even when an injected parser or reader fails.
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
        private var control: ControlSocketExchange? = null
        private var sentRecorded = false
        private var preparing: ProfilerPreparationJob? = null
        private var completed = false
        private var completionWakeup: NotificationCompletionWakeup? = null

        override fun bindCompletionWakeup(wakeup: NotificationCompletionWakeup) {
            completionWakeup = wakeup
        }

        @Suppress("TooGenericExceptionCaught") // Preparation or parser failures must terminate cleanly via a single reply.
        context(arena: NativeArena)
        override fun poll(): NotificationProgress {
            check(!completed) { "Notification work is already terminal" }
            return try {
                advance()
            } catch (failure: Exception) {
                logSessionFailure("Notification preparation failed", failure)
                terminateSession()
                reply(NativeConstants.EPERM, NotifResult.TERMINATE)
            }
        }

        override fun close() {
            if (!completed) terminateSession()
            completed = true
            preparing?.close()
        }

        // SUPPRESSION-RATIONALE: Preparation, publication and ACK each yield to the reactor; terminal outcomes return immediately to exclude another reply attempt.
        context(arena: NativeArena)
        private fun advance(): NotificationProgress {
            val exchange = control ?: return advancePreparation()
            return advanceAck(exchange)
        }

        context(arena: NativeArena)
        private fun advancePreparation(): NotificationProgress {
            val current = state as? ProfilerState.ActiveSession ?: return reply(ECONNRESET, NotifResult.TERMINATE)
            val job = preparing ?: submitPreparation()
            return if (!job.result.isDone) {
                NotificationProgress.Await
            } else {
                completePreparation(current, job.result.join())
            }
        }

        context(arena: NativeArena)
        private fun completePreparation(
            current: ProfilerState.ActiveSession,
            event: SyscallEvent<SyscallEventState.Resolved>,
        ): NotificationProgress {
            if (isNoisePath(notification.nr, event)) {
                state = ProfilerSessionMachine.evaluate(current, ProfilerSessionEvent.NoisePathBypassed).state
                return reply(0, NotifResult.HANDLED)
            }
            val frame = io.mazewall.profiler.internal.TraceEventEncoder
                .encode(event)
            val newExchange = ControlSocketExchange(ioOps.raw, ioOps.controlMemory(), socketFd, frame, ACK_BUF_SIZE.toInt(), deadline, minimumResponseSize = 1)
            control = newExchange
            state = transitionToAckWait(current, notification.id, event)
            // Completing preparation creates a locally runnable control exchange. Drive its
            // first nonblocking write now; otherwise an eventfd wakeup would be consumed
            // before the exchange is armed and the reactor would sleep until the deadline.
            return advanceAck(newExchange)
        }

        private fun submitPreparation(): ProfilerPreparationJob {
            val wakeup = checkNotNull(completionWakeup) { "Notification completion wakeup was not bound" }
            ledger.record(SessionEvent.Notified(System.nanoTime(), notification.pid.toLong(), notification.nr.toLong(), notification.arch))
            return checkNotNull(preparation) { "Profiler preparation worker is unavailable" }
                .submit(notification, syscallMap[notification.nr] ?: "SYSCALL_${notification.nr}")
                .also {
                    preparing = it
                    it.result.whenComplete { _, _ -> wakeup.signal() }
                }
        }

        context(arena: NativeArena)
        private fun advanceAck(exchange: ControlSocketExchange): NotificationProgress {
            val waiting = checkNotNull(state as? ProfilerState.WaitingForAck)
            val bytes = try {
                val received = exchange.poll()
                if (exchange.requestSent && !sentRecorded) {
                    sentRecorded = true
                    ledger.record(SessionEvent.EventSent(System.nanoTime(), notification.pid.toLong()))
                }
                received ?: return NotificationProgress.Await
            } catch (failure: ControlSocketFailure) {
                logSessionFailure("ACK transport failed", failure)
                state = ProfilerSessionMachine.evaluate(waiting, ProfilerSessionEvent.HandshakeFailed).state
                return reply(ECONNRESET, NotifResult.TERMINATE)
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
                    val result = if (transition.passThrough) NotifResult.PASS_THROUGH else NotifResult.HANDLED
                    reply(0, result, ack.action == ProfilerAckOutcome.Action.Shutdown)
                }
                is ProfilerAckOutcome.Rejected -> {
                    ledger.record(SessionEvent.ReplyFailed(System.nanoTime(), notification.pid.toLong(), ack.reason.name, null))
                    state = ProfilerSessionMachine.evaluate(waiting, ProfilerSessionEvent.HandshakeFailed).state
                    reply(ECONNRESET, NotifResult.TERMINATE, ack.reason == ProfilerHandshakeFailure.Shutdown)
                }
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
            completed = true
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

    /**
     * Processes a single incoming seccomp notification.
     *
     * ### ⚠️ FFM Memory Safety & Lifetime Invariant:
     * To prevent off-heap/native memory segment leaks, high GC pressure, and lifetime issues,
     * any raw seccomp_data structural slices or other native/off-heap memory resolved inside this method
     * **must be strictly materialized into JVM heap objects** before crossing the [TraceEvent] or
     * [SyscallEvent] boundaries (which is done here when [SyscallPathResolver.resolve] is called
     * and the resulting event is published via [TraceEventPublisher.sendTraceEvent]).
     *
     * ### 🚀 MM Optimization & Arena Reuse:
     * This method reuses the context-passed `arena` (which is the short-lived `iterationArena`
     * managed and closed at the end of every loop iteration in [ProfilerDaemonEngine.handleSession]).
     * This ensures that all transient native allocations (e.g., string reading, socket polling structures)
     * are deterministically freed when the iteration completes, completely eliminating the overhead of
     * creating a new confined arena per notification or operation.
     *
     * Each early result below is a terminal exactly-one-reply classification. Keeping that classification
     * explicit prevents ACK, notification-gone, interruption, and transport paths from replying twice.
     */
    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [legacy-sync-boundary] Preserved for legacy mock tests until migrated to beginNotification.
    context(arena: NativeArena)
    fun processNotification(
        notif: ManagedSegment,
        resp: ManagedSegment,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        // SUPPRESSION-RATIONALE: The migration signature retains this parameter; the active session owns the endpoint and never fabricates ownership.
        @Suppress("UnusedParameter") socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): NotifResult {
        val currentState = state as? ProfilerState.ActiveSession ?: return NotifResult.TERMINATE

        val parsedNotif = parser.readNotif(notif)
        val id = parsedNotif.id
        val pidVal = parsedNotif.pid

        val handshake = HandshakeSession.Active(id, listenerFd)
        val reply = ReplyAttempt()

        return try {
            handleActiveNotification(
                currentState,
                parsedNotif,
                handshake,
                resp,
                reply,
                Deadline.afterMillis(POLL_ACK_TIMEOUT_MS.toLong()),
            )
        } catch (e: InterruptedException) {
            abortOnInterrupt(e)
        } catch (e: java.nio.channels.ClosedByInterruptException) {
            abortOnInterrupt(e)
        } catch (e: IOException) {
            logSessionFailure("IOException", e)
            failTransport(handshake, resp, pidVal, reply.attempted)
        } catch (expectedStructuralFailure: Exception) {
            handleStructuralException(expectedStructuralFailure, reply.attempted)
        } catch (expectedStructuralError: Error) {
            abortOnStructuralError(expectedStructuralError)
        }
    }

    private fun abortOnInterrupt(failure: Exception): Nothing {
        terminateSession()
        Thread.currentThread().interrupt()
        throw failure
    }

    private fun handleStructuralException(
        failure: Exception,
        replyAttempted: Boolean,
    ): NotifResult {
        terminateSession()
        logSessionFailure("Structural or unrecoverable error", failure)
        if (!replyAttempted) throw failure
        return NotifResult.TERMINATE
    }

    private fun abortOnStructuralError(error: Error): Nothing {
        terminateSession()
        logSessionFailure("Structural or unrecoverable error", error)
        throw error
    }

    context(arena: NativeArena)
    private fun handleActiveNotification(
        currentState: ProfilerState.ActiveSession,
        notification: SeccompNotification,
        handshake: HandshakeSession.Active,
        response: ManagedSegment,
        reply: ReplyAttempt,
        deadline: Deadline,
    ): NotifResult {
        ledger.record(SessionEvent.Notified(System.nanoTime(), notification.pid.toLong(), notification.nr.toLong(), notification.arch))
        val event = resolveNotificationEvent(notification.pid, notification.nr, notification.args)
        if (isNoisePath(notification.nr, event)) {
            state = ProfilerSessionMachine.evaluate(currentState, ProfilerSessionEvent.NoisePathBypassed).state
            reply.attempted = true
            val sent = with(arena.unwrap) { responder.sendSeccompContinue(handshake.acknowledged(), response.unwrap) }
            return if (sent == SeccompReplyResult.NOTIFICATION_GONE) terminateSession() else NotifResult.HANDLED
        }
        val waitingState = transitionToAckWait(currentState, notification.id, event)
        state = waitingState
        val result = deliverAndAwaitAck(notification.pid, event, handshake, deadline)
        return handleHandshakeResult(result, waitingState, response, notification.pid, reply)
    }

    context(arena: NativeArena)
    private fun handleHandshakeResult(
        result: HandshakeSession,
        waitingState: ProfilerState,
        response: ManagedSegment,
        pid: Int,
        reply: ReplyAttempt,
    ): NotifResult =
        when (result) {
            is HandshakeSession.Success -> handleSuccessfulHandshake(result, waitingState, response, pid, reply)
            is HandshakeSession.Failed -> handleFailedHandshake(result, waitingState, response, pid, reply)
            is HandshakeSession.PassedThrough -> handlePassedThrough(result, waitingState, response, pid, reply)
            is HandshakeSession.Active -> {
                state = ProfilerSessionMachine.evaluate(waitingState, ProfilerSessionEvent.HandshakeFailed).state
                NotifResult.TERMINATE
            }
        }

    context(arena: NativeArena)
    private fun handleSuccessfulHandshake(
        result: HandshakeSession.Success,
        waitingState: ProfilerState,
        response: ManagedSegment,
        pid: Int,
        reply: ReplyAttempt,
    ): NotifResult {
        ledger.record(SessionEvent.AckReceived(System.nanoTime(), pid.toLong()))
        state = ProfilerSessionMachine.evaluate(waitingState, ProfilerSessionEvent.AckSucceeded()).state
        reply.attempted = true
        val sent = with(arena.unwrap) { responder.sendSeccompContinue(result, response.unwrap) }
        if (sent == SeccompReplyResult.NOTIFICATION_GONE) return terminateSession()
        ledger.record(SessionEvent.ContinueReplied(System.nanoTime(), pid.toLong(), 0L))
        result.deferredShutdownReason?.let(onShutdown)
        return NotifResult.HANDLED
    }

    context(arena: NativeArena)
    private fun handleFailedHandshake(
        result: HandshakeSession.Failed,
        waitingState: ProfilerState,
        response: ManagedSegment,
        pid: Int,
        reply: ReplyAttempt,
    ): NotifResult {
        state = ProfilerSessionMachine.evaluate(waitingState, ProfilerSessionEvent.HandshakeFailed).state
        reply.attempted = true
        val sent = with(arena.unwrap) { responder.sendSeccompError(result, response.unwrap, ECONNRESET) }
        if (sent == SeccompReplyResult.NOTIFICATION_GONE) return terminateSession()
        ledger.record(SessionEvent.ErrorReplied(System.nanoTime(), pid.toLong(), ECONNRESET))
        return NotifResult.TERMINATE
    }

    context(arena: NativeArena)
    private fun handlePassedThrough(
        result: HandshakeSession.PassedThrough,
        waitingState: ProfilerState,
        response: ManagedSegment,
        pid: Int,
        reply: ReplyAttempt,
    ): NotifResult {
        ledger.record(SessionEvent.AckReceived(System.nanoTime(), pid.toLong()))
        state = ProfilerSessionMachine
            .evaluate(waitingState, ProfilerSessionEvent.AckSucceeded(ProfilerAckOutcome.Action.PassThrough))
            .state
        reply.attempted = true
        val sent = with(arena.unwrap) { responder.sendSeccompContinue(result.acknowledged(), response.unwrap) }
        if (sent == SeccompReplyResult.NOTIFICATION_GONE) return terminateSession()
        ledger.record(SessionEvent.ContinueReplied(System.nanoTime(), pid.toLong(), 0L))
        return NotifResult.PASS_THROUGH
    }

    // SUPPRESSION-RATIONALE: [legacy-sync-boundary] Preserved for legacy mock tests until migrated to beginNotification; records secondary error-reply failures after session termination.
    @Suppress("TooGenericExceptionCaught")
    context(arena: NativeArena)
    private fun failTransport(
        handshake: HandshakeSession.Active,
        response: ManagedSegment,
        pid: Int,
        replyAttempted: Boolean,
    ): NotifResult {
        terminateSession()
        if (replyAttempted) return NotifResult.TERMINATE
        try {
            val reply = with(arena.unwrap) { responder.sendSeccompError(handshake.failed(), response.unwrap, ECONNRESET) }
            if (reply == SeccompReplyResult.SENT) ledger.record(SessionEvent.ErrorReplied(System.nanoTime(), pid.toLong(), ECONNRESET))
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        } catch (interrupted: java.nio.channels.ClosedByInterruptException) {
            Thread.currentThread().interrupt()
            throw interrupted
        } catch (expectedReplyFailure: Exception) {
            logSessionFailure("Error reply failed", expectedReplyFailure)
        }
        return NotifResult.TERMINATE
    }

    private fun terminateSession(): NotifResult {
        state = ProfilerSessionMachine.evaluate(state, ProfilerSessionEvent.TransportFailed).state
        return NotifResult.TERMINATE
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

    /** Materializes native notification fields into a heap-only event before publication. */
    context(arena: NativeArena)
    private fun resolveNotificationEvent(
        pid: Int,
        syscallNr: Int,
        args: LongArray,
    ): SyscallEvent<SyscallEventState.Resolved> {
        val tid = Tid(pid)
        val syscallName = syscallMap[syscallNr] ?: "SYSCALL_$syscallNr"
        return resolver.resolve(
            SyscallEvent<SyscallEventState.Raw>(
            tid = tid,
            syscallName = syscallName,
            args = args.toCollection(ArrayList(args.size)),
        ),
        )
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
     * Publishes a heap event and waits for its required listener acknowledgement before the
     * tracee may receive a kernel response. This boundary must never send a seccomp reply.
     */
    context(arena: NativeArena)
    private fun deliverAndAwaitAck(
        pid: Int,
        event: SyscallEvent<SyscallEventState.Resolved>,
        handshake: HandshakeSession.Active,
        deadline: Deadline,
    ): HandshakeSession {
        parser.writeSocketPoll(socketPollFd, socketFd.value, NativeConstants.POLLIN)
        with(arena.unwrap) {
            publisher.sendTraceEvent(socketFd, event)
        }
        ledger.record(SessionEvent.EventSent(System.nanoTime(), pid.toLong()))
        return with(arena.unwrap) {
            handshake.performHandshake(socketFd, ioOps, socketPollFd.unwrap, ackBuf.unwrap, onShutdown, deadline)
        }
    }

    /**
     * Noise filter bypass logic helper.
     */
    private fun isNoisePath(
        nr: Int,
        resolvedEvent: SyscallEvent<SyscallEventState.Resolved>,
    ): Boolean {
        if (io.mazewall.platform.seccomp.SupervisedKind
            .classify(
                io.mazewall.platform.lifecycle
                    .SyscallNumber(nr),
                io.mazewall.platform.syscall.Arch
                .current(),
            )
            is io.mazewall.platform.seccomp.SupervisedKind.Open &&
            resolvedEvent.paths.isNotEmpty()
        ) {
            val pathStr = resolvedEvent.paths.first()
            try {
                val normalizedPathStr = PathNormalizerHelper.normalizePath(pathStr)
                val path = java.nio.file.Paths
                    .get(normalizedPathStr)
                return ProfilerNoiseClassifier.isNoise(
                    io.mazewall.platform.seccomp.SupervisedKind
                        .classify(
                            io.mazewall.platform.lifecycle
                                .SyscallNumber(nr),
                            io.mazewall.platform.syscall.Arch
                            .current(),
                        ),
                    path,
                    ProfilerBypassPaths.safePaths,
                )
            } catch (_: java.nio.file.InvalidPathException) {
                return false
            }
        }
        return false
    }

    companion object {
        private const val ECONNRESET = 104
        private val logger = java.util.logging.Logger
            .getLogger(ProfilerSessionHandler::class.java.name)
    }

    private class ReplyAttempt(
        var attempted: Boolean = false,
    )
}
