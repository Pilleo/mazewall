package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.fill
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.seccomp.SeccompNotifications
import io.mazewall.platform.seccomp.daemon.LoopAction
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.NotificationWork
import io.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import java.util.concurrent.atomic.AtomicBoolean
import java.util.logging.Level
import java.util.logging.Logger

// @ref: docs/architecture/usernotif-liveness.md — USER_NOTIF ACK liveness, ID_VALID, and ADDFD lifecycle

/** Per-connection USER_NOTIF handler: issues kernel CONTINUE/EPERM/ADDFD verdicts. Coordinates one reducer/effect lifecycle per notification, including deferred socket replies. */
internal class SupervisorSessionHandler internal constructor(
    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    engine: NativeEngine,
    socketManager: SocketManager,
    private val preparation: SupervisorRoutePreparation,
    replyArena: () -> NativeArena,
    socketHelpers: SocketHelperPool,
    admission: SupervisorAdmission,
    authorityRoots: List<String>?,
    ownership: ControlSocketOwnership,
) : SeccompNotifHandler,
    AutoCloseable {
    constructor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        engine: NativeEngine = LinuxNative,
        socketManager: SocketManager = RealSocketManager,
        preparation: SupervisorRoutePreparation = SupervisorRoutePreparation(),
        replyArena: () -> NativeArena = NativeArena::ofConfined,
        socketHelpers: SocketHelperPool = SupervisorSocketHelpers.pool,
        admission: SupervisorAdmission = SupervisorSocketHelpers.admission,
        authorityRoots: List<String>? = null,
    ) : this(socketFd, listenerFd, engine, socketManager, preparation, replyArena, socketHelpers, admission, authorityRoots, ControlSocketOwnership.Owned)

    private val terminated = AtomicBoolean(false)
    private val replyGate = Any()
    private val reader = NotificationReader(engine, logger)
    private val exchange = JvmVerdictExchange(engine, socketFd, socketManager, ownership)
    private val descriptors = TraceeDescriptorImporter(engine)
    private val routes = SupervisorRouteDispatcher(engine, descriptors, socketHelpers)
    private val replies = SupervisorReplyInterpreter(engine, listenerFd, SupervisorExecRewriteExchange(engine, socketFd), descriptors)
    private val routeCompletion = SupervisorRouteCompletion(replyGate, terminated, replyArena, replies, ::completeReply)
    private val notifications = SupervisorNotificationSession(
        admission,
        engine,
        descriptors,
        socketHelpers,
        preparation,
        exchange,
        replies,
        routeCompletion::reportUncaught,
        authorityRoots?.let { roots ->
            TraceeAuthorityWorkFactory(socketHelpers, roots, exchange, replies, routeCompletion::reportUncaught)::begin
        },
    )

    context(arena: NativeArena)
    override fun beginNotification(
        notif: ManagedSegment,
        resp: ManagedSegment,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: Deadline,
    ): NotificationWork = notifications.begin(SeccompNotifications.read(notif), resp, deadline)

    /** Compatibility fixture seam; production dispatches exclusively through beginNotification. */
    fun processNotification(
        notif: ManagedSegment,
        resp: ManagedSegment,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                if (terminated.get()) false else processLiveNotification(SeccompNotifications.read(notif), resp)
            }
        }

    // SUPPRESSION-RATIONALE: [host-boundary] Prepare/execute exceptions trigger fail-closed notification denial instead of leaving tracee wedged.
    @Suppress("TooGenericExceptionCaught")
    context(arena: NativeArena)
    private fun processLiveNotification(
        notification: SeccompNotification,
        resp: ManagedSegment,
    ): Boolean {
        val resolving = SupervisorSessionMachine.evaluate(SupervisorSessionState.AwaitingNotification, SupervisorSessionEvent.NotificationReceived)
        val prepared = try {
            preparation.prepare(notification, resp)
        } catch (expectedPreparationFailure: Exception) {
            logger.log(Level.WARNING, "Unable to prepare notification ${notification.id}", expectedPreparationFailure)
            return finish(SupervisorReplyEffect.Error(), SupervisorReplyContext(notification.id, resp))
        }
        val transition = SupervisorSessionMachine.evaluate(resolving.state, SupervisorSessionEvent.PathResolved(prepared.route))
        return try {
            interpret(transition, prepared.context)
        } catch (expectedExecutionFailure: Exception) {
            logger.log(Level.WARNING, "Notification execution failed for ${notification.id}", expectedExecutionFailure)
            if (terminated.get()) false else failClosed(prepared.context, transition.state, SupervisorSessionEvent.Failed)
        }
    }

    context(arena: NativeArena)
    private fun interpret(
        transition: SupervisorSessionTransition,
        context: SupervisorRouteContext,
    ): Boolean =
        when (val effect = transition.effect) {
            is SupervisorSessionEffect.ExecuteRoute -> routeCompletion.complete(context.request.id, routes.execute(effect.route, context, null))
            SupervisorSessionEffect.RequestJvmVerdict -> {
                if (exchange.send(context.request)) {
                    val awaiting = SupervisorSessionMachine.evaluate(transition.state, SupervisorSessionEvent.JvmRequestSent)
                    readAndHandleJvmResponse(context, awaiting.state)
                } else {
                    failClosed(context, transition.state, SupervisorSessionEvent.JvmRequestFailed)
                }
            }
            is SupervisorSessionEffect.Abort -> finish(SupervisorReplyEffect.Error(effect.errno), SupervisorReplyContext(context.request.id, context.response))
            is SupervisorSessionEffect.ProtocolViolation -> finish(
                SupervisorReplyEffect.Recycle("Invalid notification transition: $effect"),
                SupervisorReplyContext(context.request.id, context.response),
            )
            SupervisorSessionEffect.PostTerminalObservation -> false
            SupervisorSessionEffect.ResolvePath, SupervisorSessionEffect.None -> false
        }

    context(arena: NativeArena)
    internal fun readAndHandleJvmResponse(
        context: SupervisorRouteContext,
        state: SupervisorSessionState = SupervisorSessionState.AwaitingJvmVerdict,
    ): Boolean =
        when (val result = exchange.receive(context.request)) {
            is JvmExchangeResult.Verdict -> {
                val transition = SupervisorSessionMachine.evaluate(state, SupervisorSessionEvent.JvmVerdictReceived(result.route))
                when (val effect = transition.effect) {
                    is SupervisorSessionEffect.ExecuteRoute -> routeCompletion.complete(context.request.id, routes.execute(effect.route, context, result.path))
                    is SupervisorSessionEffect.Abort -> finish(SupervisorReplyEffect.Error(effect.errno), SupervisorReplyContext(context.request.id, context.response))
                    is SupervisorSessionEffect.ProtocolViolation -> finish(
                        SupervisorReplyEffect.Recycle("Invalid verdict transition: $effect"),
                        SupervisorReplyContext(context.request.id, context.response),
                    )
                    SupervisorSessionEffect.PostTerminalObservation, SupervisorSessionEffect.RequestJvmVerdict,
                    SupervisorSessionEffect.ResolvePath, SupervisorSessionEffect.None,
                    -> false
                }
            }
            is JvmExchangeResult.Timeout, is JvmExchangeResult.Malformed, is JvmExchangeResult.TransportFailed -> {
                logger.log(Level.WARNING, "Unusable JVM exchange: $result", result.cleanupFailure)
                failClosed(context, state, SupervisorSessionEvent.Failed)
            }
        }

    context(arena: NativeArena)
    private fun failClosed(
        context: SupervisorRouteContext,
        state: SupervisorSessionState,
        event: SupervisorSessionEvent,
    ): Boolean {
        val transition = SupervisorSessionMachine.evaluate(state, event)
        when (val effect = transition.effect) {
            is SupervisorSessionEffect.Abort -> finish(SupervisorReplyEffect.Error(effect.errno), SupervisorReplyContext(context.request.id, context.response))
            is SupervisorSessionEffect.ExecuteRoute, is SupervisorSessionEffect.ProtocolViolation,
            SupervisorSessionEffect.PostTerminalObservation, SupervisorSessionEffect.RequestJvmVerdict,
            SupervisorSessionEffect.ResolvePath, SupervisorSessionEffect.None,
            -> Unit
        }
        recycle()
        return false
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Records terminal failure state before rethrowing exception/Error from terminal reply.
    @Suppress("TooGenericExceptionCaught")
    context(arena: NativeArena)
    private fun finish(
        effect: SupervisorReplyEffect,
        context: SupervisorReplyContext,
    ): Boolean =
        try {
            completeReply(context.id, replies.execute(effect, context))
        } catch (expectedTerminalFailure: Throwable) {
            routeCompletion.recordTerminalFailure(context.id, expectedTerminalFailure)
            throw expectedTerminalFailure
        }

    private fun completeReply(
        id: Long,
        result: ReplyExecutionResult,
    ): Boolean {
        val event = when (result) {
            ReplyExecutionResult.ReplySucceeded -> SupervisorSessionEvent.ReplySucceeded
            is ReplyExecutionResult.ReplyFailed -> SupervisorSessionEvent.ReplyFailed
        }
        val state = SupervisorSessionMachine.evaluate(SupervisorSessionState.ExecutingReply, event).state
        if (state == SupervisorSessionState.Terminated) recycle()
        if (result is ReplyExecutionResult.ReplyFailed) logger.log(Level.WARNING, "Terminal reply failed for notification $id", result.cause)
        return state == SupervisorSessionState.Replied
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Logs close failure on supervisor control socket after closing notifications and cancelling routes.
    @Suppress("TooGenericExceptionCaught")
    private fun recycle() {
        synchronized(replyGate) {
            if (!terminated.compareAndSet(false, true)) return
        }
        try {
            try {
                notifications.close()
            } finally {
                routes.cancel()
            }
        } finally {
            try {
                exchange.close()
            } catch (expectedCloseFailure: Exception) {
                logger.log(Level.WARNING, "Unable to close supervisor control socket", expectedCloseFailure)
            }
        }
    }

    override fun close() = recycle()

    context(arena: NativeArena)
    fun handleActiveListener(
        pollFds: ManagedSegment,
        notif: ManagedSegment,
        resp: ManagedSegment,
    ): LoopAction {
        if (terminated.get()) return LoopAction.Break
        val control = PollFdSegment.of(pollFds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE))
        val shutdown = NativeConstants.POLLIN.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLHUP.toInt() or NativeConstants.POLLNVAL.toInt()
        if (control.getRevents().toInt() and shutdown != 0) return LoopAction.Shutdown
        val listener = PollFdSegment.of(pollFds.asSlice(0, Layouts.POLLFD_SIZE))
        return if (listener.getRevents().toInt() and NativeConstants.POLLIN.toInt() != 0) {
            notif.fill(0)
            when (reader.recvNotification(listenerFd, notif)) {
                io.mazewall.platform.seccomp.daemon.ReceiveOutcome.Received ->
                    if (processNotification(notif, resp)) LoopAction.Continue else LoopAction.Break
                io.mazewall.platform.seccomp.daemon.ReceiveOutcome.RetryAfterPoll,
                io.mazewall.platform.seccomp.daemon.ReceiveOutcome.NotReady,
                -> LoopAction.Continue
                io.mazewall.platform.seccomp.daemon.ReceiveOutcome.Closed,
                is io.mazewall.platform.seccomp.daemon.ReceiveOutcome.Failed,
                -> LoopAction.Break
            }
        } else {
            LoopAction.Continue
        }
    }

    private companion object {
        val logger: Logger = Logger.getLogger(SupervisorSessionHandler::class.java.name)
    }
}
