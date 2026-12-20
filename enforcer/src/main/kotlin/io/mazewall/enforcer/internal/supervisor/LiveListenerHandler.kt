package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.NewFdFlags
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.seccomp.SeccompNotifications
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.daemon.ControlSocketExchange
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.seccomp.daemon.NotificationWork
import io.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import java.util.concurrent.atomic.AtomicBoolean

private const val MAX_LINUX_ERRNO = 4095

internal interface LiveNotificationAdmission {
    fun begin(candidate: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): Long?

    fun finish(
        serial: Long,
        success: Boolean,
    ): Boolean

    fun beginLiveRead(
        serial: Long,
        purpose: HelperPurpose,
        index: Int,
        suffix: String,
        deadline: ConfinedDeadline,
    ): ConfinedReadExchange?
}

/** Until Live authorization is installed, every notification is denied. */
internal class LiveListenerHandler(
    private val listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    private val replies: SupervisorReplyInterpreter,
    private val native: NativeEngine? = null,
    private val admission: LiveNotificationAdmission? = null,
    private val authorizeEffects: Boolean = false,
) : SeccompNotifHandler {
    context(arena: NativeArena)
    override fun beginNotification(
        notif: ManagedSegment,
        resp: ManagedSegment,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: Deadline,
    ): NotificationWork {
        check(listenerFd === listener)
        val notification = SeccompNotifications.read(notif)
        val actualAdmission = admission
        if (actualAdmission != null && native != null) {
            val serial = actualAdmission.begin(socketFd)
            if (serial != null) {
                return LiveNotificationWork(
                    notification,
                    resp,
                    socketFd,
                    deadline,
                    native,
                    actualAdmission,
                    serial,
                    replies,
                    authorizeEffects,
                )
            }
        }
        val id = notification.id
        return object : NotificationWork {
            context(arena: NativeArena)
            override fun poll(): NotificationProgress =
                NotificationProgress.Ready(
                    {
                        when (val result = replies.execute(SupervisorReplyEffect.Error(), SupervisorReplyContext(id, resp))) {
                            ReplyExecutionResult.ReplySucceeded -> UserNotifReplyResult.Sent
                            is ReplyExecutionResult.ReplyFailed -> result.outcome
                        }
                    },
                    if (actualAdmission == null) NotifResult.HANDLED else NotifResult.TERMINATE,
                )

            override fun close() = Unit
        }
    }
}

internal enum class LiveObservation { ObservationMatched, ObservationDenied }

internal fun liveObservationOfForTest(work: NotificationWork): LiveObservation? = (work as? LiveNotificationWork)?.observationForTest

private class LiveNotificationWork(
    private val notification: io.mazewall.platform.seccomp.SeccompNotification,
    private val response: ManagedSegment,
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val deadline: Deadline,
    private val native: NativeEngine,
    private val admission: LiveNotificationAdmission,
    private val serial: Long,
    private val replies: SupervisorReplyInterpreter,
    private val authorizeEffects: Boolean,
) : NotificationWork {
    private sealed interface AuthorizationState {
        data object Unstarted : AuthorizationState

        class AwaitHeader(
            val expectedFlags: Int,
            val request: ByteArray,
            val exchange: ControlSocketExchange,
        ) : AuthorizationState

        class AwaitSuffix(
            val header: LiveAuthorizationHeader.Authorized,
            val exchange: ControlSocketExchange,
        ) : AuthorizationState

        class AwaitHelperRead(
            val authorizedFlags: Int,
            val exchange: ConfinedReadExchange,
        ) : AuthorizationState
    }

    private sealed interface ObserveState {
        data object Unstarted : ObserveState

        class Pending(
            val request: ByteArray,
            val exchange: ControlSocketExchange,
        ) : ObserveState
    }

    private var observeState: ObserveState = ObserveState.Unstarted
    private var authorizationState: AuthorizationState = AuthorizationState.Unstarted
    private var pendingDescriptor: SupervisorOwnedFd? = null
    private val descriptorHandedOff = AtomicBoolean(false)
    private var finished = false
    private var failure: Throwable? = null
    private var observation: LiveObservation? = null
    internal val observationForTest: LiveObservation?
        get() = observation

    context(arena: NativeArena)
    override fun poll(): NotificationProgress {
        check(!finished)
        val cleanup = SocketCleanup()
        var progress: NotificationProgress? = null
        cleanup.attempt { progress = if (authorizeEffects) advanceAuthorize() else advanceObserve() }
        val problem = cleanup.failure
        if (problem != null) {
            admission.finish(serial, false)
            finished = true
            if (problem is Error) throw problem
            failure = problem
            return terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
        }
        return checkNotNull(progress)
    }

    context(arena: NativeArena)
    private fun advanceObserve(): NotificationProgress =
        when (val current = observeState) {
            ObserveState.Unstarted -> {
                val bytes = LiveObservationProtocol.request(notification, serial, ConfinedDeadline.mint(native) { deadline.remainingNanos(System.nanoTime()) })
                observeState =
                    ObserveState.Pending(
                        request = bytes,
                        exchange = ControlSocketExchange(native.raw, native.memory, socket, bytes, LiveObservationProtocol.RESPONSE_BYTES, deadline),
                    )
                NotificationProgress.Await
            }
            is ObserveState.Pending -> {
                val bytes = current.exchange.poll() ?: return NotificationProgress.Await
                val matched = LiveObservationProtocol.matched(current.request, bytes)
                if (!admission.finish(serial, true)) {
                    finished = true
                    observation = LiveObservation.ObservationDenied
                    terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
                } else {
                    observation = if (matched) LiveObservation.ObservationMatched else LiveObservation.ObservationDenied
                    finished = true
                    terminalError(NativeConstants.EPERM, NotifResult.HANDLED)
                }
            }
        }

    context(arena: NativeArena)
    private fun advanceAuthorize(): NotificationProgress =
        when (val state = authorizationState) {
            AuthorizationState.Unstarted -> startAuthorize()
            is AuthorizationState.AwaitHeader -> pollHeader(state)
            is AuthorizationState.AwaitSuffix -> pollSuffix(state)
            is AuthorizationState.AwaitHelperRead -> pollHelperRead(state)
        }

    context(arena: NativeArena)
    private fun startAuthorize(): NotificationProgress {
        val flags = LiveObservationProtocol.expectedOpenFlags(notification)
        if (flags == null) {
            val accepted = admission.finish(serial, true)
            observation = LiveObservation.ObservationDenied
            finished = true
            return terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
        }
        val bytes = LiveObservationProtocol.authorizationRequest(
            notification,
            serial,
            ConfinedDeadline.mint(native) { deadline.remainingNanos(System.nanoTime()) },
        )
        val headerExchange = ControlSocketExchange(native.raw, native.memory, socket, bytes, LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES, deadline)
        val next = AuthorizationState.AwaitHeader(flags, bytes, headerExchange)
        authorizationState = next
        return pollHeader(next)
    }

    context(arena: NativeArena)
    private fun pollHeader(state: AuthorizationState.AwaitHeader): NotificationProgress {
        val headerBytes = state.exchange.poll() ?: return NotificationProgress.Await
        val parsed = LiveObservationProtocol.parseAuthorizationHeader(state.request, headerBytes, state.expectedFlags)
        val authorized = when (parsed) {
            LiveAuthorizationHeader.Denied -> {
                val accepted = admission.finish(serial, true)
                observation = LiveObservation.ObservationDenied
                finished = true
                return terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
            }
            is LiveAuthorizationHeader.Authorized -> parsed
        }
        val suffixExchange = ControlSocketExchange(native.raw, native.memory, socket, ByteArray(0), authorized.suffixLength, deadline)
        val next = AuthorizationState.AwaitSuffix(authorized, suffixExchange)
        authorizationState = next
        return pollSuffix(next)
    }

    context(arena: NativeArena)
    private fun pollSuffix(state: AuthorizationState.AwaitSuffix): NotificationProgress {
        val suffixBytes = state.exchange.poll() ?: return NotificationProgress.Await
        val verdict = LiveObservationProtocol.parseAuthorizationVerdict(state.header, suffixBytes)
        if (!replies.isNotificationValid(notification.id)) {
            val accepted = admission.finish(serial, true)
            observation = LiveObservation.ObservationDenied
            finished = true
            return terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
        }
        val helperDeadline = ConfinedDeadline.mint(native) { deadline.remainingNanos(System.nanoTime()) }
        val read = admission.beginLiveRead(serial, verdict.purpose, verdict.index, verdict.suffix, helperDeadline)
        return if (read == null) {
            admission.finish(serial, false)
            observation = LiveObservation.ObservationDenied
            finished = true
            terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
        } else {
            val next = AuthorizationState.AwaitHelperRead(verdict.openFlags, read)
            authorizationState = next
            pollHelperRead(next)
        }
    }

    context(arena: NativeArena)
    private fun pollHelperRead(state: AuthorizationState.AwaitHelperRead): NotificationProgress {
        val read = state.exchange
        if (!read.result.isDone) {
            return if (deadline.isExpired()) {
                failHelperRead()
            } else {
                NotificationProgress.Await
            }
        }
        if (read.result.isCancelled || read.result.isCompletedExceptionally) return failHelperRead()
        return when (val outcome = read.result.getNow(null)) {
            null -> failHelperRead()
            is SupervisorDescriptorResult.Denied -> {
                val errno = if (outcome.errno in 1..MAX_LINUX_ERRNO) outcome.errno else NativeConstants.EPERM
                val accepted = admission.finish(serial, true)
                observation = LiveObservation.ObservationDenied
                finished = true
                terminalError(errno, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
            }
            is SupervisorDescriptorResult.Opened -> handleOpenedDescriptor(outcome.descriptor, state.authorizedFlags)
        }
    }

    context(arena: NativeArena)
    private fun handleOpenedDescriptor(
        descriptor: SupervisorOwnedFd,
        authorizedFlags: Int,
    ): NotificationProgress {
        descriptorHandedOff.compareAndSet(false, true)
        pendingDescriptor = descriptor
        val accepted = admission.finish(serial, true)
        val valid = accepted && replies.isNotificationValid(notification.id)
        return if (!valid) {
            pendingDescriptor = null
            descriptor.close()
            observation = LiveObservation.ObservationDenied
            finished = true
            terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
        } else {
            observation = LiveObservation.ObservationMatched
            finished = true
            terminalAddFd(descriptor, authorizedFlags)
        }
    }

    context(arena: NativeArena)
    private fun failHelperRead(): NotificationProgress {
        admission.finish(serial, false)
        observation = LiveObservation.ObservationDenied
        finished = true
        return terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
    }

    context(arena: NativeArena)
    private fun terminalError(
        errno: Int,
        result: NotifResult,
    ): NotificationProgress =
        NotificationProgress.Ready(
            {
                when (val outcome = replies.execute(SupervisorReplyEffect.Error(errno), SupervisorReplyContext(notification.id, response))) {
                    ReplyExecutionResult.ReplySucceeded -> UserNotifReplyResult.Sent
                    is ReplyExecutionResult.ReplyFailed -> outcome.outcome
                }
            },
            result,
        )

    context(arena: NativeArena)
    private fun terminalAddFd(
        descriptor: SupervisorOwnedFd,
        openFlags: Int,
    ): NotificationProgress =
        NotificationProgress.Ready(
            {
                val owned = if (pendingDescriptor === descriptor) {
                    pendingDescriptor = null
                    descriptor
                } else {
                    null
                }
                val effect = if (owned != null) {
                    SupervisorReplyEffect.AddFdAndReply(owned, NewFdFlags.forOpen(OpenFlags(openFlags)))
                } else {
                    SupervisorReplyEffect.Error()
                }
                when (val outcome = replies.execute(effect, SupervisorReplyContext(notification.id, response))) {
                    ReplyExecutionResult.ReplySucceeded -> UserNotifReplyResult.Sent
                    is ReplyExecutionResult.ReplyFailed -> outcome.outcome
                }
            },
            NotifResult.HANDLED,
        )

    override fun close() {
        val cleanup = SocketCleanup(failure)
        pendingDescriptor?.let { descriptor ->
            pendingDescriptor = null
            cleanup.attempt(descriptor::close)
        }
        (authorizationState as? AuthorizationState.AwaitHelperRead)?.exchange?.let { read ->
            if (descriptorHandedOff.compareAndSet(false, true)) {
                val cancelled = read.result.cancel(false)
                if (!cancelled && !read.result.isCancelled && !read.result.isCompletedExceptionally) {
                    val outcome = read.result.getNow(null)
                    if (outcome is SupervisorDescriptorResult.Opened) {
                        cleanup.attempt(outcome.descriptor::close)
                    }
                }
            }
        }
        if (!finished) {
            cleanup.attempt { admission.finish(serial, false) }
            finished = true
        }
        cleanup.rethrow()
    }
}
