package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.NewFdFlags
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.seccomp.NotifValidated
import dev.mazewall.platform.seccomp.SeccompNotifications
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.ControlSocketExchange
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.seccomp.daemon.NotificationWork
import dev.mazewall.platform.seccomp.daemon.SeccompNotifHandler
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

private const val MAX_LINUX_ERRNO = 4095

internal interface LiveNotificationAdmission {
    fun begin(candidate: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): Long?

    @IgnorableReturnValue
    fun finish(
        serial: Long,
        success: Boolean,
    ): Boolean

    fun admitPublication(
        serial: Long,
        invocationId: Long,
        publicationId: Long,
    ): Boolean

    fun consumeAndFinish(
        serial: Long,
        invocationId: Long,
        publicationId: Long,
    ): Boolean

    fun beginLiveRead(
        serial: Long,
        purpose: HelperPurpose,
        index: Int,
        suffix: String,
        deadline: ConfinedDeadline,
        openFlags: Int = 0,
        openMode: Int = 0,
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

            override fun retire() = Unit
        }
    }
}

internal enum class LiveObservation { ObservationMatched, ObservationDenied }

internal fun liveObservationOfForTest(work: NotificationWork): LiveObservation? = (work as? LiveNotificationWork)?.observationForTest

private class LiveNotificationWork(
    private val notification: dev.mazewall.platform.seccomp.SeccompNotification,
    private val response: ManagedSegment,
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val deadline: Deadline,
    private val native: NativeEngine,
    private val admission: LiveNotificationAdmission,
    private val serial: Long,
    private val replies: SupervisorReplyInterpreter,
    private val authorizeEffects: Boolean,
) : NotificationWork {
    private sealed interface WorkPhase {
        data object Unstarted : WorkPhase

        class Observing(
            val request: ByteArray,
            val exchange: ControlSocketExchange,
        ) : WorkPhase

        class AwaitHeader(
            val expectedFlags: Int,
            val request: ByteArray,
            val exchange: ControlSocketExchange,
        ) : WorkPhase

        class AwaitSuffix(
            val header: LiveAuthorizationHeader.Authorized,
            val exchange: ControlSocketExchange,
        ) : WorkPhase

        class AwaitHelperRead(
            val authorizedFlags: Int,
            val invocationId: Long,
            val publicationId: Long,
            val exchange: ConfinedReadExchange,
            val preHelper: NotifValidated.PreRead,
            val handedOff: AtomicBoolean = AtomicBoolean(false),
        ) : WorkPhase

        class ReadyAddFd(
            val descriptor: AtomicReference<SupervisorOwnedFd?>,
        ) : WorkPhase

        class Finished(
            val failure: Throwable? = null,
        ) : WorkPhase
    }

    private var phase: WorkPhase = WorkPhase.Unstarted
    private var observation: LiveObservation? = null
    internal val observationForTest: LiveObservation?
        get() = observation

    context(arena: NativeArena)
    override fun poll(): NotificationProgress {
        check(phase !is WorkPhase.Finished && phase !is WorkPhase.ReadyAddFd)
        val cleanup = ResourceRetirement()
        var progress: NotificationProgress? = null
        cleanup.attempt { progress = if (authorizeEffects) advanceAuthorize() else advanceObserve() }
        val problem = cleanup.failure
        if (problem != null) {
            (phase as? WorkPhase.ReadyAddFd)?.let { readyState ->
                readyState.descriptor.getAndSet(null)?.let { cleanup.attempt(it::retire) }
            }
            (phase as? WorkPhase.AwaitHelperRead)?.let(::cancelAndDisposeHelperRead)
            admission.finish(serial, false)
            phase = WorkPhase.Finished(cleanup.failure ?: problem)
            if (problem is Error) throw problem
            return terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
        }
        return checkNotNull(progress)
    }

    context(arena: NativeArena)
    private fun advanceObserve(): NotificationProgress =
        when (val current = phase) {
            WorkPhase.Unstarted -> {
                val bytes = LiveObservationProtocol.request(notification, serial, ConfinedDeadline.mint(native) { deadline.remainingNanos(System.nanoTime()) })
                phase =
                    WorkPhase.Observing(
                        request = bytes,
                        exchange = ControlSocketExchange(native.raw, native.memory, socket, bytes, LiveObservationProtocol.RESPONSE_BYTES, deadline),
                    )
                NotificationProgress.Await
            }
            is WorkPhase.Observing -> {
                val bytes = current.exchange.poll() ?: return NotificationProgress.Await
                val matched = LiveObservationProtocol.matched(current.request, bytes)
                if (!admission.finish(serial, true)) {
                    phase = WorkPhase.Finished()
                    observation = LiveObservation.ObservationDenied
                    terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
                } else {
                    observation = if (matched) LiveObservation.ObservationMatched else LiveObservation.ObservationDenied
                    phase = WorkPhase.Finished()
                    terminalError(NativeConstants.EPERM, NotifResult.HANDLED)
                }
            }
            is WorkPhase.AwaitHeader,
            is WorkPhase.AwaitSuffix,
            is WorkPhase.AwaitHelperRead,
            is WorkPhase.ReadyAddFd,
            is WorkPhase.Finished,
            -> error("Unexpected observe phase: $current")
        }

    context(arena: NativeArena)
    private fun advanceAuthorize(): NotificationProgress =
        when (val state = phase) {
            WorkPhase.Unstarted -> startAuthorize()
            is WorkPhase.AwaitHeader -> pollHeader(state)
            is WorkPhase.AwaitSuffix -> pollSuffix(state)
            is WorkPhase.AwaitHelperRead -> pollHelperRead(state)
            is WorkPhase.Observing,
            is WorkPhase.ReadyAddFd,
            is WorkPhase.Finished,
            -> error("Unexpected authorize phase: $state")
        }

    context(arena: NativeArena)
    private fun startAuthorize(): NotificationProgress {
        val flags = LiveObservationProtocol.expectedOpenFlags(notification)
        if (flags == null) {
            val accepted = admission.finish(serial, true)
            observation = LiveObservation.ObservationDenied
            phase = WorkPhase.Finished()
            return terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
        }
        val bytes = LiveObservationProtocol.authorizationRequest(
            notification,
            serial,
            ConfinedDeadline.mint(native) { deadline.remainingNanos(System.nanoTime()) },
        )
        val headerExchange = ControlSocketExchange(native.raw, native.memory, socket, bytes, LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES, deadline)
        val next = WorkPhase.AwaitHeader(flags, bytes, headerExchange)
        phase = next
        return pollHeader(next)
    }

    context(arena: NativeArena)
    private fun pollHeader(state: WorkPhase.AwaitHeader): NotificationProgress {
        val headerBytes = state.exchange.poll() ?: return NotificationProgress.Await
        val parsed = LiveObservationProtocol.parseAuthorizationHeader(state.request, headerBytes, state.expectedFlags)
        val authorized = when (parsed) {
            LiveAuthorizationHeader.Denied -> {
                val accepted = admission.finish(serial, true)
                observation = LiveObservation.ObservationDenied
                phase = WorkPhase.Finished()
                return terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
            }
            is LiveAuthorizationHeader.Authorized -> parsed
        }
        val suffixExchange = ControlSocketExchange(native.raw, native.memory, socket, ByteArray(0), authorized.suffixLength, deadline)
        val next = WorkPhase.AwaitSuffix(authorized, suffixExchange)
        phase = next
        return pollSuffix(next)
    }

    context(arena: NativeArena)
    private fun pollSuffix(state: WorkPhase.AwaitSuffix): NotificationProgress {
        val suffixBytes = state.exchange.poll() ?: return NotificationProgress.Await
        val verdict = LiveObservationProtocol.parseAuthorizationVerdict(state.header, suffixBytes)
        val preHelper = replies.validatePreRead(notification.id)
        if (preHelper == null || !admission.admitPublication(serial, verdict.invocationId, verdict.publicationId)) {
            val accepted = admission.finish(serial, true)
            observation = LiveObservation.ObservationDenied
            phase = WorkPhase.Finished()
            return terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
        }
        val helperDeadline = ConfinedDeadline.mint(native) { deadline.remainingNanos(System.nanoTime()) }
        val helperOpenFlags = if (verdict.purpose == HelperPurpose.ApplicationWrite) verdict.openFlags else 0
        val helperOpenMode = if (verdict.purpose == HelperPurpose.ApplicationWrite) verdict.openMode else 0
        val read = admission.beginLiveRead(
            serial,
            verdict.purpose,
            verdict.index,
            verdict.suffix,
            helperDeadline,
            helperOpenFlags,
            helperOpenMode,
        )
        return if (read == null) {
            admission.finish(serial, false)
            observation = LiveObservation.ObservationDenied
            phase = WorkPhase.Finished()
            terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
        } else {
            val next = WorkPhase.AwaitHelperRead(verdict.openFlags, verdict.invocationId, verdict.publicationId, read, preHelper)
            phase = next
            pollHelperRead(next)
        }
    }

    context(arena: NativeArena)
    private fun pollHelperRead(state: WorkPhase.AwaitHelperRead): NotificationProgress {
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
                phase = WorkPhase.Finished()
                terminalError(errno, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
            }
            is SupervisorDescriptorResult.Opened -> handleOpenedDescriptor(state, outcome.descriptor, state.authorizedFlags, state.invocationId, state.publicationId)
        }
    }

    context(arena: NativeArena)
    private fun handleOpenedDescriptor(
        state: WorkPhase.AwaitHelperRead,
        descriptor: SupervisorOwnedFd,
        authorizedFlags: Int,
        invocationId: Long,
        publicationId: Long,
    ): NotificationProgress {
        state.handedOff.compareAndSet(false, true)
        val postHelper =
            ResourceRetirement.runWithRollback(
                action = { replies.validatePostRead(state.preHelper) },
                rollback = { descriptor.retire() },
            )
        return if (postHelper == null || !admission.admitPublication(serial, invocationId, publicationId)) {
            descriptor.retire()
            val accepted = admission.finish(serial, true)
            observation = LiveObservation.ObservationDenied
            phase = WorkPhase.Finished()
            terminalError(NativeConstants.EPERM, if (accepted) NotifResult.HANDLED else NotifResult.TERMINATE)
        } else {
            observation = LiveObservation.ObservationMatched
            val descriptorRef = AtomicReference<SupervisorOwnedFd?>(descriptor)
            var constructed = false
            val ready =
                try {
                    terminalAddFd(descriptorRef, descriptor, authorizedFlags, invocationId, publicationId, postHelper).also {
                        constructed = true
                    }
                } finally {
                    if (!constructed) {
                        descriptorRef.getAndSet(null)?.retire()
                    }
                }
            phase = WorkPhase.ReadyAddFd(descriptorRef)
            ready
        }
    }

    context(arena: NativeArena)
    private fun failHelperRead(): NotificationProgress {
        (phase as? WorkPhase.AwaitHelperRead)?.let(::cancelAndDisposeHelperRead)
        admission.finish(serial, false)
        observation = LiveObservation.ObservationDenied
        phase = WorkPhase.Finished()
        return terminalError(NativeConstants.EPERM, NotifResult.TERMINATE)
    }

    private fun cancelAndDisposeHelperRead(
        state: WorkPhase.AwaitHelperRead,
        cleanup: ResourceRetirement? = null,
    ) {
        if (!state.handedOff.compareAndSet(false, true)) return
        val future = state.exchange.result
        future.whenComplete { outcome, _ ->
            if (outcome is SupervisorDescriptorResult.Opened) {
                if (cleanup != null) {
                    cleanup.attempt(outcome.descriptor::retire)
                } else {
                    outcome.descriptor.retire()
                }
            }
        }
        val _ = future.cancel(false)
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
        descriptorRef: AtomicReference<SupervisorOwnedFd?>,
        descriptor: SupervisorOwnedFd,
        openFlags: Int,
        invocationId: Long,
        publicationId: Long,
        proof: NotifValidated.PostRead,
    ): NotificationProgress {
        var addFdSent = false
        return NotificationProgress.Ready(
            reply = {
                val owned = if (descriptorRef.compareAndSet(descriptor, null)) descriptor else null
                val effect = if (owned != null) {
                    SupervisorReplyEffect.AddFdAndReply(owned, NewFdFlags.forOpen(OpenFlags(openFlags)))
                } else {
                    SupervisorReplyEffect.Error()
                }
                when (val outcome = replies.execute(effect, SupervisorReplyContext(proof.notificationId, response))) {
                    ReplyExecutionResult.ReplySucceeded -> {
                        addFdSent = owned != null
                        UserNotifReplyResult.Sent
                    }
                    is ReplyExecutionResult.ReplyFailed -> outcome.outcome
                }
            },
            result = NotifResult.HANDLED,
            onReply = { outcome ->
                val _ = completeAddFdReply(outcome, addFdSent, invocationId, publicationId)
            },
            onReplyResult = { outcome -> completeAddFdReply(outcome, addFdSent, invocationId, publicationId) },
        )
    }

    private fun completeAddFdReply(
        outcome: UserNotifReplyResult,
        addFdSent: Boolean,
        invocationId: Long,
        publicationId: Long,
    ): NotifResult {
        if (phase is WorkPhase.Finished) return NotifResult.TERMINATE
        phase = WorkPhase.Finished()
        return when (outcome) {
            UserNotifReplyResult.Sent ->
                if (addFdSent && admission.consumeAndFinish(serial, invocationId, publicationId)) {
                    NotifResult.HANDLED
                } else {
                    if (!addFdSent) {
                        val _ = admission.finish(serial, false)
                    }
                    NotifResult.TERMINATE
                }
            UserNotifReplyResult.NotificationGone ->
                if (admission.finish(serial, true)) NotifResult.HANDLED else NotifResult.TERMINATE
            is UserNotifReplyResult.Failed -> {
                val _ = admission.finish(serial, false)
                NotifResult.TERMINATE
            }
        }
    }

    override fun retire() {
        val current = phase
        val failure = (current as? WorkPhase.Finished)?.failure
        val cleanup = ResourceRetirement().apply { failure?.let(::record) }
        if (current is WorkPhase.ReadyAddFd) {
            current.descriptor.getAndSet(null)?.let { cleanup.attempt(it::retire) }
        }
        if (current is WorkPhase.AwaitHelperRead) {
            cancelAndDisposeHelperRead(current, cleanup)
        }
        if (current !is WorkPhase.Finished) {
            cleanup.attempt { admission.finish(serial, false) }
            phase = WorkPhase.Finished()
        }
        cleanup.finish()
    }
}
