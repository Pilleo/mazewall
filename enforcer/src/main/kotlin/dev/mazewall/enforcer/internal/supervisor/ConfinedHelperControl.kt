package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import dev.mazewall.ffi.enforcer.networking.SupervisorHelperCredentials
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.LiveListenerAdmission
import dev.mazewall.platform.seccomp.daemon.PreludeOutcome
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.subprocess.ParentPidfd
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

private const val LIVE_ATTEMPT_LIMIT = 200
private const val CONVERSATION_POLL_NANOS = 25_000_000L

/** Private control adapter; the existing accepted-connection owner retains its socket. */
internal class ConfinedHelperControl(
    private val pool: SocketHelperPool,
    private val bootstrap: SocketHelperProcess.ConfinedStartup,
    private val native: NativeEngine,
    private val observations: HelperSecurityObservation = HelperSecurityObservation(),
    private val stopping: () -> Boolean = { false },
    private val retryConnection: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit = {},
    private val onSealed: (() -> Unit)? = null,
    private val ownerPidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>? = null,
) {
    private sealed interface ControlSession {
        val bindingOrNull: ConfinedBinding? get() = null
        val conversationOrNull: Conversation? get() = null
        val isSetupReady: Boolean get() = false

        data object Unbound : ControlSession

        data class SettingUp(
            override val bindingOrNull: ConfinedBinding,
            override val conversationOrNull: Conversation? = null,
        ) : ControlSession

        data class Sealing(
            override val bindingOrNull: ConfinedBinding,
            override val conversationOrNull: Conversation,
        ) : ControlSession

        data class Ready(
            override val bindingOrNull: ConfinedBinding,
            override val conversationOrNull: Conversation,
            val session: SocketHelperPool.Session,
        ) : ControlSession {
            override val isSetupReady: Boolean = true
        }

        data class Retired(
            override val bindingOrNull: ConfinedBinding,
            override val conversationOrNull: Conversation? = null,
        ) : ControlSession
    }

    private val helperIdentity = pool.confinedProcessIdentity()
    private val gate = Any()
    private var controlSession: ControlSession = ControlSession.Unbound
    private val daemonSealed = AtomicBoolean(false)
    private val liveAttempts = LongArray(LIVE_ATTEMPT_LIMIT)
    private var liveAttemptCount = 0
    private val liveAdmissions = ArrayList<LiveAdmission>(LIVE_ATTEMPT_LIMIT)
    private val reason = AtomicReference<StopReason?>()
    private val retirement = ReentrantLock()
    private val parentPid = bootstrap.parent.identity.pid.value
        .toLong()
    private val parentHealthy: () -> Boolean =
        if (ownerPidfd != null) {
            { ParentPidfd.isParentAlive(native, ownerPidfd) }
        } else {
            val parent = ProcessHandle
                .of(parentPid)
                .orElseThrow()
            parent::isAlive
        }

    private class Conversation(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        val cancelled = AtomicBoolean()
        val ended = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val closeFailure = AtomicReference<Throwable?>()
        val failureReported = AtomicBoolean()
    }

    private sealed interface AdmissionState {
        data object PendingAttach : AdmissionState

        data class Idle(
            val sequence: Long,
        ) : AdmissionState

        data class InFlight(
            val serial: Long,
        ) : AdmissionState

        data object Revoked : AdmissionState
    }

    internal inner class LiveAdmission(
        private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : LiveListenerAdmission,
        LiveNotificationAdmission {
        private var state: AdmissionState = AdmissionState.PendingAttach
        private var lastConsumedInvocation = 0L
        private var lastConsumedPublication = 0L

        private fun isFreshPublication(
            invocationId: Long,
            publicationId: Long,
        ): Boolean =
            invocationId > 0L &&
                publicationId > 0L &&
                invocationId > lastConsumedInvocation &&
                publicationId > lastConsumedPublication

        fun attach(candidate: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
            synchronized(gate) {
                check(state is AdmissionState.PendingAttach && controlSession.isSetupReady && reason.get() == null && socket === candidate) {
                    "Live listener admission is no longer current"
                }
                state = AdmissionState.Idle(0L)
            }
        }

        override fun begin(candidate: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): Long? =
            synchronized(gate) {
                val current = state as? AdmissionState.Idle
                val sessionCurrent = current != null && controlSession.isSetupReady && reason.get() == null
                if (!sessionCurrent || socket !== candidate || current.sequence == Long.MAX_VALUE) {
                    state = AdmissionState.Revoked
                    return@synchronized null
                }
                val next = current.sequence + 1L
                state = AdmissionState.InFlight(next)
                next
            }

        override fun finish(
            serial: Long,
            success: Boolean,
        ): Boolean =
            synchronized(gate) {
                val current = state as? AdmissionState.InFlight
                if (current == null || current.serial != serial) {
                    state = AdmissionState.Revoked
                    return@synchronized false
                }
                val accepted = success && controlSession.isSetupReady && reason.get() == null
                state = if (accepted) AdmissionState.Idle(serial) else AdmissionState.Revoked
                accepted
            }

        override fun admitPublication(
            serial: Long,
            invocationId: Long,
            publicationId: Long,
        ): Boolean =
            synchronized(gate) {
                val current = state as? AdmissionState.InFlight
                val sessionValid = current != null && controlSession.isSetupReady && reason.get() == null && current.serial == serial
                if (!sessionValid) {
                    state = AdmissionState.Revoked
                    return@synchronized false
                }
                isFreshPublication(invocationId, publicationId)
            }

        override fun consumeAndFinish(
            serial: Long,
            invocationId: Long,
            publicationId: Long,
        ): Boolean =
            synchronized(gate) {
                val current = state as? AdmissionState.InFlight
                if (current == null || current.serial != serial) {
                    state = AdmissionState.Revoked
                    return@synchronized false
                }
                val accepted = controlSession.isSetupReady && reason.get() == null && isFreshPublication(invocationId, publicationId)
                if (accepted) {
                    lastConsumedInvocation = invocationId
                    lastConsumedPublication = publicationId
                    state = AdmissionState.Idle(serial)
                } else {
                    state = AdmissionState.Revoked
                }
                accepted
            }

        override fun beginLiveRead(
            serial: Long,
            purpose: HelperPurpose,
            index: Int,
            suffix: String,
            deadline: ConfinedDeadline,
            openFlags: Int,
            openMode: Int,
        ): ConfinedReadExchange? {
            val captured = synchronized(gate) {
                val current = state as? AdmissionState.InFlight
                val ready = controlSession as? ControlSession.Ready
                val valid = current != null && ready != null && reason.get() == null && current.serial == serial
                if (valid) {
                    ready.bindingOrNull to ready.session
                } else {
                    state = AdmissionState.Revoked
                    null
                }
            }
            return captured?.let { (currentBinding, session) ->
                session.beginDirectRead(currentBinding, purpose, index, suffix, deadline, openFlags, openMode)
            }
        }

        fun retireLocked() {
            state = AdmissionState.Revoked
        }

        override fun retire() {
            synchronized(gate) { retireLocked() }
        }
    }

    private fun revokeLiveAdmissions() {
        val current = controlSession
        val binding = current.bindingOrNull
        if (binding != null) {
            controlSession = ControlSession.Retired(binding, current.conversationOrNull)
        }
        liveAdmissions.forEach { it.retireLocked() }
    }

    fun connectionClosed(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        outcome: SeccompCleanupOutcome,
    ) {
        val owner = synchronized(gate) { controlSession.conversationOrNull?.takeIf { it.socket === socket } } ?: return
        when (outcome) {
            SeccompCleanupOutcome.Complete -> owner.closed.countDown()
            is SeccompCleanupOutcome.Incomplete -> {
                val cleanup = ResourceRetirement()
                outcome.failures.forEach { failure -> cleanup.attempt { throw failure } }
                owner.closeFailure.compareAndSet(null, requireNotNull(cleanup.failure))
                if (outcome.retryableOwnership.isEmpty()) owner.closed.countDown()
            }
        }
    }

    fun handle(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: Deadline,
    ): PreludeOutcome {
        var owner: Conversation? = null
        val channel = ConfinedHelperChannel(native, socket, {
            stopping() || Thread.currentThread().isInterrupted || owner?.let { it.ended.count != 0L && it.cancelled.get() } == true
        }, parentHealthy, ownerPidfd)
        val cap = ConfinedDeadline.mint(native) { TimeUnit.MILLISECONDS.toNanos(deadline.remainingMillis().toLong()) }
        authenticate(socket)
        when (channel.peekByte(cap)) {
            0 -> return PreludeOutcome.LegacyListener
            ConfinedWirePreludes.CONTROL_MAGIC -> Unit
            ConfinedWirePreludes.LIVE_MAGIC -> return acceptLiveListener(socket, channel, cap)
            else -> throw IllegalArgumentException("Unknown confined control prelude")
        }
        check(channel.receive(1, cap).single() == ConfinedWirePreludes.CONTROL_MARKER) { "Confined control marker changed" }
        val received = channel.receiveFrame(cap)
        val frame = received.frame
        check(frame.binding.owner.ownerPid == bootstrap.parent.identity.pid && frame.binding.owner.ownerStartTicks == bootstrap.parent.identity.startTimeTicks) {
            "Control owner incarnation differs"
        }
        if (frame is ConfinedHelperProtocol.Frame.Setup) {
            val accepted = synchronized(gate) {
                check(controlSession === ControlSession.Unbound) { "Confined setup is already spent" }
                Conversation(socket).also { controlSession = ControlSession.SettingUp(frame.binding, it) }
            }
            owner = accepted
            converse(channel, received, frame, accepted)
        } else {
            retire(channel, received)
        }
        return PreludeOutcome.Handled
    }

    private fun sealControlSession(
        owner: Conversation,
        session: SocketHelperPool.Session,
    ) {
        val firstSeal =
            synchronized(gate) {
                val current = controlSession
                check(current.conversationOrNull === owner && !owner.cancelled.get() && reason.get() == null) { "Confined setup was retired" }
                when (current) {
                    is ControlSession.SettingUp -> {
                        controlSession = ControlSession.Sealing(current.bindingOrNull, owner)
                        true
                    }
                    is ControlSession.Ready -> false
                    ControlSession.Unbound,
                    is ControlSession.Sealing,
                    is ControlSession.Retired,
                    -> error("Confined setup is not ready to seal")
                }
            }
        if (!firstSeal) return
        if (onSealed != null) {
            onSealed.invoke()
            daemonSealed.set(true)
        }
        synchronized(gate) {
            val current = controlSession
            check(current is ControlSession.Sealing && current.conversationOrNull === owner && !owner.cancelled.get() && reason.get() == null) {
                "Confined setup was retired during sealing"
            }
            controlSession = ControlSession.Ready(current.bindingOrNull, owner, session)
        }
    }

    private fun acceptLiveListener(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        channel: ConfinedHelperChannel,
        deadline: ConfinedDeadline,
    ): PreludeOutcome {
        check(channel.receive(1, deadline).single() == ConfinedWirePreludes.LIVE_MARKER) { "Live prelude marker changed" }
        val decoded = ConfinedWirePreludes.decodeLivePrelude(channel.receive(ConfinedWirePreludes.LIVE_PAYLOAD_BYTES, deadline))
        val requested = decoded.binding
        val serial = decoded.serial
        val admission = LiveAdmission(socket)
        val result = PreludeOutcome.LiveListener(admission)
        return synchronized(gate) {
            val ready = controlSession as? ControlSession.Ready
            check(ready != null && ready.bindingOrNull == requested && reason.get() == null) { "Live setup is not active" }
            check(liveAttemptCount < LIVE_ATTEMPT_LIMIT) { "Live listener attempts exhausted" }
            for (index in 0 until liveAttemptCount) check(liveAttempts[index] != serial) { "Live listener attempt is spent" }
            liveAttempts[liveAttemptCount++] = serial
            liveAdmissions.add(admission)
            result
        }
    }

    private fun converse(
        channel: ConfinedHelperChannel,
        received: ConfinedHelperChannel.ReceivedFrame,
        frame: ConfinedHelperProtocol.Frame.Setup,
        owner: Conversation,
    ) {
        var relay: ConfinedHelperRelay? = null
        var retirementFrame: ConfinedHelperChannel.ReceivedFrame? = null
        val cleanup = ResourceRetirement()
        try {
            cleanup.attempt {
                channel.checkDeadline(received.localDeadline)
                val session = pool.reserveConfined(frame.manifest, frame.deadline)
                val active = ConfinedHelperRelay(channel, session, { manifest ->
                    authenticate(owner.socket)
                    observations.requireSetupOwner(manifest, bootstrap.parent)
                }, { capability, descriptor -> check(observations.observeRoot(descriptor.handle) == capability.identity) { "Confined root identity differs" } }, {
                    sealControlSession(owner, session)
                })
                relay = active
                active.accept(ConfinedRelayEvent.ParentFrame(frame, received.localDeadline))
                retirementFrame = relayFrames(channel, session, active, frame.binding)
            }
            cleanup.failure?.let { failure ->
                synchronized(gate) {
                    reason.compareAndSet(
                        null,
                        when (failure) {
                            is TimeoutException -> StopReason.Timeout
                            is CancellationException, is InterruptedException -> StopReason.Cancel
                            else -> StopReason.Failure
                        },
                    )
                    revokeLiveAdmissions()
                }
            }
            cleanup.attempt { relay?.accept(ConfinedRelayEvent.Cancel(cleanup.failure ?: CancellationException("Confined control ended"))) }
        } finally {
            synchronized(gate) { if (controlSession.conversationOrNull === owner) revokeLiveAdmissions() }
            owner.ended.countDown()
        }
        cleanup.finish()
        retirementFrame?.let { retire(channel, it, owner) }
    }

    private fun relayFrames(
        channel: ConfinedHelperChannel,
        session: SocketHelperPool.Session,
        active: ConfinedHelperRelay,
        expected: ConfinedBinding,
    ): ConfinedHelperChannel.ReceivedFrame? {
        while (!active.terminal) {
            session.checkConfinedActive(ConfinedDeadline.now(native))
            active.accept(ConfinedRelayEvent.Tick)
            val next = channel.pollFrame(active.operationDeadline) ?: continue
            if (next.frame is ConfinedHelperProtocol.Frame.Control && next.frame.tag == ConfinedHelperProtocol.ControlTag.Retire) {
                check(next.frame.binding == expected) { "Retirement binding differs" }
                synchronized(gate) {
                    reason.compareAndSet(null, StopReason.Normal)
                    revokeLiveAdmissions()
                }
                return next
            }
            if (next.frame is ConfinedHelperProtocol.Frame.Stop) {
                synchronized(gate) {
                    reason.compareAndSet(null, next.frame.reason)
                    revokeLiveAdmissions()
                }
            }
            active.accept(ConfinedRelayEvent.ParentFrame(next.frame, next.localDeadline))
        }
        return null
    }

    private fun retire(
        channel: ConfinedHelperChannel,
        received: ConfinedHelperChannel.ReceivedFrame,
        current: Conversation? = null,
    ) {
        val frame = received.frame
        require(frame is ConfinedHelperProtocol.Frame.Control && frame.tag == ConfinedHelperProtocol.ControlTag.Retire) { "Expected setup or cleanup retirement frame" }
        val old = synchronized(gate) {
            val currentBinding = controlSession.bindingOrNull
            check(currentBinding == null || currentBinding == frame.binding) { "Retirement cannot replace the spent binding" }
            val currentConversation = controlSession.conversationOrNull
            controlSession = ControlSession.Retired(frame.binding, currentConversation)
            liveAdmissions.forEach { it.retireLocked() }
            currentConversation?.also {
                if (it.ended.count != 0L && it !== current) {
                    reason.compareAndSet(null, StopReason.Cancel)
                    it.cancelled.set(true)
                }
            }
        }
        reason.compareAndSet(null, StopReason.Normal)
        val remaining = received.localDeadline.remainingNanos(channel.checkDeadline(received.localDeadline))
        if (!retirement.tryLock(remaining, TimeUnit.NANOSECONDS)) throw TimeoutException("Confined retirement is already in progress")
        try {
            channel.checkDeadline(received.localDeadline)
            old?.let { awaitConversation(it, current, channel, received.localDeadline) }
            pool.retire()
        } finally {
            retirement.unlock()
        }
        channel.sendFrame(ConfinedHelperProtocol.Frame.Retired(frame.binding, requireNotNull(reason.get()), helperIdentity.pid, helperIdentity.startTimeTicks, frame.deadline), received.localDeadline)
    }

    private fun awaitConversation(
        old: Conversation,
        current: Conversation?,
        channel: ConfinedHelperChannel,
        deadline: ConfinedDeadline,
    ) {
        var retried = false
        while (true) {
            val now = channel.checkDeadline(deadline)
            old.closeFailure.get()?.let { failure -> if (old.failureReported.compareAndSet(false, true)) throw failure }
            if (!retried && old.ended.count == 0L && old.closed.count != 0L && old.closeFailure.get() != null) {
                retried = true
                retryConnection(old.socket)
            }
            val pending = when {
                old.ended.count != 0L -> old.ended
                old !== current && old.closed.count != 0L -> old.closed
                else -> return
            }
            pending.await(minOf(CONVERSATION_POLL_NANOS, deadline.remainingNanos(now)), TimeUnit.NANOSECONDS)
        }
    }

    private fun authenticate(socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        ConfinedHelperRejection.classifyObservation {
            observations.requirePeer(SupervisorHelperCredentials.observe(native, socket), bootstrap.parent)
            check(parentHealthy()) { "Confined parent exited" }
            if (daemonSealed.get()) {
                authenticateSealed()
            } else {
                authenticateBootstrap()
            }
        }
    }

    private fun authenticateBootstrap() {
        val self = observations.observeAncestry(bootstrap.child.identity.pid, native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        check(self.identity == bootstrap.child.identity) { "Daemon incarnation changed" }
        self.requireLineage(bootstrap.child, HelperSecurityObservation.Lineage.Bootstrap)
        val parent = observations.observeAncestry(bootstrap.parent.identity.pid, Tid(bootstrap.parent.identity.pid.value), HelperSecurityObservation.Lineage.Bootstrap)
        check(parent.identity == bootstrap.parent.identity) { "Parent incarnation changed" }
        if (parent.ancestry.canonical == bootstrap.parent.ancestry.canonical) {
            parent.requireLineage(bootstrap.parent, HelperSecurityObservation.Lineage.Bootstrap)
        } else {
            // The label names the expected known layer; every observed field is still checked.
            val tier1 = parent.ancestry.withLineage(HelperSecurityObservation.Lineage.Tier1)
            parent.copy(ancestry = tier1).requireLineage(bootstrap.parent, HelperSecurityObservation.Lineage.Tier1)
        }
    }

    private fun authenticateSealed() {
        val self = observations.observeSealedAncestry(bootstrap.child.identity.pid, native.process.gettid(), HelperSecurityObservation.Lineage.DaemonSealed)
        check(self.identity == bootstrap.child.identity) { "Daemon incarnation changed" }
        self.requireLineage(bootstrap.child, HelperSecurityObservation.Lineage.DaemonSealed)
        val parent = observations.observeSealedAncestry(bootstrap.parent.identity.pid, Tid(bootstrap.parent.identity.pid.value), HelperSecurityObservation.Lineage.Bootstrap)
        check(parent.identity == bootstrap.parent.identity) { "Parent incarnation changed" }
        if (parent.matchesLineage(bootstrap.parent, HelperSecurityObservation.Lineage.Bootstrap)) {
            parent.requireLineage(bootstrap.parent, HelperSecurityObservation.Lineage.Bootstrap)
        } else {
            parent.withLineage(HelperSecurityObservation.Lineage.Tier1).requireLineage(bootstrap.parent, HelperSecurityObservation.Lineage.Tier1)
        }
    }
}
