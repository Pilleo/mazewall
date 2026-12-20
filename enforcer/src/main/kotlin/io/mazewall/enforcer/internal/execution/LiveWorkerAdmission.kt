package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.internal.supervisor.ConfinedBinding
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import java.nio.ByteBuffer
import java.util.HexFormat
import java.util.concurrent.atomic.AtomicReference

private const val MAX_LIVE_VALIDATION_ATTEMPTS = 200
private const val LIVE_PRELUDE_BYTES = 149
private const val LIVE_PRELUDE_MAGIC = 0xe5.toByte()

private typealias LiveSocketFd = FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>

private sealed interface ValidationSlot {
    val receiptOrNull: LiveValidationTransport?

    object Empty : ValidationSlot {
        override val receiptOrNull: LiveValidationTransport? = null
    }

    class Reserved(
        val receipt: LiveValidationTransport,
        val worker: WorkerOwner,
    ) : ValidationSlot {
        override val receiptOrNull: LiveValidationTransport = receipt
    }

    class Authenticating(
        val receipt: LiveValidationTransport,
        val worker: WorkerOwner,
    ) : ValidationSlot {
        override val receiptOrNull: LiveValidationTransport = receipt
    }

    sealed interface SentSocket : ValidationSlot {
        val receipt: LiveValidationTransport
        val worker: WorkerOwner
        val socket: LiveSocketFd

        override val receiptOrNull: LiveValidationTransport
            get() = receipt
    }

    class Sent(
        override val receipt: LiveValidationTransport,
        override val worker: WorkerOwner,
        override val socket: LiveSocketFd,
    ) : SentSocket

    class ReceiverRegistered(
        override val receipt: LiveValidationTransport,
        override val worker: WorkerOwner,
        override val socket: LiveSocketFd,
        val receiver: LiveReceiverRetirement,
    ) : SentSocket
}

private class LiveBindingContext(
    val live: FrozenStackScoping.Live,
    val plan: PreparedHelperReadPlan,
    val session: ConfinedHelperSession,
)

private class AdmittedLiveValidation(
    val index: Int,
    val binding: LiveBindingContext,
    val worker: WorkerOwner,
)

internal data class LiveHelperBindingSnapshot(
    val liveRetirement: Boolean,
    val helperPlan: PreparedHelperReadPlan?,
    val helperSession: ConfinedHelperSession?,
)

internal class LiveWorkerAdmission(
    private val domain: OwnedDomain,
    private val originalContext: SupervisorContext?,
    capacity: Int,
    private val lock: Any,
    private val liveWorkers: LiveWorkers,
    private val scoping: FrozenStackScoping,
    private val generation: Long,
    private val cleanupFailure: AtomicReference<Throwable?>,
    private val isPreparing: () -> Boolean,
    private val helperSnapshot: () -> LiveHelperBindingSnapshot,
) {
    private val slots = Array<ValidationSlot>(capacity) { ValidationSlot.Empty }
    private var receiverEpoch: Long = 0L
    private var receiversRetired: Boolean = true

    internal fun registerReceiver(
        receipt: LiveValidationTransport,
        receiver: LiveReceiverRetirement,
        socket: LiveSocketFd,
    ) {
        synchronized(lock) {
            val index = findSlotIndex(receipt)
            val state = helperSnapshot()
            check(index >= 0 && state.liveRetirement && isPreparing()) { "Live receiver has no current retirement owner" }
            val slot = liveWorkers.slot(index)
            val entry = slots[index] as? ValidationSlot.Sent
            check(entry != null && entry.socket === socket && matchesOriginalWorker(slot, entry.worker, state)) {
                "Live receiver no longer belongs to its original worker"
            }
            slots[index] = ValidationSlot.ReceiverRegistered(entry.receipt, entry.worker, entry.socket, receiver)
            receiversRetired = false
            receiverEpoch++
        }
    }

    internal fun receiversExited(): Boolean = synchronized(lock) { receiversRetired }

    internal fun awaitReceivers() {
        // Workers have physically stopped; registration cannot succeed after this snapshot.
        val epoch: Long
        val receivers: List<LiveReceiverRetirement>
        synchronized(lock) {
            epoch = receiverEpoch
            receivers = slots.mapNotNull { (it as? ValidationSlot.ReceiverRegistered)?.receiver }
        }
        receivers.forEach { receiver ->
            receiver.awaitPhysicalExit()
            check(receiver.physicallyExited()) { "Live receiver has not physically exited" }
            receiver.failure()?.let { recordCleanupFailure(cleanupFailure, it) }
        }
        synchronized(lock) {
            check(receiverEpoch == epoch) { "Live receiver owner changed during retirement" }
            receiverEpoch++
            receiversRetired = true
        }
    }

    internal fun reserve(slot: LiveWorkerSlot) {
        synchronized(lock) {
            val admitted = isPreparing() &&
                liveWorkers.owns(slot) &&
                !slot.registrationReserved &&
                Thread.currentThread() === slot.thread &&
                !Thread.currentThread().isVirtual
            check(admitted) { "Live worker registration was not admitted" }
            slot.registrationReserved = true
        }
    }

    internal fun reserveLiveValidation(slot: LiveWorkerSlot): LiveValidationTransport {
        val candidate = newLiveValidationTransport(domain)
        synchronized(lock) {
            val state = helperSnapshot()
            val worker = slot.worker
            val validSlot = isPreparing() &&
                liveWorkers.owns(slot) &&
                slot.index in 0 until MAX_LIVE_VALIDATION_ATTEMPTS &&
                slot.thread === Thread.currentThread() &&
                !Thread.currentThread().isVirtual
            check(validSlot && worker === RuntimeWorkerContext.liveWorker && worker != null && state.helperSession != null && state.helperPlan != null && slots[slot.index] === ValidationSlot.Empty) {
                "Live validation was not admitted by its original worker"
            }
            val binding = requireLiveBinding(state)
            check(worker.owner === binding.live.bootstrap.sealed) { "Live validation original binding differs" }
            slots[slot.index] = ValidationSlot.Reserved(candidate, worker)
        }
        return candidate
    }

    internal fun consumeLiveValidation(
        receipt: LiveValidationTransport,
        socket: LiveSocketFd,
        deadline: ConfinedDeadline,
    ) {
        val admitted = synchronized(lock) {
            val index = findSlotIndex(receipt)
            val reserved = checkNotNull(if (index >= 0 && isPreparing()) slots[index] as? ValidationSlot.Reserved else null) {
                "Live validation receipt is not current"
            }
            val slot = liveWorkers.slot(index)
            val currentWorker = checkNotNull(slot.worker)
            val live = scoping as FrozenStackScoping.Live
            check(slot.thread?.isAlive == true && currentWorker === reserved.worker && currentWorker.owner === live.bootstrap.sealed && currentWorker.tid == slot.tid) {
                "Live validation worker is no longer registered"
            }
            // Burn the one-shot receipt before binding checks so a mismatch cannot be retried.
            slots[index] = ValidationSlot.Authenticating(reserved.receipt, reserved.worker)
            val binding = requireLiveBinding(helperSnapshot())
            AdmittedLiveValidation(index, binding, currentWorker)
        }
        val bytes = encodePrelude(admitted.binding.plan.manifest.binding, admitted.worker, admitted.index)
        admitted.binding.session.authenticateLiveSocket(socket)
        synchronized(lock) {
            val currentSession = helperSnapshot().helperSession
            val auth = slots[admitted.index] as? ValidationSlot.Authenticating
            check(isPreparing() && currentSession === admitted.binding.session && auth != null && auth.receipt === receipt && liveWorkers.slot(admitted.index).worker === admitted.worker) {
                "Live validation was revoked during authentication"
            }
        }
        admitted.binding.session.sendAuthenticatedLivePrelude(socket, bytes, deadline)
        synchronized(lock) {
            val currentSession = helperSnapshot().helperSession
            val auth = slots[admitted.index] as? ValidationSlot.Authenticating
            check(isPreparing() && currentSession === admitted.binding.session && auth != null && auth.receipt === receipt) {
                "Live validation was revoked during handoff"
            }
            slots[admitted.index] = ValidationSlot.Sent(auth.receipt, auth.worker, socket)
        }
    }

    internal fun installObservation(
        receipt: LiveValidationTransport,
        socket: LiveSocketFd,
    ): LiveObservationEndpoint =
        synchronized(lock) {
            val index = findSlotIndex(receipt)
            val sent = if (index >= 0 && isPreparing()) slots[index] as? ValidationSlot.SentSocket else null
            check(sent != null && sent.socket === socket)
            val slot = liveWorkers.slot(index)
            val state = helperSnapshot()
            val live = scoping as FrozenStackScoping.Live
            check(slot.endpoint === LiveEndpointState.NotInstalled && slot.worker?.enrollment === live.bootstrap.enrollment && matchesOriginalWorker(slot, sent.worker, state)) {
                "Live observation endpoint no longer belongs to its original worker"
            }
            LiveObservationEndpoint(domain, slot, socket).also { slot.endpoint = LiveEndpointState.Installed(it) }
        }

    internal fun requireLiveValidation(receipt: LiveValidationTransport) {
        synchronized(lock) {
            val index = findSlotIndex(receipt)
            val sent = checkNotNull(if (index >= 0 && isPreparing()) slots[index] as? ValidationSlot.SentSocket else null) {
                "Live validation receipt is not current"
            }
            val slot = liveWorkers.slot(index)
            check(matchesOriginalWorker(slot, sent.worker, helperSnapshot())) { "Live validation worker is no longer registered" }
        }
    }

    internal fun liveValidationSocketPath(receipt: LiveValidationTransport): String =
        synchronized(lock) {
            val index = findSlotIndex(receipt)
            val current = if (index >= 0 && isPreparing()) slots[index] else null
            check(current is ValidationSlot.Reserved || current is ValidationSlot.Authenticating) { "Live validation receipt is not current" }
            check(liveWorkers.slot(index).thread?.isAlive == true && helperSnapshot().helperSession != null)
            checkNotNull(originalContext).socketPath
        }

    private fun findSlotIndex(receipt: LiveValidationTransport): Int = slots.indexOfFirst { it.receiptOrNull === receipt }

    private fun requireLiveBinding(state: LiveHelperBindingSnapshot): LiveBindingContext {
        val live = scoping as FrozenStackScoping.Live
        val plan = checkNotNull(state.helperPlan)
        val session = checkNotNull(state.helperSession)
        val context = checkNotNull(originalContext)
        check(plan.manifest.binding.owner.domainGeneration == generation && session.matchesOriginal(plan, context)) {
            "Live validation original binding differs"
        }
        return LiveBindingContext(live, plan, session)
    }

    private fun matchesOriginalWorker(
        slot: LiveWorkerSlot,
        expectedWorker: WorkerOwner,
        state: LiveHelperBindingSnapshot,
    ): Boolean {
        val binding = requireLiveBinding(state)
        val worker = slot.worker
        return slot.thread?.isAlive == true &&
            worker != null &&
            worker === expectedWorker &&
            worker.owner === binding.live.bootstrap.sealed &&
            worker.tid == slot.tid
    }

    private fun encodePrelude(
        binding: ConfinedBinding,
        worker: WorkerOwner,
        admittedIndex: Int,
    ): ByteArray {
        val owner = binding.owner
        val hex = HexFormat.of()
        return ByteBuffer
            .allocate(LIVE_PRELUDE_BYTES)
            .put(LIVE_PRELUDE_MAGIC)
            .putInt(1)
            .putInt(owner.ownerPid.value)
            .putLong(owner.ownerStartTicks)
            .putLong(owner.domainGeneration)
            .put(hex.parseHex(owner.resourceGeneration))
            .put(hex.parseHex(owner.policyDigest))
            .put(hex.parseHex(binding.manifestDigest))
            .putInt(worker.tid.value)
            .putLong(worker.owner.installation.value)
            .putLong(worker.worker.value)
            .putLong((admittedIndex + 1).toLong())
            .array()
    }

    companion object {
        init {
            val preloaded = arrayOf(
                ValidationSlot::class.java,
                ValidationSlot.Empty::class.java,
                ValidationSlot.Reserved::class.java,
                ValidationSlot.Authenticating::class.java,
                ValidationSlot.SentSocket::class.java,
                ValidationSlot.Sent::class.java,
                ValidationSlot.ReceiverRegistered::class.java,
                LiveBindingContext::class.java,
                AdmittedLiveValidation::class.java,
            )
            for (type in preloaded) {
                Class.forName(type.name)
            }
        }
    }
}
