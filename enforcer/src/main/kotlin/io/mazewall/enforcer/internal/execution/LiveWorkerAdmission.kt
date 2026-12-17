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

private class ReceiverRetirementState(
    val receivers: List<LiveReceiverRetirement?>,
    val retired: Boolean,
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
    private val liveValidation = arrayOfNulls<LiveValidationTransport>(capacity)
    private val liveValidationWorkers = arrayOfNulls<WorkerOwner>(capacity)
    private var receiverRetirement = ReceiverRetirementState(List(capacity) { null }, retired = true)
    private val liveValidationSpent = BooleanArray(capacity)
    private val liveValidationSent = BooleanArray(capacity)
    private val liveValidationSockets =
        arrayOfNulls<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>(capacity)

    internal fun registerReceiver(
        receipt: LiveValidationTransport,
        receiver: LiveReceiverRetirement,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) {
        synchronized(lock) {
            val index = liveValidation.indexOfFirst { it === receipt }
            val state = helperSnapshot()
            check(index >= 0 && state.liveRetirement && isPreparing()) { "Live receiver has no current retirement owner" }
            val slot = liveWorkers.slot(index)
            val validReceiver = receiverRetirement.receivers[index] == null &&
                liveValidationSent[index] &&
                liveValidationSockets[index] === socket
            check(validReceiver && matchesOriginalWorker(slot, index, state)) { "Live receiver no longer belongs to its original worker" }
            val updated = receiverRetirement.receivers.toMutableList()
            updated[index] = receiver
            receiverRetirement = ReceiverRetirementState(updated.toList(), retired = false)
        }
    }

    internal fun receiversExited(): Boolean = synchronized(lock) { receiverRetirement.retired }

    internal fun awaitReceivers() {
        // Workers have physically stopped; registration cannot succeed after this snapshot.
        val retained = synchronized(lock) { receiverRetirement }
        retained.receivers.filterNotNull().forEach { receiver ->
            receiver.awaitPhysicalExit()
            check(receiver.physicallyExited()) { "Live receiver has not physically exited" }
            receiver.failure()?.let { recordCleanupFailure(cleanupFailure, it) }
        }
        synchronized(lock) {
            check(receiverRetirement === retained) { "Live receiver owner changed during retirement" }
            receiverRetirement = ReceiverRetirementState(retained.receivers, retired = true)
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
            check(validSlot && worker === RuntimeWorkerContext.liveWorker && worker != null && state.helperSession != null && state.helperPlan != null && liveValidation[slot.index] == null) {
                "Live validation was not admitted by its original worker"
            }
            val plan = checkNotNull(state.helperPlan)
            val session = checkNotNull(state.helperSession)
            val live = scoping as FrozenStackScoping.Live
            check(
                plan.manifest.binding.owner.domainGeneration == generation &&
                    worker.owner === live.bootstrap.sealed &&
                    session.matchesOriginal(plan, checkNotNull(originalContext)),
            ) { "Live validation original binding differs" }
            liveValidationWorkers[slot.index] = worker
            liveValidation[slot.index] = candidate
        }
        return candidate
    }

    internal fun consumeLiveValidation(
        receipt: LiveValidationTransport,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        deadline: ConfinedDeadline,
    ) {
        var admittedIndex = -1
        val (session, binding, worker) = synchronized(lock) {
            val index = liveValidation.indexOfFirst { it === receipt }
            check(index >= 0 && !liveValidationSpent[index] && isPreparing()) { "Live validation receipt is not current" }
            val slot = liveWorkers.slot(index)
            val currentWorker = checkNotNull(slot.worker)
            val live = scoping as FrozenStackScoping.Live
            check(slot.thread?.isAlive == true && currentWorker === liveValidationWorkers[index] && currentWorker.owner === live.bootstrap.sealed && currentWorker.tid == slot.tid) {
                "Live validation worker is no longer registered"
            }
            liveValidationSpent[index] = true
            admittedIndex = index
            val state = helperSnapshot()
            val plan = checkNotNull(state.helperPlan)
            val currentSession = checkNotNull(state.helperSession)
            check(plan.manifest.binding.owner.domainGeneration == generation && currentSession.matchesOriginal(plan, checkNotNull(originalContext))) {
                "Live validation original binding differs"
            }
            Triple(currentSession, plan.manifest.binding, currentWorker)
        }
        val bytes = encodePrelude(binding, worker, admittedIndex)
        session.authenticateLiveSocket(socket)
        synchronized(lock) {
            val currentSession = helperSnapshot().helperSession
            check(isPreparing() && currentSession === session && liveValidation[admittedIndex] === receipt && liveWorkers.slot(admittedIndex).worker === worker) {
                "Live validation was revoked during authentication"
            }
        }
        session.sendAuthenticatedLivePrelude(socket, bytes, deadline)
        synchronized(lock) {
            val currentSession = helperSnapshot().helperSession
            check(isPreparing() && currentSession === session) { "Live validation was revoked during handoff" }
            liveValidationSent[admittedIndex] = true
            liveValidationSockets[admittedIndex] = socket
        }
    }

    internal fun installObservation(
        receipt: LiveValidationTransport,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): LiveObservationEndpoint =
        synchronized(lock) {
            val index = liveValidation.indexOfFirst { it === receipt }
            check(index >= 0 && isPreparing() && liveValidationSent[index] && liveValidationSockets[index] === socket)
            val slot = liveWorkers.slot(index)
            val state = helperSnapshot()
            val live = scoping as FrozenStackScoping.Live
            check(slot.endpoint === LiveEndpointState.NotInstalled && slot.worker?.enrollment === live.bootstrap.enrollment && matchesOriginalWorker(slot, index, state)) {
                "Live observation endpoint no longer belongs to its original worker"
            }
            LiveObservationEndpoint(domain, slot, socket).also { slot.endpoint = LiveEndpointState.Installed(it) }
        }

    internal fun requireLiveValidation(receipt: LiveValidationTransport) {
        synchronized(lock) {
            val index = liveValidation.indexOfFirst { it === receipt }
            check(index >= 0 && liveValidationSent[index] && isPreparing()) { "Live validation receipt is not current" }
            val slot = liveWorkers.slot(index)
            val state = helperSnapshot()
            check(matchesOriginalWorker(slot, index, state)) { "Live validation worker is no longer registered" }
        }
    }

    internal fun liveValidationSocketPath(receipt: LiveValidationTransport): String =
        synchronized(lock) {
            val index = liveValidation.indexOfFirst { it === receipt }
            check(index >= 0 && isPreparing() && !liveValidationSent[index]) { "Live validation receipt is not current" }
            check(liveWorkers.slot(index).thread?.isAlive == true && helperSnapshot().helperSession != null)
            checkNotNull(originalContext).socketPath
        }

    private fun matchesOriginalWorker(
        slot: LiveWorkerSlot,
        index: Int,
        state: LiveHelperBindingSnapshot,
    ): Boolean {
        val live = scoping as FrozenStackScoping.Live
        val plan = checkNotNull(state.helperPlan)
        val session = checkNotNull(state.helperSession)
        val worker = slot.worker
        val workerMatches = slot.thread?.isAlive == true &&
            worker != null &&
            worker === liveValidationWorkers[index] &&
            worker.owner === live.bootstrap.sealed &&
            worker.tid == slot.tid
        return workerMatches && plan.manifest.binding.owner.domainGeneration == generation && session.matchesOriginal(plan, checkNotNull(originalContext))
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
}
