package io.mazewall.enforcer.internal.execution

import io.mazewall.platform.engine.LiveCompletion
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.engine.WorkerRegistrationReceipt
import io.mazewall.platform.lifecycle.Tid

internal class LiveWorkers(
    private val domain: OwnedDomain,
    gate: Any,
    capacity: Int,
    private val native: NativeEngine,
) {
    private val slots = List(capacity) { LiveWorkerSlot(it, gate) }

    internal val slotsForTest: List<LiveWorkerSlot>
        get() = slots

    fun slot(index: Int): LiveWorkerSlot = slots[index]

    fun owns(slot: LiveWorkerSlot): Boolean = slots.getOrNull(slot.index) === slot

    fun currentSlot(): LiveWorkerSlot? = slots.firstOrNull { it.thread === Thread.currentThread() }

    fun hasActiveTask(): Boolean = slots.any { it.activeTask != null }

    fun allObservationInstalled(): Boolean = slots.all { it.endpoint is LiveEndpointState.Installed }

    fun revokeAllTasks() = slots.forEach { it.revokePublication() }

    fun register(
        slot: LiveWorkerSlot,
        live: FrozenStackScoping.Live,
    ): WorkerOwner {
        live.bootstrap.reserveLiveWorker(domain, slot)
        val owner = live.bootstrap.sealed
        slot.tid = native.process.gettid()
        val receipt = owner.capability.prepareWorkerReceipt(owner)
        slot.receipt = receipt
        slot.registrationAttempted = true
        when (val result = owner.capability.registerCurrent(owner, receipt)) {
            is LiveSetup.Ready -> {
                validateLiveWorker(slot, live, result.value)
                slot.worker = result.value
                return result.value
            }
            is LiveSetup.Refused -> throw IllegalStateException("Live worker registration refused: ${result.failure}", result.failure.cause)
        }
    }

    private fun validateLiveWorker(
        slot: LiveWorkerSlot,
        live: FrozenStackScoping.Live,
        worker: WorkerOwner,
    ) {
        check(worker.owner === live.bootstrap.sealed && worker.enrollment === live.bootstrap.enrollment && worker.tid == slot.tid) {
            "Live worker identity differs from its original slot"
        }
    }

    fun retire(live: FrozenStackScoping.Live): LiveCompletion {
        for (slot in slots) {
            if (!slot.registrationReserved) continue
            check(slot.thread?.isAlive == false) { "Live worker must be joined before retirement" }
            if (!slot.registrationAttempted) continue
            val workerOrFailure = ensureRegisteredWorker(slot, live)
            if (workerOrFailure is LiveCompletion.Refused) return workerOrFailure
            if (!slot.retirementAttempted) {
                slot.retirementAttempted = true
                slot.retirement = live.bootstrap.sealed.capability
                    .retireWorker(checkNotNull(slot.worker))
            }
            when (val outcome = slot.retirement) {
                LiveCompletion.Complete -> slot.activeTask = null
                is LiveCompletion.Pending, is LiveCompletion.Refused -> return outcome
                null -> error("Live worker retirement remains unknown")
            }
        }
        return LiveCompletion.Complete
    }

    private fun ensureRegisteredWorker(
        slot: LiveWorkerSlot,
        live: FrozenStackScoping.Live,
    ): LiveCompletion? {
        if (slot.worker != null) return null
        check(!slot.recoveryAttempted) { "Live worker registration remains unknown" }
        slot.recoveryAttempted = true
        return when (
            val recovered = live.bootstrap.sealed.capability
            .recoverWorker(checkNotNull(slot.receipt))
        ) {
            is LiveSetup.Ready -> {
                validateLiveWorker(slot, live, recovered.value)
                slot.worker = recovered.value
                null
            }
            is LiveSetup.Refused -> LiveCompletion.Refused(recovered.failure)
        }
    }
}

internal class LiveWorkerSlot(
    val index: Int,
    private val gate: Any,
) {
    var thread: Thread? = null
    var tid: Tid? = null
    var receipt: WorkerRegistrationReceipt? = null
    var registrationReserved = false
    var registrationFailure: Throwable? = null
    var registrationAttempted = false
    var worker: WorkerOwner? = null
    var recoveryAttempted = false
    var retirementAttempted = false
    var retirement: LiveCompletion? = null
    var activeTask: OwnedInvocation<*>? = null
    var endpoint: LiveEndpointState = LiveEndpointState.NotInstalled
    private var publication: LiveTaskPublication? = null
    private var revokedPublication: LiveTaskPublication? = null
    private var cleanupLease: TaskLease? = null

    fun hasPublication(): Boolean = publication != null

    fun hasCleanup(): Boolean = cleanupLease != null

    fun retainCleanup(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ) {
        check(Thread.holdsLock(gate) && thread === Thread.currentThread() && activeTask === invocation && worker === lease.worker)
        check(invocation.retainsLiveLease(lease) && !hasCleanup())
        cleanupLease = lease
    }

    fun publishRetained(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ) {
        check(Thread.holdsLock(gate) && thread === Thread.currentThread() && activeTask === invocation && worker === lease.worker)
        check(cleanupMatches(invocation, lease) && endpoint !is LiveEndpointState.Lost && !hasPublication())
        publication = LiveTaskPublication(invocation, lease)
        cleanupLease = null
    }

    fun endpointIsInstalled(candidate: LiveObservationEndpoint): Boolean =
        when (val state = endpoint) {
            LiveEndpointState.NotInstalled -> false
            is LiveEndpointState.Installed -> state.endpoint === candidate
            is LiveEndpointState.Lost -> false
        }

    fun claimPublication(candidate: LiveObservationEndpoint): LiveTaskPublication? {
        val current = publication
        return if (Thread.holdsLock(gate) &&
            endpointIsInstalled(candidate) &&
            current != null &&
            activeTask === current.invocation &&
            worker === current.lease.worker
        ) {
            current
        } else {
            null
        }
    }

    fun isCurrentPublication(
        candidate: LiveObservationEndpoint,
        claim: LiveTaskPublication,
    ): Boolean = claimPublication(candidate) === claim

    fun publishedMatches(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ): Boolean {
        val current = publication ?: return false
        return current.invocation === invocation && current.lease === lease
    }

    fun revokedMatches(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ): Boolean {
        val previous = revokedPublication ?: return false
        return previous.invocation === invocation && previous.lease === lease
    }

    fun wasRevokedFor(invocation: OwnedInvocation<*>): Boolean {
        val previous = revokedPublication ?: return false
        return previous.invocation === invocation
    }

    fun cleanupMatches(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ): Boolean = activeTask === invocation && cleanupLease === lease

    fun revokePublication() {
        check(Thread.holdsLock(gate))
        publication?.let {
            revokedPublication = it
            publication = null
        }
    }

    internal fun clearPublicationForTest(beforeUnlock: () -> Unit = {}) {
        synchronized(gate) {
            publication = null
            beforeUnlock()
        }
    }

    fun complete(invocation: OwnedInvocation<*>) {
        synchronized(gate) {
            check(activeTask === invocation && thread === Thread.currentThread())
            activeTask = null
            cleanupLease = null
        }
    }
}

internal class LiveTaskPublication(
    val invocation: OwnedInvocation<*>,
    val lease: TaskLease,
)

internal sealed interface LiveEndpointState {
    data object NotInstalled : LiveEndpointState

    class Installed(
        val endpoint: LiveObservationEndpoint,
    ) : LiveEndpointState

    class Lost(
        val endpoint: LiveObservationEndpoint,
    ) : LiveEndpointState
}
