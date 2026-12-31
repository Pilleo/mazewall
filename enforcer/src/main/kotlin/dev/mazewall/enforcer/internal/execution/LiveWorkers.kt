package dev.mazewall.enforcer.internal.execution

import dev.mazewall.platform.engine.LiveCompletion
import dev.mazewall.platform.engine.LiveSetup
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.TaskLease
import dev.mazewall.platform.engine.WorkerOwner
import dev.mazewall.platform.engine.WorkerRegistrationReceipt
import dev.mazewall.platform.lifecycle.Tid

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
        slot.beginRegistration(receipt)
        when (val result = owner.capability.registerCurrent(owner, receipt)) {
            is LiveSetup.Ready -> {
                validateLiveWorker(slot, live, result.value)
                slot.completeRegistration(result.value)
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
            val outcome = retireSlot(slot, live) ?: continue
            if (outcome is LiveCompletion.Pending || outcome is LiveCompletion.Refused) return outcome
        }
        return LiveCompletion.Complete
    }

    private fun retireSlot(
        slot: LiveWorkerSlot,
        live: FrozenStackScoping.Live,
    ): LiveCompletion? =
        when (val state = slot.lifecycle) {
            WorkerLifecycle.Unreserved -> null
            WorkerLifecycle.Reserved -> {
                check(slot.thread?.isAlive == false) { "Live worker must be joined before retirement" }
                null
            }
            is WorkerLifecycle.Registering -> {
                check(slot.thread?.isAlive == false) { "Live worker must be joined before retirement" }
                recoverSlotWorker(slot, live) ?: retireRegisteredSlot(slot, live)
            }
            is WorkerLifecycle.Recovering -> {
                check(slot.thread?.isAlive == false) { "Live worker must be joined before retirement" }
                error("Live worker registration remains unknown")
            }
            is WorkerLifecycle.Registered -> {
                check(slot.thread?.isAlive == false) { "Live worker must be joined before retirement" }
                retireRegisteredSlot(slot, live)
            }
            is WorkerLifecycle.Retiring -> {
                check(slot.thread?.isAlive == false) { "Live worker must be joined before retirement" }
                error("Live worker retirement remains unknown")
            }
            is WorkerLifecycle.Retired -> {
                check(slot.thread?.isAlive == false) { "Live worker must be joined before retirement" }
                if (state.outcome is LiveCompletion.Complete) slot.activeTask = null
                state.outcome
            }
        }

    private fun recoverSlotWorker(
        slot: LiveWorkerSlot,
        live: FrozenStackScoping.Live,
    ): LiveCompletion.Refused? {
        val receipt = slot.beginRecovery()
        return when (
            val recovered = live.bootstrap.sealed.capability
            .recoverWorker(receipt)
        ) {
            is LiveSetup.Ready -> {
                validateLiveWorker(slot, live, recovered.value)
                slot.completeRegistration(recovered.value)
                null
            }
            is LiveSetup.Refused -> LiveCompletion.Refused(recovered.failure)
        }
    }

    private fun retireRegisteredSlot(
        slot: LiveWorkerSlot,
        live: FrozenStackScoping.Live,
    ): LiveCompletion {
        val worker = slot.beginRetirement()
        val outcome = live.bootstrap.sealed.capability
            .retireWorker(worker)
        slot.completeRetirement(outcome)
        if (outcome is LiveCompletion.Complete) slot.activeTask = null
        return outcome
    }
}

internal sealed interface WorkerLifecycle {
    object Unreserved : WorkerLifecycle

    object Reserved : WorkerLifecycle

    class Registering(
        val receipt: WorkerRegistrationReceipt,
    ) : WorkerLifecycle

    class Recovering(
        val receipt: WorkerRegistrationReceipt,
    ) : WorkerLifecycle

    class Registered(
        val worker: WorkerOwner,
        val receipt: WorkerRegistrationReceipt?,
    ) : WorkerLifecycle

    class Retiring(
        val worker: WorkerOwner,
        val receipt: WorkerRegistrationReceipt?,
    ) : WorkerLifecycle

    class Retired(
        val worker: WorkerOwner,
        val receipt: WorkerRegistrationReceipt?,
        val outcome: LiveCompletion,
    ) : WorkerLifecycle
}

internal class LiveWorkerSlot(
    val index: Int,
    private val gate: Any,
) {
    private sealed class SlotPublicationState(
        val lastRevoked: LiveTaskPublication?,
    ) {
        open val activeTask: OwnedInvocation<*>?
            get() = null

        open val publication: LiveTaskPublication?
            get() = null

        open val cleanupLease: TaskLease?
            get() = null

        class Idle(
            lastRevoked: LiveTaskPublication? = null,
        ) : SlotPublicationState(lastRevoked)

        class Claimed(
            override val activeTask: OwnedInvocation<*>,
            lastRevoked: LiveTaskPublication? = null,
        ) : SlotPublicationState(lastRevoked)

        class CleanupRetained(
            override val activeTask: OwnedInvocation<*>,
            override val cleanupLease: TaskLease,
            lastRevoked: LiveTaskPublication? = null,
        ) : SlotPublicationState(lastRevoked)

        class Published(
            override val activeTask: OwnedInvocation<*>,
            override val publication: LiveTaskPublication,
            lastRevoked: LiveTaskPublication? = null,
        ) : SlotPublicationState(lastRevoked)
    }

    var lifecycle: WorkerLifecycle = WorkerLifecycle.Unreserved
        private set
    private var publicationState: SlotPublicationState = SlotPublicationState.Idle()

    var thread: Thread? = null
    var tid: Tid? = null
    var registrationFailure: Throwable? = null
    var endpoint: LiveEndpointState = LiveEndpointState.NotInstalled

    val registrationReserved: Boolean
        get() = lifecycle !is WorkerLifecycle.Unreserved

    val registrationAttempted: Boolean
        get() = lifecycle !is WorkerLifecycle.Unreserved && lifecycle !is WorkerLifecycle.Reserved

    val receipt: WorkerRegistrationReceipt?
        get() =
            when (val current = lifecycle) {
                WorkerLifecycle.Unreserved, WorkerLifecycle.Reserved -> null
                is WorkerLifecycle.Registering -> current.receipt
                is WorkerLifecycle.Recovering -> current.receipt
                is WorkerLifecycle.Registered -> current.receipt
                is WorkerLifecycle.Retiring -> current.receipt
                is WorkerLifecycle.Retired -> current.receipt
            }

    val worker: WorkerOwner?
        get() =
            when (val current = lifecycle) {
                WorkerLifecycle.Unreserved,
                WorkerLifecycle.Reserved,
                is WorkerLifecycle.Registering,
                is WorkerLifecycle.Recovering,
                -> null
                is WorkerLifecycle.Registered -> current.worker
                is WorkerLifecycle.Retiring -> current.worker
                is WorkerLifecycle.Retired -> current.worker
            }

    val retirementAttempted: Boolean
        get() = lifecycle is WorkerLifecycle.Retiring || lifecycle is WorkerLifecycle.Retired

    val retirement: LiveCompletion?
        get() = (lifecycle as? WorkerLifecycle.Retired)?.outcome

    fun reserveRegistration() {
        check(lifecycle === WorkerLifecycle.Unreserved) { "Live worker registration was already reserved" }
        lifecycle = WorkerLifecycle.Reserved
    }

    fun beginRegistration(receipt: WorkerRegistrationReceipt) {
        check(lifecycle === WorkerLifecycle.Reserved) { "Live worker registration requires a reserved slot" }
        lifecycle = WorkerLifecycle.Registering(receipt)
    }

    fun beginRecovery(): WorkerRegistrationReceipt {
        val current = lifecycle as? WorkerLifecycle.Registering ?: error("Live worker registration remains unknown")
        lifecycle = WorkerLifecycle.Recovering(current.receipt)
        return current.receipt
    }

    fun completeRegistration(worker: WorkerOwner) {
        lifecycle =
            when (val current = lifecycle) {
                is WorkerLifecycle.Registering -> WorkerLifecycle.Registered(worker, current.receipt)
                is WorkerLifecycle.Recovering -> WorkerLifecycle.Registered(worker, current.receipt)
                WorkerLifecycle.Unreserved,
                WorkerLifecycle.Reserved,
                is WorkerLifecycle.Registered,
                is WorkerLifecycle.Retiring,
                is WorkerLifecycle.Retired,
                -> error("Live worker registration cannot complete from $current")
            }
    }

    fun beginRetirement(): WorkerOwner {
        val current = lifecycle as? WorkerLifecycle.Registered ?: error("Live worker retirement requires a registered worker")
        lifecycle = WorkerLifecycle.Retiring(current.worker, current.receipt)
        return current.worker
    }

    fun completeRetirement(outcome: LiveCompletion) {
        val current = lifecycle as? WorkerLifecycle.Retiring ?: error("Live worker retirement has not started")
        lifecycle = WorkerLifecycle.Retired(current.worker, current.receipt, outcome)
    }

    internal fun bindRegisteredForTest(
        worker: WorkerOwner,
        receipt: WorkerRegistrationReceipt,
    ) {
        lifecycle = WorkerLifecycle.Registered(worker, receipt)
    }

    var activeTask: OwnedInvocation<*>?
        get() = publicationState.activeTask
        set(value) {
            val current = publicationState
            publicationState =
                when {
                    value == null -> SlotPublicationState.Idle(current.lastRevoked)
                    current.activeTask === value -> current
                    else -> SlotPublicationState.Claimed(value, current.lastRevoked)
                }
        }

    fun hasPublication(): Boolean = publicationState is SlotPublicationState.Published

    fun hasCleanup(): Boolean = publicationState is SlotPublicationState.CleanupRetained

    fun retainCleanup(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ) {
        check(Thread.holdsLock(gate) && thread === Thread.currentThread() && activeTask === invocation && worker === lease.worker)
        check(invocation.retainsLiveLease(lease) && !hasCleanup())
        publicationState = SlotPublicationState.CleanupRetained(invocation, lease, publicationState.lastRevoked)
    }

    fun publishRetained(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ) {
        check(Thread.holdsLock(gate) && thread === Thread.currentThread() && activeTask === invocation && worker === lease.worker)
        check(cleanupMatches(invocation, lease) && endpoint !is LiveEndpointState.Lost && !hasPublication())
        publicationState = SlotPublicationState.Published(
            invocation,
            LiveTaskPublication(invocation, lease),
            publicationState.lastRevoked,
        )
    }

    fun endpointIsInstalled(candidate: LiveObservationEndpoint): Boolean =
        when (val state = endpoint) {
            LiveEndpointState.NotInstalled -> false
            is LiveEndpointState.Installed -> state.endpoint === candidate
            is LiveEndpointState.Lost -> false
        }

    fun claimPublication(candidate: LiveObservationEndpoint): LiveTaskPublication? {
        val current = publicationState
        val published = (current as? SlotPublicationState.Published)?.publication
        return if (Thread.holdsLock(gate) &&
            endpointIsInstalled(candidate) &&
            published != null &&
            current.activeTask === published.invocation &&
            worker === published.lease.worker
        ) {
            published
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
        val current = publicationState.publication ?: return false
        return current.invocation === invocation && current.lease === lease
    }

    fun revokedMatches(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ): Boolean {
        val previous = publicationState.lastRevoked ?: return false
        return previous.invocation === invocation && previous.lease === lease
    }

    fun wasRevokedFor(invocation: OwnedInvocation<*>): Boolean {
        val previous = publicationState.lastRevoked ?: return false
        return previous.invocation === invocation
    }

    fun cleanupMatches(
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ): Boolean {
        val current = publicationState
        return current is SlotPublicationState.CleanupRetained &&
            current.activeTask === invocation &&
            current.cleanupLease === lease
    }

    fun revokePublication() {
        check(Thread.holdsLock(gate))
        val current = publicationState
        if (current is SlotPublicationState.Published) {
            publicationState = SlotPublicationState.Claimed(current.activeTask, current.publication)
        }
    }

    internal fun clearPublicationForTest(beforeUnlock: () -> Unit = {}) {
        synchronized(gate) {
            val current = publicationState
            if (current is SlotPublicationState.Published) {
                publicationState = SlotPublicationState.Claimed(current.activeTask, current.lastRevoked)
            }
            beforeUnlock()
        }
    }

    fun complete(invocation: OwnedInvocation<*>) {
        synchronized(gate) {
            check(activeTask === invocation && thread === Thread.currentThread())
            publicationState = SlotPublicationState.Idle(publicationState.lastRevoked)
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
