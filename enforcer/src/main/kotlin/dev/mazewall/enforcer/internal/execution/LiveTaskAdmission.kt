package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict
import dev.mazewall.enforcer.internal.supervisor.LiveObservationRequest
import dev.mazewall.platform.engine.LiveRead
import dev.mazewall.platform.engine.LiveSnapshot
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.TaskLease
import dev.mazewall.platform.lifecycle.Tid

internal class LiveTaskAdmission(
    private val domain: OwnedDomain,
    private val lock: Any,
    private val liveWorkers: LiveWorkers,
    private val pending: MutableSet<OwnedInvocation<*>>,
    private val scoping: FrozenStackScoping,
    private val native: NativeEngine,
    private val isReady: () -> Boolean,
    private val helperPlanProvider: () -> PreparedHelperReadPlan?,
) {
    internal fun claimLiveTask(invocation: OwnedInvocation<*>): LiveWorkerSlot =
        synchronized(lock) {
            val slot = liveWorkers.currentSlot()
            val validClaim = invocation.belongsTo(domain) &&
                pending.contains(invocation) &&
                isReady() &&
                slot != null &&
                slot.worker === RuntimeWorkerContext.liveWorker &&
                slot.activeTask == null
            check(validClaim) { "Live invocation was not admitted on its registered worker" }
            slot.activeTask = invocation
            slot
        }

    internal fun publishLiveTask(
        slot: LiveWorkerSlot,
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ) {
        synchronized(lock) {
            val live = scoping as FrozenStackScoping.Live
            val validWorker = invocation.belongsTo(domain) &&
                liveWorkers.owns(slot) &&
                slot.thread === Thread.currentThread() &&
                slot.activeTask === invocation &&
                slot.worker === lease.worker
            val validLease = lease.worker === RuntimeWorkerContext.liveWorker &&
                lease.worker.owner === live.bootstrap.sealed &&
                lease.worker.enrollment === live.bootstrap.enrollment &&
                slot.tid == lease.worker.tid &&
                !slot.hasPublication() &&
                !slot.hasCleanup()
            check(validWorker && validLease) { "Live task publication was revoked or differs from its original owner" }
            // Retain the exact owned lease before any allocation or admission check can fail.
            slot.retainCleanup(invocation, lease)
            check(isReady() && pending.contains(invocation) && slot.endpoint !is LiveEndpointState.Lost) {
                "Live task publication was revoked"
            }
            slot.publishRetained(invocation, lease)
        }
    }

    internal fun registerLiveCleanup(
        slot: LiveWorkerSlot,
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ) {
        synchronized(lock) {
            check(liveWorkers.owns(slot) && slot.activeTask === invocation && slot.worker === lease.worker && !slot.hasPublication())
            check(!slot.hasCleanup())
            slot.retainCleanup(invocation, lease)
        }
    }

    internal fun observeLiveTask(
        endpoint: LiveObservationEndpoint,
        tid: Int,
    ): Boolean {
        val claim = claimLiveObservation(endpoint, tid) ?: return false
        val lease = claim.lease
        val first = firstLiveSnapshot(lease) ?: return false
        return secondLiveSnapshot(lease, first) != null && isCurrentLiveObservation(endpoint, claim)
    }

    internal fun authorizeLiveTask(
        endpoint: LiveObservationEndpoint,
        request: LiveObservationRequest,
    ): LiveAuthorizationVerdict {
        val claimAndPlan = claimLiveAuthorization(endpoint, request.tid) ?: return LiveAuthorizationVerdict.Deny
        val (claim, plan, live) = claimAndPlan
        return LiveTaskAuthorizer.authorize(
            request = request,
            lease = claim.lease,
            bootstrap = live.bootstrap,
            plan = plan,
            native = native,
            firstSnapshot = ::firstLiveSnapshot,
            secondSnapshot = ::secondLiveSnapshot,
            isCurrent = { isCurrentLiveObservation(endpoint, claim) },
        )
    }

    private fun secondLiveSnapshot(
        lease: TaskLease,
        first: LiveSnapshot,
    ): LiveSnapshot? {
        val second = (
            lease.worker.owner.capability
            .copy(lease, first.invocation) as? LiveRead.Available
        )?.snapshot
        return if (second != null && sameLiveSnapshots(lease, first, second)) second else null
    }

    private fun claimLiveAuthorization(
        endpoint: LiveObservationEndpoint,
        tid: Int,
    ): Triple<LiveTaskPublication, PreparedHelperReadPlan, FrozenStackScoping.Live>? =
        synchronized(lock) {
            val claim = claimLiveObservationUnderGate(endpoint, tid)
            val plan = helperPlanProvider()
            val live = scoping as? FrozenStackScoping.Live
            if (claim != null && plan != null && live != null) Triple(claim, plan, live) else null
        }

    private fun firstLiveSnapshot(lease: TaskLease): LiveSnapshot? {
        val first = (
            lease.worker.owner.capability
            .copy(lease) as? LiveRead.Available
        )?.snapshot
        return if (first != null && first.task === lease && (scoping as FrozenStackScoping.Live).bootstrap.matchesObservation(first)) first else null
    }

    private fun claimLiveObservation(
        endpoint: LiveObservationEndpoint,
        tid: Int,
    ): LiveTaskPublication? = synchronized(lock) { claimLiveObservationUnderGate(endpoint, tid) }

    private fun claimLiveObservationUnderGate(
        endpoint: LiveObservationEndpoint,
        tid: Int,
    ): LiveTaskPublication? {
        val slot = endpoint.slot
        val current = isReady() && liveWorkers.owns(slot) && slot.tid == Tid(tid)
        return if (current) slot.claimPublication(endpoint) else null
    }

    private fun sameLiveSnapshots(
        lease: TaskLease,
        first: LiveSnapshot,
        second: LiveSnapshot,
    ): Boolean =
        second.task === lease &&
            first.invocation == second.invocation &&
            first.publication == second.publication &&
            first.binding == second.binding &&
            first.frames == second.frames

    private fun isCurrentLiveObservation(
        endpoint: LiveObservationEndpoint,
        claim: LiveTaskPublication,
    ): Boolean = synchronized(lock) { isCurrentLiveObservationUnderGate(endpoint, claim) }

    private fun isCurrentLiveObservationUnderGate(
        endpoint: LiveObservationEndpoint,
        claim: LiveTaskPublication,
    ): Boolean = isReady() && endpoint.slot.isCurrentPublication(endpoint, claim)

    internal fun revokeLiveTask(
        slot: LiveWorkerSlot,
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ) {
        synchronized(lock) {
            check(liveWorkers.owns(slot) && slot.activeTask === invocation)
            if (slot.hasPublication()) {
                check(slot.publishedMatches(invocation, lease)) { "Live task publication belongs to another lease" }
                slot.revokePublication()
            } else if (!slot.revokedMatches(invocation, lease) && !slot.cleanupMatches(invocation, lease)) {
                check(canRetainCleanup(slot, invocation, lease)) { "Live task cleanup does not match its original lease" }
                slot.retainCleanup(invocation, lease)
            }
        }
    }

    private fun canRetainCleanup(
        slot: LiveWorkerSlot,
        invocation: OwnedInvocation<*>,
        lease: TaskLease,
    ): Boolean {
        val originalWorker = slot.thread === Thread.currentThread() && slot.worker === lease.worker
        val noConflict = !slot.hasCleanup() && !slot.wasRevokedFor(invocation)
        return originalWorker && noConflict && invocation.retainsLiveLease(lease)
    }
}
