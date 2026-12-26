package io.mazewall.portal.internal

import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalRecyclePolicy
import io.mazewall.portal.PortalRuntimeLimits
import io.mazewall.portal.PortalTenantContext
import io.mazewall.portal.spi.ProcessBrokerLifecycle
import java.time.Duration
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.logging.Level
import java.util.logging.Logger

internal sealed interface RecycleDecision {
    data object ReturnToPool : RecycleDecision

    data object Recycle : RecycleDecision
}

internal data class SlotLeaseState(
    val createdAtNanos: Long,
    val callsCompleted: Int = 0,
    val tenantId: String? = null,
    val lastUsedNanos: Long = createdAtNanos,
    val lastReturnedToIdleNanos: Long = createdAtNanos,
)

/**
 * Coordinates deterministic worker recycling ([PortalRecyclePolicy]) and pre-warmed
 * standby worker replenishment outside [io.mazewall.portal.PortalRestartBudget].
 */
internal class PortalRecycleCoordinator(
    private val limits: PortalRuntimeLimits,
    private val registries: BrokerRegistries,
    private val ownership: WorkerOwnership,
    private val rejectFailedAdmission: () -> Unit,
    private val spawnWorkerFn: () -> AcquiredWorker,
    private val getLifecycle: () -> ProcessBrokerLifecycle,
    private val logger: Logger,
    private val nanoClock: () -> Long = System::nanoTime,
) {
    private val policy: PortalRecyclePolicy = limits.recyclePolicy
    private val standbyCapacity: Int = limits.standbyWorkers
    private val standby: ArrayBlockingQueue<WorkerSlot>? =
        if (standbyCapacity > 0) ArrayBlockingQueue(standbyCapacity) else null
    private val slotStates = ConcurrentHashMap<WorkerSlot, SlotLeaseState>()
    private val refillScheduled = AtomicBoolean(false)
    private val waitingCallers = AtomicInteger(0)

    @Volatile private var elasticScaler: PortalElasticScaler? = null

    fun attachElasticScaler(scaler: PortalElasticScaler) {
        elasticScaler = scaler
    }

    fun onSlotPublished(slot: WorkerSlot) {
        val now = nanoClock()
        slotStates.putIfAbsent(slot, SlotLeaseState(createdAtNanos = now, lastReturnedToIdleNanos = now))
    }

    fun isIdleExpired(
        slot: WorkerSlot,
        nowNanos: Long,
        keepAliveNanos: Long,
    ): Boolean {
        val state = slotStates[slot] ?: return false
        return nowNanos - state.lastReturnedToIdleNanos >= keepAliveNanos
    }

    fun waitingCallersCount(): Int = waitingCallers.get()

    fun standbySize(): Int = standby?.size ?: 0

    fun activeNonStandbyLocked(): Int = registries.trackedSlots.size - standbySize()

    fun hasWorkerCapacityLocked(): Boolean = (activeNonStandbyLocked() + registries.provisionalSlots.size + ownership.inFlightSpawns.get()) < limits.workers

    fun isScaledToZeroLocked(): Boolean = limits.minWorkers == 0 && activeNonStandbyLocked() == 0

    fun drainExpiredStandbyLocked(
        nowNanos: Long,
        keepAliveNanos: Long,
    ): List<WorkerSlot> {
        val queue = standby ?: return emptyList()
        if (queue.isEmpty()) return emptyList()
        val candidates = ArrayList<WorkerSlot>(queue.size)
        queue.drainTo(candidates)
        val victims = ArrayList<WorkerSlot>(candidates.size)
        for (slot in candidates) {
            if (isIdleExpired(slot, nowNanos, keepAliveNanos)) {
                registries.trackedSlots.remove(slot)
                registries.retiringSlots.add(slot)
                onSlotRetired(slot)
                victims.add(slot)
            } else {
                queue.offer(slot)
            }
        }
        return victims
    }

    internal fun markReturnedToIdle(slot: WorkerSlot) {
        val now = nanoClock()
        slotStates.compute(slot) { _, existing ->
            (existing ?: SlotLeaseState(createdAtNanos = now)).copy(lastReturnedToIdleNanos = now)
        }
    }

    fun onSlotRetired(slot: WorkerSlot) {
        slotStates.remove(slot)
        standby?.remove(slot)
    }

    fun drainStandby() {
        val queue = standby ?: return
        val drained = ArrayList<WorkerSlot>()
        queue.drainTo(drained)
        drained.forEach { slotStates.remove(it) }
    }

    fun promoteStandbyIntoIdleIfNeeded(): Boolean {
        val queue = standby ?: return false
        val promoted = synchronized(registries.lifecycleGate) {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return@synchronized false
            if (registries.idle.remainingCapacity() == 0) return@synchronized false
            val activeNonStandby = registries.trackedSlots.size - queue.size
            if (activeNonStandby >= limits.workers) return@synchronized false
            val candidate = queue.poll() ?: return@synchronized false
            if (!registries.idle.offer(candidate)) {
                check(queue.offer(candidate)) { "standby queue rejected unpromoted worker rollback" }
                return@synchronized false
            }
            true
        }
        if (promoted) refillStandby()
        return promoted
    }

    /** Returns whether the pool or standby queue still has capacity needing a replacement worker. */
    fun needsReplacement(): Boolean = synchronized(registries.lifecycleGate) { needsReplacementLocked() }

    /** Caller must hold [BrokerRegistries.lifecycleGate]. */
    fun needsReplacementLocked(): Boolean {
        if (getLifecycle() != ProcessBrokerLifecycle.Running) return false
        val activeNonStandby = activeNonStandbyLocked()
        val needsActive =
            activeNonStandby < limits.workers &&
                registries.idle.remainingCapacity() > 0 &&
                (limits.minWorkers == limits.workers || activeNonStandby < limits.minWorkers || waitingCallers.get() > 0)
        val needsStandby = !isScaledToZeroLocked() && (standby?.remainingCapacity() ?: 0) > 0
        return needsActive || needsStandby
    }

    /** Places a freshly spawned replacement worker into `idle` or `standby` without overflowing either queue. */
    fun placeReplacement(acquired: AcquiredWorker): Boolean =
        synchronized(registries.lifecycleGate) {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return@synchronized false
            val activeNonStandby = registries.trackedSlots.size - (standby?.size ?: 0)
            val target =
                if (activeNonStandby < limits.workers && registries.idle.remainingCapacity() > 0) {
                    registries.idle
                } else {
                    standby?.takeIf { it.remainingCapacity() > 0 } ?: return@synchronized false
                }
            check(registries.provisionalSlots.remove(acquired.slot)) { "portal worker was not registered before publication" }
            registries.trackedSlots.add(acquired.slot)
            acquired.slot.direct
                ?.audit
                ?.markPublished()
            onSlotPublished(acquired.slot)
            check(target.offer(acquired.slot)) { "portal target queue rejected replacement worker" }
            true
        }

    fun refillStandby() {
        val queue = standby ?: return
        val shouldSchedule = synchronized(registries.lifecycleGate) {
            getLifecycle() == ProcessBrokerLifecycle.Running &&
                !isScaledToZeroLocked() &&
                queue.remainingCapacity() > 0 &&
                refillScheduled.compareAndSet(false, true)
        }
        if (!shouldSchedule) return
        try {
            ownership.maintenance.execute {
                var succeeded = false
                try {
                    succeeded = runStandbyRefill(queue)
                } finally {
                    refillScheduled.set(false)
                    val shouldContinue = synchronized(registries.lifecycleGate) {
                        succeeded &&
                            getLifecycle() == ProcessBrokerLifecycle.Running &&
                            !isScaledToZeroLocked() &&
                            queue.remainingCapacity() > 0
                    }
                    if (shouldContinue) refillStandby()
                }
            }
        } catch (closed: RejectedExecutionException) {
            refillScheduled.set(false)
            logger.log(Level.FINE, "portal standby refill skipped during shutdown", closed)
        }
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Log standby spawn Exceptions without terminating maintenance while letting fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun runStandbyRefill(queue: ArrayBlockingQueue<WorkerSlot>): Boolean {
        while (getLifecycle() == ProcessBrokerLifecycle.Running &&
            !synchronized(registries.lifecycleGate) { isScaledToZeroLocked() } &&
            queue.remainingCapacity() > 0
        ) {
            try {
                val fresh = spawnWorkerFn()
                val placed = placeReplacement(fresh)
                if (!placed) {
                    ownership.scheduleRecycle(fresh.slot, RecycleReason.DETERMINISTIC_RECYCLE)
                    return false
                }
                ownership.notifyWorkerStarted(fresh.startedLifecycle)
            } catch (failure: Exception) {
                logger.log(Level.WARNING, "failed to pre-warm standby portal worker", failure)
                return false
            }
        }
        return true
    }

    private fun failCheckoutNotStarted(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED, cause)

    fun checkoutWorker(deadline: Deadline): WorkerSlot {
        val requestedTenant = if (policy is PortalRecyclePolicy.TenantLease) {
            PortalTenantContext.currentTenant()
                ?: failCheckoutNotStarted("TenantLease requires an active PortalTenantContext tenant")
        } else {
            null
        }
        return try {
            var acquired: WorkerSlot? = null
            var remaining = deadline.remainingMillis()
            while (acquired == null && remaining > 0) {
                rejectFailedAdmission()
                if (ownership.isPoolDepletedInCooldown(deadline)) {
                    failCheckoutNotStarted("Portal worker restart budget cooldown active")
                }
                acquired = selectOrEvictWorker(requestedTenant, remaining.toLong())
                remaining = deadline.remainingMillis()
            }
            acquired ?: failCheckoutNotStarted("timed out waiting for an idle portal worker")
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            failCheckoutNotStarted("interrupted while waiting for an idle portal worker", interrupted)
        }
    }

    private fun selectOrEvictWorker(
        requestedTenant: String?,
        remainingMs: Long,
    ): WorkerSlot? {
        if (policy is PortalRecyclePolicy.Reuse && standby == null) {
            return pollReuseOrScaleOut(remainingMs)
        }
        val nowNanos = nanoClock()
        val picked = drainAndPick(requestedTenant, nowNanos)
        picked.evict.forEach { victim ->
            slotStates.remove(victim)
            ownership.scheduleRecycle(victim, RecycleReason.DETERMINISTIC_RECYCLE)
        }
        if (picked.refillStandby) refillStandby()
        if (picked.chosen != null) {
            bindOnCheckout(picked.chosen, requestedTenant, nowNanos)
            return picked.chosen
        }
        waitingCallers.incrementAndGet()
        return try {
            elasticScaler?.maybeScaleOut(requireIdleEmpty = policy !is PortalRecyclePolicy.TenantLease)
            awaitNextIdleSlot(requestedTenant, remainingMs)
        } finally {
            waitingCallers.decrementAndGet()
        }
    }

    private fun pollReuseOrScaleOut(remainingMs: Long): WorkerSlot? {
        val immediate = registries.idle.poll()
        if (immediate != null) return immediate
        waitingCallers.incrementAndGet()
        return try {
            elasticScaler?.maybeScaleOut()
            registries.idle.poll(minOf(remainingMs, BROKER_POLL_SLICE_MS.toLong()), TimeUnit.MILLISECONDS)
        } finally {
            waitingCallers.decrementAndGet()
        }
    }

    private fun drainAndPick(
        requestedTenant: String?,
        nowNanos: Long,
    ): CandidateSelection =
        synchronized(registries.lifecycleGate) {
            val candidates = ArrayList<WorkerSlot>(registries.idle.size)
            registries.idle.drainTo(candidates)
            val hasElasticHeadroom = hasWorkerCapacityLocked()
            val result = pickCandidate(candidates, requestedTenant, nowNanos, hasElasticHeadroom)
            result.putBack.forEach { slot -> registries.idle.offer(slot) }
            if (result.chosen == null && result.evict.isEmpty() && standby != null) {
                pollStandbySelection(standby, nowNanos)?.let { return@synchronized it }
            }
            result
        }

    private fun pollStandbySelection(
        queue: ArrayBlockingQueue<WorkerSlot>,
        nowNanos: Long,
    ): CandidateSelection? {
        val expiredStandby = ArrayList<WorkerSlot>()
        while (true) {
            val standbySlot = queue.poll() ?: break
            val state = slotStates.computeIfAbsent(standbySlot) { SlotLeaseState(createdAtNanos = nowNanos) }
            if (isTimeExpired(policy, state, nowNanos)) {
                registries.trackedSlots.remove(standbySlot)
                registries.retiringSlots.add(standbySlot)
                slotStates.remove(standbySlot)
                expiredStandby.add(standbySlot)
            } else {
                return CandidateSelection(standbySlot, expiredStandby, emptyList(), refillStandby = true)
            }
        }
        return if (expiredStandby.isNotEmpty()) {
            CandidateSelection(null, expiredStandby, emptyList(), refillStandby = true)
        } else {
            null
        }
    }

    private fun awaitNextIdleSlot(
        requestedTenant: String?,
        remainingMs: Long,
    ): WorkerSlot? {
        val waitSlot = registries.idle.poll(minOf(remainingMs, BROKER_POLL_SLICE_MS.toLong()), TimeUnit.MILLISECONDS) ?: return null
        val now = nanoClock()
        val action =
            synchronized(registries.lifecycleGate) {
                val state = slotStates.computeIfAbsent(waitSlot) { SlotLeaseState(createdAtNanos = now) }
                val timeExpired = isTimeExpired(policy, state, now)
                val tenantMismatch =
                    policy is PortalRecyclePolicy.TenantLease &&
                        state.tenantId != null &&
                        state.tenantId != requestedTenant
                when {
                    timeExpired -> {
                        slotStates.remove(waitSlot)
                        WaitSlotAction.RECYCLE
                    }
                    tenantMismatch && hasWorkerCapacityLocked() -> {
                        registries.idle.offer(waitSlot)
                        WaitSlotAction.PUT_BACK
                    }
                    tenantMismatch -> {
                        slotStates.remove(waitSlot)
                        WaitSlotAction.RECYCLE
                    }
                    else -> {
                        bindOnCheckout(waitSlot, requestedTenant, now)
                        WaitSlotAction.USE
                    }
                }
            }
        return when (action) {
            WaitSlotAction.USE -> waitSlot
            WaitSlotAction.PUT_BACK -> null
            WaitSlotAction.RECYCLE -> {
                ownership.scheduleRecycle(waitSlot, RecycleReason.DETERMINISTIC_RECYCLE)
                null
            }
        }
    }

    private enum class WaitSlotAction { USE, PUT_BACK, RECYCLE }

    private fun pickCandidate(
        candidates: List<WorkerSlot>,
        requestedTenant: String?,
        nowNanos: Long,
        hasElasticHeadroom: Boolean,
    ): CandidateSelection {
        if (candidates.isEmpty()) return CandidateSelection(null, emptyList(), emptyList())
        val accumulator = CandidateAccumulator(ArrayList(candidates.size))
        for (slot in candidates) {
            val state = slotStates.computeIfAbsent(slot) { SlotLeaseState(createdAtNanos = nowNanos) }
            classifyCandidate(policy, accumulator, slot, state, requestedTenant, nowNanos)
        }
        return accumulator.finish(policy, hasElasticHeadroom)
    }

    private fun bindOnCheckout(
        slot: WorkerSlot,
        requestedTenant: String?,
        nowNanos: Long,
    ) {
        if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) return
        slotStates.compute(slot) { _, existing ->
            if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) return@compute null
            val base = existing ?: SlotLeaseState(createdAtNanos = nowNanos)
            val boundTenant = if (policy is PortalRecyclePolicy.TenantLease && base.tenantId == null) requestedTenant else base.tenantId
            base.copy(tenantId = boundTenant, lastUsedNanos = nowNanos)
        }
    }

    fun releaseAfterCall(slot: WorkerSlot) {
        val decision = onCallCompleted(slot)
        when (decision) {
            RecycleDecision.ReturnToPool -> {
                ownership.returnToPoolOrDestroy(slot)
            }
            RecycleDecision.Recycle -> {
                slotStates.remove(slot)
                ownership.scheduleRecycle(slot, RecycleReason.DETERMINISTIC_RECYCLE)
            }
        }
    }

    internal fun onCallCompleted(
        slot: WorkerSlot,
        nowNanos: Long = nanoClock(),
    ): RecycleDecision {
        if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) {
            return RecycleDecision.Recycle
        }
        val updated = slotStates.compute(slot) { _, existing ->
            if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) return@compute null
            val base = existing ?: SlotLeaseState(createdAtNanos = nowNanos)
            base.copy(callsCompleted = base.callsCompleted + 1, lastUsedNanos = nowNanos)
        } ?: return RecycleDecision.Recycle
        return evaluateDecision(policy, updated, nowNanos)
    }
}

private data class CandidateSelection(
    val chosen: WorkerSlot?,
    val evict: List<WorkerSlot>,
    val putBack: List<WorkerSlot>,
    val refillStandby: Boolean = false,
)

private class CandidateAccumulator(
    private val rest: ArrayList<WorkerSlot>,
) {
    var matched: WorkerSlot? = null
    var unbound: WorkerSlot? = null
    var expiredVictim: WorkerSlot? = null

    fun recordExpired(slot: WorkerSlot) {
        if (expiredVictim == null) expiredVictim = slot else rest.add(slot)
    }

    fun recordTenantCandidate(
        slot: WorkerSlot,
        state: SlotLeaseState,
        requestedTenant: String?,
    ) {
        when {
            matched == null && requestedTenant != null && state.tenantId == requestedTenant -> matched = slot
            unbound == null && state.tenantId == null -> unbound = slot
            else -> rest.add(slot)
        }
    }

    fun recordReusableCandidate(slot: WorkerSlot) {
        if (matched == null) matched = slot else rest.add(slot)
    }

    fun finish(
        policy: PortalRecyclePolicy,
        hasElasticHeadroom: Boolean,
    ): CandidateSelection {
        val localMatched = matched
        val localUnbound = unbound
        val chosen = localMatched ?: localUnbound
        if (localMatched != null && localUnbound != null) rest.add(localUnbound)
        val evict =
            when {
                expiredVictim != null -> expiredVictim
                chosen == null && !hasElasticHeadroom && policy is PortalRecyclePolicy.TenantLease && rest.isNotEmpty() -> rest.removeAt(0)
                else -> null
            }
        return CandidateSelection(chosen, listOfNotNull(evict), rest)
    }
}

private fun evaluateDecision(
    policy: PortalRecyclePolicy,
    state: SlotLeaseState,
    nowNanos: Long,
): RecycleDecision =
    when (policy) {
        PortalRecyclePolicy.Reuse -> RecycleDecision.ReturnToPool
        PortalRecyclePolicy.OneShot -> RecycleDecision.Recycle
        is PortalRecyclePolicy.MaxCalls -> if (state.callsCompleted >= policy.maxCalls) RecycleDecision.Recycle else RecycleDecision.ReturnToPool
        is PortalRecyclePolicy.MaxUptime ->
            if (nowNanos - state.createdAtNanos >= policy.maxUptime.toNanosSaturated()) RecycleDecision.Recycle else RecycleDecision.ReturnToPool
        is PortalRecyclePolicy.TenantLease -> RecycleDecision.ReturnToPool
    }

private fun isTimeExpired(
    policy: PortalRecyclePolicy,
    state: SlotLeaseState,
    nowNanos: Long,
): Boolean =
    when (policy) {
        PortalRecyclePolicy.Reuse,
        PortalRecyclePolicy.OneShot,
        is PortalRecyclePolicy.MaxCalls,
        -> false
        is PortalRecyclePolicy.MaxUptime -> nowNanos - state.createdAtNanos >= policy.maxUptime.toNanosSaturated()
        is PortalRecyclePolicy.TenantLease -> nowNanos - state.lastUsedNanos >= policy.idleTimeout.toNanosSaturated()
    }

private fun classifyCandidate(
    policy: PortalRecyclePolicy,
    accumulator: CandidateAccumulator,
    slot: WorkerSlot,
    state: SlotLeaseState,
    requestedTenant: String?,
    nowNanos: Long,
) {
    if (isTimeExpired(policy, state, nowNanos)) {
        accumulator.recordExpired(slot)
        return
    }
    when (policy) {
        is PortalRecyclePolicy.TenantLease -> accumulator.recordTenantCandidate(slot, state, requestedTenant)
        PortalRecyclePolicy.Reuse,
        PortalRecyclePolicy.OneShot,
        is PortalRecyclePolicy.MaxCalls,
        is PortalRecyclePolicy.MaxUptime,
        -> accumulator.recordReusableCandidate(slot)
    }
}

internal fun Duration.toNanosSaturated(): Long =
    try {
        toNanos()
    } catch (_: ArithmeticException) {
        Long.MAX_VALUE
    }
