package dev.mazewall.portal.internal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalRecyclePolicy
import dev.mazewall.portal.PortalRecycleReason
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalTenantContext
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import java.time.Duration
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.LockSupport
import java.util.logging.Level
import java.util.logging.Logger

private const val MAX_CAUSE_INSPECT_DEPTH = 16
private const val NO_REGISTRY_PUTBACK_PARK_MS = 5L

private fun hasInterruptedCause(failure: Throwable): Boolean {
    var current: Throwable? = failure
    var depth = 0
    while (current != null && depth < MAX_CAUSE_INSPECT_DEPTH) {
        if (current is InterruptedException) return true
        current = current.cause
        depth++
    }
    return false
}

internal sealed interface RecycleDecision {
    data object ReturnToPool : RecycleDecision

    data class Recycle(
        val reason: PortalRecycleReason? = null,
    ) : RecycleDecision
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
 * standby worker replenishment outside [dev.mazewall.portal.PortalRestartBudget].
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
    private val counters: PortalLifecycleCounters = PortalLifecycleCounters(),
) {
    private val policy: PortalRecyclePolicy = limits.recyclePolicy
    private val standbyCapacity: Int = limits.standbyWorkers
    private val standby: ArrayBlockingQueue<WorkerSlot>? =
        if (standbyCapacity > 0) ArrayBlockingQueue(standbyCapacity) else null
    private val slotStates = ConcurrentHashMap<WorkerSlot, SlotLeaseState>()
    private val refillScheduled = AtomicBoolean(false)
    private val waitingCallers = AtomicInteger(0)

    @Volatile private var elasticScaler: PortalElasticScaler? = null

    @Volatile private var handleRegistry: BrokerHandleRegistry? = null

    fun attachElasticScaler(scaler: PortalElasticScaler) {
        elasticScaler = scaler
    }

    fun attachHandleRegistry(registry: BrokerHandleRegistry) {
        handleRegistry = registry
    }

    fun tenantOf(slot: WorkerSlot): String? = slotStates[slot]?.tenantId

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
        if (promoted) {
            handleRegistry?.signalSlotStateChanged(poolStateChanged = true)
            counters.recordStandbyHit()
            refillStandby()
        }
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
    fun placeReplacement(acquired: AcquiredWorker): Boolean {
        acquired.slot.direct
            ?.audit
            ?.markPublished()
        val placed =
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
                onSlotPublished(acquired.slot)
                handleRegistry?.registerEpoch(acquired.slot)
                check(target.offer(acquired.slot)) { "portal target queue rejected replacement worker" }
                true
            }
        if (placed) {
            handleRegistry?.signalSlotStateChanged(poolStateChanged = true)
        }
        return placed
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
                if (isExpectedShutdownFailure(getLifecycle(), failure)) {
                    logger.log(Level.FINE, "standby portal worker pre-warm cancelled during shutdown", failure)
                } else {
                    logger.log(Level.WARNING, "failed to pre-warm standby portal worker", failure)
                }
                return false
            }
        }
        return true
    }

    fun checkoutWorker(deadline: Deadline): WorkerSlot {
        val requestedTenant = if (policy is PortalRecyclePolicy.TenantLease) {
            PortalTenantContext.currentTenant()
                ?: failCheckoutNotStarted("TenantLease requires an active PortalTenantContext tenant")
        } else {
            null
        }
        return try {
            var acquired: WorkerSlot? = null
            var missRecorded = false
            var remaining = deadline.remainingMillis()
            while (acquired == null && remaining > 0) {
                rejectFailedAdmission()
                if (ownership.isPoolDepletedInCooldown(deadline)) {
                    throw PortalCallException(
                        "Portal worker restart budget cooldown active",
                        PortalInvocationEvidence.NOT_STARTED,
                    ).apply { retryableNotStarted = true }
                }
                acquired = selectOrEvictWorker(requestedTenant, remaining.toLong())
                if (acquired == null && standby != null && standby.isEmpty() && !missRecorded) {
                    counters.recordStandbyMiss()
                    missRecorded = true
                }
                remaining = deadline.remainingMillis()
            }
            acquired ?: throw dev.mazewall.portal.PortalTimeoutException(
                "timed out waiting for an idle portal worker",
                PortalInvocationEvidence.NOT_STARTED,
            )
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
        val observedPoolVersion = handleRegistry?.currentSignalVersion(SlotSignalChannel.POOL) ?: 0L
        val nowNanos = nanoClock()
        val picked = drainAndPick(requestedTenant, nowNanos)
        if (picked.putBack.isNotEmpty()) {
            handleRegistry?.signalSlotStateChanged(poolStateChanged = false)
        }
        picked.evict.forEach { victim ->
            slotStates.remove(victim.slot)
            counters.recordDeterministicRecycle(victim.reason)
            ownership.scheduleRecycle(victim.slot, RecycleReason.DETERMINISTIC_RECYCLE)
        }
        if (picked.standbyHit) counters.recordStandbyHit()
        if (picked.refillStandby) refillStandby()
        if (picked.chosen != null) {
            bindSlotOnCheckout(picked.chosen, requestedTenant, nowNanos, getLifecycle, registries, slotStates, policy)
            return picked.chosen
        }
        waitingCallers.incrementAndGet()
        return try {
            elasticScaler?.maybeScaleOut(requireIdleEmpty = policy !is PortalRecyclePolicy.TenantLease)
            if (picked.evict.isEmpty() && picked.putBack.isNotEmpty()) {
                awaitPoolStateChange(handleRegistry, observedPoolVersion, remainingMs)
                null
            } else {
                awaitNextIdleSlot(requestedTenant, remainingMs, observedPoolVersion)
            }
        } finally {
            waitingCallers.decrementAndGet()
        }
    }

    private fun pollReuseOrScaleOut(remainingMs: Long): WorkerSlot? {
        val immediate =
            if (handleRegistry?.hasAnyPinnedWaiters() == true) {
                pollPreferringUnawaitedIdleSlot(registries, handleRegistry)
            } else {
                registries.idle.poll()
            }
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
            val result = pickCandidateSlot(candidates, slotStates, policy, requestedTenant, nowNanos, hasElasticHeadroom, handleRegistry)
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
        val expiredStandby = ArrayList<EvictedCandidate>()
        while (true) {
            val standbySlot = queue.poll() ?: break
            val state = slotStates.computeIfAbsent(standbySlot) { SlotLeaseState(createdAtNanos = nowNanos) }
            val expiredReason = timeExpirationReason(policy, state, nowNanos)
            if (expiredReason != null) {
                registries.trackedSlots.remove(standbySlot)
                registries.retiringSlots.add(standbySlot)
                slotStates.remove(standbySlot)
                expiredStandby.add(EvictedCandidate(standbySlot, expiredReason))
            } else {
                return CandidateSelection(standbySlot, expiredStandby, emptyList(), refillStandby = true, standbyHit = true)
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
        observedPoolVersion: Long,
    ): WorkerSlot? {
        val waitSlot = registries.idle.poll(minOf(remainingMs, BROKER_POLL_SLICE_MS.toLong()), TimeUnit.MILLISECONDS) ?: return null
        val now = nanoClock()
        val action =
            synchronized(registries.lifecycleGate) {
                val state = slotStates.computeIfAbsent(waitSlot) { SlotLeaseState(createdAtNanos = now) }
                val pinned = handleRegistry.slotHasActiveHandles(waitSlot)
                val expiredReason = if (pinned) null else timeExpirationReason(policy, state, now)
                val tenantMismatch =
                    policy is PortalRecyclePolicy.TenantLease &&
                        state.tenantId != null &&
                        state.tenantId != requestedTenant
                when {
                    expiredReason != null -> {
                        slotStates.remove(waitSlot)
                        WaitSlotAction.Recycle(expiredReason)
                    }
                    tenantMismatch && (pinned || hasWorkerCapacityLocked()) -> {
                        registries.idle.offer(waitSlot)
                        WaitSlotAction.PutBack
                    }
                    tenantMismatch -> {
                        slotStates.remove(waitSlot)
                        WaitSlotAction.Recycle(PortalRecycleReason.TENANT_EVICTION)
                    }
                    else -> {
                        bindSlotOnCheckout(waitSlot, requestedTenant, now, getLifecycle, registries, slotStates, policy)
                        WaitSlotAction.Use
                    }
                }
            }
        return when (action) {
            WaitSlotAction.Use -> waitSlot
            WaitSlotAction.PutBack -> {
                handleRegistry?.signalSlotStateChanged(poolStateChanged = false)
                awaitPoolStateChange(handleRegistry, observedPoolVersion, remainingMs)
                null
            }
            is WaitSlotAction.Recycle -> {
                counters.recordDeterministicRecycle(action.reason)
                ownership.scheduleRecycle(waitSlot, RecycleReason.DETERMINISTIC_RECYCLE)
                null
            }
        }
    }

    private sealed interface WaitSlotAction {
        data object Use : WaitSlotAction

        data object PutBack : WaitSlotAction

        data class Recycle(
            val reason: PortalRecycleReason,
        ) : WaitSlotAction
    }

    fun releaseAfterCall(slot: WorkerSlot) {
        applySlotRecycleDecision(slot, onCallCompleted(slot), slotStates, counters, ownership)
    }

    /** Evaluates deferred `MaxCalls`/`MaxUptime` recycle once `HANDLE_RELEASE` unpins [slot], without incrementing call count. */
    fun releaseAfterHandleRelease(slot: WorkerSlot) {
        val decision =
            if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) {
                RecycleDecision.Recycle(reason = null)
            } else if (handleRegistry.slotHasActiveHandles(slot)) {
                RecycleDecision.ReturnToPool
            } else {
                val state = slotStates[slot]
                if (state == null) RecycleDecision.ReturnToPool else evaluateDecision(policy, state, nanoClock())
            }
        applySlotRecycleDecision(slot, decision, slotStates, counters, ownership)
    }

    internal fun onCallCompleted(
        slot: WorkerSlot,
        nowNanos: Long = nanoClock(),
    ): RecycleDecision {
        if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) {
            return RecycleDecision.Recycle(reason = null)
        }
        val updated = slotStates.compute(slot) { _, existing ->
            if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) return@compute null
            val base = existing ?: SlotLeaseState(createdAtNanos = nowNanos)
            base.copy(callsCompleted = base.callsCompleted + 1, lastUsedNanos = nowNanos)
        } ?: return RecycleDecision.Recycle(reason = null)
        return if (handleRegistry.slotHasActiveHandles(slot)) {
            RecycleDecision.ReturnToPool
        } else {
            evaluateDecision(policy, updated, nowNanos)
        }
    }
}

private fun BrokerHandleRegistry?.slotHasActiveHandles(slot: WorkerSlot): Boolean = this?.hasActiveHandles(slot.workerEpoch) == true

private fun BrokerHandleRegistry?.slotHasPinnedWaiters(slot: WorkerSlot): Boolean = (this?.pinnedWaiterCount(slot.workerEpoch) ?: 0) > 0

private fun isExpectedShutdownFailure(
    lifecycle: ProcessBrokerLifecycle,
    failure: Exception,
): Boolean =
    lifecycle == ProcessBrokerLifecycle.Closing ||
        lifecycle == ProcessBrokerLifecycle.Closed ||
        Thread.currentThread().isInterrupted ||
        hasInterruptedCause(failure)

private fun failCheckoutNotStarted(
    message: String,
    cause: Throwable? = null,
): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED, cause)

private fun awaitPoolStateChange(
    handleRegistry: BrokerHandleRegistry?,
    observedPoolVersion: Long,
    remainingMs: Long,
) {
    if (remainingMs <= 0L) return
    val sliceMs = minOf(remainingMs, BROKER_POLL_SLICE_MS.toLong())
    if (handleRegistry != null) {
        handleRegistry.awaitSlotSignal(observedPoolVersion, TimeUnit.MILLISECONDS.toNanos(sliceMs), SlotSignalChannel.POOL)
    } else {
        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(minOf(sliceMs, NO_REGISTRY_PUTBACK_PARK_MS)))
        if (Thread.interrupted()) throw InterruptedException("interrupted while waiting for portal worker pool change")
    }
}

private fun pollPreferringUnawaitedIdleSlot(
    registries: BrokerRegistries,
    handleRegistry: BrokerHandleRegistry?,
): WorkerSlot? {
    var putBackAny = false
    val chosen =
        synchronized(registries.lifecycleGate) {
            if (registries.idle.isEmpty()) return@synchronized null
            val candidates = ArrayList<WorkerSlot>(registries.idle.size)
            registries.idle.drainTo(candidates)
            val picked = candidates.firstOrNull { !handleRegistry.slotHasPinnedWaiters(it) } ?: candidates.firstOrNull()
            for (slot in candidates) {
                if (slot !== picked) {
                    registries.idle.offer(slot)
                    putBackAny = true
                }
            }
            picked
        }
    if (putBackAny) handleRegistry?.signalSlotStateChanged(poolStateChanged = false)
    return chosen
}

private fun pickCandidateSlot(
    candidates: List<WorkerSlot>,
    slotStates: ConcurrentHashMap<WorkerSlot, SlotLeaseState>,
    policy: PortalRecyclePolicy,
    requestedTenant: String?,
    nowNanos: Long,
    hasElasticHeadroom: Boolean,
    handleRegistry: BrokerHandleRegistry?,
): CandidateSelection {
    if (candidates.isEmpty()) return CandidateSelection(null, emptyList(), emptyList())
    val accumulator = CandidateAccumulator(ArrayList(candidates.size))
    for (slot in candidates) {
        val state = slotStates.computeIfAbsent(slot) { SlotLeaseState(createdAtNanos = nowNanos) }
        classifyCandidate(
            policy = policy,
            accumulator = accumulator,
            slot = slot,
            state = state,
            requestedTenant = requestedTenant,
            nowNanos = nowNanos,
            pinned = handleRegistry.slotHasActiveHandles(slot),
            hasPinnedWaiters = handleRegistry.slotHasPinnedWaiters(slot),
        )
    }
    return accumulator.finish(policy, hasElasticHeadroom)
}

private fun bindSlotOnCheckout(
    slot: WorkerSlot,
    requestedTenant: String?,
    nowNanos: Long,
    getLifecycle: () -> ProcessBrokerLifecycle,
    registries: BrokerRegistries,
    slotStates: ConcurrentHashMap<WorkerSlot, SlotLeaseState>,
    policy: PortalRecyclePolicy,
) {
    if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) return
    slotStates.compute(slot) { _, existing ->
        if (getLifecycle() != ProcessBrokerLifecycle.Running || slot !in registries.trackedSlots) return@compute null
        val base = existing ?: SlotLeaseState(createdAtNanos = nowNanos)
        val boundTenant = if (policy is PortalRecyclePolicy.TenantLease && base.tenantId == null) requestedTenant else base.tenantId
        base.copy(tenantId = boundTenant, lastUsedNanos = nowNanos)
    }
}

private fun applySlotRecycleDecision(
    slot: WorkerSlot,
    decision: RecycleDecision,
    slotStates: ConcurrentHashMap<WorkerSlot, SlotLeaseState>,
    counters: PortalLifecycleCounters,
    ownership: WorkerOwnership,
) {
    when (decision) {
        RecycleDecision.ReturnToPool -> {
            ownership.returnToPoolOrDestroy(slot)
        }
        is RecycleDecision.Recycle -> {
            slotStates.remove(slot)
            decision.reason?.let(counters::recordDeterministicRecycle)
            ownership.scheduleRecycle(slot, RecycleReason.DETERMINISTIC_RECYCLE)
        }
    }
}

private data class EvictedCandidate(
    val slot: WorkerSlot,
    val reason: PortalRecycleReason,
)

private data class CandidateSelection(
    val chosen: WorkerSlot?,
    val evict: List<EvictedCandidate>,
    val putBack: List<WorkerSlot>,
    val refillStandby: Boolean = false,
    val standbyHit: Boolean = false,
)

private class CandidateAccumulator(
    private val rest: ArrayList<WorkerSlot>,
) {
    private val pinnedPutBack = ArrayList<WorkerSlot>()
    var matched: WorkerSlot? = null
    var matchedHasPinnedWaiters: Boolean = false
    var unbound: WorkerSlot? = null
    var expiredVictim: EvictedCandidate? = null

    fun recordExpired(
        slot: WorkerSlot,
        reason: PortalRecycleReason,
    ) {
        if (expiredVictim == null) expiredVictim = EvictedCandidate(slot, reason) else rest.add(slot)
    }

    fun recordTenantCandidate(
        slot: WorkerSlot,
        state: SlotLeaseState,
        requestedTenant: String?,
        pinned: Boolean,
        hasPinnedWaiters: Boolean,
    ) {
        when {
            requestedTenant != null && state.tenantId == requestedTenant -> recordPreferredMatch(slot, pinned, hasPinnedWaiters)
            unbound == null && state.tenantId == null -> unbound = slot
            pinned -> pinnedPutBack.add(slot)
            else -> rest.add(slot)
        }
    }

    fun recordReusableCandidate(
        slot: WorkerSlot,
        pinned: Boolean,
        hasPinnedWaiters: Boolean,
    ) {
        recordPreferredMatch(slot, pinned, hasPinnedWaiters)
    }

    private fun recordPreferredMatch(
        slot: WorkerSlot,
        pinned: Boolean,
        hasPinnedWaiters: Boolean,
    ) {
        val current = matched
        when {
            current == null -> {
                matched = slot
                matchedHasPinnedWaiters = hasPinnedWaiters
            }
            matchedHasPinnedWaiters && !hasPinnedWaiters -> {
                matched = slot
                matchedHasPinnedWaiters = false
                pinnedPutBack.add(current)
            }
            pinned -> pinnedPutBack.add(slot)
            else -> rest.add(slot)
        }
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
                chosen == null && !hasElasticHeadroom && policy is PortalRecyclePolicy.TenantLease && rest.isNotEmpty() ->
                    EvictedCandidate(rest.removeAt(0), PortalRecycleReason.TENANT_EVICTION)
                else -> null
            }
        if (pinnedPutBack.isNotEmpty()) rest.addAll(pinnedPutBack)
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
        PortalRecyclePolicy.OneShot -> RecycleDecision.Recycle(PortalRecycleReason.ONE_SHOT)
        is PortalRecyclePolicy.MaxCalls ->
            if (state.callsCompleted >= policy.maxCalls) {
                RecycleDecision.Recycle(PortalRecycleReason.MAX_CALLS)
            } else {
                RecycleDecision.ReturnToPool
            }
        is PortalRecyclePolicy.MaxUptime ->
            if (nowNanos - state.createdAtNanos >= policy.maxUptime.toNanosSaturated()) {
                RecycleDecision.Recycle(PortalRecycleReason.MAX_UPTIME)
            } else {
                RecycleDecision.ReturnToPool
            }
        is PortalRecyclePolicy.TenantLease -> RecycleDecision.ReturnToPool
    }

private fun timeExpirationReason(
    policy: PortalRecyclePolicy,
    state: SlotLeaseState,
    nowNanos: Long,
): PortalRecycleReason? =
    when (policy) {
        PortalRecyclePolicy.Reuse,
        PortalRecyclePolicy.OneShot,
        is PortalRecyclePolicy.MaxCalls,
        -> null
        is PortalRecyclePolicy.MaxUptime ->
            if (nowNanos - state.createdAtNanos >= policy.maxUptime.toNanosSaturated()) PortalRecycleReason.MAX_UPTIME else null
        is PortalRecyclePolicy.TenantLease ->
            if (nowNanos - state.lastUsedNanos >= policy.idleTimeout.toNanosSaturated()) PortalRecycleReason.TENANT_IDLE else null
    }

private fun classifyCandidate(
    policy: PortalRecyclePolicy,
    accumulator: CandidateAccumulator,
    slot: WorkerSlot,
    state: SlotLeaseState,
    requestedTenant: String?,
    nowNanos: Long,
    pinned: Boolean,
    hasPinnedWaiters: Boolean,
) {
    val expiredReason = if (pinned) null else timeExpirationReason(policy, state, nowNanos)
    if (expiredReason != null) {
        accumulator.recordExpired(slot, expiredReason)
        return
    }
    when (policy) {
        is PortalRecyclePolicy.TenantLease -> accumulator.recordTenantCandidate(slot, state, requestedTenant, pinned, hasPinnedWaiters)
        PortalRecyclePolicy.Reuse,
        PortalRecyclePolicy.OneShot,
        is PortalRecyclePolicy.MaxCalls,
        is PortalRecyclePolicy.MaxUptime,
        -> accumulator.recordReusableCandidate(slot, pinned, hasPinnedWaiters)
    }
}

internal fun Duration.toNanosSaturated(): Long =
    try {
        toNanos()
    } catch (_: ArithmeticException) {
        Long.MAX_VALUE
    }
