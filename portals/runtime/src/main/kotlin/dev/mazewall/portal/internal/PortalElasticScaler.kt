package dev.mazewall.portal.internal

import dev.mazewall.portal.PortalRecycleReason
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.SlotRetirementReason
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Level

private const val MIN_SWEEP_INTERVAL_MS = 25L
private const val MAX_SWEEP_INTERVAL_MS = 1_000L

/**
 * Coordinates elastic `minWorkers..workers` on-demand scale-out and periodic idle worker
 * reclamation without touching [dev.mazewall.portal.PortalRestartBudget] or crash diagnostics.
 */
internal class PortalElasticScaler(
    private val limits: PortalRuntimeLimits,
    private val registries: BrokerRegistries,
    private val ownership: WorkerOwnership,
    private val recycleCoordinator: PortalRecycleCoordinator,
    private val nanoClock: () -> Long = System::nanoTime,
    private val counters: PortalLifecycleCounters = PortalLifecycleCounters(),
    private val spawnFromZeroFn: () -> AcquiredWorker = ownership::spawnWorker,
    private val hasActiveHandles: (Int) -> Boolean = { false },
) {
    private val closed = AtomicBoolean(false)
    private val sweepFuture = AtomicReference<ScheduledFuture<*>?>(null)

    fun start() {
        if (limits.minWorkers >= limits.workers || closed.get()) return
        val intervalMs = sweepIntervalMillis()
        try {
            val future = ownership.maintenance.scheduleWithFixedDelay(
                ::reapIdleWorkers,
                intervalMs,
                intervalMs,
                TimeUnit.MILLISECONDS,
            )
            val previous = sweepFuture.getAndSet(future)
            previous?.cancel(false)
            if (closed.get()) future.cancel(false)
        } catch (rejected: RejectedExecutionException) {
            ownership.logger.log(Level.FINE, "elastic idle-reap sweep skipped during shutdown", rejected)
        }
    }

    fun stop() {
        closed.set(true)
        sweepFuture.getAndSet(null)?.cancel(false)
    }

    fun maybeScaleOut(requireIdleEmpty: Boolean = true) {
        if (limits.minWorkers >= limits.workers || closed.get()) return
        val cooldownActive = ownership.isRestartCooldownActive(nanoClock())
        if (cooldownActive) return
        val shouldSpawn = synchronized(registries.lifecycleGate) { reserveScaleOutSlotLocked(requireIdleEmpty) }
        if (!shouldSpawn) return
        try {
            ownership.maintenance.execute { runScaleOutSpawn(requireIdleEmpty) }
        } catch (rejected: RejectedExecutionException) {
            ownership.inFlightSpawns.decrementAndGet()
            ownership.logger.log(Level.FINE, "elastic scale-out skipped during shutdown", rejected)
        }
    }

    private fun reserveScaleOutSlotLocked(requireIdleEmpty: Boolean): Boolean {
        val waiting = recycleCoordinator.waitingCallersCount()
        val inFlight = ownership.inFlightSpawns.get()
        val unmetDemand = maxOf(1, waiting) - registries.idle.size
        val maxInFlight = if (requireIdleEmpty) unmetDemand else maxOf(1, waiting)
        val eligible =
            ownership.lifecycle() == ProcessBrokerLifecycle.Running &&
                (!requireIdleEmpty || unmetDemand > 0) &&
                recycleCoordinator.hasWorkerCapacityLocked() &&
                inFlight < maxInFlight
        if (!eligible) return false
        ownership.inFlightSpawns.incrementAndGet()
        return true
    }

    private data class SpawnDecision(
        val proceed: Boolean,
        val fromZero: Boolean,
    )

    private fun shouldProceedWithSpawnLocked(requireIdleEmpty: Boolean): SpawnDecision {
        val otherInFlight = (ownership.inFlightSpawns.get() - 1).coerceAtLeast(0)
        val activeNonStandby = recycleCoordinator.activeNonStandbyLocked()
        val waiting = recycleCoordinator.waitingCallersCount()
        val hasDemand = !requireIdleEmpty || registries.idle.size < maxOf(1, waiting)
        val proceed =
            !closed.get() &&
                ownership.lifecycle() == ProcessBrokerLifecycle.Running &&
                hasDemand &&
                (activeNonStandby + registries.provisionalSlots.size + otherInFlight) < limits.workers
        return SpawnDecision(proceed = proceed, fromZero = recycleCoordinator.isScaledToZeroLocked())
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Log elastic spawn and cleanup Exceptions without terminating maintenance while letting fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun runScaleOutSpawn(requireIdleEmpty: Boolean) {
        try {
            var orphan: AcquiredWorker? = null
            try {
                if (ownership.isRestartCooldownActive(nanoClock())) return
                val decision = synchronized(registries.lifecycleGate) { shouldProceedWithSpawnLocked(requireIdleEmpty) }
                if (!decision.proceed) return
                val spawned = if (decision.fromZero) {
                    spawnFromZeroFn().also { counters.recordScaleFromZeroSpawn() }
                } else {
                    ownership.spawnWorker()
                }
                orphan = spawned
                if (recycleCoordinator.placeReplacement(spawned)) {
                    ownership.notifyWorkerStarted(spawned.startedLifecycle)
                    orphan = null
                }
            } catch (refused: dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException) {
                ownership.stopAdmissionAfterWorkerLoss(requireNotNull(refused.message))
                ownership.logger.log(Level.WARNING, "elastic scale-out worker launch refused", refused)
            } catch (failure: Exception) {
                ownership.logger.log(Level.WARNING, "elastic scale-out failed to spawn portal worker", failure)
            } finally {
                orphan?.let { rejected -> destroyRejectedSpawn(rejected) }
            }
        } finally {
            ownership.inFlightSpawns.decrementAndGet()
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Log rejected elastic spawn teardown Exceptions without leaking the in-flight counter while letting fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun destroyRejectedSpawn(rejected: AcquiredWorker) {
        rejected.slot.crash.retirementReason = SlotRetirementReason.SHUTDOWN
        try {
            val _ = ownership.destroyer.destroySlot(rejected.slot)
        } catch (cleanupFailure: Exception) {
            ownership.logger.log(Level.WARNING, "failed to destroy rejected elastic portal worker", cleanupFailure)
        }
    }

    private fun reapIdleWorkers() {
        if (closed.get() || ownership.lifecycle() != ProcessBrokerLifecycle.Running) return
        val nowNanos = nanoClock()
        val keepAliveNanos = limits.idleKeepAlive.toNanosSaturated()
        val victims = collectIdleVictims(nowNanos, keepAliveNanos)
        victims.forEach(::retireScaledInSlot)
    }

    private fun collectIdleVictims(
        nowNanos: Long,
        keepAliveNanos: Long,
    ): List<WorkerSlot> =
        synchronized(registries.lifecycleGate) {
            if (ownership.lifecycle() != ProcessBrokerLifecycle.Running) return@synchronized emptyList()
            val maxReclaim = recycleCoordinator.activeNonStandbyLocked() - limits.minWorkers
            val victims = ArrayList<WorkerSlot>()
            if (maxReclaim > 0 && registries.idle.isNotEmpty()) {
                drainExpiredIdleLocked(maxReclaim, nowNanos, keepAliveNanos, victims)
            }
            if (recycleCoordinator.isScaledToZeroLocked()) {
                victims.addAll(recycleCoordinator.drainExpiredStandbyLocked(nowNanos, keepAliveNanos))
            }
            victims
        }

    private fun drainExpiredIdleLocked(
        maxReclaim: Int,
        nowNanos: Long,
        keepAliveNanos: Long,
        victims: MutableList<WorkerSlot>,
    ) {
        val candidates = ArrayList<WorkerSlot>(registries.idle.size)
        registries.idle.drainTo(candidates)
        val keep = ArrayList<WorkerSlot>(candidates.size)
        for (slot in candidates) {
            if (victims.size < maxReclaim &&
                !hasActiveHandles(slot.workerEpoch) &&
                recycleCoordinator.isIdleExpired(slot, nowNanos, keepAliveNanos)
            ) {
                registries.trackedSlots.remove(slot)
                registries.retiringSlots.add(slot)
                recycleCoordinator.onSlotRetired(slot)
                victims.add(slot)
            } else {
                keep.add(slot)
            }
        }
        keep.forEach { slot -> registries.idle.offer(slot) }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Log scale-in slot teardown Exceptions without triggering replenishment or crash counters while letting fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun retireScaledInSlot(slot: WorkerSlot) {
        slot.crash.retirementReason = SlotRetirementReason.SHUTDOWN
        counters.recordDeterministicRecycle(PortalRecycleReason.IDLE_SCALE_IN)
        try {
            val _ = ownership.destroyer.destroySlot(slot)
        } catch (failure: Exception) {
            ownership.logger.log(Level.WARNING, "failed to retire scaled-in idle portal worker", failure)
        }
    }

    private fun sweepIntervalMillis(): Long {
        val keepAliveMs =
            try {
                limits.idleKeepAlive.toMillis()
            } catch (_: ArithmeticException) {
                return MAX_SWEEP_INTERVAL_MS
            }
        val halfKeepAliveMs = keepAliveMs / 2L
        return halfKeepAliveMs.coerceIn(MIN_SWEEP_INTERVAL_MS, MAX_SWEEP_INTERVAL_MS)
    }
}
