package dev.mazewall.portal.internal

import dev.mazewall.portal.PortalRecycleReason
import java.util.EnumMap
import java.util.concurrent.atomic.AtomicReference

internal data class PortalLifecycleCounterSnapshot(
    val standbyHitCount: Long = 0L,
    val standbyMissCount: Long = 0L,
    val scaleFromZeroSpawnCount: Long = 0L,
    val deterministicRecycleCounts: Map<PortalRecycleReason, Long> = emptyMap(),
)

internal sealed interface BrokerTransition {
    data object Idle : BrokerTransition

    data class Starting(
        val completion: java.util.concurrent.CountDownLatch,
        val cancelled: Boolean = false,
    ) : BrokerTransition

    data class Closing(
        val operation: CloseOperation,
        val startupCompletion: java.util.concurrent.CountDownLatch?,
    ) : BrokerTransition
}

internal data class BrokerObservation(
    val invocation: dev.mazewall.portal.PortalInvocationTiming? = null,
    val workerLifecycle: dev.mazewall.portal.PortalWorkerLifecycle = dev.mazewall.portal.PortalWorkerLifecycle
        .notStarted(),
    val generation: dev.mazewall.enforcer.api.execution.ExecutionGeneration = dev.mazewall.enforcer.api.execution.ExecutionGeneration.Unavailable,
    val retirementCount: Long = 0L,
    val oomKillCount: Long = 0L,
    val crashCount: Long = 0L,
    val lastCrash: dev.mazewall.portal.PortalWorkerCrashReport? = null,
    val protocolViolationCount: Long = 0L,
)

internal data class BrokerRuntimeState(
    val lifecycle: dev.mazewall.portal.spi.ProcessBrokerLifecycle = dev.mazewall.portal.spi.ProcessBrokerLifecycle.New,
    val transition: BrokerTransition = BrokerTransition.Idle,
)

/**
 * Lock-free cumulative counter holder for standby hits/misses, scale-from-zero spawns,
 * and deterministic recycle counts keyed by [PortalRecycleReason].
 */
internal class PortalLifecycleCounters {
    private val state = AtomicReference(PortalLifecycleCounterSnapshot())

    fun recordStandbyHit() {
        val _ = state.updateAndGet { it.copy(standbyHitCount = it.standbyHitCount + 1L) }
    }

    fun recordStandbyMiss() {
        val _ = state.updateAndGet { it.copy(standbyMissCount = it.standbyMissCount + 1L) }
    }

    fun recordScaleFromZeroSpawn() {
        val _ = state.updateAndGet { it.copy(scaleFromZeroSpawnCount = it.scaleFromZeroSpawnCount + 1L) }
    }

    fun recordDeterministicRecycle(reason: PortalRecycleReason) {
        val _ = state.updateAndGet { current ->
            val updated = EnumMap<PortalRecycleReason, Long>(PortalRecycleReason::class.java)
            updated.putAll(current.deterministicRecycleCounts)
            updated[reason] = (updated[reason] ?: 0L) + 1L
            current.copy(deterministicRecycleCounts = java.util.Map.copyOf(updated))
        }
    }

    fun snapshot(): PortalLifecycleCounterSnapshot = state.get()
}
