@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.BarrierArrival
import dev.mazewall.kernelhound.api.BarrierControl
import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.platform.syscall.Syscall
import java.time.Duration
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

// @ref: docs/architecture/proposal-testing-profiler.md

internal interface BarrierReleaseSink {
    fun release(notifIds: LongArray)

    fun scheduleStaggered(
        delayMillis: Long,
        notifIds: LongArray,
    )
}

internal class PendingBarrierArrival(
    val tid: Int,
    val threadName: String,
    val isVirtualThread: Boolean,
    val syscallName: String,
    val target: String?,
    val payloadSnippet: String?,
    val matchedFrame: String?,
)

internal data class BarrierTelemetry(
    val tlsObserved: Boolean = false,
    val committedCount: Int = 0,
    val arrivals: List<BarrierArrival> = emptyList(),
    val staleDrops: Int = 0,
    val nonMatchingTargetWrites: Int = 0,
    val lastNearMissPreview: String? = null,
    val lastNearMissOrigin: String? = null,
    val inspectionTimeouts: Int = 0,
    val firstExpiredSample: String? = null,
    val observedCandidateSyscalls: Int = 0,
    val ioUringSubmissionsObserved: Int = 0,
)

/**
 * Coordinates multi-party `seccomp_unotify` holds for Feature 4 (`withBarrier` and `withBarrierControl`).
 *
 * Arrivals are counted only after `TestSupervisorDaemonMain --fd3` confirms post-read `SECCOMP_IOCTL_NOTIF_ID_VALID`
 * (`onCommit(notifId, true)`). When [manualRelease] is `true`, reaching `barrier.parties` enters
 * `ArrivedHeld` instead of releasing immediately so callers can cancel or inspect state while target
 * threads remain frozen in kernel `seccomp_unotify`. On timeout, all held notifications are released
 * immediately for liveness (transitioning `Waiting -> TimedOut`, or `ArrivedHeld -> Released` in manual mode).
 */
internal class SyscallBarrierCoordinator(
    private val barrier: SyscallBarrier,
    private val releaseSink: BarrierReleaseSink,
    private val manualRelease: Boolean = false,
) {
    private val lock = ReentrantLock()
    private val phaseChanged = lock.newCondition()
    private val startNanos: Long = System.nanoTime()
    private val pendingCandidates = HashMap<Long, PendingBarrierArrival?>()
    private val heldIds = ArrayList<Long>()
    private var phase: BarrierPhase = BarrierPhase.Waiting
    private var telemetry: BarrierTelemetry = BarrierTelemetry()
    private val controlHandle: BarrierControl = ControlHandle()

    fun control(): BarrierControl = controlHandle

    fun prewarmPhaseTypes() {
        val _ = BarrierPhase.ArrivedHeld(emptyList())
        val _ = BarrierPhase.TimedOut(0, 0L, BarrierTelemetry())
    }

    fun recordCandidateSyscall() {
        lock.withLock {
            if (phase !is BarrierPhase.Waiting) return
            telemetry = telemetry.copy(observedCandidateSyscalls = telemetry.observedCandidateSyscalls + 1)
        }
    }

    fun recordIoUringSubmission() {
        lock.withLock {
            if (phase !is BarrierPhase.Waiting) return
            telemetry = telemetry.copy(ioUringSubmissionsObserved = telemetry.ioUringSubmissionsObserved + 1)
        }
    }

    fun recordTlsSample(observedTls: Boolean) {
        if (!observedTls) return
        lock.withLock {
            telemetry = telemetry.copy(tlsObserved = true)
        }
    }

    fun recordNearMiss(
        preview: String?,
        origin: String?,
    ) {
        lock.withLock {
            if (phase !is BarrierPhase.Waiting) return
            telemetry =
                telemetry.copy(
                    nonMatchingTargetWrites = telemetry.nonMatchingTargetWrites + 1,
                    lastNearMissPreview = preview ?: telemetry.lastNearMissPreview,
                    lastNearMissOrigin = origin ?: telemetry.lastNearMissOrigin,
                )
        }
    }

    fun onCandidateMatched(
        notifId: Long,
        observedTls: Boolean,
        arrival: PendingBarrierArrival? = null,
    ): Boolean =
        lock.withLock {
            if (observedTls) {
                telemetry = telemetry.copy(tlsObserved = true)
            }
            if (phase is BarrierPhase.Waiting) {
                pendingCandidates[notifId] = arrival
                true
            } else {
                false
            }
        }

    fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {
        var releaseNow: LongArray? = null
        var releaseStaggered: LongArray? = null
        lock.withLock {
            if (notifId !in pendingCandidates) return
            val pending = pendingCandidates.remove(notifId)
            if (!valid) {
                telemetry = telemetry.copy(staleDrops = telemetry.staleDrops + 1)
                return
            }
            when (phase) {
                BarrierPhase.Waiting -> {
                    val batch = commitWaitingArrivalLocked(notifId, pending)
                    if (batch != null) {
                        when (barrier.releaseOrder) {
                            BarrierReleaseOrder.SIMULTANEOUS -> releaseNow = batch
                            BarrierReleaseOrder.FIFO_STAGGERED -> releaseStaggered = batch
                        }
                    }
                }
                is BarrierPhase.ArrivedHeld, BarrierPhase.Released, is BarrierPhase.TimedOut -> {
                    releaseNow = longArrayOf(notifId)
                }
            }
        }
        releaseNow?.let(releaseSink::release)
        releaseStaggered?.let { releaseSink.scheduleStaggered(barrier.staggerDelay.toMillis(), it) }
    }

    fun onInspectionExpired(
        notifId: Long,
        tid: Int = 0,
        syscallNr: Int = -1,
        syscallName: String? = null,
    ) {
        val ctx = formatInspectionExpiredContext(tid, syscallNr, syscallName)
        val sample = ctx?.let { "notif=$notifId, $it" }
        lock.withLock {
            pendingCandidates.remove(notifId)
            telemetry =
                telemetry.copy(
                    inspectionTimeouts = telemetry.inspectionTimeouts + 1,
                    firstExpiredSample = telemetry.firstExpiredSample ?: sample,
                )
        }
    }

    private fun commitWaitingArrivalLocked(
        notifId: Long,
        pending: PendingBarrierArrival?,
    ): LongArray? {
        heldIds += notifId
        telemetry = telemetry.copy(committedCount = telemetry.committedCount + 1)
        if (pending != null) {
            val record =
                BarrierArrival(
                    partyIndex = heldIds.size,
                    elapsedMillis = elapsedMillisSinceStart(),
                    tid = pending.tid,
                    threadName = pending.threadName,
                    isVirtualThread = pending.isVirtualThread,
                    syscallName = pending.syscallName,
                    target = pending.target,
                    payloadSnippet = pending.payloadSnippet,
                    matchedFrame = pending.matchedFrame,
                )
            telemetry = telemetry.copy(arrivals = telemetry.arrivals + record)
        }
        if (heldIds.size < barrier.parties) return null
        return if (manualRelease) {
            phase = BarrierPhase.ArrivedHeld(java.util.List.copyOf(telemetry.arrivals))
            phaseChanged.signalAll()
            null
        } else {
            phase = BarrierPhase.Released
            phaseChanged.signalAll()
            extractHeldBatchLocked()
        }
    }

    private fun releaseHeld(): List<BarrierArrival> {
        var releaseNow: LongArray? = null
        var releaseStaggered: LongArray? = null
        val arrivals =
            lock.withLock {
                when (val current = phase) {
                    is BarrierPhase.ArrivedHeld -> {
                        val batch = extractHeldBatchLocked()
                        val pendingBatch = drainPendingIdsLocked()
                        phase = BarrierPhase.Released
                        phaseChanged.signalAll()
                        when (barrier.releaseOrder) {
                            BarrierReleaseOrder.SIMULTANEOUS -> releaseNow = SyscallBarrierInspection.concatIds(batch, pendingBatch)
                            BarrierReleaseOrder.FIFO_STAGGERED -> {
                                releaseStaggered = batch.takeIf { it.isNotEmpty() }
                                releaseNow = pendingBatch.takeIf { it.isNotEmpty() }
                            }
                        }
                        current.arrivals
                    }
                    BarrierPhase.Waiting, BarrierPhase.Released, is BarrierPhase.TimedOut -> java.util.List.copyOf(telemetry.arrivals)
                }
            }
        releaseNow?.takeIf { it.isNotEmpty() }?.let(releaseSink::release)
        releaseStaggered?.takeIf { it.isNotEmpty() }?.let {
            releaseSink.scheduleStaggered(barrier.staggerDelay.toMillis(), it)
        }
        return arrivals
    }

    private fun awaitArrived(maxWaitNanos: Long): List<BarrierArrival> {
        val waitStartNanos = System.nanoTime()
        lock.withLock {
            while (phase is BarrierPhase.Waiting) {
                if (maxWaitNanos == Long.MAX_VALUE) {
                    phaseChanged.await()
                } else {
                    val remaining = maxWaitNanos - (System.nanoTime() - waitStartNanos).coerceAtLeast(0L)
                    if (remaining <= 0L) {
                        throw SyscallBarrierInspection.buildTimeoutException(barrier, heldIds.size, elapsedMillisSinceStart(), true, telemetry)
                    }
                    phaseChanged.awaitNanos(remaining)
                }
            }
            return when (val current = phase) {
                is BarrierPhase.ArrivedHeld -> current.arrivals
                BarrierPhase.Released -> java.util.List.copyOf(telemetry.arrivals)
                is BarrierPhase.TimedOut ->
                    throw SyscallBarrierInspection.buildTimeoutException(barrier, current.arrived, current.elapsedMillis, true, current.telemetry)
                BarrierPhase.Waiting -> error("unreachable")
            }
        }
    }

    fun onTimeout() {
        val toRelease =
            lock.withLock {
                when (phase) {
                    BarrierPhase.Waiting -> {
                        val arrived = heldIds.size
                        val elapsedMs = elapsedMillisSinceStart()
                        val combined = drainAllIdsLocked()
                        phase = BarrierPhase.TimedOut(arrived, elapsedMs, telemetry)
                        phaseChanged.signalAll()
                        combined
                    }
                    is BarrierPhase.ArrivedHeld -> {
                        // Release held tracees on watchdog expiry so a caller that hit awaitParties() never deadlocks.
                        val combined = drainAllIdsLocked()
                        phase = BarrierPhase.Released
                        phaseChanged.signalAll()
                        combined
                    }
                    BarrierPhase.Released, is BarrierPhase.TimedOut -> return
                }
            }
        if (toRelease.isNotEmpty()) releaseSink.release(toRelease)
    }

    fun drainAllRemaining() {
        val toRelease =
            lock.withLock {
                val combined = drainAllIdsLocked()
                when (phase) {
                    BarrierPhase.Waiting, is BarrierPhase.ArrivedHeld -> {
                        phase = BarrierPhase.Released
                        phaseChanged.signalAll()
                    }
                    BarrierPhase.Released, is BarrierPhase.TimedOut -> Unit
                }
                combined
            }
        if (toRelease.isNotEmpty()) releaseSink.release(toRelease)
    }

    fun inspectionTimeoutExceptionOrNull(): dev.mazewall.kernelhound.api.MazewallAssertionError? =
        lock.withLock {
            if (telemetry.inspectionTimeouts == 0) {
                null
            } else {
                buildInspectionTimeoutAssertion("withBarrier", telemetry.inspectionTimeouts, telemetry.firstExpiredSample)
            }
        }

    fun committedArrivals(): List<BarrierArrival> = lock.withLock { telemetry.arrivals }

    fun timeoutExceptionOrNull(): BarrierTimeoutException? =
        lock.withLock {
            when (val current = phase) {
                BarrierPhase.Released, is BarrierPhase.ArrivedHeld -> null
                is BarrierPhase.TimedOut ->
                    SyscallBarrierInspection.buildTimeoutException(barrier, current.arrived, current.elapsedMillis, true, current.telemetry)
                BarrierPhase.Waiting ->
                    SyscallBarrierInspection.buildTimeoutException(barrier, heldIds.size, elapsedMillisSinceStart(), false, telemetry)
            }
        }

    private fun extractHeldBatchLocked(): LongArray = heldIds.toLongArray().also { heldIds.clear() }

    private fun drainPendingIdsLocked(): LongArray {
        if (pendingCandidates.isEmpty()) return LongArray(0)
        return pendingCandidates.keys.toLongArray().also { pendingCandidates.clear() }
    }

    private fun drainAllIdsLocked(): LongArray {
        val combined = LongArray(heldIds.size + pendingCandidates.size)
        var idx = 0
        for (id in heldIds) combined[idx++] = id
        for (id in pendingCandidates.keys) combined[idx++] = id
        heldIds.clear()
        pendingCandidates.clear()
        return combined
    }

    private fun elapsedMillisSinceStart(): Long = ((System.nanoTime() - startNanos).coerceAtLeast(0L)) / NANOS_PER_MILLI

    private inner class ControlHandle : BarrierControl {
        override val arrivedCount: Int get() = lock.withLock { telemetry.committedCount }

        override val isReleased: Boolean get() = lock.withLock { phase is BarrierPhase.Released || phase is BarrierPhase.TimedOut }

        override fun awaitParties(): List<BarrierArrival> = awaitArrived(Long.MAX_VALUE)

        override fun awaitParties(timeout: Duration): List<BarrierArrival> {
            require(!timeout.isZero && !timeout.isNegative) { "timeout must be positive" }
            return awaitArrived(SyscallBarrierInspection.durationToSaturatingNanos(timeout))
        }

        override fun release(): List<BarrierArrival> = releaseHeld()
    }

    private sealed interface BarrierPhase {
        data object Waiting : BarrierPhase

        class ArrivedHeld(
            val arrivals: List<BarrierArrival>,
        ) : BarrierPhase

        data object Released : BarrierPhase

        class TimedOut(
            val arrived: Int,
            val elapsedMillis: Long,
            val telemetry: BarrierTelemetry,
        ) : BarrierPhase
    }

    internal companion object {
        private const val NANOS_PER_MILLI = 1_000_000L

        internal fun computeTimeoutConfig(timeout: Duration): Pair<Int, Long> = SyscallBarrierInspection.computeTimeoutConfig(timeout)

        internal fun ruleMaskFor(matcher: SyscallMatcher): Int = SyscallBarrierInspection.ruleMaskFor(matcher)

        internal fun shouldInspectSyscall(
            matcher: SyscallMatcher,
            syscall: Syscall,
        ): Boolean = SyscallBarrierInspection.shouldInspectSyscall(matcher, syscall)

        internal fun isTlsCandidateForMatcher(
            matcher: SyscallMatcher,
            fdMeta: ObservedFdMetadata?,
        ): Boolean = SyscallBarrierInspection.isTlsCandidateForMatcher(matcher, fdMeta)

        internal fun createHandler(
            barrier: SyscallBarrier,
            coordinator: SyscallBarrierCoordinator,
            config: FdClassifierConfig,
            holdTimeoutMs: Int,
        ): InspectedNotifHandler = SyscallBarrierInspection.createHandler(barrier, coordinator, config, holdTimeoutMs)

        fun <T> execute(
            barrier: SyscallBarrier,
            block: () -> T,
        ): T = SyscallBarrierInspection.executeWithControl(barrier, manualRelease = false) { block() }

        fun <T> executeWithControl(
            barrier: SyscallBarrier,
            manualRelease: Boolean = true,
            block: (BarrierControl) -> T,
        ): T = SyscallBarrierInspection.executeWithControl(barrier, manualRelease, block)

        internal fun <T> executeWithRunner(
            coordinator: SyscallBarrierCoordinator,
            watchdogTimeoutMs: Long,
            onBeforeHandler: () -> Unit = {},
            onFinally: () -> Unit = {},
            withHandler: (() -> T) -> T,
            block: () -> T,
        ): T = SyscallBarrierInspection.executeWithRunner(coordinator, watchdogTimeoutMs, onBeforeHandler, onFinally, withHandler, block)
    }
}
