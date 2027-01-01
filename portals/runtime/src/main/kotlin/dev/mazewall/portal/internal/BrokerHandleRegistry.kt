// @ref: docs/architecture/portals.md
@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.internal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalHandlePin
import dev.mazewall.portal.PortalHandleToken
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalStateLostException
import dev.mazewall.portal.wire.PortalHandleTableScope
import java.lang.ref.Cleaner
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import java.util.logging.Level
import java.util.logging.Logger
import kotlin.concurrent.withLock

internal enum class HandleSlotState {
    LIVE,
    RELEASING,
}

internal enum class SlotSignalChannel {
    PINNED,
    POOL,
}

internal sealed interface ReleaseBatchOutcome {
    data object Completed : ReleaseBatchOutcome

    data object Busy : ReleaseBatchOutcome

    data object EpochDead : ReleaseBatchOutcome
}

internal class HandleReleaseDispatch(
    val sendSyncRelease: (PortalHandleToken) -> Unit,
    val sendBatchRelease: (workerEpoch: Int, slotIds: IntArray) -> ReleaseBatchOutcome,
)

internal class EpochHandleEntry(
    val slot: WorkerSlot,
    val workerEpoch: Int,
) {
    val lock = ReentrantLock()
    val liveHandles = HashMap<Int, HandleSlotState>()
    val activeHandleCount = AtomicInteger(0)
    val pendingLeakedReleases = ConcurrentLinkedQueue<Int>()
    val pinnedWaiters = AtomicInteger(0)

    @Volatile
    var dead: Boolean = false
}

/**
 * Broker-owned epoch & live-handle registry enforcing invariants H-1..H-4:
 * - Broker-authoritative `workerEpoch` with strict `slotId > 0`, duplicate/replay rejection,
 *   and `maxHandlesPerWorker` ceiling validated strictly before `ReleaseWorker` (H-2).
 * - Keeps `slotId` marked [HandleSlotState.RELEASING] until `HANDLE_RELEASE` completes on wire
 *   or the epoch dies so slots cannot be recycled or aliased mid-release (H-2, H-4).
 * - Lock-free `hasActiveHandles(epoch)` queries safe under `BrokerRegistries.lifecycleGate`.
 * - Non-blocking `Cleaner` + callback-thread deferred release coalesced onto a virtual-thread
 *   drainer that is cleanly cancelled and joined during `ProcessBroker.close()` (H-1, H-3).
 */
internal class BrokerHandleRegistry(
    private val limits: PortalRuntimeLimits,
    private val isolationGroup: String,
    private val logger: Logger,
    private val onEpochRetired: () -> Unit = {},
) {
    private val liveEpochs = ConcurrentHashMap<Int, EpochHandleEntry>()
    private val signals = SlotSignalBus()
    private val drainer = DrainerCoordinator()
    private val leakTracker = HandleLeakTracker(isolationGroup, logger)
    private val shutdown = AtomicBoolean(false)
    private val releaseDispatch = AtomicReference<HandleReleaseDispatch?>(null)

    fun attachReleaseDispatch(dispatch: HandleReleaseDispatch) {
        releaseDispatch.set(dispatch)
    }

    fun registerEpoch(slot: WorkerSlot) {
        if (shutdown.get()) return
        val created = EpochHandleEntry(slot, slot.workerEpoch)
        val existing = liveEpochs.putIfAbsent(slot.workerEpoch, created)
        if (existing == null && shutdown.get()) {
            created.dead = true
            val _ = liveEpochs.remove(slot.workerEpoch, created)
        }
    }

    fun retireEpoch(workerEpoch: Int) {
        val entry = liveEpochs.remove(workerEpoch) ?: return
        entry.lock.withLock {
            entry.dead = true
            entry.liveHandles.clear()
            entry.activeHandleCount.set(0)
            entry.pendingLeakedReleases.clear()
        }
        signalSlotStateChanged()
        onEpochRetired()
    }

    fun retireAllEpochs(deadline: Deadline) {
        val activeDrainer = drainer.markShutdownAndSnapshot(shutdown)
        val epochs = liveEpochs.keys.toList()
        for (epoch in epochs) {
            retireEpoch(epoch)
        }
        signalSlotStateChanged()
        onEpochRetired()
        if (activeDrainer != null && activeDrainer.isAlive) {
            activeDrainer.interrupt()
            joinDrainerWithinDeadline(activeDrainer, deadline)
        }
    }

    fun isEpochLive(workerEpoch: Int): Boolean {
        if (shutdown.get()) return false
        val entry = liveEpochs[workerEpoch] ?: return false
        return !entry.dead && entry.slot.process.isAlive && !entry.slot.channel.isClosedForIo()
    }

    fun entryForEpoch(workerEpoch: Int): EpochHandleEntry? =
        if (shutdown.get()) {
            null
        } else {
            liveEpochs[workerEpoch]?.takeIf { !it.dead }
        }

    fun slotForEpoch(workerEpoch: Int): WorkerSlot? = entryForEpoch(workerEpoch)?.slot

    fun hasActiveHandles(workerEpoch: Int): Boolean = liveEpochs[workerEpoch]?.let { !it.dead && it.activeHandleCount.get() > 0 } == true

    fun pinnedWaiterCount(workerEpoch: Int): Int = liveEpochs[workerEpoch]?.takeIf { !it.dead }?.pinnedWaiters?.get() ?: 0

    fun hasAnyPinnedWaiters(): Boolean = liveEpochs.values.any { !it.dead && it.pinnedWaiters.get() > 0 }

    fun activeHandleCount(): Int = liveEpochs.values.sumOf { if (it.dead) 0 else it.activeHandleCount.get() }

    fun leakedHandleCount(): Long = leakTracker.leakedHandleCount()

    fun currentSignalVersion(channel: SlotSignalChannel = SlotSignalChannel.PINNED): Long = signals.currentVersion(channel)

    fun signalSlotStateChanged(poolStateChanged: Boolean = true) {
        signals.signal(poolStateChanged)
    }

    fun awaitSlotSignal(
        observedVersion: Long,
        waitNanos: Long,
        channel: SlotSignalChannel = SlotSignalChannel.PINNED,
    ) {
        signals.await(observedVersion, waitNanos, channel, shutdown::get)
    }

    fun onSlotReturnedToIdle(slot: WorkerSlot) {
        signalSlotStateChanged()
        val entry = liveEpochs[slot.workerEpoch] ?: return
        if (!entry.dead && entry.pendingLeakedReleases.isNotEmpty()) {
            triggerDeferredDrainer()
        }
    }

    fun registerLiveHandle(
        slot: WorkerSlot,
        slotId: Int,
        contractName: String,
        ownerTenantId: String?,
    ): PortalHandlePin {
        if (slotId <= 0) {
            failHandleProtocol("invalid portal handle slotId: $slotId", contractName)
        }
        val entry = liveEpochs[slot.workerEpoch] ?: failEpochLost(slot.workerEpoch)
        entry.lock.withLock {
            if (entry.dead || shutdown.get()) {
                failEpochLost(slot.workerEpoch)
            }
            if (entry.liveHandles.containsKey(slotId)) {
                failHandleProtocol("duplicate portal handle slotId $slotId in worker epoch ${slot.workerEpoch}", contractName)
            }
            if (entry.liveHandles.size >= limits.maxHandlesPerWorker) {
                failHandleProtocol("worker exceeded maxHandlesPerWorker (${limits.maxHandlesPerWorker}) in epoch ${slot.workerEpoch}", contractName)
            }
            entry.liveHandles[slotId] = HandleSlotState.LIVE
            entry.activeHandleCount.incrementAndGet()
        }
        val token = PortalHandleToken.pack(slot.workerEpoch, slotId)
        return PortalHandlePin(
            token = token,
            isolationGroup = isolationGroup,
            contractName = contractName,
            ownerTenantId = ownerTenantId,
            isEpochLive = { isEpochLive(slot.workerEpoch) },
            onReleaseSync = ::dispatchSyncRelease,
            onReleaseDeferred = { deferredToken -> enqueueDeferredRelease(deferredToken, contractName, leaked = false) },
        )
    }

    private fun failEpochLost(workerEpoch: Int): Nothing =
        throw PortalStateLostException(
            group = isolationGroup,
            reason = "portal worker epoch $workerEpoch is no longer live",
            workerEpoch = workerEpoch,
            cause = null,
        )

    fun attachCleaner(
        proxy: Any,
        pin: PortalHandlePin,
    ) {
        val cleanupState =
            HandleCleanupState(
                token = pin.token,
                stateWord = pin.stateWord,
                registryRef = WeakReference(this),
                contractName = pin.contractName,
            )
        val cleanable = HANDLE_CLEANER.register(proxy, cleanupState)
        pin.attachCleanable(cleanable)
    }

    fun markReleasing(token: PortalHandleToken): Boolean {
        val entry = liveEpochs[token.workerEpoch] ?: return false
        return entry.lock.withLock {
            if (entry.dead) {
                false
            } else if (entry.liveHandles[token.slotId] == HandleSlotState.LIVE) {
                entry.liveHandles[token.slotId] = HandleSlotState.RELEASING
                true
            } else {
                false
            }
        }
    }

    fun completeRelease(
        workerEpoch: Int,
        slotIds: IntArray,
    ) {
        val entry = liveEpochs[workerEpoch] ?: return
        entry.lock.withLock {
            for (slotId in slotIds) {
                if (entry.liveHandles.remove(slotId) != null) {
                    entry.activeHandleCount.decrementAndGet()
                }
            }
        }
    }

    internal fun enqueueDeferredRelease(
        token: PortalHandleToken,
        contractName: String,
        leaked: Boolean,
    ) {
        if (shutdown.get()) return
        if (leaked) {
            leakTracker.recordLeak(token, contractName)
        }
        val entry = liveEpochs[token.workerEpoch] ?: return
        val queued =
            entry.lock.withLock {
                if (entry.dead || shutdown.get() || !entry.liveHandles.containsKey(token.slotId)) {
                    false
                } else {
                    entry.liveHandles[token.slotId] = HandleSlotState.RELEASING
                    entry.pendingLeakedReleases.add(token.slotId)
                    true
                }
            }
        if (queued) {
            triggerDeferredDrainer()
        }
    }

    private fun dispatchSyncRelease(token: PortalHandleToken) {
        if (shutdown.get()) return
        releaseDispatch.get()?.sendSyncRelease?.invoke(token)
    }

    private fun triggerDeferredDrainer() {
        drainer.trigger(shutdown::get, ::runDeferredDrainer)
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Background virtual-thread drainer logs release Exceptions without crashing while letting fatal Errors propagate and releasing drainerActive cleanly.
    @Suppress("TooGenericExceptionCaught")
    private fun runDeferredDrainer() {
        var sawBusy = false
        var versionAtBusy = 0L
        try {
            while (!shutdown.get()) {
                val sweep = sweepPendingDeferredReleases()
                if (!sweep.didWork) {
                    sawBusy = sweep.sawBusy
                    versionAtBusy = sweep.versionAtBusy
                    break
                }
            }
        } catch (failure: Error) {
            throw failure
        } catch (failure: Exception) {
            if (!shutdown.get()) {
                logger.log(Level.FINE, "deferred portal handle drainer stopped on exception", failure)
            }
        } finally {
            drainer.onExit(Thread.currentThread())
            if (!shutdown.get() && hasPendingDeferredReleases() && (!sawBusy || currentSignalVersion() != versionAtBusy)) {
                triggerDeferredDrainer()
            }
        }
    }

    private data class SweepResult(
        val didWork: Boolean,
        val sawBusy: Boolean,
        val versionAtBusy: Long,
    )

    private fun sweepPendingDeferredReleases(): SweepResult {
        val dispatch = releaseDispatch.get() ?: return SweepResult(didWork = false, sawBusy = false, versionAtBusy = 0L)
        var didWork = false
        var sawBusy = false
        var versionAtBusy = 0L
        for (entry in liveEpochs.values) {
            if (shutdown.get()) break
            val step = sweepSingleEpoch(entry, dispatch)
            if (step.didWork) didWork = true
            if (step.sawBusy) {
                sawBusy = true
                versionAtBusy = step.versionAtBusy
            }
        }
        return SweepResult(didWork, sawBusy, versionAtBusy)
    }

    private fun sweepSingleEpoch(
        entry: EpochHandleEntry,
        dispatch: HandleReleaseDispatch,
    ): SweepResult {
        if (entry.dead || entry.pendingLeakedReleases.isEmpty()) {
            return SweepResult(didWork = false, sawBusy = false, versionAtBusy = 0L)
        }
        val batch = drainDeferredBatch(entry)
        if (batch.isEmpty()) {
            return SweepResult(didWork = false, sawBusy = false, versionAtBusy = 0L)
        }
        val versionBefore = currentSignalVersion()
        return when (dispatch.sendBatchRelease(entry.workerEpoch, batch)) {
            ReleaseBatchOutcome.Completed -> SweepResult(didWork = true, sawBusy = false, versionAtBusy = 0L)
            ReleaseBatchOutcome.EpochDead -> SweepResult(didWork = false, sawBusy = false, versionAtBusy = 0L)
            ReleaseBatchOutcome.Busy -> {
                requeueIfAlive(entry, batch, shutdown::get)
                if (currentSignalVersion() != versionBefore) {
                    SweepResult(didWork = true, sawBusy = false, versionAtBusy = 0L)
                } else {
                    SweepResult(didWork = false, sawBusy = true, versionAtBusy = versionBefore)
                }
            }
        }
    }

    private fun hasPendingDeferredReleases(): Boolean = liveEpochs.values.any { !it.dead && it.pendingLeakedReleases.isNotEmpty() }

    private class HandleCleanupState(
        private val token: PortalHandleToken,
        private val stateWord: AtomicLong,
        private val registryRef: WeakReference<BrokerHandleRegistry>,
        private val contractName: String,
    ) : Runnable {
        override fun run() {
            var claimedLeak = false
            while (true) {
                val cur = stateWord.get()
                if ((cur and PortalHandlePin.CLOSED_BIT) != 0L) return
                val next = cur or PortalHandlePin.CLOSED_BIT or PortalHandlePin.RELEASE_SENT_BIT
                if (stateWord.compareAndSet(cur, next)) {
                    claimedLeak = true
                    break
                }
            }
            if (claimedLeak) {
                registryRef.get()?.enqueueDeferredRelease(token, contractName, leaked = true)
            }
        }
    }

    companion object {
        private val HANDLE_CLEANER: Cleaner by lazy { Cleaner.create() }
    }
}

private class SlotSignalBus {
    private val lock = ReentrantLock()
    private val pinnedCondition = lock.newCondition()
    private val poolCondition = lock.newCondition()
    private var signalVersion: Long = 0L
    private var poolVersion: Long = 0L

    fun currentVersion(channel: SlotSignalChannel): Long =
        lock.withLock {
            when (channel) {
                SlotSignalChannel.PINNED -> signalVersion
                SlotSignalChannel.POOL -> poolVersion
            }
        }

    fun signal(poolStateChanged: Boolean) {
        lock.withLock {
            signalVersion++
            pinnedCondition.signalAll()
            if (poolStateChanged) {
                poolVersion++
                poolCondition.signalAll()
            }
        }
    }

    fun await(
        observedVersion: Long,
        waitNanos: Long,
        channel: SlotSignalChannel,
        isShutdown: () -> Boolean,
    ) {
        lock.withLock {
            val matches =
                when (channel) {
                    SlotSignalChannel.PINNED -> signalVersion == observedVersion
                    SlotSignalChannel.POOL -> poolVersion == observedVersion
                }
            if (!isShutdown() && matches) {
                val condition =
                    when (channel) {
                        SlotSignalChannel.PINNED -> pinnedCondition
                        SlotSignalChannel.POOL -> poolCondition
                    }
                val _ = condition.awaitNanos(waitNanos)
            }
        }
    }
}

private class DrainerCoordinator {
    private val lifecycleLock = ReentrantLock()
    private val active = AtomicBoolean(false)
    private val thread = AtomicReference<Thread?>(null)

    fun markShutdownAndSnapshot(shutdown: AtomicBoolean): Thread? =
        lifecycleLock.withLock {
            shutdown.set(true)
            thread.get()
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Reset drainer state if virtual thread startup throws any Throwable before rethrowing.
    @Suppress("TooGenericExceptionCaught")
    fun trigger(
        isShutdown: () -> Boolean,
        body: () -> Unit,
    ) {
        if (isShutdown() || !active.compareAndSet(false, true)) return
        val started =
            lifecycleLock.withLock {
                if (isShutdown()) {
                    false
                } else {
                    val created =
                        Thread
                            .ofVirtual()
                            .name("mazewall-portal-handle-drainer-", 0)
                            .inheritInheritableThreadLocals(false)
                            .unstarted(body)
                    thread.set(created)
                    try {
                        created.start()
                        true
                    } catch (rejected: Throwable) {
                        thread.compareAndSet(created, null)
                        active.set(false)
                        throw rejected
                    }
                }
            }
        if (!started) {
            active.set(false)
        }
    }

    fun onExit(current: Thread) {
        thread.compareAndSet(current, null)
        active.set(false)
    }
}

private class HandleLeakTracker(
    private val isolationGroup: String,
    private val logger: Logger,
) {
    private val count = AtomicLong(0L)
    private val lastLogNanos = AtomicLong(0L)

    fun leakedHandleCount(): Long = count.get()

    fun recordLeak(
        handle: PortalHandleToken,
        contractName: String,
    ) {
        val totalLeaks = count.incrementAndGet()
        val now = System.nanoTime()
        val prev = lastLogNanos.get()
        val shouldLog =
            totalLeaks <= INITIAL_UNTHROTTLED_LEAK_LOGS ||
                (now - prev >= LEAK_LOG_INTERVAL_NANOS && lastLogNanos.compareAndSet(prev, now))
        if (shouldLog) {
            logger.log(
                Level.WARNING,
                "Leaked @PortalHandle (epoch=${handle.workerEpoch}, slot=${handle.slotId}) ($contractName) in group '$isolationGroup' was garbage-collected " +
                    "without close() (totalLeaks=$totalLeaks); scheduling coalesced HANDLE_RELEASE",
            )
        }
    }

    private companion object {
        const val INITIAL_UNTHROTTLED_LEAK_LOGS: Long = 10L
        val LEAK_LOG_INTERVAL_NANOS: Long = TimeUnit.SECONDS.toNanos(1L)
    }
}

private const val DRAINER_JOIN_SLICE_MS: Long = 50L

private fun failHandleProtocol(
    message: String,
    contractName: String,
): Nothing = throw PortalMalformedPayloadException(message, contractName)

private fun drainDeferredBatch(entry: EpochHandleEntry): IntArray {
    val collected = LinkedHashSet<Int>()
    while (collected.size < PortalHandleTableScope.MAX_RELEASE_BATCH) {
        val next = entry.pendingLeakedReleases.poll() ?: break
        collected.add(next)
    }
    return collected.toIntArray()
}

private fun requeueIfAlive(
    entry: EpochHandleEntry,
    batch: IntArray,
    isShutdown: () -> Boolean,
) {
    entry.lock.withLock {
        if (!entry.dead && !isShutdown()) {
            for (slotId in batch) {
                if (entry.liveHandles.containsKey(slotId)) {
                    entry.pendingLeakedReleases.add(slotId)
                }
            }
        }
    }
}

private fun joinDrainerWithinDeadline(
    thread: Thread,
    deadline: Deadline,
) {
    var interrupted = false
    try {
        while (thread.isAlive) {
            val remainingMs = deadline.remainingMillis().toLong()
            if (remainingMs <= 0L) break
            try {
                thread.join(minOf(remainingMs, DRAINER_JOIN_SLICE_MS))
            } catch (_: InterruptedException) {
                interrupted = true
                thread.interrupt()
            }
        }
    } finally {
        if (interrupted) Thread.currentThread().interrupt()
    }
}
