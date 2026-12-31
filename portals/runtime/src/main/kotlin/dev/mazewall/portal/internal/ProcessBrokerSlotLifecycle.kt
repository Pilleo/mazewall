@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal.internal
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalTenantContext
import dev.mazewall.portal.PortalWorkerLifecycle
import dev.mazewall.portal.SlotRetirementReason
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.spi.ProcessBrokerLifecycleEvent
import dev.mazewall.portal.spi.ProcessBrokerLifecycleMachine
import dev.mazewall.portal.spi.retirementWaitMillis
import java.io.InputStream
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.logging.Level
import java.util.logging.Logger

internal const val BROKER_POLL_SLICE_MS = 50
internal const val WORKER_REAP_TIMEOUT_MS = 2_000L
private const val MAX_RETIREMENT_ATTEMPTS = 3
private const val RETIREMENT_RETRY_DELAY_MS = 25L

private typealias UnixSocketFd = FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>

internal sealed interface ResourceSlot<out T : Any> {
    data object Pending : ResourceSlot<Nothing>

    data class Live<out T : Any>(
        val value: T,
    ) : ResourceSlot<T>

    data object Retired : ResourceSlot<Nothing>

    val isRetired: Boolean get() = this is Retired
    val liveOrNull: T? get() = (this as? Live)?.value
}

internal sealed interface ProcessLifecycle {
    data object Pending : ProcessLifecycle

    data class Running(
        val handle: PortalWorkerLaunchHandle,
    ) : ProcessLifecycle

    data class Destroyed(
        val handle: PortalWorkerLaunchHandle,
    ) : ProcessLifecycle

    data object Reaped : ProcessLifecycle

    val isReaped: Boolean get() = this is Reaped
}

internal sealed interface ChannelTarget {
    data class Peer(
        val socket: UnixSocketFd,
    ) : ChannelTarget

    data class Bound(
        val channel: PortalBrokerTransport,
    ) : ChannelTarget
}

internal class WorkerRetirementTracker(
    channel: ResourceSlot<ChannelTarget> = ResourceSlot.Pending,
    server: ResourceSlot<BrokerServerTarget> = ResourceSlot.Pending,
    process: ProcessLifecycle = ProcessLifecycle.Pending,
    cgroup: ResourceSlot<PortalCgroupHandle> = ResourceSlot.Pending,
    pump: ResourceSlot<PortalWorkerOutput> = ResourceSlot.Pending,
    endpointRetired: Boolean = false,
) {
    private data class TrackerState(
        val channel: ResourceSlot<ChannelTarget>,
        val server: ResourceSlot<BrokerServerTarget>,
        val process: ProcessLifecycle,
        val cgroup: ResourceSlot<PortalCgroupHandle>,
        val pump: ResourceSlot<PortalWorkerOutput>,
        val endpointRetired: Boolean,
    )

    @Volatile
    private var state = TrackerState(channel, server, process, cgroup, pump, endpointRetired)

    val channel: ResourceSlot<ChannelTarget> get() = state.channel
    val server: ResourceSlot<BrokerServerTarget> get() = state.server
    val process: ProcessLifecycle get() = state.process
    val cgroup: ResourceSlot<PortalCgroupHandle> get() = state.cgroup
    val pump: ResourceSlot<PortalWorkerOutput> get() = state.pump
    val endpointRetired: Boolean get() = state.endpointRetired

    fun attachChannel(slot: ResourceSlot<ChannelTarget>) {
        state = state.copy(channel = slot)
    }

    fun attachServer(slot: ResourceSlot<BrokerServerTarget>) {
        state = state.copy(server = slot)
    }

    fun attachProcess(lifecycle: ProcessLifecycle) {
        state = state.copy(process = lifecycle)
    }

    fun attachCgroup(slot: ResourceSlot<PortalCgroupHandle>) {
        state = state.copy(cgroup = slot)
    }

    fun attachPump(slot: ResourceSlot<PortalWorkerOutput>) {
        state = state.copy(pump = slot)
    }

    val allRetired: Boolean
        get() = channel.isRetired && server.isRetired && process.isReaped && cgroup.isRetired && pump.isRetired && endpointRetired

    fun retireChannel(
        cleanup: ResourceRetirement,
        resource: String,
        sockets: SocketManager,
        deadline: Deadline?,
        finalizeAbsent: Boolean,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        when (val current = channel) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> if (finalizeAbsent) state = state.copy(channel = ResourceSlot.Retired)
            is ResourceSlot.Live -> {
                val action: () -> Unit = when (val target = current.value) {
                    is ChannelTarget.Bound -> ({ target.channel.retire(deadline) })
                    is ChannelTarget.Peer -> ({ sockets.close(target.socket) })
                }
                WorkerResourceRetirement.retireChannel(cleanup, resource, action, failures) {
                    state = state.copy(channel = ResourceSlot.Retired)
                }
            }
        }
    }

    fun retireServer(
        cleanup: ResourceRetirement,
        resource: String,
        sockets: SocketManager,
        finalizeAbsent: Boolean,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        when (val current = server) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> if (finalizeAbsent) state = state.copy(server = ResourceSlot.Retired)
            is ResourceSlot.Live ->
                WorkerResourceRetirement.retireServer(cleanup, resource, sockets, current.value, failures) {
                    state = state.copy(server = ResourceSlot.Retired)
                }
        }
    }

    fun retireProcess(
        cleanup: ResourceRetirement,
        label: String,
        deadline: Deadline?,
        unreapedMessage: () -> String,
        finalizeAbsent: Boolean,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        when (val current = process) {
            ProcessLifecycle.Reaped -> return
            ProcessLifecycle.Pending -> {
                if (finalizeAbsent) state = state.copy(process = ProcessLifecycle.Reaped)
                return
            }
            is ProcessLifecycle.Running ->
                attemptInterruptibleRetirement(cleanup, label, failures) {
                    current.handle.terminate(deadline)
                    state = state.copy(process = ProcessLifecycle.Destroyed(current.handle))
                }
            is ProcessLifecycle.Destroyed -> Unit
        }
        val destroyed = process as? ProcessLifecycle.Destroyed ?: return
        attemptInterruptibleRetirement(cleanup, "$label reap", failures) {
            val exited = destroyed.handle.awaitExit(deadline.retirementWaitMillis(WORKER_REAP_TIMEOUT_MS), TimeUnit.MILLISECONDS)
            if (checkRetiredOrInterrupted(exited, unreapedMessage)) {
                cleanup.attemptStep("$label launch streams", failures) { destroyed.handle.closeStreams() }
                state = state.copy(process = ProcessLifecycle.Reaped)
            }
        }
    }

    fun retireCgroup(
        cleanup: ResourceRetirement,
        resource: String,
        controller: PortalCgroupController,
        finalizeAbsent: Boolean,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        when (val current = cgroup) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> if (finalizeAbsent) state = state.copy(cgroup = ResourceSlot.Retired)
            is ResourceSlot.Live ->
                WorkerResourceRetirement.retireCgroup(cleanup, resource, controller, current.value, failures) {
                    state = state.copy(cgroup = ResourceSlot.Retired)
                }
        }
    }

    fun retirePump(
        cleanup: ResourceRetirement,
        label: String,
        output: InputStream?,
        deadline: Deadline?,
        unstoppedMessage: () -> String,
        finalizeAbsent: Boolean,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        when (val current = pump) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> {
                if (finalizeAbsent) {
                    output?.let { stream -> cleanup.attemptStep("$label stream", failures) { stream.close() } }
                    state = state.copy(pump = ResourceSlot.Retired)
                }
            }
            is ResourceSlot.Live ->
                WorkerResourceRetirement.retirePump(
                    cleanup = cleanup,
                    label = label,
                    output = output,
                    pump = current.value,
                    deadline = deadline,
                    unstoppedMessage = unstoppedMessage,
                    failures = failures,
                ) { stopped ->
                    if (stopped) state = state.copy(pump = ResourceSlot.Retired)
                }
        }
    }

    fun retireEndpoint(
        cleanup: ResourceRetirement,
        spec: WorkerRetirementSpec,
        audit: Retireable?,
        endpoint: PrivateUnixEndpoint?,
        devEndpoint: Retireable? = null,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        if (endpointRetired) return
        if (!spec.finalizeAbsent) {
            audit?.let { session -> cleanup.attemptStep("${spec.labelPrefix} audit session", failures) { session.retire() } }
            return
        }
        if (
            WorkerResourceRetirement.retireEndpointResources(
                cleanup = cleanup,
                label = spec.labelPrefix,
                audit = audit,
                auditCanary = spec.auditCanary,
                landlockCanary = spec.landlockCanary,
                endpoint = endpoint,
                scratchDir = spec.scratchDir,
                nativeLibDir = spec.nativeLibDir,
                devEndpoint = devEndpoint,
                failures = failures,
            )
        ) {
            state = state.copy(endpointRetired = true)
        }
    }
}

internal class BrokerRegistries(
    val idle: ArrayBlockingQueue<WorkerSlot>,
    val trackedSlots: MutableSet<WorkerSlot>,
    val provisionalSlots: MutableSet<WorkerSlot>,
    val provisionalAttempts: MutableSet<StartupAttempt>,
    val acceptedHandoffs: MutableSet<AcceptedSocketHandoff>,
    val lifecycleGate: Any,
    val retiringSlots: MutableSet<WorkerSlot> = Collections.newSetFromMap(ConcurrentHashMap()),
)

internal enum class RecycleReason { CALLER_TIMEOUT, WORKER_FAILURE, DETERMINISTIC_RECYCLE }

// SUPPRESSION-RATIONALE: [legacy-owner] Pre-existing WorkerOwnership coordinator plus ReplacementState holder guarded by lifecycleGate / serial maintenance executor.
@Suppress("ConcurrentMutableStateBudget")
internal class WorkerOwnership(
    private val policy: PortalBrokerPolicy,
    private val registries: BrokerRegistries,
    internal val destroyer: SlotDestroyer,
    private val spawnWorkerFn: () -> AcquiredWorker,
    private val getLifecycle: () -> ProcessBrokerLifecycle,
    private val setLifecycle: (ProcessBrokerLifecycle) -> Unit,
    private val onStartedLifecycle: (PortalWorkerLifecycle) -> Unit,
    internal val logger: Logger,
) {
    val maintenance: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor(
        Thread.ofVirtual().name("portal-broker-maintenance", 0).factory(),
    )

    internal val inFlightSpawns = AtomicInteger(0)

    @Volatile private var recycleCoordinator: PortalRecycleCoordinator? = null

    @Volatile private var handleRegistry: BrokerHandleRegistry? = null
    private val replacement = ReplacementState() // budgetState/cooldownUntilNanos guarded by registries.lifecycleGate.
    private val scheduledRecycles = WeakHashMap<WorkerSlot, Unit>() // Guarded by registries.lifecycleGate.

    fun attachRecycleCoordinator(coordinator: PortalRecycleCoordinator) {
        recycleCoordinator = coordinator
        destroyer.attachOnSlotRetired(coordinator::onSlotRetired)
    }

    fun attachHandleRegistry(registry: BrokerHandleRegistry) {
        handleRegistry = registry
    }

    fun notifyWorkerStarted(lifecycle: PortalWorkerLifecycle) = onStartedLifecycle(lifecycle)

    fun lifecycle(): ProcessBrokerLifecycle = getLifecycle()

    fun spawnWorker(): AcquiredWorker = spawnWorkerFn()

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Log shutdown-fallback slot destroy Exception without masking caller RPC failure while letting fatal Errors propagate; broker.close retries.
    @Suppress("TooGenericExceptionCaught")
    fun scheduleRecycle(
        dead: WorkerSlot,
        reason: RecycleReason = RecycleReason.WORKER_FAILURE,
    ) {
        if (dead.crash.retirementReason != SlotRetirementReason.WORKER_FAILURE &&
            dead.crash.retirementReason != SlotRetirementReason.PROTOCOL_VIOLATION
        ) {
            dead.crash.retirementReason = when (reason) {
                RecycleReason.WORKER_FAILURE -> SlotRetirementReason.WORKER_FAILURE
                RecycleReason.CALLER_TIMEOUT -> SlotRetirementReason.CALLER_TIMEOUT
                RecycleReason.DETERMINISTIC_RECYCLE -> SlotRetirementReason.SHUTDOWN
            }
        }
        val firstRecycle = synchronized(registries.lifecycleGate) {
            if (dead in scheduledRecycles) return@synchronized false
            scheduledRecycles[dead] = Unit
            if (!dead.fullyRetired) {
                registries.trackedSlots.remove(dead)
                registries.retiringSlots.add(dead)
            }
            true
        }
        if (!firstRecycle) return
        handleRegistry?.retireEpoch(dead.workerEpoch)
        if (reason == RecycleReason.DETERMINISTIC_RECYCLE) {
            recycleCoordinator?.onSlotRetired(dead)
            val _ = recycleCoordinator?.promoteStandbyIntoIdleIfNeeded()
        } else if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) {
            stopAdmissionAfterWorkerLoss("stateful portal worker lost; guest state cannot be recreated")
        }
        val tenantId = PortalTenantContext.currentTenant()
        val crashKind = RestartCrashKind.CALL
        try {
            maintenance.execute { replenishWorker(dead, reason, tenantId, crashKind) }
        } catch (closed: RejectedExecutionException) {
            logger.log(Level.WARNING, "portal worker retirement rejected during shutdown", closed)
            try {
                destroyer.destroySlot(dead)
            } catch (failure: Exception) {
                logger.log(Level.WARNING, "failed to retire portal worker after maintenance shutdown", failure)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Bounded retry logs transient cleanup Exceptions without suppressing replacement while letting fatal Errors propagate; broker.close retries retiringSlots.
    @Suppress("TooGenericExceptionCaught")
    private fun retireWithBoundedRetry(dead: WorkerSlot): Boolean {
        var retired = false
        var stop = false
        var lastFailure: Exception? = null
        var attempt = 0
        while (!retired && !stop && attempt < MAX_RETIREMENT_ATTEMPTS) {
            attempt++
            try {
                retired = destroyer.destroySlot(dead)
            } catch (failure: Exception) {
                lastFailure = failure
                logger.log(Level.WARNING, "failed to retire dead portal worker (attempt $attempt/$MAX_RETIREMENT_ATTEMPTS)", failure)
            }
            val current = getLifecycle()
            if (!retired && attempt < MAX_RETIREMENT_ATTEMPTS && !Thread.currentThread().isInterrupted &&
                current != ProcessBrokerLifecycle.Closing &&
                current != ProcessBrokerLifecycle.Closed
            ) {
                try {
                    Thread.sleep(RETIREMENT_RETRY_DELAY_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    stop = true
                }
            } else {
                stop = true
            }
        }
        if (!retired && lastFailure != null) {
            logger.log(Level.WARNING, "dead portal worker left in retiringSlots for broker close retry", lastFailure)
        }
        return retired
    }

    private fun replenishWorker(
        dead: WorkerSlot,
        reason: RecycleReason,
        tenantId: String?,
        crashKind: RestartCrashKind,
    ) {
        if (!retireWithBoundedRetry(dead)) {
            logger.log(Level.WARNING, "proceeding with worker replacement while dead slot awaits close retirement")
        }
        spawnReplacement(reason, tenantId, crashKind)
    }

    private fun replenishAfterCooldown(
        tenantId: String?,
        crashKind: RestartCrashKind,
    ) {
        spawnReplacement(RecycleReason.WORKER_FAILURE, tenantId, crashKind)
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Serial maintenance executor logs replenishment Exceptions instead of terminating the pool while letting fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun spawnReplacement(
        reason: RecycleReason,
        tenantId: String?,
        crashKind: RestartCrashKind,
    ) {
        val reservation = tryReserveReplacement(reason, tenantId, crashKind)
        val isProbe =
            when (reservation) {
                is ReplacementReservation.Reserved -> reservation.isProbe
                is ReplacementReservation.Cooldown,
                ReplacementReservation.Exhausted,
                ReplacementReservation.Skip,
                -> return
            }
        val probeTenantId = if (crashKind == RestartCrashKind.CALL) tenantId else null
        var probeResolved = !isProbe
        try {
            val coordinator = recycleCoordinator
            val fresh = spawnWorkerFn()
            val _ = publishReplacement(fresh, reason, coordinator, probeTenantId, isProbe)
            probeResolved = true
        } catch (refused: dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException) {
            if (isProbe) {
                failHalfOpenProbe(probeTenantId, crashKind, scheduleRetry = false)
                probeResolved = true
            }
            stopAdmissionAfterWorkerLoss(requireNotNull(refused.message))
            logger.log(Level.WARNING, "failed to replenish portal worker", refused)
        } catch (failure: Exception) {
            logReplenishmentFailure(logger, getLifecycle(), failure)
            if (isProbe) {
                failHalfOpenProbe(probeTenantId, crashKind, scheduleRetry = true)
                probeResolved = true
            } else {
                handleReplenishmentSpawnFailure(failure, tenantId, crashKind)
            }
        } finally {
            if (isProbe && !probeResolved) {
                cancelHalfOpenProbe(probeTenantId)
            }
            inFlightSpawns.decrementAndGet()
        }
    }

    private fun tryReserveReplacement(
        reason: RecycleReason,
        tenantId: String?,
        crashKind: RestartCrashKind,
    ): ReplacementReservation {
        val coordinator = recycleCoordinator
        val budget = policy.restartBudget
        val nowNanos = System.nanoTime()
        val reservation =
            synchronized(registries.lifecycleGate) {
                tryReserveReplacementLocked(reason, coordinator, budget, tenantId, crashKind, nowNanos)
            }
        when (reservation) {
            is ReplacementReservation.Reserved,
            ReplacementReservation.Skip,
            -> Unit
            is ReplacementReservation.Cooldown ->
                enterCooldown(reservation.untilNanos, reservation.delayNanos, tenantId, crashKind)
            ReplacementReservation.Exhausted ->
                stopAdmissionAfterWorkerLoss("Portal worker restart budget exhausted")
        }
        return reservation
    }

    private fun tryReserveReplacementLocked(
        reason: RecycleReason,
        coordinator: PortalRecycleCoordinator?,
        budget: dev.mazewall.portal.PortalRestartBudget?,
        tenantId: String?,
        crashKind: RestartCrashKind,
        nowNanos: Long,
    ): ReplacementReservation {
        if (getLifecycle() != ProcessBrokerLifecycle.Running) return ReplacementReservation.Skip
        val needed =
            if (reason == RecycleReason.DETERMINISTIC_RECYCLE) {
                coordinator == null || coordinator.needsReplacementLocked()
            } else {
                coordinator == null || coordinator.hasWorkerCapacityLocked()
            }
        if (!needed) return ReplacementReservation.Skip
        val bypassBudget = reason == RecycleReason.CALLER_TIMEOUT || reason == RecycleReason.DETERMINISTIC_RECYCLE || budget == null
        return if (bypassBudget) {
            inFlightSpawns.incrementAndGet()
            ReplacementReservation.Reserved(isProbe = false)
        } else {
            replacement.reserveAttemptLocked(budget, tenantId, crashKind, nowNanos).also {
                if (it is ReplacementReservation.Reserved) inFlightSpawns.incrementAndGet()
            }
        }
    }

    private fun publishReplacement(
        fresh: AcquiredWorker,
        reason: RecycleReason,
        coordinator: PortalRecycleCoordinator?,
        probeTenantId: String?,
        isProbe: Boolean,
    ): Boolean {
        if (reason == RecycleReason.DETERMINISTIC_RECYCLE && coordinator != null) {
            val placed = coordinator.placeReplacement(fresh)
            if (placed) notifyWorkerStarted(fresh.startedLifecycle) else destroyer.destroySlot(fresh.slot)
            coordinator.refillStandby()
            return placed
        }
        // On shutdown rejection the provisional owner stays registered for close to retire.
        var published = false
        var destroyOverflow = false
        synchronized(registries.lifecycleGate) {
            if (getLifecycle() == ProcessBrokerLifecycle.Running) {
                published = publishSlot(fresh, probeTenantId)
                destroyOverflow = !published
            }
            if (isProbe && !published) {
                replacement.budgetState = RestartBudgetWindow.onProbeCancelled(replacement.budgetState, probeTenantId)
            }
        }
        if (published) {
            handleRegistry?.signalSlotStateChanged(poolStateChanged = true)
        }
        if (destroyOverflow) {
            val _ = destroyer.destroySlot(fresh.slot)
        }
        return published
    }

    private fun failHalfOpenProbe(
        probeTenantId: String?,
        crashKind: RestartCrashKind,
        scheduleRetry: Boolean,
    ) {
        val budget = policy.restartBudget ?: return
        val nowNanos = System.nanoTime()
        val untilNanos = synchronized(registries.lifecycleGate) { replacement.recordProbeFailureLocked(budget, probeTenantId, nowNanos) }
        if (scheduleRetry) enterCooldown(untilNanos, (untilNanos - nowNanos).coerceAtLeast(1L), probeTenantId, crashKind)
    }

    private fun cancelHalfOpenProbe(probeTenantId: String?) {
        synchronized(registries.lifecycleGate) {
            replacement.budgetState = RestartBudgetWindow.onProbeCancelled(replacement.budgetState, probeTenantId)
        }
    }

    private fun handleReplenishmentSpawnFailure(
        failure: Exception,
        tenantId: String?,
        crashKind: RestartCrashKind,
    ) {
        val reason = "portal worker pool depleted after replenishment failure: ${failure.message ?: failure.javaClass.simpleName}"
        val budget = policy.restartBudget
        val nowNanos = System.nanoTime()
        val action =
            synchronized(registries.lifecycleGate) {
                val depleted =
                    getLifecycle() == ProcessBrokerLifecycle.Running &&
                        registries.trackedSlots.isEmpty() &&
                        registries.provisionalSlots.isEmpty()
                if (budget == null) {
                    if (depleted) SpawnFailureAction.StopAdmission(reason) else SpawnFailureAction.None
                } else {
                    replacement.recordSpawnFailureLocked(budget, depleted, tenantId, crashKind, nowNanos, reason)
                }
            }
        when (action) {
            SpawnFailureAction.None -> Unit
            is SpawnFailureAction.EnterCooldown ->
                enterCooldown(action.untilNanos, action.delayNanos, action.tenantId, action.crashKind)
            is SpawnFailureAction.StopAdmission ->
                stopAdmissionAfterWorkerLoss(action.reason)
        }
    }

    private fun enterCooldown(
        untilNanos: Long,
        delayNanos: Long,
        tenantId: String? = null,
        crashKind: RestartCrashKind = RestartCrashKind.CALL,
    ) {
        val tenantScope = if (crashKind == RestartCrashKind.CALL) tenantId else null
        val shouldSchedule = synchronized(registries.lifecycleGate) {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return
            replacement.recordCooldownScheduleLocked(tenantScope, untilNanos)
        }
        if (shouldSchedule) scheduleAfterCooldown(delayNanos, tenantScope, crashKind)
    }

    internal fun budgetStateSnapshot(): RestartBudgetState = synchronized(registries.lifecycleGate) { replacement.budgetState }

    fun isRestartCooldownActive(nowNanos: Long = System.nanoTime()): Boolean =
        synchronized(registries.lifecycleGate) {
            val until = replacement.cooldownUntilNanos ?: return false
            if (until - nowNanos > 0L) {
                true
            } else {
                replacement.cooldownUntilNanos = null
                false
            }
        }

    fun isPoolDepletedInCooldown(
        deadline: Deadline,
        nowNanos: Long = System.nanoTime(),
    ): Boolean {
        val tenantId = PortalTenantContext.currentTenant()
        return synchronized(registries.lifecycleGate) {
            getLifecycle() == ProcessBrokerLifecycle.Running &&
                registries.idle.isEmpty() &&
                registries.trackedSlots.isEmpty() &&
                registries.provisionalSlots.isEmpty() &&
                replacement.isDepletedInCooldownLocked(deadline.nanoTime, nowNanos, tenantId)
        }
    }

    private fun scheduleAfterCooldown(
        delayNanos: Long,
        tenantId: String?,
        crashKind: RestartCrashKind,
    ) {
        try {
            val _ = maintenance.schedule({ replenishAfterCooldown(tenantId, crashKind) }, delayNanos, TimeUnit.NANOSECONDS)
        } catch (closed: RejectedExecutionException) {
            logger.log(Level.FINE, "portal worker cooldown retry skipped during shutdown", closed)
        }
    }

    internal fun stopAdmissionAfterWorkerLoss(reason: String) {
        synchronized(registries.lifecycleGate) {
            replacement.cooldownUntilNanos = null
            replacement.scheduledTenantCooldowns.clear()
            val current = getLifecycle()
            if (current == ProcessBrokerLifecycle.Running) {
                setLifecycle(ProcessBrokerLifecycleMachine.evaluate(current, ProcessBrokerLifecycleEvent.WorkerLost(reason)).state)
            }
        }
    }

    /** Moves a ready slot into the live pool while the caller holds the lifecycle gate. */
    fun publishSlot(
        acquired: AcquiredWorker,
        tenantId: String? = null,
    ): Boolean {
        if (registries.idle.remainingCapacity() == 0) return false
        if (tenantId == null) {
            replacement.cooldownUntilNanos = null
        } else {
            replacement.scheduledTenantCooldowns.remove(tenantId)
        }
        replacement.budgetState = RestartBudgetWindow.onWorkerReady(replacement.budgetState, tenantId)
        registries.trackedSlots.add(acquired.slot)
        check(registries.provisionalSlots.remove(acquired.slot)) { "portal worker was not registered before publication" }
        acquired.slot.direct
            ?.audit
            ?.markPublished()
        recycleCoordinator?.onSlotPublished(acquired.slot)
        handleRegistry?.registerEpoch(acquired.slot)
        check(registries.idle.offer(acquired.slot)) { "portal idle queue unexpectedly full during publication" }
        acquired.slot.process.onExit { exitCode ->
            destroyer.onProcessExited(
                slot = acquired.slot,
                exitCode = exitCode,
                unexpectedWhileRunning = getLifecycle() == ProcessBrokerLifecycle.Running,
            )
        }
        onStartedLifecycle(acquired.startedLifecycle)
        return true
    }

    /** Pool the slot unless the broker closed meanwhile; destroy orphans outside the lifecycle lock. */
    fun returnToPoolOrDestroy(slot: WorkerSlot) {
        val pooled = synchronized(registries.lifecycleGate) {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return@synchronized false
            recycleCoordinator?.markReturnedToIdle(slot)
            registries.idle.offer(slot)
        }
        if (pooled) handleRegistry?.onSlotReturnedToIdle(slot) else destroyer.destroySlot(slot)
    }

    fun retireHandoff(handoff: AcceptedSocketHandoff) {
        try {
            val _ = dev.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = { handoff.cancel() },
                rollback = { failure ->
                    registries.acceptedHandoffs.add(handoff)
                    logger.log(Level.WARNING, "failed to retire accepted portal socket", failure)
                },
            )
        } finally {
            if (handoff.fullyRetired) registries.acceptedHandoffs.remove(handoff)
        }
    }

    fun retireHandoffs(
        cleanup: ResourceRetirement,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        registries.acceptedHandoffs.toList().forEach { handoff ->
            cleanup.attemptStep("accepted socket handoff", failures) { retireHandoff(handoff) }
        }
    }

    fun retireAllSlots(
        cleanup: ResourceRetirement,
        deadline: Deadline,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        val leftover = mutableListOf<WorkerSlot>()
        registries.idle.drainTo(leftover)
        // Destroy checked-out slots too: a worker mid-call belongs to a broker that is gone.
        synchronized(registries.lifecycleGate) {
            leftover.addAll(registries.trackedSlots)
            leftover.addAll(registries.retiringSlots)
            leftover.addAll(registries.provisionalSlots)
        }
        leftover.distinct().forEach { slot -> cleanup.attemptStep("worker", failures) { destroyer.destroySlot(slot, deadline) } }
    }

    fun allOwnedResourcesRetired(cleanup: ResourceRetirement): Boolean =
        registries.trackedSlots.isEmpty() &&
            registries.retiringSlots.isEmpty() &&
            registries.idle.isEmpty() &&
            registries.provisionalSlots.isEmpty() &&
            registries.provisionalAttempts.isEmpty() &&
            registries.acceptedHandoffs.isEmpty() &&
            cleanup.failure == null
}

private fun logReplenishmentFailure(
    logger: Logger,
    lifecycle: ProcessBrokerLifecycle,
    failure: Exception,
) {
    if (lifecycle == ProcessBrokerLifecycle.Closing || lifecycle == ProcessBrokerLifecycle.Closed) {
        logger.log(Level.FINE, "portal worker replenishment cancelled during shutdown", failure)
    } else {
        logger.log(Level.WARNING, "failed to replenish portal worker", failure)
    }
}
