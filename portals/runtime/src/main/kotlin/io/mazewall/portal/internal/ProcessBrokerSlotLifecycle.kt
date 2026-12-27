package io.mazewall.portal.internal
import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInstanceMode
import io.mazewall.portal.PortalWorkerCrashReport
import io.mazewall.portal.PortalWorkerLifecycle
import io.mazewall.portal.PortalWorkerLifecycleState
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.ProcessBrokerLifecycle
import io.mazewall.portal.spi.ProcessBrokerLifecycleEvent
import io.mazewall.portal.spi.ProcessBrokerLifecycleMachine
import io.mazewall.portal.spi.retirementWaitMillis
import io.mazewall.portal.spi.withRetirementDeadline
import java.io.InputStream
import java.nio.file.Path
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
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
        val channel: PortalChannel,
    ) : ChannelTarget
}

internal class WorkerRetirementTracker(
    channel: ResourceSlot<ChannelTarget> = ResourceSlot.Pending,
    server: ResourceSlot<UnixSocketFd> = ResourceSlot.Pending,
    process: ProcessLifecycle = ProcessLifecycle.Pending,
    cgroup: ResourceSlot<PortalCgroupHandle> = ResourceSlot.Pending,
    pump: ResourceSlot<PortalWorkerOutput> = ResourceSlot.Pending,
    endpointRetired: Boolean = false,
) {
    private data class TrackerState(
        val channel: ResourceSlot<ChannelTarget>,
        val server: ResourceSlot<UnixSocketFd>,
        val process: ProcessLifecycle,
        val cgroup: ResourceSlot<PortalCgroupHandle>,
        val pump: ResourceSlot<PortalWorkerOutput>,
        val endpointRetired: Boolean,
    )

    @Volatile
    private var state = TrackerState(channel, server, process, cgroup, pump, endpointRetired)

    val channel: ResourceSlot<ChannelTarget> get() = state.channel
    val server: ResourceSlot<UnixSocketFd> get() = state.server
    val process: ProcessLifecycle get() = state.process
    val cgroup: ResourceSlot<PortalCgroupHandle> get() = state.cgroup
    val pump: ResourceSlot<PortalWorkerOutput> get() = state.pump
    val endpointRetired: Boolean get() = state.endpointRetired

    fun attachChannel(slot: ResourceSlot<ChannelTarget>) {
        state = state.copy(channel = slot)
    }

    fun attachServer(slot: ResourceSlot<UnixSocketFd>) {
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
        label: String,
        audit: Retireable?,
        auditCanary: Path?,
        landlockCanary: Path?,
        endpoint: PrivateUnixEndpoint?,
        finalizeAbsent: Boolean,
        scratchDir: Path? = null,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ) {
        if (endpointRetired) return
        if (!finalizeAbsent) {
            audit?.let { session -> cleanup.attemptStep("$label audit session", failures) { session.retire() } }
            return
        }
        if (
            WorkerResourceRetirement.retireEndpointResources(
                cleanup = cleanup,
                label = label,
                audit = audit,
                auditCanary = auditCanary,
                landlockCanary = landlockCanary,
                endpoint = endpoint,
                scratchDir = scratchDir,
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

internal class SlotDestroyer(
    private val sockets: SocketManager,
    private val cgroupController: PortalCgroupController,
    private val registries: BrokerRegistries,
    private val logger: Logger,
    private val onRetiredLifecycle: (PortalWorkerLifecycle) -> Unit,
    private val onCrashObserved: (PortalWorkerCrashReport) -> Unit = {},
    private val isolationGroup: String = "default",
) {
    @Volatile private var onSlotRetired: ((WorkerSlot) -> Unit)? = null

    fun attachOnSlotRetired(callback: (WorkerSlot) -> Unit) {
        onSlotRetired = callback
    }

    fun captureCrashReport(
        slot: WorkerSlot,
        deadline: Deadline? = null,
    ) {
        val _ = slot.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (slot.fullyRetired) return@withRetirementDeadlineOrInterrupted
            PortalSlotCrashReporter.captureBeforeRetirement(slot, cgroupController, logger, deadline, onCrashObserved)
        }
    }

    @IgnorableReturnValue
    fun destroySlot(
        slot: WorkerSlot,
        deadline: Deadline? = null,
    ): Boolean =
        slot.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (slot.fullyRetired) return@withRetirementDeadlineOrInterrupted true
            val cleanup = ResourceRetirement()
            val failures = mutableListOf<BrokerCleanupFailure>()
            // Sample cgroup, exit status, and buffered output strictly before tearing down cgroup or pump.
            cleanup.attemptStep("worker crash diagnostics", failures) {
                PortalSlotCrashReporter.captureBeforeRetirement(slot, cgroupController, logger, deadline, onCrashObserved)
            }
            slot.retirement.retireChannel(cleanup, "worker RPC channel", sockets, deadline, finalizeAbsent = true, failures = failures)
            slot.retirement.retireServer(cleanup, "worker listener socket", sockets, finalizeAbsent = true, failures = failures)
            slot.retirement.retireProcess(
                cleanup = cleanup,
                label = "worker process",
                deadline = deadline,
                unreapedMessage = { "portal worker did not exit after forced termination" },
                finalizeAbsent = true,
                failures = failures,
            )
            slot.retirement.retireCgroup(cleanup, "worker cgroup", cgroupController, finalizeAbsent = true, failures = failures)
            slot.retirement.retirePump(
                cleanup = cleanup,
                label = "worker output",
                output = slot.process.output,
                deadline = deadline,
                unstoppedMessage = { "portal worker output pump did not exit" },
                finalizeAbsent = true,
                failures = failures,
            )
            slot.retirement.retireEndpoint(
                cleanup = cleanup,
                label = "worker",
                audit = slot.direct?.audit,
                auditCanary = null,
                landlockCanary = null,
                endpoint = slot.direct?.endpoint,
                finalizeAbsent = true,
                scratchDir = slot.direct?.scratchDir,
                failures = failures,
            )
            val attemptFailure = recordCleanupOutcome(slot, cleanup, failures)
            if (slot.fullyRetired) finalizeRetiredSlot(slot)
            attemptFailure?.let(::raiseBrokerFailure)
            slot.fullyRetired
        } ?: false

    private fun recordCleanupOutcome(
        slot: WorkerSlot,
        cleanup: ResourceRetirement,
        failures: List<BrokerCleanupFailure>,
    ): Throwable? {
        val attemptFailure = cleanup.finishFailure()
        if (attemptFailure != null) slot.retirementFailure = CleanupFailures.merge(slot.retirementFailure, attemptFailure)
        failures.forEach { failure -> logger.log(Level.WARNING, "failed to release ${failure.resource}", failure.cause) }
        return attemptFailure
    }

    private fun finalizeRetiredSlot(slot: WorkerSlot) {
        val retiredLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.RETIRED, slot.process.brokerPid)
        synchronized(registries.lifecycleGate) {
            onRetiredLifecycle(retiredLifecycle)
            registries.trackedSlots.remove(slot)
            registries.retiringSlots.remove(slot)
            registries.provisionalSlots.remove(slot)
        }
        val report = slot.crash.report.get()
        PortalJfrBridge.sink.recordRetire(
            isolationGroup = isolationGroup,
            pid = slot.process.brokerPid,
            reason = slot.crash.retirementReason.name,
            crashed = report != null,
            oomKilled = report?.oomKilled == true,
            exitCode = report?.exitCode ?: slot.process.exitCodeOrNull() ?: -1,
        )
        onSlotRetired?.invoke(slot)
        val retirementFailure = slot.retirementFailure
        if (retirementFailure == null) slot.retired.complete(Unit) else slot.retired.completeExceptionally(retirementFailure)
    }
}

internal enum class RecycleReason { CALLER_TIMEOUT, WORKER_FAILURE, DETERMINISTIC_RECYCLE }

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
    private sealed interface ReplacementGateResult {
        data object Proceed : ReplacementGateResult

        data class Cooldown(
            val untilNanos: Long,
            val delayNanos: Long,
        ) : ReplacementGateResult

        data object Stop : ReplacementGateResult
    }

    val maintenance: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor(
        Thread.ofVirtual().name("portal-broker-maintenance", 0).factory(),
    )

    internal val inFlightSpawns = AtomicInteger(0)

    @Volatile private var recycleCoordinator: PortalRecycleCoordinator? = null
    private var replacementAttempts = emptyList<Long>() // Owned by the serial maintenance executor.
    private var cooldownUntilNanos: Long? = null // Guarded by registries.lifecycleGate.
    private val scheduledRecycles = WeakHashMap<WorkerSlot, Unit>() // Guarded by registries.lifecycleGate.

    fun attachRecycleCoordinator(coordinator: PortalRecycleCoordinator) {
        recycleCoordinator = coordinator
        destroyer.attachOnSlotRetired(coordinator::onSlotRetired)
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
        if (dead.crash.retirementReason != SlotRetirementReason.WORKER_FAILURE) {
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
        if (reason == RecycleReason.DETERMINISTIC_RECYCLE) {
            recycleCoordinator?.onSlotRetired(dead)
            val _ = recycleCoordinator?.promoteStandbyIntoIdleIfNeeded()
        } else if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) {
            stopAdmissionAfterWorkerLoss("stateful portal worker lost; guest state cannot be recreated")
        }
        try {
            maintenance.execute { replenishWorker(dead, reason) }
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
    ) {
        if (!retireWithBoundedRetry(dead)) {
            logger.log(Level.WARNING, "proceeding with worker replacement while dead slot awaits close retirement")
        }
        spawnReplacement(reason)
    }

    private fun replenishAfterCooldown() {
        spawnReplacement(RecycleReason.WORKER_FAILURE)
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Serial maintenance executor logs replenishment Exceptions instead of terminating the pool while letting fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun spawnReplacement(reason: RecycleReason) {
        if (!tryReserveReplacement(reason)) return
        try {
            val coordinator = recycleCoordinator
            val fresh = spawnWorkerFn()
            publishReplacement(fresh, reason, coordinator)
        } catch (refused: ContainmentChildLaunch.Refused) {
            stopAdmissionAfterWorkerLoss(requireNotNull(refused.message))
            logger.log(Level.WARNING, "failed to replenish portal worker", refused)
        } catch (failure: Exception) {
            logger.log(Level.WARNING, "failed to replenish portal worker", failure)
            val depleted = synchronized(registries.lifecycleGate) {
                getLifecycle() == ProcessBrokerLifecycle.Running &&
                    registries.trackedSlots.isEmpty() &&
                    registries.provisionalSlots.isEmpty()
            }
            if (depleted) handleDepletedReplenishmentFailure(failure)
        } finally {
            inFlightSpawns.decrementAndGet()
        }
    }

    private fun tryReserveReplacement(reason: RecycleReason): Boolean {
        if (getLifecycle() != ProcessBrokerLifecycle.Running) return false
        val proceed =
            when (val gate = consumeReplacementAttempt(reason)) {
                ReplacementGateResult.Proceed -> true
                is ReplacementGateResult.Cooldown -> {
                    enterCooldown(gate.untilNanos, gate.delayNanos)
                    false
                }
                ReplacementGateResult.Stop -> false
            }
        if (!proceed) return false
        val coordinator = recycleCoordinator
        return synchronized(registries.lifecycleGate) {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return@synchronized false
            val needed =
                if (reason == RecycleReason.DETERMINISTIC_RECYCLE) {
                    coordinator == null || coordinator.needsReplacementLocked()
                } else {
                    coordinator == null || coordinator.hasWorkerCapacityLocked()
                }
            if (!needed) return@synchronized false
            inFlightSpawns.incrementAndGet()
            true
        }
    }

    private fun publishReplacement(
        fresh: AcquiredWorker,
        reason: RecycleReason,
        coordinator: PortalRecycleCoordinator?,
    ) {
        if (reason == RecycleReason.DETERMINISTIC_RECYCLE && coordinator != null) {
            if (coordinator.placeReplacement(fresh)) {
                notifyWorkerStarted(fresh.startedLifecycle)
            } else {
                val _ = destroyer.destroySlot(fresh.slot)
            }
            coordinator.refillStandby()
        } else {
            // On shutdown rejection the provisional owner stays registered for close to retire.
            var destroyOverflow = false
            synchronized(registries.lifecycleGate) {
                if (getLifecycle() == ProcessBrokerLifecycle.Running) {
                    destroyOverflow = !publishSlot(fresh)
                }
            }
            if (destroyOverflow) {
                val _ = destroyer.destroySlot(fresh.slot)
            }
        }
    }

    private fun handleDepletedReplenishmentFailure(failure: Exception) {
        val reason = "portal worker pool depleted after replenishment failure: ${failure.message ?: failure.javaClass.simpleName}"
        val budget = policy.restartBudget
        if (budget == null) {
            stopAdmissionAfterWorkerLoss(reason)
            return
        }
        val nowNanos = System.nanoTime()
        when (val decision = PortalReplacementMachine.request(budget, replacementAttempts, nowNanos)) {
            is PortalReplacementDecision.CooldownUntil ->
                enterCooldown(decision.untilNanos, (decision.untilNanos - nowNanos).coerceAtLeast(1L))
            PortalReplacementDecision.Exhausted ->
                stopAdmissionAfterWorkerLoss("Portal worker restart budget exhausted")
            is PortalReplacementDecision.Allowed ->
                stopAdmissionAfterWorkerLoss(reason)
        }
    }

    private fun enterCooldown(
        untilNanos: Long,
        delayNanos: Long,
    ) {
        val shouldSchedule = synchronized(registries.lifecycleGate) {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return
            val previous = cooldownUntilNanos
            cooldownUntilNanos = untilNanos
            previous != untilNanos
        }
        if (shouldSchedule) scheduleAfterCooldown(delayNanos)
    }

    fun isRestartCooldownActive(nowNanos: Long = System.nanoTime()): Boolean =
        synchronized(registries.lifecycleGate) {
            val until = cooldownUntilNanos ?: return false
            if (until - nowNanos > 0L) {
                true
            } else {
                cooldownUntilNanos = null
                false
            }
        }

    fun isPoolDepletedInCooldown(
        deadline: Deadline,
        nowNanos: Long = System.nanoTime(),
    ): Boolean =
        synchronized(registries.lifecycleGate) {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return false
            if (!registries.idle.isEmpty() || registries.trackedSlots.isNotEmpty() || registries.provisionalSlots.isNotEmpty()) {
                return false
            }
            val until = cooldownUntilNanos ?: return false
            if (until - nowNanos <= 0L) {
                cooldownUntilNanos = null
                return false
            }
            until - deadline.nanoTime >= 0L
        }

    private fun scheduleAfterCooldown(delayNanos: Long) {
        try {
            val _ = maintenance.schedule(::replenishAfterCooldown, delayNanos, TimeUnit.NANOSECONDS)
        } catch (closed: RejectedExecutionException) {
            logger.log(Level.FINE, "portal worker cooldown retry skipped during shutdown", closed)
        }
    }

    private fun consumeReplacementAttempt(reason: RecycleReason): ReplacementGateResult {
        if (reason == RecycleReason.CALLER_TIMEOUT || reason == RecycleReason.DETERMINISTIC_RECYCLE) return ReplacementGateResult.Proceed
        val budget = policy.restartBudget ?: return ReplacementGateResult.Proceed
        val nowNanos = System.nanoTime()
        return when (val decision = PortalReplacementMachine.request(budget, replacementAttempts, nowNanos)) {
            is PortalReplacementDecision.Allowed -> {
                replacementAttempts = decision.attempts
                synchronized(registries.lifecycleGate) { cooldownUntilNanos = null }
                ReplacementGateResult.Proceed
            }
            is PortalReplacementDecision.CooldownUntil -> {
                ReplacementGateResult.Cooldown(decision.untilNanos, (decision.untilNanos - nowNanos).coerceAtLeast(1L))
            }
            PortalReplacementDecision.Exhausted -> {
                stopAdmissionAfterWorkerLoss("Portal worker restart budget exhausted")
                ReplacementGateResult.Stop
            }
        }
    }

    internal fun stopAdmissionAfterWorkerLoss(reason: String) {
        synchronized(registries.lifecycleGate) {
            cooldownUntilNanos = null
            val current = getLifecycle()
            if (current == ProcessBrokerLifecycle.Running) {
                setLifecycle(ProcessBrokerLifecycleMachine.evaluate(current, ProcessBrokerLifecycleEvent.WorkerLost(reason)).state)
            }
        }
    }

    /** Moves a ready slot into the live pool while the caller holds the lifecycle gate. */
    fun publishSlot(acquired: AcquiredWorker): Boolean {
        if (registries.idle.remainingCapacity() == 0) return false
        cooldownUntilNanos = null
        registries.trackedSlots.add(acquired.slot)
        check(registries.provisionalSlots.remove(acquired.slot)) { "portal worker was not registered before publication" }
        acquired.slot.direct
            ?.audit
            ?.markPublished()
        recycleCoordinator?.onSlotPublished(acquired.slot)
        check(registries.idle.offer(acquired.slot)) { "portal idle queue unexpectedly full during publication" }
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
        if (!pooled) destroyer.destroySlot(slot)
    }

    fun retireHandoff(handoff: AcceptedSocketHandoff) {
        try {
            val _ = io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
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
