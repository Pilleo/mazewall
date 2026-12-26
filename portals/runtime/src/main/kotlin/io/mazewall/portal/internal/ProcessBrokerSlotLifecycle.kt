package io.mazewall.portal.internal
import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInstanceMode
import io.mazewall.portal.PortalWorkerCrashReport
import io.mazewall.portal.PortalWorkerLifecycle
import io.mazewall.portal.PortalWorkerLifecycleState
import io.mazewall.portal.spi.CleanupCollector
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
import java.util.concurrent.locks.ReentrantLock
import java.util.logging.Level
import java.util.logging.Logger

internal const val BROKER_POLL_SLICE_MS = 50
internal const val WORKER_REAP_TIMEOUT_MS = 2_000L
private const val OUTPUT_PUMP_JOIN_TIMEOUT_MS = 1_000L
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
        cleanup: CleanupCollector,
        resource: String,
        sockets: SocketManager,
        deadline: Deadline?,
        finalizeAbsent: Boolean,
    ) {
        when (val current = channel) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> if (finalizeAbsent) state = state.copy(channel = ResourceSlot.Retired)
            is ResourceSlot.Live -> {
                val action: () -> Unit = when (val target = current.value) {
                    is ChannelTarget.Bound -> ({ target.channel.retire(deadline) })
                    is ChannelTarget.Peer -> ({ sockets.close(target.socket) })
                }
                WorkerResourceRetirement.retireChannel(cleanup, resource, action) {
                    state = state.copy(channel = ResourceSlot.Retired)
                }
            }
        }
    }

    fun retireServer(
        cleanup: CleanupCollector,
        resource: String,
        sockets: SocketManager,
        finalizeAbsent: Boolean,
    ) {
        when (val current = server) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> if (finalizeAbsent) state = state.copy(server = ResourceSlot.Retired)
            is ResourceSlot.Live ->
                WorkerResourceRetirement.retireServer(cleanup, resource, sockets, current.value) {
                    state = state.copy(server = ResourceSlot.Retired)
                }
        }
    }

    fun retireProcess(
        cleanup: CleanupCollector,
        label: String,
        deadline: Deadline?,
        unreapedMessage: () -> String,
        finalizeAbsent: Boolean,
    ) {
        when (val current = process) {
            ProcessLifecycle.Reaped -> return
            ProcessLifecycle.Pending -> {
                if (finalizeAbsent) state = state.copy(process = ProcessLifecycle.Reaped)
                return
            }
            is ProcessLifecycle.Running ->
                attemptInterruptibleRetirement(cleanup, label) {
                    current.handle.terminate(deadline)
                    state = state.copy(process = ProcessLifecycle.Destroyed(current.handle))
                }
            is ProcessLifecycle.Destroyed -> Unit
        }
        val destroyed = process as? ProcessLifecycle.Destroyed ?: return
        attemptInterruptibleRetirement(cleanup, "$label reap") {
            val exited = destroyed.handle.awaitExit(deadline.retirementWaitMillis(WORKER_REAP_TIMEOUT_MS), TimeUnit.MILLISECONDS)
            if (checkRetiredOrInterrupted(exited, unreapedMessage)) {
                cleanup.attempt("$label launch streams") { destroyed.handle.closeStreams() }
                state = state.copy(process = ProcessLifecycle.Reaped)
            }
        }
    }

    fun retireCgroup(
        cleanup: CleanupCollector,
        resource: String,
        controller: PortalCgroupController,
        finalizeAbsent: Boolean,
    ) {
        when (val current = cgroup) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> if (finalizeAbsent) state = state.copy(cgroup = ResourceSlot.Retired)
            is ResourceSlot.Live ->
                WorkerResourceRetirement.retireCgroup(cleanup, resource, controller, current.value) {
                    state = state.copy(cgroup = ResourceSlot.Retired)
                }
        }
    }

    fun retirePump(
        cleanup: CleanupCollector,
        label: String,
        output: InputStream?,
        deadline: Deadline?,
        unstoppedMessage: () -> String,
        finalizeAbsent: Boolean,
    ) {
        when (val current = pump) {
            ResourceSlot.Retired -> Unit
            ResourceSlot.Pending -> {
                if (finalizeAbsent) {
                    output?.let { stream -> cleanup.attempt("$label stream") { stream.close() } }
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
                ) { stopped ->
                    if (stopped) state = state.copy(pump = ResourceSlot.Retired)
                }
        }
    }

    fun retireEndpoint(
        cleanup: CleanupCollector,
        label: String,
        audit: Retireable?,
        auditCanary: Path?,
        landlockCanary: Path?,
        endpoint: PrivateUnixEndpoint?,
        finalizeAbsent: Boolean,
        scratchDir: Path? = null,
    ) {
        if (endpointRetired) return
        if (!finalizeAbsent) {
            audit?.let { session -> cleanup.attempt("$label audit session") { session.retire() } }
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
) {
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
            val cleanup = CleanupCollector()
            // Sample cgroup, exit status, and buffered output strictly before tearing down cgroup or pump.
            cleanup.attempt("worker crash diagnostics") {
                PortalSlotCrashReporter.captureBeforeRetirement(slot, cgroupController, logger, deadline, onCrashObserved)
            }
            slot.retirement.retireChannel(cleanup, "worker RPC channel", sockets, deadline, finalizeAbsent = true)
            slot.retirement.retireServer(cleanup, "worker listener socket", sockets, finalizeAbsent = true)
            slot.retirement.retireProcess(
                cleanup = cleanup,
                label = "worker process",
                deadline = deadline,
                unreapedMessage = { "portal worker did not exit after forced termination" },
                finalizeAbsent = true,
            )
            slot.retirement.retireCgroup(cleanup, "worker cgroup", cgroupController, finalizeAbsent = true)
            slot.retirement.retirePump(
                cleanup = cleanup,
                label = "worker output",
                output = slot.process.output,
                deadline = deadline,
                unstoppedMessage = { "portal worker output pump did not exit" },
                finalizeAbsent = true,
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
            )
            val attemptFailure = recordCleanupOutcome(slot, cleanup)
            if (slot.fullyRetired) finalizeRetiredSlot(slot)
            attemptFailure?.let(::raiseBrokerFailure)
            slot.fullyRetired
        } ?: false

    private fun recordCleanupOutcome(
        slot: WorkerSlot,
        cleanup: CleanupCollector,
    ): Throwable? {
        val outcome = cleanup.outcome()
        val attemptFailure = outcome.failureOrNull()
        if (attemptFailure != null) slot.retirementFailure = CleanupFailures.merge(slot.retirementFailure, attemptFailure)
        outcome.failures.forEach { failure -> logger.log(Level.WARNING, "failed to release ${failure.resource}", failure.cause) }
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
        val retirementFailure = slot.retirementFailure
        if (retirementFailure == null) slot.retired.complete(Unit) else slot.retired.completeExceptionally(retirementFailure)
    }
}

internal enum class RecycleReason {
    CALLER_TIMEOUT,
    WORKER_FAILURE,
}

internal class WorkerOwnership(
    private val policy: PortalBrokerPolicy,
    private val registries: BrokerRegistries,
    private val destroyer: SlotDestroyer,
    private val spawnWorkerFn: () -> AcquiredWorker,
    private val getLifecycle: () -> ProcessBrokerLifecycle,
    private val setLifecycle: (ProcessBrokerLifecycle) -> Unit,
    private val onStartedLifecycle: (PortalWorkerLifecycle) -> Unit,
    private val logger: Logger,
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
    private var replacementAttempts = emptyList<Long>() // Owned by the serial maintenance executor.
    private var cooldownUntilNanos: Long? = null // Guarded by registries.lifecycleGate.
    private val scheduledRecycles = WeakHashMap<WorkerSlot, Unit>() // Guarded by registries.lifecycleGate.

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Log shutdown-fallback slot destroy Exception without masking caller RPC failure while letting fatal Errors propagate; broker.close retries.
    @Suppress("TooGenericExceptionCaught")
    fun scheduleRecycle(
        dead: WorkerSlot,
        reason: RecycleReason = RecycleReason.WORKER_FAILURE,
    ) {
        if (dead.crash.retirementReason != SlotRetirementReason.WORKER_FAILURE) {
            dead.crash.retirementReason =
                when (reason) {
                    RecycleReason.WORKER_FAILURE -> SlotRetirementReason.WORKER_FAILURE
                    RecycleReason.CALLER_TIMEOUT -> SlotRetirementReason.CALLER_TIMEOUT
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
        if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) {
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
        try {
            if (getLifecycle() != ProcessBrokerLifecycle.Running) return
            when (val gate = consumeReplacementAttempt(reason)) {
                ReplacementGateResult.Proceed -> Unit
                is ReplacementGateResult.Cooldown -> {
                    enterCooldown(gate.untilNanos, gate.delayNanos)
                    return
                }
                ReplacementGateResult.Stop -> return
            }
            val fresh = spawnWorkerFn()
            synchronized(registries.lifecycleGate) { if (getLifecycle() == ProcessBrokerLifecycle.Running) publishSlot(fresh) }
            // On rejection the provisional owner stays registered for close to retire.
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
        if (reason == RecycleReason.CALLER_TIMEOUT) return ReplacementGateResult.Proceed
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

    private fun stopAdmissionAfterWorkerLoss(reason: String) {
        synchronized(registries.lifecycleGate) {
            cooldownUntilNanos = null
            val current = getLifecycle()
            if (current == ProcessBrokerLifecycle.Running) {
                setLifecycle(ProcessBrokerLifecycleMachine.evaluate(current, ProcessBrokerLifecycleEvent.WorkerLost(reason)).state)
            }
        }
    }

    /** Moves a ready slot into the live pool while the caller holds the lifecycle gate. */
    fun publishSlot(acquired: AcquiredWorker) {
        cooldownUntilNanos = null
        registries.trackedSlots.add(acquired.slot)
        check(registries.provisionalSlots.remove(acquired.slot)) { "portal worker was not registered before publication" }
        acquired.slot.direct
            ?.audit
            ?.markPublished()
        registries.idle.add(acquired.slot)
        onStartedLifecycle(acquired.startedLifecycle)
    }

    /** Pool the slot unless the broker closed meanwhile; destroy orphans outside the lifecycle lock. */
    fun returnToPoolOrDestroy(slot: WorkerSlot) {
        val pooled = synchronized(registries.lifecycleGate) {
            getLifecycle() == ProcessBrokerLifecycle.Running && registries.idle.offer(slot)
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

    fun retireHandoffs(cleanup: CleanupCollector) {
        registries.acceptedHandoffs.toList().forEach { handoff -> cleanup.attempt("accepted socket handoff") { retireHandoff(handoff) } }
    }

    fun retireAllSlots(
        cleanup: CleanupCollector,
        deadline: Deadline,
    ) {
        val leftover = mutableListOf<WorkerSlot>()
        registries.idle.drainTo(leftover)
        // Destroy checked-out slots too: a worker mid-call belongs to a broker that is gone.
        synchronized(registries.lifecycleGate) {
            leftover.addAll(registries.trackedSlots)
            leftover.addAll(registries.retiringSlots)
            leftover.addAll(registries.provisionalSlots)
        }
        leftover.distinct().forEach { slot -> cleanup.attempt("worker") { destroyer.destroySlot(slot, deadline) } }
    }

    fun allOwnedResourcesRetired(cleanup: CleanupCollector): Boolean =
        registries.trackedSlots.isEmpty() &&
            registries.retiringSlots.isEmpty() &&
            registries.idle.isEmpty() &&
            registries.provisionalSlots.isEmpty() &&
            registries.provisionalAttempts.isEmpty() &&
            registries.acceptedHandoffs.isEmpty() &&
            cleanup.outcome().complete
}

internal fun awaitOutputPump(
    pump: Thread,
    deadline: Deadline?,
): Boolean {
    pump.interrupt()
    val wait = deadline.retirementWaitMillis(OUTPUT_PUMP_JOIN_TIMEOUT_MS)
    if (wait > 0) pump.join(wait)
    return !pump.isAlive
}

internal inline fun <T : Any> ReentrantLock.withRetirementDeadlineOrInterrupted(
    deadline: Deadline?,
    action: () -> T,
): T? =
    try {
        withRetirementDeadline(deadline, action)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    }

internal inline fun attemptInterruptibleRetirement(
    cleanup: CleanupCollector,
    resource: String,
    crossinline action: () -> Unit,
) {
    cleanup.attempt(resource) {
        try {
            action()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}

internal inline fun checkRetiredOrInterrupted(
    retired: Boolean,
    message: () -> String,
): Boolean {
    if (retired) return true
    if (Thread.currentThread().isInterrupted) return false
    error(message())
}

internal inline fun terminalClose(
    action: () -> Unit,
    retired: () -> Unit,
) {
    try {
        action()
        retired()
    } catch (terminal: NativeCloseFailure) {
        retired()
        raiseBrokerFailure(terminal)
    }
}

internal fun awaitMaintenance(
    maintenance: ExecutorService,
    logger: Logger,
    deadline: Deadline,
): Boolean {
    val waitMs = deadline.remainingMillis().toLong()
    val stopped =
        try {
            maintenance.awaitTermination(waitMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    if (!stopped) logger.warning("portal maintenance did not terminate before broker cleanup")
    return stopped
}

internal fun awaitBrokerStartup(
    completion: CountDownLatch?,
    deadline: Deadline,
): Boolean {
    if (completion == null || completion.count == 0L) return true
    return try {
        completion.await(deadline.remainingMillis().coerceAtLeast(0).toLong(), TimeUnit.MILLISECONDS)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        false
    }
}

internal fun awaitBrokerCloseOperation(operation: CloseOperation): BrokerCloseResult =
    try {
        val remaining = operation.deadline
            .remainingMillis()
            .coerceAtLeast(0)
            .toLong()
        operation.result.get(remaining, TimeUnit.MILLISECONDS)
    } catch (interrupted: InterruptedException) {
        Thread.currentThread().interrupt()
        throw PortalCallException("interrupted while waiting for broker cleanup", cause = interrupted)
    } catch (timedOut: TimeoutException) {
        throw IncompleteBrokerCleanupException(
            "ProcessBroker close did not finish before its shared deadline",
            listOf(BrokerCleanupFailure("concurrent broker close", timedOut)),
        )
    } catch (failed: ExecutionException) {
        throw (failed.cause ?: failed)
    }
