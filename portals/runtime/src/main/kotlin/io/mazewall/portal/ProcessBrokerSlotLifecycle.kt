package io.mazewall.portal

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import java.util.logging.Level
import java.util.logging.Logger

internal const val BROKER_POLL_SLICE_MS = 50
internal const val WORKER_REAP_TIMEOUT_MS = 2_000L
private const val OUTPUT_PUMP_JOIN_TIMEOUT_MS = 1_000L

internal class BrokerRegistries(
    val idle: ArrayBlockingQueue<WorkerSlot>,
    val trackedSlots: MutableSet<WorkerSlot>,
    val provisionalSlots: MutableSet<WorkerSlot>,
    val provisionalAttempts: MutableSet<StartupAttempt>,
    val acceptedHandoffs: MutableSet<AcceptedSocketHandoff>,
    val lifecycleGate: Any,
)

internal class SlotDestroyer(
    private val sockets: SocketManager,
    private val cgroupController: PortalCgroupController,
    private val registries: BrokerRegistries,
    private val logger: Logger,
    private val onRetiredLifecycle: (PortalWorkerLifecycle) -> Unit,
) {
    fun destroySlot(
        slot: WorkerSlot,
        deadline: Deadline? = null,
    ): Boolean =
        slot.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (slot.fullyRetired) return@withRetirementDeadlineOrInterrupted true
            val cleanup = CleanupCollector()
            retireChannelAndServer(slot, cleanup, deadline)
            retireProcess(slot, cleanup, deadline)
            retireCgroupAndPump(slot, cleanup, deadline)
            retireEndpoint(slot, cleanup)
            val attemptFailure = recordCleanupOutcome(slot, cleanup)
            if (slot.fullyRetired) finalizeRetiredSlot(slot)
            attemptFailure?.let(::raiseBrokerFailure)
            slot.fullyRetired
        } ?: false

    private fun retireChannelAndServer(
        slot: WorkerSlot,
        cleanup: CleanupCollector,
        deadline: Deadline?,
    ) {
        if (!slot.channelRetired) {
            WorkerResourceRetirement.retireChannel(cleanup, "worker RPC channel", { slot.channel.retire(deadline) }) {
                slot.channelRetired = true
            }
        }
        if (slot.serverRetired) return
        val server = slot.server
        if (server == null) {
            slot.serverRetired = true
        } else {
            WorkerResourceRetirement.retireServer(cleanup, "worker listener socket", sockets, server) {
                slot.serverRetired = true
            }
        }
    }

    private fun retireProcess(
        slot: WorkerSlot,
        cleanup: CleanupCollector,
        deadline: Deadline?,
    ) {
        WorkerResourceRetirement.retireProcess(
            cleanup = cleanup,
            label = "worker process",
            process = slot.process,
            deadline = deadline,
            isDestroyed = { slot.processDestroyed },
            markDestroyed = { slot.processDestroyed = true },
            isReaped = { slot.processReaped },
            markReaped = { slot.processReaped = it },
            unreapedMessage = { "portal worker did not exit after forced termination" },
        )
    }

    private fun retireCgroupAndPump(
        slot: WorkerSlot,
        cleanup: CleanupCollector,
        deadline: Deadline?,
    ) {
        if (!slot.cgroupRetired) {
            WorkerResourceRetirement.retireCgroup(cleanup, "worker cgroup", cgroupController, slot.cgroup) {
                slot.cgroupRetired = true
            }
        }
        if (slot.pumpRetired) return
        WorkerResourceRetirement.retirePump(
            cleanup = cleanup,
            label = "worker output",
            output = slot.process.output,
            pump = slot.pump,
            deadline = deadline,
            unstoppedMessage = { "portal worker output pump did not exit" },
        ) { slot.pumpRetired = it }
    }

    private fun retireEndpoint(
        slot: WorkerSlot,
        cleanup: CleanupCollector,
    ) {
        if (slot.endpointRetired) return
        if (
            WorkerResourceRetirement.retireEndpointResources(
                cleanup = cleanup,
                label = "worker",
                audit = slot.audit,
                auditCanary = null,
                landlockCanary = null,
                endpoint = slot.endpoint,
            )
        ) {
            slot.endpointRetired = true
        }
    }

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
            registries.provisionalSlots.remove(slot)
        }
        val retirementFailure = slot.retirementFailure
        if (retirementFailure == null) slot.retired.complete(Unit) else slot.retired.completeExceptionally(retirementFailure)
    }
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
    val maintenance: ExecutorService = Executors.newSingleThreadExecutor(
        Thread.ofVirtual().name("portal-broker-maintenance", 0).factory(),
    )
    private var replacementAttempts = emptyList<Long>() // Owned by the serial maintenance executor.

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Log shutdown-fallback slot destroy failure without masking caller RPC failure; broker.close retries.
    @Suppress("TooGenericExceptionCaught")
    fun scheduleRecycle(dead: WorkerSlot) {
        if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) {
            stopAdmissionAfterWorkerLoss("stateful portal worker lost; guest state cannot be recreated")
        }
        try {
            maintenance.execute { replenishWorker(dead) }
        } catch (closed: RejectedExecutionException) {
            logger.log(Level.WARNING, "portal worker retirement rejected during shutdown", closed)
            try {
                destroyer.destroySlot(dead)
            } catch (failure: Throwable) {
                logger.log(Level.WARNING, "failed to retire portal worker after maintenance shutdown", failure)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Serial maintenance executor logs replenishment failures instead of terminating the pool.
    @Suppress("TooGenericExceptionCaught")
    private fun replenishWorker(dead: WorkerSlot) {
        try {
            check(destroyer.destroySlot(dead)) { "failed to retire dead portal worker" }
            if (getLifecycle() != ProcessBrokerLifecycle.Running || !consumeReplacementAttempt()) return
            val fresh = spawnWorkerFn()
            synchronized(registries.lifecycleGate) { if (getLifecycle() == ProcessBrokerLifecycle.Running) publishSlot(fresh) }
            // On rejection the provisional owner stays registered for close to retire.
        } catch (refused: ContainmentChildLaunch.Refused) {
            stopAdmissionAfterWorkerLoss(requireNotNull(refused.message))
            logger.log(Level.WARNING, "failed to replenish portal worker", refused)
        } catch (failure: Throwable) {
            logger.log(Level.WARNING, "failed to replenish portal worker", failure)
        }
    }

    private fun consumeReplacementAttempt(): Boolean {
        val budget = policy.restartBudget ?: return true
        return when (val decision = PortalReplacementMachine.request(budget, replacementAttempts, System.nanoTime())) {
            is PortalReplacementDecision.Allowed -> {
                replacementAttempts = decision.attempts
                true
            }
            PortalReplacementDecision.Exhausted -> {
                stopAdmissionAfterWorkerLoss("Portal worker restart budget exhausted")
                false
            }
        }
    }

    private fun stopAdmissionAfterWorkerLoss(reason: String) {
        synchronized(registries.lifecycleGate) {
            val current = getLifecycle()
            if (current == ProcessBrokerLifecycle.Running) {
                setLifecycle(ProcessBrokerLifecycleMachine.evaluate(current, ProcessBrokerLifecycleEvent.WorkerLost(reason)).state)
            }
        }
    }

    /** Moves a ready slot into the live pool while the caller holds the lifecycle gate. */
    fun publishSlot(acquired: AcquiredWorker) {
        registries.trackedSlots.add(acquired.slot)
        check(registries.provisionalSlots.remove(acquired.slot)) { "portal worker was not registered before publication" }
        registries.idle.add(acquired.slot)
        onStartedLifecycle(acquired.startedLifecycle)
    }

    /** Pool the slot unless the broker closed meanwhile; destroy orphans outside the lifecycle lock. */
    fun returnToPoolOrDestroy(slot: WorkerSlot) {
        val pooled = synchronized(registries.lifecycleGate) {
            if (getLifecycle() == ProcessBrokerLifecycle.Running) {
                registries.idle.put(slot)
                true
            } else {
                false
            }
        }
        if (!pooled) destroyer.destroySlot(slot)
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain handoff in acceptedHandoffs if cancel fails with any Throwable.
    @Suppress("TooGenericExceptionCaught")
    fun retireHandoff(handoff: AcceptedSocketHandoff) {
        val failure =
            try {
                handoff.cancel()
                null
            } catch (cause: Throwable) {
                cause
            }
        failure?.let {
            registries.acceptedHandoffs.add(handoff)
            logger.log(Level.WARNING, "failed to retire accepted portal socket", failure)
        }
        if (handoff.fullyRetired) registries.acceptedHandoffs.remove(handoff)
        failure?.let { throw it }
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
        synchronized(registries.trackedSlots) { leftover.addAll(registries.trackedSlots) }
        leftover.addAll(registries.provisionalSlots)
        leftover.distinct().forEach { slot -> cleanup.attempt("worker") { destroyer.destroySlot(slot, deadline) } }
    }

    fun allOwnedResourcesRetired(cleanup: CleanupCollector): Boolean =
        registries.trackedSlots.isEmpty() &&
            registries.idle.isEmpty() &&
            registries.provisionalSlots.isEmpty() &&
            registries.provisionalAttempts.isEmpty() &&
            registries.acceptedHandoffs.isEmpty() &&
            cleanup.outcome().complete
}

/**
 * [ProcessBroker.close] could not prove that every process, channel, endpoint, and maintenance
 * action reached a terminal state. Individual resource failures are retained for diagnostics.
 */
internal class IncompleteBrokerCleanupException(
    message: String,
    public val failures: List<BrokerCleanupFailure>,
) : IllegalStateException(message)

/** A named resource cleanup failure retained by [IncompleteBrokerCleanupException]. */
internal data class BrokerCleanupFailure(
    val resource: String,
    val cause: Throwable,
)

internal data class CloseOperation(
    val deadline: Deadline,
    val result: CompletableFuture<BrokerCloseResult>,
)

internal sealed interface ClosePreparation {
    data object AlreadyClosed : ClosePreparation

    data class Wait(
        val operation: CloseOperation,
    ) : ClosePreparation

    data class Execute(
        val operation: CloseOperation,
        val startupToJoin: CountDownLatch?,
    ) : ClosePreparation
}

internal sealed interface BrokerCloseResult {
    data object Succeeded : BrokerCloseResult

    data class Failed(
        val failure: Throwable,
    ) : BrokerCloseResult

    fun raiseIfFailed() {
        when (this) {
            Succeeded -> Unit
            is Failed -> raiseBrokerFailure(failure)
        }
    }
}

internal fun raiseBrokerFailure(failure: Throwable): Nothing = throw failure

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

internal object WorkerResourceRetirement {
    fun retireChannel(
        cleanup: CleanupCollector,
        resource: String,
        action: () -> Unit,
        markRetired: () -> Unit,
    ) {
        attemptInterruptibleRetirement(cleanup, resource) {
            terminalClose(action, markRetired)
        }
    }

    fun retireServer(
        cleanup: CleanupCollector,
        resource: String,
        sockets: SocketManager,
        server: io.mazewall.platform.fd.FileDescriptor<io.mazewall.platform.fd.FileDescriptorRole.UnixSocket, io.mazewall.platform.fd.FdState.Open, io.mazewall.platform.fd.FdOwnership.Owned>,
        markRetired: () -> Unit,
    ) {
        cleanup.attempt(resource) { terminalClose({ sockets.close(server) }, markRetired) }
    }

    fun retireProcess(
        cleanup: CleanupCollector,
        label: String,
        process: PortalWorkerLaunchHandle,
        deadline: Deadline?,
        isDestroyed: () -> Boolean,
        markDestroyed: () -> Unit,
        isReaped: () -> Boolean,
        markReaped: (Boolean) -> Unit,
        unreapedMessage: () -> String,
    ) {
        if (!isDestroyed()) {
            attemptInterruptibleRetirement(cleanup, label) {
                process.terminate(deadline)
                markDestroyed()
            }
        }
        if (!isReaped()) {
            attemptInterruptibleRetirement(cleanup, "$label reap") {
                val exited = process.awaitExit(deadline.retirementWaitMillis(WORKER_REAP_TIMEOUT_MS), TimeUnit.MILLISECONDS)
                markReaped(checkRetiredOrInterrupted(exited, unreapedMessage))
            }
        }
    }

    fun retireCgroup(
        cleanup: CleanupCollector,
        resource: String,
        controller: PortalCgroupController,
        cgroup: PortalCgroupHandle?,
        markRetired: () -> Unit,
    ) {
        cleanup.attempt(resource) {
            cgroup?.let(controller::release)
            markRetired()
        }
    }

    fun retirePump(
        cleanup: CleanupCollector,
        label: String,
        output: java.io.InputStream?,
        pump: PortalWorkerOutput,
        deadline: Deadline?,
        unstoppedMessage: () -> String,
        markRetired: (Boolean) -> Unit,
    ) {
        output?.let { stream -> cleanup.attempt("$label stream") { stream.close() } }
        attemptInterruptibleRetirement(cleanup, "$label pump") {
            val stopped = awaitOutputPump(pump.thread, deadline)
            markRetired(checkRetiredOrInterrupted(stopped, unstoppedMessage))
        }
    }

    fun retireEndpointResources(
        cleanup: CleanupCollector,
        label: String,
        audit: AutoCloseable?,
        auditCanary: Path?,
        landlockCanary: Path?,
        endpoint: PrivateUnixEndpoint?,
    ): Boolean {
        var allRetired = true
        audit?.let { session ->
            var done = false
            cleanup.attempt("$label audit session") {
                session.close()
                done = true
            }
            allRetired = allRetired && done
        }
        auditCanary?.let { canary ->
            var done = false
            cleanup.attempt("$label audit canary") {
                Files.deleteIfExists(canary)
                done = true
            }
            allRetired = allRetired && done
        }
        landlockCanary?.let { canary ->
            var done = false
            cleanup.attempt("$label landlock canary") {
                Files.deleteIfExists(canary)
                done = true
            }
            allRetired = allRetired && done
        }
        endpoint?.let { owned ->
            var done = false
            cleanup.attempt("$label endpoint") {
                owned.close()
                done = true
            }
            allRetired = allRetired && done
        }
        return allRetired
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
