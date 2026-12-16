package io.mazewall.portal

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics
import io.mazewall.enforcer.api.execution.ExecutionGeneration
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.JvmLaunchPreparation
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import java.util.logging.Level
import java.util.logging.Logger
import kotlin.concurrent.withLock

/**
 * Placement: pooled worker JVMs plus capability FDs. Not a USER_NOTIF supervisor.
 * Owns a pool of portal worker JVMs and Unix RPC sockets.
 * Spawn workers before the broker installs process-wide seccomp.
 *
 * This public facade is also the ownership aggregate for startup attempts, checked-out workers,
 * and maintenance retirement; its helpers intentionally keep those resources private.
 * Closing stops admission and drains those owners. Failed cleanup is reported and remains
 * retryable; a caller must retain the broker until close succeeds.
 */
public class ProcessBroker internal constructor(
    private val limits: PortalRuntimeLimits = PortalRuntimeLimits(),
    private val sockets: SocketManager = RealSocketManager,
    private val launcher: ProcessLauncher = RealProcessLauncher,
    private val workerClasspath: String = defaultWorkerClasspath(),
    private val workerProfile: PortalWorkerProfile = PortalWorkerProfile(),
    private val cgroupRoot: java.nio.file.Path? = null,
    private val grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
    private val policy: PortalBrokerPolicy = PortalBrokerPolicy(),
    private val workerLaunch: PortalWorkerLaunch? = null,
    private val launchProfile: PortalLaunchProfile = PortalLaunchProfile(),
) : AutoCloseable {
    private val launchContract = launchProfile.contract()

    init {
        require(policy.instanceMode != PortalInstanceMode.STATEFUL_SINGLETON || limits.workers == 1) { "stateful Portal groups require exactly one worker" }
        require(!workerProfile.requiresCgroup || cgroupRoot != null || launchProfile.isolatedEndpoint != null) {
            "limited portal worker profile requires a delegated cgroup root"
        }
        require(launchProfile.isolatedEndpoint == null || policy.audit == null) {
            "isolated portal launch does not support a broker-owned denial collector"
        }
    }

    public companion object {
        private const val LIFECYCLE_POLL_SLICE_MS = 50
        private const val WORKER_REAP_TIMEOUT_MS = 2_000L
        private const val MAX_STARTUP_DIAGNOSTIC_CHARS = 1_024

        // The encoded value, immutable frame storage, write copy and native write buffer.
        private const val OWNED_WIRE_COPIES = 4L

        /** Legacy system-property injection is test-only and cannot affect production resolution. */
        private fun defaultWorkerClasspath(): String =
            if (System.getProperty("io.mazewall.test") == "true") {
                System.getProperty("io.mazewall.portal.worker.classpath").orEmpty()
            } else {
                ""
            }
    }

    private val logger: Logger = Logger.getLogger(ProcessBroker::class.java.name)
    private val cgroupController: PortalCgroupController = RealPortalCgroupController

    private val nextId = AtomicInteger(1)
    private val idle = ArrayBlockingQueue<WorkerSlot>(limits.workers)
    private val admission = PortalCallAdmission(limits, policy.replyBytes) {
        rejectFailedAdmission()
        check(lifecycle == ProcessBrokerLifecycle.Running) { "broker not running: $lifecycle" }
    }
    internal val operations = PortalOperationOwner(this, limits, admission, ::rejectFailedAdmission)
    internal val replies = ReplyCalls()
    private val spawned = AtomicInteger(0)

    /**
     * Every live slot (idle AND checked-out), so [close] can destroy workers that are
     * mid-call instead of orphaning them (issue-20260824-011652).
     */
    private val trackedSlots: MutableSet<WorkerSlot> =
        java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())
    private val provisionalSlots: MutableSet<WorkerSlot> =
        java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())
    private val provisionalAttempts: MutableSet<StartupAttempt> =
        java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())
    private val acceptedHandoffs: MutableSet<AcceptedSocketHandoff> =
        java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())
    private val startupRetirement = StartupRetirement(sockets, cgroupController)
    private val workerOwnership = WorkerOwnership()
    private val startupHandshake = StartupHandshake()
    private val generationCaptures = PortalGenerationCaptures()
    private val workerLaunchPreparer =
        WorkerLaunchPreparer(
            workerClasspath,
            workerLaunch,
            workerProfile,
            launchProfile,
            launchContract,
            limits,
            generationCaptures,
            launcher,
        )

    @Volatile private var mostRecentInvocation: PortalInvocationTiming? = null

    @Volatile private var mostRecentWorkerLifecycle: PortalWorkerLifecycle = PortalWorkerLifecycle.notStarted()

    @Volatile private var mostRecentGeneration: ExecutionGeneration = ExecutionGeneration.Unavailable

    private val lifecycleGate = Any()

    @Volatile private var startupCancelled = false

    @Volatile private var startupCompletion: CountDownLatch? = null

    @Volatile private var closeOperation: CloseOperation? = null

    @Volatile private var lifecycle: ProcessBrokerLifecycle = ProcessBrokerLifecycle.New

    @Suppress("TooGenericExceptionCaught") // Transaction rollback must run for every acquisition failure.
    public fun start() {
        synchronized(lifecycleGate) {
            val transition = ProcessBrokerLifecycleMachine.evaluate(lifecycle, ProcessBrokerLifecycleEvent.StartRequested)
            check(transition is ProcessBrokerLifecycleTransition.Advanced) { (transition as ProcessBrokerLifecycleTransition.ProtocolViolation).reason }
            lifecycle = transition.state
            startupCancelled = false
            startupCompletion = CountDownLatch(1)
        }
        val deadline = Deadline.afterMillis(limits.startupTimeoutMs)
        val acquired = ArrayList<AcquiredWorker>(limits.workers)
        try {
            repeat(limits.workers) {
                check(lifecycle == ProcessBrokerLifecycle.Starting && !startupCancelled) { "broker startup cancelled" }
                val worker = spawnWorker(deadline) { lifecycle == ProcessBrokerLifecycle.Starting && !startupCancelled }
                acquired += worker
                check(lifecycle == ProcessBrokerLifecycle.Starting && !startupCancelled) { "broker startup cancelled" }
            }
            synchronized(lifecycleGate) {
                check(lifecycle == ProcessBrokerLifecycle.Starting) { "broker closed during startup" }
                acquired.forEach(workerOwnership::publishSlot)
                lifecycle = ProcessBrokerLifecycleMachine
                    .evaluate(lifecycle, ProcessBrokerLifecycleEvent.StartupSucceeded)
                    .state
            }
        } catch (failure: Throwable) {
            val cleanup = CleanupCollector()
            acquired.forEach { worker ->
                cleanup.attempt("startup worker rollback") { destroySlot(worker.slot) }
            }
            synchronized(lifecycleGate) {
                if (lifecycle == ProcessBrokerLifecycle.Starting) {
                    lifecycle = ProcessBrokerLifecycleMachine
                        .evaluate(lifecycle, ProcessBrokerLifecycleEvent.StartupFailed(failure.message ?: "worker startup failed"))
                        .state
                }
            }
            val cleanupFailure = cleanup.outcome().failureOrNull()
            throwWithCleanupFailure(failure, cleanupFailure)
        } finally {
            startupCompletion?.countDown()
        }
    }

    /** Test/diagnostics view of live (tracked) worker slots. */
    internal fun trackedWorkers(): Int = trackedSlots.size

    internal fun idleSize(): Int = idle.size

    internal fun lifecycleState(): ProcessBrokerLifecycle = lifecycle

    internal fun provisionalWorkers(): Int = provisionalSlots.size + provisionalAttempts.size

    public fun echo(text: String): String {
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        return call(PortalMethod.Echo, payload, emptyList()) { reply ->
            reply.toString(StandardCharsets.UTF_8)
        }
    }

    public fun invoke(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
    ): ByteArray = call(method, payload, granted.toList())

    /**
     * Invokes [method] and runs [decodeReply] while this broker holds exclusive ownership of the
     * checked-out worker slot. Generated wire validation failures ([PortalMalformedPayloadException]
     * and other [PortalCallException]s) retire that exact worker before release; ordinary host
     * exceptions thrown after wire decoding preserve their identity without discarding a healthy
     * worker.
     */
    public fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        decodeReply: (ByteArray) -> T,
    ): T = call(method, payload, granted.toList(), decodeReply)

    /** Generated stub entry point. Admission precedes application getters and encoder allocation. */
    public fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = replies.encoded(method, granted, encode, decodeReply) { it }

    /** Generated entry for DTO replies. Materialization runs after returning the worker to its pool. */
    @MazewallInternal
    public fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)? = null,
        decodeReply: (ByteArray) -> (() -> T),
    ): T =
        if (encode == null) {
            replies.raw(method, ByteArray(0), granted.toList(), decodeReply) { it() }
        } else {
            replies.encoded(method, granted, encode, decodeReply) { it() }
        }

    /** Creates a bounded request writer honoring this broker's configured request payload limit. */
    public fun newRequestWriter(): PortalRequestWriter = PortalRequestWriter(maxBytes = limits.maxRequestBytes)

    public fun checksum(fd: Capability.ReadFd): Int =
        call(PortalMethod.Checksum, ByteArray(0), listOf(fd)) { payload ->
            require(payload.size == 4) { "checksum must be 4 bytes" }
            ((payload[0].toInt() and 0xff) shl 24) or
                ((payload[1].toInt() and 0xff) shl 16) or
                ((payload[2].toInt() and 0xff) shl 8) or
                (payload[3].toInt() and 0xff)
        }

    /** Grants a read-only descriptor below a root authorized at broker startup. */
    public fun openReadOnly(
        rootId: PortalGrantRootId,
        relative: String,
    ): Capability.ReadFd = openReadOnly(rootId, relative, null)

    internal fun openReadOnly(
        rootId: PortalGrantRootId,
        relative: String,
        provenance: PortalGrantProvenance?,
    ): Capability.ReadFd {
        val root = grantRoots.directory(rootId)
        check(lifecycle == ProcessBrokerLifecycle.New || lifecycle == ProcessBrokerLifecycle.Running) {
            "broker is not accepting grants: $lifecycle"
        }
        return openGrantedRead(root, relative, provenance)
    }

    internal fun sleep(millis: Int) {
        val buf = ByteArray(4)
        buf[0] = (millis ushr 24).toByte()
        buf[1] = (millis ushr 16).toByte()
        buf[2] = (millis ushr 8).toByte()
        buf[3] = millis.toByte()
        call(PortalMethod.Sleep, buf, emptyList())
    }

    internal fun spawnedWorkers(): Int = spawned.get()

    /** Broker-owned diagnostics; these do not contact, alter, or revive a worker. */
    internal val workerPids: List<Long>
        get() = trackedSlots.mapNotNull { slot -> slot.process.takeIf(PortalWorkerLaunchHandle::isAlive)?.brokerPid }.sorted()

    internal fun health(baseline: PortalServiceHealth): PortalServiceHealth {
        val (lifecycle, pids) = synchronized(lifecycleGate) { mostRecentWorkerLifecycle to workerPids }
        return baseline.copy(
            cgroupUsage = cgroupUsage,
            lastWorkerLifecycle = lifecycle,
            workerPids = pids,
            lastInvocation = mostRecentInvocation,
        )
    }

    internal fun diagnostics(): ExecutionDiagnostics {
        val state = when (lifecycle) {
            ProcessBrokerLifecycle.New -> ExecutionDiagnosticState.UNKNOWN
            ProcessBrokerLifecycle.Starting -> ExecutionDiagnosticState.PREPARING
            ProcessBrokerLifecycle.Running -> ExecutionDiagnosticState.READY
            ProcessBrokerLifecycle.Closing -> ExecutionDiagnosticState.DRAINING
            ProcessBrokerLifecycle.Closed -> ExecutionDiagnosticState.CLOSED
            is ProcessBrokerLifecycle.Failed -> ExecutionDiagnosticState.FAILED
        }
        return ExecutionDiagnostics(
            state,
            mostRecentGeneration,
            operations.diagnostics(),
            trackedSlots.count { it.process.isAlive },
            operations.unfinishedInvocations(),
            state == ExecutionDiagnosticState.CLOSED,
        )
    }

    internal val cgroupUsage: List<PortalCgroupUsage>
        get() = trackedSlots.mapNotNull { slot -> slot.cgroup?.let(cgroupController::sample) }.sortedBy { it.directory }

    internal fun crashIdleWorkerProcess() {
        val slot =
            idle.poll(limits.callTimeoutMs, TimeUnit.MILLISECONDS)
                ?: throw PortalCallException("no idle worker to crash")
        slot.process.terminate()
        idle.put(slot)
    }

    internal fun call(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
    ): ByteArray = call(method, payload, fds) { it }

    internal fun <T> call(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        decodeReply: (ByteArray) -> T,
    ): T = replies.raw(method, payload, fds, decodeReply) { it }

    /** Owns the reservation across wire validation and result materialization. */
    internal inner class ReplyCalls {
        fun <D, T> encoded(
            method: PortalMethod,
            granted: Array<out Capability.ReadFd>,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> D,
            finish: (D) -> T,
        ): T =
            admission.withAdmission(0, granted.size, PortalInvocationRetirement.deadline(this@ProcessBroker)) { deadline ->
                policy.requestBytes.reserve(OWNED_WIRE_COPIES * limits.maxRequestBytes).use { reservation ->
                    val writer = newRequestWriter()
                    encode(writer)
                    if (deadline.isExpired() || lifecycle != ProcessBrokerLifecycle.Running) {
                        throw PortalCallException("Portal request expired or broker stopped during encoding", PortalInvocationEvidence.NOT_STARTED)
                    }
                    val payload = writer.toByteArray()
                    reservation.shrinkTo(OWNED_WIRE_COPIES * payload.size)
                    admission.withReplyReservation {
                        finish(callAdmitted(method, payload, granted.toList(), decodeReply, deadline))
                    }
                }
            }

        fun <A, R> submit(
            operation: PortalOperation<*, A, R>,
            arguments: A,
            timeout: java.time.Duration?,
            invoke: (() -> R) -> R,
        ): io.mazewall.enforcer.api.execution.InvocationHandle<R> =
            operations.submitSnapshot(
                { deadline -> PortalSnapshotResources(policy.requestBytes.reserve(OWNED_WIRE_COPIES * limits.maxRequestBytes), deadline) },
                timeout,
                retire = PortalSnapshotResources::retire,
            ) { resources ->
                val originals = operation.grants?.invoke(arguments).orEmpty()
                admission.validate(0, originals.size)
                resources.duplicate(originals) { lifecycle != ProcessBrokerLifecycle.Running }
                val writer = newRequestWriter()
                operation.encode(writer, arguments)
                val payload = writer.toByteArray()
                resources.bytes.shrinkTo(OWNED_WIRE_COPIES * payload.size)
                java.util.concurrent.Callable {
                    invoke {
                        val deadline = checkNotNull(PortalInvocationRetirement.deadline(this@ProcessBroker))
                        admission.withReplyReservation {
                            val build = try {
                                callAdmitted(operation.method, payload, resources.grants, operation.decode, deadline)
                            } catch (remote: PortalRemoteCallException) {
                                operation.rethrow(remote)
                            }
                            build()
                        }
                    }
                }
            }

        fun <D, T> raw(
            method: PortalMethod,
            payload: ByteArray,
            fds: List<Capability.ReadFd>,
            decodeReply: (ByteArray) -> D,
            finish: (D) -> T,
        ): T =
            admission.withAdmission(payload.size, fds.size, PortalInvocationRetirement.deadline(this@ProcessBroker)) { deadline ->
                policy.requestBytes.reserve((OWNED_WIRE_COPIES - 1) * payload.size).use {
                    admission.withReplyReservation {
                        finish(callAdmitted(method, payload, fds, decodeReply, deadline))
                    }
                }
            }
    }

    @Suppress("TooGenericExceptionCaught") // fatal admitted calls retire their exact checked-out process before propagation
    private fun <T> callAdmitted(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        decodeReply: (ByteArray) -> T,
        deadline: Deadline,
    ): T {
        PortalGrantTransfer.verify(policy.grantIssuer, method, fds)
        val admittedAt = System.nanoTime()
        val slot = checkoutWorker(deadline)
        try {
            policy.audit?.requireCoverage()
        } catch (unavailable: PortalCallException) {
            if (slot.process.isAlive) workerOwnership.returnToPoolOrDestroy(slot) else workerOwnership.scheduleRecycle(slot)
            raiseBrokerFailure(unavailable)
        }
        val dispatchedAt = System.nanoTime()
        var returnedToPool = false
        var callState: PortalBrokerCallState = PortalBrokerCallState.Idle
        val outcome = try {
            val id = nextId.getAndIncrement()
            val request = PortalFrame(PortalKind.Request, id, method, PortalPayload(payload), fds.size)
            PortalInvocationRetirement.dispatched(this)
            callState = PortalBrokerCallMachine
                .evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(request))
                .state
            slot.channel.sendCapabilities(request, fds, deadline)
            val reply = slot.channel.receiveReply(deadline)
            val transition = PortalBrokerCallMachine.evaluate(callState, PortalBrokerCallEvent.ReplyReceived(reply))
            callState = transition.state
            dispatchBrokerCallEffect(
                transition.effect,
                onValidatePayload = { payloadBytes ->
                    validateCheckedOutReply(
                        payloadBytes = payloadBytes,
                        decodeReply = decodeReply,
                        currentState = { callState },
                        onStateChange = { next -> callState = next },
                        releaseWorker = {
                            workerOwnership.returnToPoolOrDestroy(slot)
                            returnedToPool = true
                        },
                    )
                },
                onRemoteError = { failure ->
                    workerOwnership.returnToPoolOrDestroy(slot)
                    returnedToPool = true
                    throw PortalRemoteCallException(failure.type, failure.message)
                },
            )
        } catch (e: PortalCallException) {
            if (!returnedToPool) {
                PortalInvocationRetirement.retain(slot.retired, e)
                workerOwnership.scheduleRecycle(slot)
            }
            raiseBrokerFailure(e)
        } catch (interrupted: InterruptedException) {
            handleInterruptedCall(
                onCleanup = {
                    if (!returnedToPool) {
                        PortalInvocationRetirement.retain(slot.retired, interrupted)
                        workerOwnership.scheduleRecycle(slot)
                    }
                },
                interrupted = interrupted,
            )
        } catch (expectedRpcFailure: Exception) {
            val transportFailure = PortalBrokerCallMachine.evaluate(callState, PortalBrokerCallEvent.TransportFailed)
            check(transportFailure.state == PortalBrokerCallState.Failed)
            if (!returnedToPool) {
                PortalInvocationRetirement.retain(slot.retired, expectedRpcFailure)
                workerOwnership.scheduleRecycle(slot)
            }
            throw PortalCallException("portal RPC failed", cause = expectedRpcFailure)
        } catch (fatal: Error) {
            if (!returnedToPool) {
                PortalInvocationRetirement.retain(slot.retired, fatal)
                val cleanup = runCatching { destroySlot(slot) }.exceptionOrNull()
                cleanup?.takeIf { it !== fatal }?.let(fatal::addSuppressed)
                runCatching { workerOwnership.scheduleRecycle(slot) }.exceptionOrNull()?.takeIf { it !== fatal }?.let(fatal::addSuppressed)
            }
            raiseBrokerFailure(fatal)
        } finally {
            val completedAt = System.nanoTime()
            mostRecentInvocation =
                PortalInvocationTiming(
                    queueWait = java.time.Duration.ofNanos(dispatchedAt - admittedAt),
                    workerExecution = java.time.Duration.ofNanos(completedAt - dispatchedAt),
                )
        }
        return outcome.valueOrThrow()
    }

    private fun checkoutWorker(deadline: Deadline): WorkerSlot =
        try {
        var acquired: WorkerSlot? = null
        var remaining = deadline.remainingMillis()
        while (acquired == null && remaining > 0) {
            rejectFailedAdmission()
            acquired = idle.poll(minOf(remaining.toLong(), LIFECYCLE_POLL_SLICE_MS.toLong()), TimeUnit.MILLISECONDS)
            remaining = deadline.remainingMillis()
        }
        acquired ?: throw PortalCallException("timed out waiting for an idle portal worker", PortalInvocationEvidence.NOT_STARTED)
    } catch (interrupted: InterruptedException) {
        Thread.currentThread().interrupt()
        throw PortalCallException("interrupted while waiting for an idle portal worker", PortalInvocationEvidence.NOT_STARTED, interrupted)
    }

    @Suppress("TooGenericExceptionCaught")
    override fun close() {
        operations.assertExternalClose()
        val preparation =
            when (val outcome = prepareClose()) {
                ClosePreparation.AlreadyClosed -> return
                is ClosePreparation.Wait -> {
                    awaitBrokerCloseOperation(outcome.operation).raiseIfFailed()
                    return
                }
                is ClosePreparation.Execute -> outcome
            }
        val operation = preparation.operation
        val startupToJoin = preparation.startupToJoin
        val cleanup = CleanupCollector()
        var allRetired = false
        var failure: Throwable? = null
        try {
            allRetired = retireOwnedResources(cleanup, startupToJoin, operation.deadline)
            val outcome = cleanup.outcome()
            failure = outcome.failureOrNull()
            if (failure == null && !allRetired) {
                failure = IncompleteBrokerCleanupException(
                    "ProcessBroker close did not retire every owned resource",
                    outcome.failures.map { BrokerCleanupFailure(it.resource, it.cause) },
                )
            }
        } catch (unexpected: Throwable) {
            failure = unexpected
        } finally {
            synchronized(lifecycleGate) {
                lifecycle = ProcessBrokerLifecycleMachine
                    .evaluate(
                        lifecycle,
                        if (allRetired && failure == null) {
                            ProcessBrokerLifecycleEvent.CleanupSucceeded
                        } else {
                            ProcessBrokerLifecycleEvent.CleanupFailed("broker cleanup failed")
                        },
                    ).state
                operation.result.complete(failure?.let(BrokerCloseResult::Failed) ?: BrokerCloseResult.Succeeded)
            }
        }
        failure?.let(::raiseBrokerFailure)
    }

    /** Retires every ownership registry after admission has been closed. */
    private fun retireOwnedResources(
        cleanup: CleanupCollector,
        startupToJoin: CountDownLatch?,
        deadline: Deadline,
    ): Boolean {
        cleanup.attempt("operation dispatch shutdown") { operations.stop() }
        cleanup.attempt("maintenance shutdown") { workerOwnership.maintenance.shutdownNow() }
        generationCaptures.cancel()
        val maintenanceStopped = awaitMaintenance(workerOwnership.maintenance, logger, deadline)
        workerOwnership.retireHandoffs(cleanup)
        if (startupToJoin?.count == 1L) {
            provisionalSlots.toList().forEach { slot ->
                cleanup.attempt("provisional worker") { destroySlot(slot, deadline) }
            }
        }
        val startupStopped = awaitBrokerStartup(startupToJoin, deadline)
        workerOwnership.retireAllSlots(cleanup, deadline)
        provisionalAttempts.toList().forEach { attempt ->
            cleanup.attempt("startup acquisition") { retireStartupAttempt(attempt, deadline) }
        }
        workerOwnership.retireHandoffs(cleanup)
        val operationsStopped = operations.await(deadline)
        var capturesStopped = false
        cleanup.attempt("generation capture ownership") { capturesStopped = generationCaptures.retire(deadline) }
        return capturesStopped && operationsStopped && maintenanceStopped && startupStopped && workerOwnership.allOwnedResourcesRetired(cleanup)
    }

    private inner class WorkerOwnership {
        val maintenance: ExecutorService = Executors.newSingleThreadExecutor(
            Thread.ofVirtual().name("portal-broker-maintenance", 0).factory(),
        )
        private var replacementAttempts = emptyList<Long>() // Owned by the serial maintenance executor.

        fun scheduleRecycle(dead: WorkerSlot) {
            if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) {
                stopAdmissionAfterWorkerLoss("stateful portal worker lost; guest state cannot be recreated")
            }
            try {
                maintenance.execute {
                    runCatching {
                        check(destroySlot(dead)) { "failed to retire dead portal worker" }
                        if (lifecycle != ProcessBrokerLifecycle.Running || !consumeReplacementAttempt()) return@runCatching
                        val fresh = spawnWorker()
                        synchronized(lifecycleGate) {
                            if (lifecycle == ProcessBrokerLifecycle.Running) {
                                publishSlot(fresh)
                            }
                        }
                        // On rejection the provisional owner stays registered for close to retire.
                    }.exceptionOrNull()?.let { failure ->
                        if (failure is ContainmentChildLaunch.Refused) {
                            stopAdmissionAfterWorkerLoss(requireNotNull(failure.message))
                        }
                        logger.log(Level.WARNING, "failed to replenish portal worker", failure)
                    }
                }
            } catch (closed: java.util.concurrent.RejectedExecutionException) {
                logger.log(Level.WARNING, "portal worker retirement rejected during shutdown", closed)
                runCatching { destroySlot(dead) }.exceptionOrNull()?.let { failure ->
                    logger.log(Level.WARNING, "failed to retire portal worker after maintenance shutdown", failure)
                }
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
            synchronized(lifecycleGate) {
                if (lifecycle == ProcessBrokerLifecycle.Running) {
                    lifecycle = ProcessBrokerLifecycleMachine
                        .evaluate(lifecycle, ProcessBrokerLifecycleEvent.WorkerLost(reason))
                        .state
                }
            }
        }

        /** Moves a ready slot into the live pool while the caller holds the lifecycle gate. */
        fun publishSlot(acquired: AcquiredWorker) {
            trackedSlots.add(acquired.slot)
            check(provisionalSlots.remove(acquired.slot)) { "portal worker was not registered before publication" }
            idle.add(acquired.slot)
            mostRecentWorkerLifecycle = acquired.startedLifecycle
        }

        /** Pool the slot unless the broker closed meanwhile; destroy orphans outside the lifecycle lock. */
        fun returnToPoolOrDestroy(slot: WorkerSlot) {
            val pooled = synchronized(lifecycleGate) {
                if (lifecycle == ProcessBrokerLifecycle.Running) {
                    idle.put(slot)
                    true
                } else {
                    false
                }
            }
            if (!pooled) destroySlot(slot)
        }

        fun retireHandoff(handoff: AcceptedSocketHandoff) {
            val failure = runCatching { handoff.cancel() }.exceptionOrNull()
            failure?.let {
                acceptedHandoffs.add(handoff)
                logger.log(Level.WARNING, "failed to retire accepted portal socket", failure)
            }
            if (handoff.fullyRetired) acceptedHandoffs.remove(handoff)
            failure?.let { throw it }
        }

        fun retireHandoffs(cleanup: CleanupCollector) {
            acceptedHandoffs.toList().forEach { handoff ->
                cleanup.attempt("accepted socket handoff") { retireHandoff(handoff) }
            }
        }

        fun retireAllSlots(
            cleanup: CleanupCollector,
            deadline: Deadline,
        ) {
            val leftover = mutableListOf<WorkerSlot>()
            idle.drainTo(leftover)
            // Destroy checked-out slots too: a worker mid-call belongs to a broker that is gone.
            synchronized(trackedSlots) { leftover.addAll(trackedSlots) }
            leftover.addAll(provisionalSlots)
            leftover.distinct().forEach { slot -> cleanup.attempt("worker") { destroySlot(slot, deadline) } }
        }

        fun allOwnedResourcesRetired(cleanup: CleanupCollector): Boolean =
            trackedSlots.isEmpty() &&
                idle.isEmpty() &&
                provisionalSlots.isEmpty() &&
                provisionalAttempts.isEmpty() &&
                acceptedHandoffs.isEmpty() &&
                cleanup.outcome().complete
    }

    private fun prepareClose(): ClosePreparation =
        synchronized(lifecycleGate) {
            if (lifecycle == ProcessBrokerLifecycle.Closed) return@synchronized ClosePreparation.AlreadyClosed
            if (lifecycle == ProcessBrokerLifecycle.Closing) return@synchronized ClosePreparation.Wait(checkNotNull(closeOperation))
            val transition = ProcessBrokerLifecycleMachine.evaluate(lifecycle, ProcessBrokerLifecycleEvent.CloseRequested)
            check(transition is ProcessBrokerLifecycleTransition.Advanced) { (transition as ProcessBrokerLifecycleTransition.ProtocolViolation).reason }
            lifecycle = transition.state
            startupCancelled = true
            val operation = CloseOperation(Deadline.afterMillis(limits.closeTimeoutMs), CompletableFuture())
            closeOperation = operation
            ClosePreparation.Execute(operation, startupCompletion)
        }

    @Suppress("TooGenericExceptionCaught") // Provisional ownership must roll back on every startup failure.
    private fun spawnWorker(
        deadline: Deadline = Deadline.afterMillis(limits.startupTimeoutMs),
        active: () -> Boolean = { lifecycle == ProcessBrokerLifecycle.Running },
    ): AcquiredWorker {
        ContainmentChildLaunch.requireUnfiltered("Portal worker")
        val ep =
            if (launchProfile.isolatedEndpoint == null) {
                PrivateUnixEndpoint.create(launcher, "mazewall-portal-", "portal.sock")
            } else {
                null
            }
        val attempt = StartupAttempt(ep)
        provisionalAttempts.add(attempt)
        try {
            check(active()) { "portal worker acquisition cancelled" }
            val server = ep?.let { sockets.createUnixServer(it.path) }
            attempt.retirementLock.withLock { attempt.server = server }
            check(active()) { "portal worker acquisition cancelled" }
            val instanceId = java.util.UUID.randomUUID()
            val parentSession = instanceId.toString().replace("-", "")
            val canary = attempt.createAuditCanary(policy.audit, instanceId)
            val prepared = workerLaunchPreparer.prepare(ep, instanceId, parentSession, canary, deadline, active)
            val process = prepared.process
            val isolated = prepared.isolated
            val expectedGeneration = prepared.expectedGeneration
            attempt.retirementLock.withLock { attempt.process = process }
            val cgroup =
                if (isolated == null) {
                    attempt.attachCgroup(cgroupController, cgroupRoot, process.brokerPid, workerProfile)
                } else {
                    null
                }
            check(active()) { "portal worker acquisition cancelled" }
            val pump = PortalWorkerOutput(process.output)
            attempt.retirementLock.withLock { attempt.pump = pump }
            val peer =
                isolated?.workerSocket
                    ?: startupHandshake.acceptWithin(checkNotNull(server), process, checkNotNull(ep).path, deadline, active)
            attempt.retirementLock.withLock { attempt.peer = peer }
            check(process.isAlive) { "portal worker exited during handshake" }
            check(active()) { "portal worker acquisition cancelled" }
            val channel = PortalChannel(peer, sockets, limits.maxRequestBytes, limits.maxResponseBytes, limits.maxCapabilities)
            attempt.retirementLock.withLock {
                attempt.channel = channel
                attempt.peer = null
            }
            if (prepared.canary != null) {
                attempt.audit = checkNotNull(policy.audit).watch(prepared.instanceId, process.brokerPid, requireNotNull(prepared.group), prepared.canary)
                attempt.audit?.awaitWatch(deadline)
            }
            startupHandshake.authorizeAndAwaitReady(process, channel, prepared.parentSession, expectedGeneration, deadline, active)
            attempt.audit?.awaitIdentification(deadline)
            prepared.canary?.let(java.nio.file.Files::deleteIfExists)
            val slot = WorkerSlot(
                process,
                channel,
                attempt.endpoint,
                server,
                pump,
                cgroup,
                attempt.audit,
            )
            attempt.retirementLock.withLock {
                check(active() && !attempt.retirementRequested) { "portal worker acquisition cancelled before publication" }
                attempt.acquisitionFinished = true
                provisionalSlots.add(slot)
                attempt.transferred = true
            }
            spawned.incrementAndGet()
            mostRecentGeneration = ExecutionGeneration.PortalInputs(expectedGeneration.inputs, expectedGeneration.manifests, expectedGeneration.runtime)
            val startedLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, process.brokerPid)
            provisionalAttempts.remove(attempt)
            return AcquiredWorker(slot, startedLifecycle)
        } catch (failure: Throwable) {
            val failedLifecycle =
                PortalWorkerLifecycle(
                    PortalWorkerLifecycleState.STARTUP_FAILED,
                    detail = failure.message?.take(MAX_STARTUP_DIAGNOSTIC_CHARS),
                )
            synchronized(lifecycleGate) {
                mostRecentWorkerLifecycle = failedLifecycle
            }
            attempt.retirementLock.withLock { attempt.acquisitionFinished = true }
            val cleanupFailure = runCatching { retireStartupAttempt(attempt) }.exceptionOrNull()
            attempt.pump?.snapshot()?.let { diagnostics ->
                failure.addSuppressed(IllegalStateException("portal worker startup diagnostics: $diagnostics"))
            }
            throwWithCleanupFailure(failure, cleanupFailure)
        }
    }

    private data class PreparedWorkerLaunch(
        val instanceId: java.util.UUID,
        val parentSession: String,
        val group: String?,
        val canary: Path?,
        val isolated: PortalIsolatedLaunchClaim?,
        val process: PortalWorkerLaunchHandle,
        val expectedGeneration: PortalWorkerGeneration,
    )

    private class WorkerLaunchPreparer(
        private val workerClasspath: String,
        private val workerLaunch: PortalWorkerLaunch?,
        private val workerProfile: PortalWorkerProfile,
        private val launchProfile: PortalLaunchProfile,
        private val launchContract: PortalLaunchContract,
        private val limits: PortalRuntimeLimits,
        private val generationCaptures: PortalGenerationCaptures,
        private val launcher: ProcessLauncher,
    ) {
        fun prepare(
            endpoint: PrivateUnixEndpoint?,
            instanceId: java.util.UUID,
            parentSession: String,
            canary: Path?,
            deadline: Deadline,
            active: () -> Boolean,
        ): PreparedWorkerLaunch {
            val classpath = requireWorkerClasspath(workerClasspath)
            val generation = generationCaptures.measure(deadline, active) { budget ->
                (workerLaunch?.measurement ?: PortalGenerationMeasurement.Actual).measure(classpath, workerLaunch, budget)
            }
            val group = workerLaunch?.manifests?.firstOrNull()?.isolationGroup
            val isolated =
                launchProfile.isolatedEndpoint?.let {
                    acquireIsolatedLaunch(it, generation, parentSession, deadline, active)
                }
            val process =
                isolated?.handle
                    ?: startDirectWorker(
                        checkNotNull(endpoint),
                        classpath,
                        generation,
                        group,
                        canary,
                        parentSession,
                        deadline,
                        active,
                    )
            return PreparedWorkerLaunch(
                instanceId,
                parentSession,
                group,
                canary,
                isolated,
                process,
                isolated?.handle?.receipt?.generation ?: generation,
            )
        }

        private fun acquireIsolatedLaunch(
            endpoint: PortalIsolatedLauncherEndpoint,
            generation: PortalWorkerGeneration,
            parentSession: String,
            deadline: Deadline,
            active: () -> Boolean,
        ): PortalIsolatedLaunchClaim {
            val actualLaunch = requireNotNull(workerLaunch) { "isolated worker requires a verified artifact launch" }
            val manifest = requireNotNull(actualLaunch.manifests.firstOrNull()) { "isolated worker requires a manifest" }
            require(actualLaunch.manifests.all { it.policyProfile == manifest.policyProfile && it.isolationGroup == manifest.isolationGroup }) {
                "isolated worker launch contains mixed policy profiles or groups"
            }
            val request =
                PortalIsolatedLaunchRequest(
                    profile = manifest.policyProfile,
                    workerArtifact = actualLaunch.artifact.sha256.lowercase(java.util.Locale.ROOT),
                    isolationGroup = manifest.isolationGroup,
                    session = parentSession,
                    startupTimeoutMs = deadline.remainingMillis().coerceAtLeast(1).toLong(),
                    launchContract = launchContract.identity,
                    resourceContract = PortalIsolatedResourceContract.from(workerProfile).identity,
                    generation = generation,
                )
            PortalMeasurementBudget(deadline, active).check()
            return PortalIsolatedLauncherClient.acquire(endpoint, request, deadline).use { it.claimLaunch() }
        }

        private fun startDirectWorker(
            endpoint: PrivateUnixEndpoint,
            classpath: String,
            generation: PortalWorkerGeneration,
            group: String?,
            canary: Path?,
            parentSession: String,
            deadline: Deadline,
            active: () -> Boolean,
        ): PortalWorkerLaunchHandle {
            val generationArgs = listOf("--worker-generation", "${generation.inputs}:${generation.manifests}:${generation.runtime}") +
                group?.let { listOf("--worker-group", it) }.orEmpty() +
                workerLaunch
                    ?.artifact
                    ?.path
                    ?.let { listOf("--worker-bundle", it.toString()) }
                    .orEmpty()
            val spec =
                JvmChildSpec(
                    mainClass = "io.mazewall.portal.worker.PortalWorkerMain",
                    mainArgs =
                        listOf(endpoint.path) +
                            workerProfile.resourceArguments() +
                            listOf("--parent-session", parentSession, "--parent-timeout-ms", limits.startupTimeoutMs.toString(), "--launch-contract", launchContract.argument()) +
                            generationArgs +
                            canary?.let { listOf("--audit-canary", it.toString()) }.orEmpty(),
                    maxHeap = workerProfile.maxHeapBytes?.toString() ?: "64m",
                    javaAgents = JavaAgentSelection.None,
                    classpath = classpath,
                    extraJvmArgs = launchProfile.jvmArgs,
                )
            return DirectPortalWorkerLaunch(
                ContainmentChildLaunch.startUnfiltered("Portal worker") {
                    PortalMeasurementBudget(deadline, active).check()
                    JvmChildProcess.start(launcher, spec, preparation = launchProfile.preparation ?: JvmLaunchPreparation {})
                },
            )
        }
    }

    private fun retireStartupAttempt(
        attempt: StartupAttempt,
        deadline: Deadline? = null,
    ): Boolean =
        attempt.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (attempt.transferred) return@withRetirementDeadlineOrInterrupted true
            attempt.retirementRequested = true
            val cleanup = CleanupCollector()
            startupRetirement.retireChannel(attempt, cleanup, deadline)
            startupRetirement.retireProcess(attempt, cleanup, deadline)
            startupRetirement.retireCgroup(attempt, cleanup)
            startupRetirement.retirePump(attempt, cleanup, deadline)
            startupRetirement.retireServer(attempt, cleanup)
            startupRetirement.retireEndpoint(attempt, cleanup)
            val outcome = cleanup.outcome()
            outcome.failures.forEach { logger.log(Level.WARNING, "failed to release ${it.resource}", it.cause) }
            if (attempt.fullyRetired) provisionalAttempts.remove(attempt)
            outcome.failureOrNull()?.let { throw it }
            attempt.fullyRetired
        } ?: false

    private inner class StartupHandshake {
        fun authorizeAndAwaitReady(
            process: PortalWorkerLaunchHandle,
            channel: PortalChannel,
            parentSession: String,
            generation: PortalWorkerGeneration,
            deadline: Deadline,
            active: () -> Boolean,
        ) {
            check(active()) { "portal worker acquisition cancelled before parent authorization" }
            if (process.isolatedIdentity == null) {
                launchContract.checkDescriptors(process.brokerPid)
                launchContract.checkStdio(process.brokerPid)
            }
            val resources =
                PortalParentResources.measure(
                    process.brokerPid,
                    workerProfile.requiresCgroup || process.isolatedIdentity != null,
                    workerProfile.resources.maxOpenFiles,
                )
            PortalMeasurementBudget(deadline, active).check()
            channel.sendControl(
                PortalParentAuthorization(
                    parentSession,
                    process.workerPid,
                    launchContract.identity,
                    resources,
                    process.isolatedIdentity,
                ).frame(),
                deadline,
            )
            PortalParentAuthorization.acceptAcknowledgement(
                channel.receiveControl(deadline),
                parentSession,
                process.workerPid,
                launchContract.identity,
                resources,
                process.isolatedIdentity,
            )
            PortalWorkerReady.accept(
                channel.receiveControl(deadline),
                PortalWorkerReady(
                    parentSession,
                    process.workerPid,
                    generation,
                    launchContract.identity,
                    resources,
                    process.isolatedIdentity,
                ),
            )
            check(
                PortalReadyGate.evaluate(PortalReadyPhase.WAITING, true, active(), deadline.remainingMillis() > 0) == PortalReadyPhase.READY,
            ) { "portal worker ready after startup cancellation or deadline" }
            check(process.isAlive) { "portal worker exited during readiness handshake" }
            check(active()) { "portal worker acquisition cancelled" }
        }

        @Suppress("TooGenericExceptionCaught") // Every failure must retire the unclaimed socket and child process.
        fun acceptWithin(
            listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            process: PortalWorkerLaunchHandle,
            socketPath: String,
            deadline: Deadline,
            active: () -> Boolean,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
            val executor = Executors.newVirtualThreadPerTaskExecutor()
            val handoff = AcceptedSocketHandoff(sockets::close)
            acceptedHandoffs.add(handoff)
            return try {
                executor.use {
                    val accepted = executor.submit { publishAcceptedSocket(listener, handoff) }
                    try {
                        awaitClaim(handoff, accepted, process, deadline, active).also { acceptedHandoffs.remove(handoff) }
                    } catch (failure: Throwable) {
                        abandon(handoff, accepted, process, socketPath, failure)
                        throw failure
                    }
                }
            } finally {
                // A task cancelled before dispatch never runs the producer's finally.
                if (executor.isTerminated) {
                    handoff.completeProducer()
                    if (handoff.fullyRetired) acceptedHandoffs.remove(handoff)
                }
            }
        }

        private fun publishAcceptedSocket(
            listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            handoff: AcceptedSocketHandoff,
        ) {
            try {
                handoff.publish(sockets.accept(listener))
            } finally {
                handoff.completeProducer()
            }
        }

        private fun awaitClaim(
            handoff: AcceptedSocketHandoff,
            accepted: java.util.concurrent.Future<*>,
            process: PortalWorkerLaunchHandle,
            deadline: Deadline,
            active: () -> Boolean,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
            while (true) {
                check(active()) { "portal worker connection cancelled" }
                handoff.claim()?.let { return it }
                check(process.isAlive) { "portal worker exited before connecting" }
                val remaining = deadline.remainingMillis()
                check(remaining > 0) { "portal worker connection timed out" }
                awaitAcceptance(accepted, remaining)
            }
        }

        private fun awaitAcceptance(
            accepted: java.util.concurrent.Future<*>,
            remaining: Int,
        ) {
            try {
                accepted.get(minOf(remaining, LIFECYCLE_POLL_SLICE_MS).toLong(), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                return
            } catch (failed: ExecutionException) {
                throw (failed.cause ?: failed)
            }
        }

        private fun abandon(
            handoff: AcceptedSocketHandoff,
            accepted: java.util.concurrent.Future<*>,
            process: PortalWorkerLaunchHandle,
            socketPath: String,
            failure: Throwable,
        ) {
            runCatching { handoff.cancel() }.exceptionOrNull()?.let(failure::addSuppressed)
            process.terminate()
            try {
                java.nio.channels.SocketChannel
                    .open(java.net.UnixDomainSocketAddress.of(socketPath))
                    .use { }
            } catch (pokeFailure: java.io.IOException) {
                failure.addSuppressed(pokeFailure)
            }
            accepted.cancel(true)
            workerOwnership.retireHandoff(handoff)
        }
    }

    private fun rejectFailedAdmission() {
        // The runtime's stateful gate owns the public state-loss outcome.
        if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) return
        val failed = lifecycle as? ProcessBrokerLifecycle.Failed ?: return
        throw PortalCallException(failed.reason, PortalInvocationEvidence.NOT_STARTED)
    }

    // Each throw records an independent close result while preserving terminal native-close
    // semantics; collapsing them would risk retrying a descriptor whose integer was reused.
    private fun destroySlot(
        slot: WorkerSlot,
        deadline: Deadline? = null,
    ): Boolean =
        slot.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (slot.fullyRetired) return@withRetirementDeadlineOrInterrupted true
            val cleanup = CleanupCollector()
            if (!slot.channelRetired) {
                attemptInterruptibleRetirement(cleanup, "worker RPC channel") {
                    terminalClose({ slot.channel.retire(deadline) }) { slot.channelRetired = true }
                }
            }
            if (!slot.serverRetired) {
                val server = slot.server
                if (server == null) {
                    slot.serverRetired = true
                } else {
                    cleanup.attempt("worker listener socket") {
                        terminalClose({ sockets.close(server) }) { slot.serverRetired = true }
                    }
                }
            }
            if (!slot.processDestroyed) {
                attemptInterruptibleRetirement(cleanup, "worker process") {
                    slot.process.terminate(deadline)
                    slot.processDestroyed = true
                }
            }
            if (!slot.processReaped) {
                attemptInterruptibleRetirement(cleanup, "worker process reap") {
                    val exited = slot.process.awaitExit(deadline.retirementWaitMillis(WORKER_REAP_TIMEOUT_MS), TimeUnit.MILLISECONDS)
                    slot.processReaped = checkRetiredOrInterrupted(exited) { "portal worker did not exit after forced termination" }
                }
            }
            if (!slot.cgroupRetired) {
                cleanup.attempt("worker cgroup") {
                    slot.cgroup?.let(cgroupController::release)
                    slot.cgroupRetired = true
                }
            }
            if (!slot.pumpRetired) {
                cleanup.attempt("worker output stream") { slot.process.output.close() }
                attemptInterruptibleRetirement(cleanup, "worker output pump") {
                    val stopped = awaitOutputPump(slot.pump.thread, deadline)
                    slot.pumpRetired = checkRetiredOrInterrupted(stopped) { "portal worker output pump did not exit" }
                }
            }
            if (!slot.endpointRetired) {
                cleanup.attempt("worker endpoint") {
                    slot.audit?.close()
                    slot.endpoint?.close()
                    slot.endpointRetired = true
                }
            }
            val outcome = cleanup.outcome()
            val attemptFailure = outcome.failureOrNull()
            if (attemptFailure != null) {
                slot.retirementFailure = CleanupFailures.merge(slot.retirementFailure, attemptFailure)
            }
            outcome.failures.forEach { failure ->
                logger.log(Level.WARNING, "failed to release ${failure.resource}", failure.cause)
            }
            if (slot.fullyRetired) {
                val retiredLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.RETIRED, slot.process.brokerPid)
                synchronized(lifecycleGate) {
                    mostRecentWorkerLifecycle = retiredLifecycle
                    trackedSlots.remove(slot)
                    provisionalSlots.remove(slot)
                }
                val retirementFailure = slot.retirementFailure
                if (retirementFailure == null) slot.retired.complete(Unit) else slot.retired.completeExceptionally(retirementFailure)
            }
            attemptFailure?.let(::raiseBrokerFailure)
            slot.fullyRetired
        } ?: false

    private data class AcquiredWorker(
        val slot: WorkerSlot,
        val startedLifecycle: PortalWorkerLifecycle,
    )

    private class WorkerSlot(
        val process: PortalWorkerLaunchHandle,
        val channel: PortalChannel,
        val endpoint: PrivateUnixEndpoint?,
        val server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
        val pump: PortalWorkerOutput,
        val cgroup: PortalCgroupHandle?,
        val audit: PortalAuditSession?,
    ) {
        val retirementLock = ReentrantLock()
        val retired = CompletableFuture<Unit>()

        // Guarded by retirementLock. A completed retry still owes the original failure to the call.
        var retirementFailure: Throwable? = null
        var channelRetired: Boolean = false
        var serverRetired: Boolean = false
        var processDestroyed: Boolean = false
        var processReaped: Boolean = false
        var pumpRetired: Boolean = false
        var endpointRetired: Boolean = false
        var cgroupRetired: Boolean = false
        val fullyRetired: Boolean
            get() = channelRetired && serverRetired && processDestroyed && processReaped && pumpRetired && endpointRetired && cgroupRetired
    }

    private sealed interface ClosePreparation {
        data object AlreadyClosed : ClosePreparation

        data class Wait(
            val operation: CloseOperation,
        ) : ClosePreparation

        data class Execute(
            val operation: CloseOperation,
            val startupToJoin: CountDownLatch?,
        ) : ClosePreparation
    }

    private class StartupRetirement(
        private val sockets: SocketManager,
        private val cgroups: PortalCgroupController,
    ) {
        fun retireChannel(
            attempt: StartupAttempt,
            cleanup: CleanupCollector,
            deadline: Deadline?,
        ) {
            if (attempt.channelRetired) return
            val action: (() -> Unit)? = when {
                attempt.channel != null -> ({ attempt.channel?.retire(deadline) })
                attempt.peer != null -> ({ attempt.peer?.let(sockets::close) })
                else -> null
            }
            if (action == null && attempt.acquisitionFinished) {
                attempt.channelRetired = true
                return
            }
            if (action == null) return
            attemptInterruptibleRetirement(cleanup, "provisional worker channel") {
                terminalClose({ action() }) { attempt.channelRetired = true }
            }
        }

        fun retireProcess(
            attempt: StartupAttempt,
            cleanup: CleanupCollector,
            deadline: Deadline?,
        ) {
            val process = attempt.process
            if (!attempt.processDestroyed) {
                if (process == null && attempt.acquisitionFinished) {
                    attempt.processDestroyed = true
                    attempt.processReaped = true
                } else if (process != null) {
                    attemptInterruptibleRetirement(cleanup, "provisional worker process") {
                        process.terminate(deadline)
                        attempt.processDestroyed = true
                    }
                }
            }
            if (!attempt.processReaped && process != null) {
                attemptInterruptibleRetirement(cleanup, "provisional worker process reap") {
                    val exited = process.awaitExit(deadline.retirementWaitMillis(WORKER_REAP_TIMEOUT_MS), TimeUnit.MILLISECONDS)
                    attempt.processReaped = checkRetiredOrInterrupted(exited) { "provisional portal worker did not exit" }
                }
            }
        }

        fun retireCgroup(
            attempt: StartupAttempt,
            cleanup: CleanupCollector,
        ) {
            if (attempt.cgroupRetired) return
            val cgroup = attempt.cgroup
            if (cgroup == null && attempt.acquisitionFinished) {
                attempt.cgroupRetired = true
                return
            }
            if (cgroup == null) return
            cleanup.attempt("provisional worker cgroup") {
                cgroups.release(cgroup)
                attempt.cgroupRetired = true
            }
        }

        fun retirePump(
            attempt: StartupAttempt,
            cleanup: CleanupCollector,
            deadline: Deadline?,
        ) {
            if (attempt.pumpRetired) return
            val pump = attempt.pump
            if (pump == null && attempt.acquisitionFinished) {
                attempt.pumpRetired = true
                return
            }
            if (pump == null) return
            attempt.process?.let { process ->
                cleanup.attempt("provisional worker output stream") { process.output.close() }
            }
            attemptInterruptibleRetirement(cleanup, "provisional worker output pump") {
                val stopped = awaitOutputPump(pump.thread, deadline)
                attempt.pumpRetired = checkRetiredOrInterrupted(stopped) { "provisional portal worker output pump did not exit" }
            }
        }

        fun retireServer(
            attempt: StartupAttempt,
            cleanup: CleanupCollector,
        ) {
            if (attempt.serverRetired) return
            val server = attempt.server
            if (server == null && attempt.acquisitionFinished) {
                attempt.serverRetired = true
                return
            }
            if (server == null) return
            cleanup.attempt("provisional worker listener") {
                terminalClose({ sockets.close(server) }) { attempt.serverRetired = true }
            }
        }

        fun retireEndpoint(
            attempt: StartupAttempt,
            cleanup: CleanupCollector,
        ) {
            if (attempt.endpointRetired) return
            cleanup.attempt("provisional worker endpoint") {
                attempt.audit?.close()
                attempt.auditCanary?.let(java.nio.file.Files::deleteIfExists)
                attempt.endpoint?.close()
                attempt.endpointRetired = true
            }
        }
    }

    private class StartupAttempt(
        val endpoint: PrivateUnixEndpoint?,
    ) {
        val retirementLock = ReentrantLock()
        var audit: PortalAuditSession? = null
        var auditCanary: java.nio.file.Path? = null
        var server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        var process: PortalWorkerLaunchHandle? = null

        fun createAuditCanary(
            monitor: PortalAuditMonitor?,
            instanceId: java.util.UUID,
        ): java.nio.file.Path? =
            monitor?.let {
                val owner = checkNotNull(endpoint) { "audit canary requires a broker-owned endpoint" }
                java.nio.file.Files
                    .createFile(owner.dir.resolve("audit-$instanceId"))
                    .also { path -> auditCanary = path }
            }

        var cgroup: PortalCgroupHandle? = null
            private set
        var pump: PortalWorkerOutput? = null
        var peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        var channel: PortalChannel? = null
        var acquisitionFinished = false
        var retirementRequested = false
        var transferred = false
        var channelRetired = false
        var serverRetired = false
        var processDestroyed = false
        var processReaped = false
        var cgroupRetired = false
        var pumpRetired = false
        var endpointRetired = false
        val fullyRetired: Boolean
            get() =
                acquisitionFinished &&
                    channelRetired &&
                    serverRetired &&
                    processDestroyed &&
                    processReaped &&
                    cgroupRetired &&
                    pumpRetired &&
                    endpointRetired

        fun attachCgroup(
            controller: PortalCgroupController,
            root: java.nio.file.Path?,
            pid: Long,
            profile: PortalWorkerProfile,
        ): PortalCgroupHandle? {
            val attached = controller.attachRequired(root, pid, profile)
            // Retain ownership before verification so rejection can reap the worker and remove its group.
            retirementLock.withLock { cgroup = attached }
            profile.maxTasks?.let { controller.verifyTaskCount(checkNotNull(attached), it) }
            return attached
        }
    }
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

private fun raiseBrokerFailure(failure: Throwable): Nothing = throw failure

private const val OUTPUT_PUMP_JOIN_TIMEOUT_MS = 1_000L

private fun awaitOutputPump(
    pump: Thread,
    deadline: Deadline?,
): Boolean {
    pump.interrupt()
    val wait = deadline.retirementWaitMillis(OUTPUT_PUMP_JOIN_TIMEOUT_MS)
    if (wait > 0) pump.join(wait)
    return !pump.isAlive
}

private inline fun <T : Any> ReentrantLock.withRetirementDeadlineOrInterrupted(
    deadline: Deadline?,
    action: () -> T,
): T? =
    try {
        withRetirementDeadline(deadline, action)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    }

private inline fun attemptInterruptibleRetirement(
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

private inline fun checkRetiredOrInterrupted(
    retired: Boolean,
    message: () -> String,
): Boolean {
    if (retired) return true
    if (Thread.currentThread().isInterrupted) return false
    error(message())
}

private inline fun terminalClose(
    action: () -> Unit,
    retired: () -> Unit,
) {
    try {
        action()
        retired()
    } catch (terminal: io.mazewall.platform.fd.NativeCloseFailure) {
        retired()
        raiseBrokerFailure(terminal)
    }
}

private data class CloseOperation(
    val deadline: Deadline,
    val result: CompletableFuture<BrokerCloseResult>,
)

private sealed interface BrokerCloseResult {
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

private fun awaitBrokerStartup(
    completion: CountDownLatch?,
    deadline: Deadline,
): Boolean {
    if (completion == null || completion.count == 0L) return true
    val result = runCatching { completion.await(deadline.remainingMillis().coerceAtLeast(0).toLong(), TimeUnit.MILLISECONDS) }
    if (result.exceptionOrNull() is InterruptedException) Thread.currentThread().interrupt()
    return result.getOrDefault(false)
}

private fun awaitBrokerCloseOperation(operation: CloseOperation): BrokerCloseResult =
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

private fun requireWorkerClasspath(workerClasspath: String): String {
    require(workerClasspath.isNotBlank()) { "portal worker classpath is required from a verified runtime artifact" }
    return workerClasspath
}

@Suppress("InstanceOfCheckForException") // Cleanup aggregation deliberately promotes fatal failures.
private fun throwWithCleanupFailure(
    primary: Throwable,
    cleanup: Throwable?,
): Nothing {
    if (cleanup is Error && primary !is Error) {
        cleanup.addSuppressed(primary)
        throw cleanup
    }
    cleanup?.takeIf { it !== primary }?.let(primary::addSuppressed)
    throw primary
}

private fun awaitMaintenance(
    maintenance: java.util.concurrent.ExecutorService,
    logger: Logger,
    deadline: Deadline,
): Boolean {
    val waitMs = deadline.remainingMillis().toLong()
    val result = runCatching { maintenance.awaitTermination(waitMs, TimeUnit.MILLISECONDS) }
    if (result.exceptionOrNull() is InterruptedException) Thread.currentThread().interrupt()
    val stopped = result.getOrDefault(false)
    if (!stopped) logger.warning("portal maintenance did not terminate before broker cleanup")
    return stopped
}

@Suppress("TooGenericExceptionCaught") // Separates protocol validation failures from trusted host exceptions while keeping checkout owned.
private fun <T> validateCheckedOutReply(
    payloadBytes: ByteArray,
    decodeReply: (ByteArray) -> T,
    currentState: () -> PortalBrokerCallState,
    onStateChange: (PortalBrokerCallState) -> Unit,
    releaseWorker: () -> Unit,
): BrokerCallOutcome<T> {
    val outcome = try {
        BrokerCallOutcome.Value(decodeReply(payloadBytes))
    } catch (protocolFailure: PortalCallException) {
        failReplyValidation(currentState(), protocolFailure.message ?: "malformed portal reply", protocolFailure, onStateChange)
    } catch (interrupted: InterruptedException) {
        failReplyValidation(currentState(), "portal reply validation interrupted", interrupted, onStateChange)
    } catch (hostFailure: Exception) {
        BrokerCallOutcome.HostFailure(hostFailure)
    }
    if (Thread.currentThread().isInterrupted) {
        val interrupted = InterruptedException("portal reply validation interrupted")
        failReplyValidation(currentState(), "portal reply validation interrupted", interrupted, onStateChange)
    }
    val validated = PortalBrokerCallMachine.evaluate(currentState(), PortalBrokerCallEvent.ReplyValidated)
    check(validated.state == PortalBrokerCallState.Completed && validated.effect == PortalBrokerCallEffect.ReleaseWorker)
    releaseWorker()
    onStateChange(validated.state)
    return outcome
}

private fun failReplyValidation(
    currentState: PortalBrokerCallState,
    reason: String,
    failure: Throwable,
    onStateChange: (PortalBrokerCallState) -> Unit,
): Nothing {
    val failed = PortalBrokerCallMachine.evaluate(
        currentState,
        PortalBrokerCallEvent.ReplyValidationFailed(reason),
    )
    onStateChange(failed.state)
    raiseBrokerFailure(failure)
}

private sealed interface BrokerCallOutcome<out T> {
    fun valueOrThrow(): T =
        when (this) {
            is Value -> value
            is HostFailure -> raiseBrokerFailure(failure)
        }

    data class Value<out T>(
        val value: T,
    ) : BrokerCallOutcome<T>

    data class HostFailure(
        val failure: Exception,
    ) : BrokerCallOutcome<Nothing>
}

private fun <T> dispatchBrokerCallEffect(
    effect: PortalBrokerCallEffect,
    onValidatePayload: (ByteArray) -> BrokerCallOutcome<T>,
    onRemoteError: (PortalRemoteFailure) -> Nothing,
): BrokerCallOutcome<T> =
    when (effect) {
    is PortalBrokerCallEffect.ValidatePayload -> onValidatePayload(effect.payload.copyToByteArray())
    PortalBrokerCallEffect.ReleaseWorker -> throw PortalCallException("portal RPC produced unexpected release effect")
    is PortalBrokerCallEffect.RemoteError ->
        onRemoteError(
            try {
                PortalRemoteFailureCodec.decode(effect.payload.copyToByteArray())
            } catch (invalid: IllegalArgumentException) {
                throw PortalCallException("portal worker returned an invalid error payload", PortalInvocationEvidence.COMPLETED, invalid)
            },
        )
    is PortalBrokerCallEffect.RecycleWorker -> throw PortalCallException(effect.reason)
    is PortalBrokerCallEffect.ProtocolViolation -> throw PortalCallException(effect.reason)
    is PortalBrokerCallEffect.PostTerminalObservation ->
        throw PortalCallException("portal RPC observed ${effect.event} after ${effect.state}")
    PortalBrokerCallEffect.AwaitReply -> throw PortalCallException("portal RPC produced no terminal result")
}

private fun handleInterruptedCall(
    onCleanup: () -> Unit,
    interrupted: InterruptedException,
): Nothing {
    Thread.currentThread().interrupt()
    val failure = PortalCallException("portal RPC interrupted", cause = interrupted)
    try {
        onCleanup()
    } finally {
        Thread.currentThread().interrupt()
    }
    throw failure
}
