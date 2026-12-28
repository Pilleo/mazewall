@file:OptIn(MazewallExperimental::class)

package io.mazewall.portal

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics
import io.mazewall.platform.MazewallException
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import io.mazewall.portal.internal.AcquiredWorker
import io.mazewall.portal.internal.BrokerCallContext
import io.mazewall.portal.internal.BrokerCleanupFailure
import io.mazewall.portal.internal.BrokerCloseResult
import io.mazewall.portal.internal.BrokerObservation
import io.mazewall.portal.internal.BrokerRegistries
import io.mazewall.portal.internal.BrokerRuntimeState
import io.mazewall.portal.internal.BrokerSpawnContext
import io.mazewall.portal.internal.BrokerSpawnState
import io.mazewall.portal.internal.BrokerTransition
import io.mazewall.portal.internal.CloseOperation
import io.mazewall.portal.internal.ClosePreparation
import io.mazewall.portal.internal.EncodedCallEnv
import io.mazewall.portal.internal.IncompleteBrokerCleanupException
import io.mazewall.portal.internal.MultiplexedPool
import io.mazewall.portal.internal.PortalBrokerPolicy
import io.mazewall.portal.internal.PortalCallAdmission
import io.mazewall.portal.internal.PortalCgroupController
import io.mazewall.portal.internal.PortalDeathDispatcher
import io.mazewall.portal.internal.PortalElasticScaler
import io.mazewall.portal.internal.PortalInvocationRetirement
import io.mazewall.portal.internal.PortalLifecycleCounters
import io.mazewall.portal.internal.PortalOperationOwner
import io.mazewall.portal.internal.PortalRecycleCoordinator
import io.mazewall.portal.internal.PortalSnapshotResources
import io.mazewall.portal.internal.PortalWorkerLaunchHandle
import io.mazewall.portal.internal.RealPortalCgroupController
import io.mazewall.portal.internal.SlotDestroyer
import io.mazewall.portal.internal.StartupHandshake
import io.mazewall.portal.internal.StartupRetirement
import io.mazewall.portal.internal.WorkerLaunchPreparer
import io.mazewall.portal.internal.WorkerOwnership
import io.mazewall.portal.internal.WorkerSlot
import io.mazewall.portal.internal.attemptStep
import io.mazewall.portal.internal.awaitBrokerCloseOperation
import io.mazewall.portal.internal.awaitBrokerStartup
import io.mazewall.portal.internal.awaitMaintenance
import io.mazewall.portal.internal.callAdmittedFlow
import io.mazewall.portal.internal.invokeEncodedWithAuxiliary
import io.mazewall.portal.internal.markSlotProtocolViolation
import io.mazewall.portal.internal.newBrokerCallContext
import io.mazewall.portal.internal.raiseBrokerFailure
import io.mazewall.portal.internal.resolveBrokerIsolationGroup
import io.mazewall.portal.internal.spawnWorkerFlow
import io.mazewall.portal.internal.spawnWorkerWithJfr
import io.mazewall.portal.spi.PortalGenerationCaptures
import io.mazewall.portal.spi.PortalGrantProvenance
import io.mazewall.portal.spi.PortalInternalMethods
import io.mazewall.portal.spi.PortalLaunchPreparationMode
import io.mazewall.portal.spi.PortalWorkerLaunch
import io.mazewall.portal.spi.ProcessBrokerLifecycle
import io.mazewall.portal.spi.ProcessBrokerLifecycleEvent
import io.mazewall.portal.spi.ProcessBrokerLifecycleMachine
import io.mazewall.portal.spi.ProcessBrokerLifecycleTransition
import io.mazewall.portal.spi.openGrantedRead
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger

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
@MazewallInternal
public class ProcessBroker internal constructor(
    private val limits: PortalRuntimeLimits = PortalRuntimeLimits(),
    sockets: SocketManager = RealSocketManager,
    launcher: ProcessLauncher = RealProcessLauncher,
    workerClasspath: String = defaultWorkerClasspath(),
    private val workerProfile: PortalWorkerProfile = PortalWorkerProfile(),
    cgroupRoot: Path? = null,
    private val grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
    private val policy: PortalBrokerPolicy = PortalBrokerPolicy(),
    workerLaunch: PortalWorkerLaunch? = null,
    launchProfile: PortalLaunchProfile = PortalLaunchProfile(),
) : AutoCloseable,
    PortalWireBroker {
    @MazewallInternal
    public constructor(
        limits: PortalRuntimeLimits = PortalRuntimeLimits(),
        sockets: SocketManager = RealSocketManager,
        launcher: ProcessLauncher = RealProcessLauncher,
        workerClasspath: String = defaultWorkerClasspath(),
        workerProfile: PortalWorkerProfile = PortalWorkerProfile(),
        cgroupRoot: Path? = null,
        grantRoots: PortalGrantRoots = PortalGrantRoots.empty(),
        instanceMode: PortalInstanceMode,
        workerLaunch: PortalWorkerLaunch? = null,
        launchProfile: PortalLaunchProfile = PortalLaunchProfile(),
    ) : this(
        limits = limits,
        sockets = sockets,
        launcher = launcher,
        workerClasspath = workerClasspath,
        workerProfile = workerProfile,
        cgroupRoot = cgroupRoot,
        grantRoots = grantRoots,
        policy = PortalBrokerPolicy(instanceMode = instanceMode),
        workerLaunch = workerLaunch,
        launchProfile = launchProfile,
    )

    private val launchContract = launchProfile.contract()

    init {
        require(policy.instanceMode != PortalInstanceMode.STATEFUL_SINGLETON || limits.workers == 1) { "stateful Portal groups require exactly one worker" }
        require(policy.instanceMode != PortalInstanceMode.STATEFUL_SINGLETON || workerProfile.maxConcurrencyPerWorker == 1) { "stateful Portal groups do not support maxConcurrencyPerWorker > 1" }
        require(policy.instanceMode != PortalInstanceMode.STATEFUL_SINGLETON || limits.recyclePolicy is PortalRecyclePolicy.Reuse) { "stateful Portal groups do not support non-Reuse recyclePolicy" }
        require(policy.instanceMode != PortalInstanceMode.STATEFUL_SINGLETON || limits.standbyWorkers == 0) { "stateful Portal groups do not support standbyWorkers > 0" }
        require(policy.instanceMode != PortalInstanceMode.STATEFUL_SINGLETON || limits.minWorkers > 0) { "stateful Portal groups do not support minWorkers == 0" }
        require(workerProfile.maxConcurrencyPerWorker == 1 || limits.recyclePolicy is PortalRecyclePolicy.Reuse) { "maxConcurrencyPerWorker > 1 does not support non-Reuse recyclePolicy" }
        require(workerProfile.maxConcurrencyPerWorker == 1 || limits.minWorkers == limits.workers) { "multiplexed portal workers do not support elastic minWorkers < workers" }
        require(policy.nativeImage == null || workerProfile.maxConcurrencyPerWorker == 1) { "native image portal workers do not support maxConcurrencyPerWorker > 1" }
        require(!workerProfile.requiresCgroup || cgroupRoot != null || launchProfile.isolatedEndpoint != null) {
            "limited portal worker profile requires a delegated cgroup root"
        }
        require(launchProfile.isolatedEndpoint == null || policy.audit == null) {
            "isolated portal launch does not support a broker-owned denial collector"
        }
        require(launchProfile.isolatedEndpoint == null || policy.scratchPolicy is PortalScratchPolicy.Disabled) {
            "isolated portal launch does not support ephemeral scratch directories"
        }
        require(launchProfile.sealedSpawnerOverride == null || policy.audit == null) { "sealed spawner does not support a denial collector" }
        require(launchProfile.sealedSpawnerOverride == null || policy.scratchPolicy is PortalScratchPolicy.Disabled) {
            "sealed spawner does not support broker ephemeral scratch"
        }
        policy.validateLaunchPolicy(
            hasWorkerLaunch = workerLaunch != null,
            hasIsolatedEndpoint = launchProfile.isolatedEndpoint != null,
            isStrictLaunch = launchContract.preparationMode == PortalLaunchPreparationMode.STRICT,
            hasScopedGrantRoots = grantRoots.isScoped,
        )
    }

    @MazewallInternal
    public companion object {
        // The encoded value (zero-copy wrapped in PortalPayload) and the native write buffer.
        private const val OWNED_WIRE_COPIES = 2L
        private const val INT_BYTES = 4
        private const val BYTE_MASK = 0xff
        private const val BYTE_INDEX_3 = 3
        private const val BYTE_SHIFT_3 = 24
        private const val BYTE_SHIFT_2 = 16
        private const val BYTE_SHIFT_1 = 8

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
        check(runtimeState.lifecycle == ProcessBrokerLifecycle.Running) { "broker not running: ${runtimeState.lifecycle}" }
    }
    internal val operations = PortalOperationOwner(this, limits, admission, ::rejectFailedAdmission, workerProfile.maxConcurrencyPerWorker)
    internal val replies = ReplyCalls()
    private val spawned = AtomicInteger(0)

    /** Every live slot (idle AND checked-out), so [close] can destroy mid-call workers too. */
    private val registries = BrokerRegistries(
        idle = idle,
        trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
        provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
        provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
        acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
        lifecycleGate = Any(),
    )
    private val isolationGroup = resolveBrokerIsolationGroup(workerLaunch, policy)
    private val deathDispatcher = PortalDeathDispatcher(logger)
    private val lifecycleCounters = PortalLifecycleCounters()
    private val startupRetirement = StartupRetirement(sockets, cgroupController, logger)
    private val slotDestroyer = SlotDestroyer(
        sockets,
        cgroupController,
        registries,
        logger,
        { lifecycle -> observationRef.updateAndGet { it.copy(workerLifecycle = lifecycle, retirementCount = it.retirementCount + 1L) } },
        { report -> observationRef.updateAndGet { it.copy(crashCount = it.crashCount + 1L, oomKillCount = if (report.oomKilled) it.oomKillCount + 1L else it.oomKillCount, lastCrash = report) } },
        isolationGroup,
        onDeathObserved = deathDispatcher::publish,
    )
    private val workerOwnership = WorkerOwnership(
        policy = policy,
        registries = registries,
        destroyer = slotDestroyer,
        spawnWorkerFn = { spawnWorker() },
        getLifecycle = { runtimeState.lifecycle },
        setLifecycle = { next -> runtimeState = runtimeState.copy(lifecycle = next) },
        onStartedLifecycle = { started ->
            observationRef.updateAndGet { it.copy(workerLifecycle = started) }
            multiplexedPool?.signalAvailable()
        },
        logger = logger,
        isolationGroup = isolationGroup,
        onDeathObserved = deathDispatcher::publish,
    )
    private val startupHandshake = StartupHandshake(
        workerProfile = workerProfile,
        launchContract = launchContract,
        limits = limits,
        sockets = sockets,
        acceptedHandoffs = registries.acceptedHandoffs,
        retireHandoff = workerOwnership::retireHandoff,
    )
    private val generationCaptures = PortalGenerationCaptures()
    private val workerLaunchPreparer = WorkerLaunchPreparer(
        workerClasspath,
        workerLaunch,
        workerProfile,
        launchProfile,
        limits,
        generationCaptures,
        launcher,
        policy,
        launchProfile.sealedSpawnerOverride,
    )
    private val spawnContext = BrokerSpawnContext(
        limits = limits,
        sockets = sockets,
        policy = policy,
        launchProfile = launchProfile,
        workerProfile = workerProfile,
        cgroupRoot = cgroupRoot,
        cgroupController = cgroupController,
        preparer = workerLaunchPreparer,
        handshake = startupHandshake,
        retirement = startupRetirement,
    )
    private val spawnState = BrokerSpawnState(
        registries = registries,
        spawned = spawned,
        logger = logger,
        onGeneration = { gen -> observationRef.updateAndGet { it.copy(generation = gen) } },
        onFailedLifecycle = { failed -> observationRef.updateAndGet { it.copy(workerLifecycle = failed) } },
    )
    private val recycleCoordinator =
        PortalRecycleCoordinator(limits, registries, workerOwnership, ::rejectFailedAdmission, {
            spawnWorker()
        }, { runtimeState.lifecycle }, logger, counters = lifecycleCounters).also(workerOwnership::attachRecycleCoordinator)
    private val elasticScaler =
        PortalElasticScaler(limits, registries, workerOwnership, recycleCoordinator, counters = lifecycleCounters, spawnFromZeroFn = {
            spawnWorker(scaleFromZero = true)
        }).also(recycleCoordinator::attachElasticScaler)
    private val multiplexedPool: MultiplexedPool? =
        MultiplexedPool.createOrNull(workerProfile.maxConcurrencyPerWorker, registries, workerOwnership, slotDestroyer, ::rejectFailedAdmission)
    private val callContext =
        newBrokerCallContext(this, policy, nextId, recycleCoordinator::checkoutWorker, workerOwnership, slotDestroyer, multiplexedPool) { timing ->
            observationRef.updateAndGet { it.copy(invocation = timing) }
        }.withReleaseAfterCall(recycleCoordinator::releaseAfterCall)
            .withIsolationGroup(isolationGroup)
            .withProtocolViolationHandler { slot, reason ->
                markSlotProtocolViolation(slot, reason)
                val _ = observationRef.updateAndGet { it.copy(protocolViolationCount = it.protocolViolationCount + 1L) }
            }

    private val observationRef = AtomicReference(BrokerObservation())

    @Volatile private var runtimeState = BrokerRuntimeState()

    private val isStartupCancelled: Boolean
        get() =
            when (val current = runtimeState.transition) {
                is BrokerTransition.Starting -> current.cancelled
                is BrokerTransition.Closing -> true
                BrokerTransition.Idle -> false
            }

    public fun start() {
        synchronized(registries.lifecycleGate) {
            val current = runtimeState
            val next = ProcessBrokerLifecycleMachine.evaluate(current.lifecycle, ProcessBrokerLifecycleEvent.StartRequested)
            val nextLifecycle = when (next) {
                is ProcessBrokerLifecycleTransition.Advanced -> next.state
                is ProcessBrokerLifecycleTransition.ProtocolViolation -> error(next.reason)
            }
            runtimeState = BrokerRuntimeState(nextLifecycle, BrokerTransition.Starting(CountDownLatch(1)))
        }
        val deadline = Deadline.afterMillis(limits.startupTimeoutMs)
        val acquired = ArrayList<AcquiredWorker>(limits.minWorkers)
        try {
            io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    repeat(limits.minWorkers) {
                        check(runtimeState.lifecycle == ProcessBrokerLifecycle.Starting && !isStartupCancelled) { "broker startup cancelled" }
                        val worker = spawnWorker(deadline) { runtimeState.lifecycle == ProcessBrokerLifecycle.Starting && !isStartupCancelled }
                        acquired += worker
                        check(runtimeState.lifecycle == ProcessBrokerLifecycle.Starting && !isStartupCancelled) { "broker startup cancelled" }
                    }
                    synchronized(registries.lifecycleGate) {
                        val current = runtimeState
                        check(current.lifecycle == ProcessBrokerLifecycle.Starting) { "broker closed during startup" }
                        acquired.forEach { check(workerOwnership.publishSlot(it)) { "portal idle queue rejected startup worker" } }
                        acquired.forEach { worker -> multiplexedPool?.register(worker.slot) }
                        runtimeState = current.copy(
                            lifecycle = ProcessBrokerLifecycleMachine.evaluate(current.lifecycle, ProcessBrokerLifecycleEvent.StartupSucceeded).state,
                        )
                    }
                    recycleCoordinator.refillStandby()
                    elasticScaler.start()
                },
                rollback = { failure ->
                    attempt { multiplexedPool?.stopAll() }
                    acquired.forEach { worker -> attempt { slotDestroyer.destroySlot(worker.slot) } }
                    synchronized(registries.lifecycleGate) {
                        val current = runtimeState
                        if (current.lifecycle == ProcessBrokerLifecycle.Starting) {
                            runtimeState = current.copy(
                                lifecycle = ProcessBrokerLifecycleMachine
                                    .evaluate(current.lifecycle, ProcessBrokerLifecycleEvent.StartupFailed(failure.message ?: "worker startup failed"))
                                    .state,
                            )
                        }
                    }
                },
            )
        } finally {
            when (val current = runtimeState.transition) {
                is BrokerTransition.Starting -> current.completion.countDown()
                is BrokerTransition.Closing -> current.startupCompletion?.countDown()
                BrokerTransition.Idle -> Unit
            }
        }
    }

    /** Test/diagnostics view of live (tracked) worker slots. */
    internal fun trackedWorkers(): Int = registries.trackedSlots.size

    @MazewallInternal
    public fun idleSize(): Int = idle.size

    @MazewallInternal
    public fun lifecycleState(): ProcessBrokerLifecycle = runtimeState.lifecycle

    internal fun provisionalWorkers(): Int = registries.provisionalSlots.size + registries.provisionalAttempts.size

    internal fun isRestartCooldownActive(): Boolean = workerOwnership.isRestartCooldownActive()

    public fun echo(text: String): String {
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        return call(PortalMethod.Echo, payload, emptyList()) { reply ->
            try {
                io.mazewall.platform.socket.StrictUtf8
                    .decode(reply)
            } catch (invalid: CharacterCodingException) {
                throw PortalMalformedPayloadException("portal echo reply is not valid UTF-8", cause = invalid)
            }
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
    public override fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        decodeReply: (ByteArray) -> T,
    ): T = call(method, payload, granted.toList(), decodeReply)

    /** Generated stub entry point. Admission precedes application getters and encoder allocation. */
    public override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = replies.encoded(method, granted, encode, decodeReply) { it }

    /** Generated entry for DTO replies. Materialization runs after returning the worker to its pool. */
    @MazewallInternal
    public override fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T =
        if (encode == null) {
            replies.raw(method, ByteArray(0), granted.toList(), raw = false, decodeReply = decodeReply) { it() }
        } else {
            replies.encoded(method, granted, encode, decodeReply) { it() }
        }

    /** Creates a bounded request writer honoring this broker's configured request payload limit. */
    public fun newRequestWriter(): PortalRequestWriter = PortalRequestWriter(maxBytes = limits.maxRequestBytes)

    public fun checksum(fd: Capability.ReadFd): Int =
        call(PortalMethod.Checksum, ByteArray(0), listOf(fd)) { payload ->
            if (payload.size != INT_BYTES) {
                throw PortalMalformedPayloadException("checksum must be $INT_BYTES bytes, got ${payload.size}")
            }
            ((payload[0].toInt() and BYTE_MASK) shl BYTE_SHIFT_3) or
                ((payload[1].toInt() and BYTE_MASK) shl BYTE_SHIFT_2) or
                ((payload[2].toInt() and BYTE_MASK) shl BYTE_SHIFT_1) or
                (payload[BYTE_INDEX_3].toInt() and BYTE_MASK)
        }

    /** Grants a read-only descriptor below a root authorized at broker startup. */
    @OptIn(ExperimentalStdlibApi::class)
    @JvmExposeBoxed
    public fun openReadOnly(
        rootId: PortalGrantRootId,
        relative: String,
    ): Capability.ReadFd = openReadOnly(rootId, relative, null)

    internal fun openReadOnly(
        rootId: PortalGrantRootId,
        relative: String,
        provenance: PortalGrantProvenance?,
    ): Capability.ReadFd {
        val root = grantRoots.pinnedRoot(rootId)
        check(runtimeState.lifecycle == ProcessBrokerLifecycle.New || runtimeState.lifecycle == ProcessBrokerLifecycle.Running) {
            "broker is not accepting grants: ${runtimeState.lifecycle}"
        }
        return openGrantedRead(root.directory, relative, provenance, expectedRootIdentity = root.identity)
    }

    internal fun sleep(millis: Int) {
        val buf = byteArrayOf(
            (millis ushr BYTE_SHIFT_3).toByte(),
            (millis ushr BYTE_SHIFT_2).toByte(),
            (millis ushr BYTE_SHIFT_1).toByte(),
            millis.toByte(),
        )
        val _ = call(PortalMethod.Sleep, buf, emptyList())
    }

    @MazewallInternal
    public fun spawnedWorkers(): Int = spawned.get()

    /** Broker-owned diagnostics; these do not contact, alter, or revive a worker. */
    internal val workerPids: List<Long>
        get() = registries.trackedSlots.mapNotNull { slot -> slot.process.takeIf(PortalWorkerLaunchHandle::isAlive)?.brokerPid }.sorted()

    internal fun health(baseline: PortalServiceHealth): PortalServiceHealth {
        val (obs, pids) = synchronized(registries.lifecycleGate) { observationRef.get() to workerPids }
        val cnt = lifecycleCounters.snapshot()
        return baseline
            .copy(cgroupUsage = cgroupUsage, lastWorkerLifecycle = obs.workerLifecycle, workerPids = pids, lastInvocation = obs.invocation)
            .withLifecycleDiagnostics(spawned.get().toLong(), obs.retirementCount, obs.oomKillCount, obs.crashCount, obs.lastCrash)
            .withLifecycleCounters(cnt.standbyHitCount, cnt.standbyMissCount, cnt.scaleFromZeroSpawnCount, cnt.deterministicRecycleCounts)
            .withProtocolViolationCount(obs.protocolViolationCount)
    }

    internal fun registerDeathListener(listener: java.util.function.Consumer<PortalDeathEvent>): AutoCloseable = deathDispatcher.register(listener)

    internal fun asHandle(): PortalBrokerHandle = PortalBrokerHandle(this)

    internal fun diagnostics(): ExecutionDiagnostics {
        val state = when (runtimeState.lifecycle) {
            ProcessBrokerLifecycle.New -> ExecutionDiagnosticState.UNKNOWN
            ProcessBrokerLifecycle.Starting -> ExecutionDiagnosticState.PREPARING
            ProcessBrokerLifecycle.Running -> ExecutionDiagnosticState.READY
            ProcessBrokerLifecycle.Closing -> ExecutionDiagnosticState.DRAINING
            ProcessBrokerLifecycle.Closed -> ExecutionDiagnosticState.CLOSED
            is ProcessBrokerLifecycle.Failed -> ExecutionDiagnosticState.FAILED
        }
        return ExecutionDiagnostics(
            state,
            observationRef.get().generation,
            operations.diagnostics(),
            registries.trackedSlots.count { it.process.isAlive },
            operations.unfinishedInvocations(),
            state == ExecutionDiagnosticState.CLOSED,
        )
    }

    internal val cgroupUsage: List<PortalCgroupUsage>
        get() = registries.trackedSlots.mapNotNull { slot -> slot.direct?.cgroup?.let(cgroupController::sample) }.sortedBy { it.directory }

    internal fun crashIdleWorkerProcess() {
        val slot = idle.poll(limits.callTimeoutMs, TimeUnit.MILLISECONDS) ?: throw PortalCallException("no idle worker to crash")
        slot.process.terminate()
        idle.put(slot)
    }

    internal fun call(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
    ): ByteArray = replies.raw(method, payload, fds, raw = true, decodeReply = { it }) { it }

    internal fun <T> call(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        decodeReply: (ByteArray) -> T,
    ): T = replies.raw(method, payload, fds, raw = false, decodeReply = decodeReply) { it }

    /** Owns the reservation across wire validation and result materialization. */
    @OptIn(MazewallExperimental::class)
    internal inner class ReplyCalls {
        fun <D, T> encoded(
            method: PortalMethod,
            granted: Array<out Capability.ReadFd>,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> D,
            finish: (D) -> T,
        ): T {
            val env = EncodedCallEnv(admission, policy.requestBytes, OWNED_WIRE_COPIES, limits.maxCapabilities, ::newRequestWriter) { runtimeState.lifecycle == ProcessBrokerLifecycle.Running }
            val deadline = PortalInvocationRetirement.deadline(this@ProcessBroker)
            return invokeEncodedWithAuxiliary(env, granted, deadline, encode, { p, f, a, d, l -> callAdmitted(method, p, f, decodeReply, d, l, a) }, finish)
        }

        fun <A, R> submit(
            operation: PortalOperation<*, A, R>,
            arguments: A,
            timeout: java.time.Duration?,
            invoke: (() -> R) -> R,
        ): io.mazewall.enforcer.api.execution.InvocationHandle<R> =
            operations.submitSnapshot({ PortalSnapshotResources(policy.requestBytes.reserve(0L), it) }, timeout, PortalSnapshotResources::retire) { resources ->
                val originals = operation.grants?.invoke(arguments).orEmpty()
                admission.validate(0, originals.size)
                resources.duplicate(originals) { runtimeState.lifecycle != ProcessBrokerLifecycle.Running }
                val writer = newRequestWriter().withCapacityReservation { resources.bytes.expandTo(OWNED_WIRE_COPIES * it.toLong()) }
                operation.encode(writer, arguments)
                val payload = writer.toByteArray()
                resources.bytes.shrinkTo(OWNED_WIRE_COPIES * payload.size.toLong())
                Callable {
                    invoke {
                        val deadline = checkNotNull(PortalInvocationRetirement.deadline(this@ProcessBroker))
                        admission.withReplyLease(raw = false, deadline = deadline) { lease ->
                            val build = try {
                                callAdmitted(operation.method, payload, resources.grants, operation.decode, deadline, lease)
                            } catch (remote: PortalRemoteCallException) {
                                operation.rethrow(remote)
                            }
                            lease.runWithMeter { build() }
                        }
                    }
                }
            }

        fun <D, T> raw(
            method: PortalMethod,
            payload: ByteArray,
            fds: List<Capability.ReadFd>,
            raw: Boolean = false,
            decodeReply: (ByteArray) -> D,
            finish: (D) -> T,
        ): T =
            admission.withAdmission(payload.size, fds.size, PortalInvocationRetirement.deadline(this@ProcessBroker)) { deadline ->
                policy.requestBytes.reserve((OWNED_WIRE_COPIES - 1) * payload.size).retireAfter {
                    admission.withReplyLease(raw = raw, deadline = deadline) { lease ->
                        val decoded = callAdmitted(method, payload, fds, decodeReply, deadline, lease)
                        lease.runWithMeter { finish(decoded) }
                    }
                }
            }

        fun rawInvoke(
            exactWireBytes: Int,
            grants: List<Capability.ReadFd>,
            encode: () -> ByteArray,
        ): ByteArray {
            rejectDuplicateGrants(grants)
            return admission.withAdmission(exactWireBytes, grants.size, PortalInvocationRetirement.deadline(this@ProcessBroker)) { deadline ->
                policy.requestBytes.reserve(OWNED_WIRE_COPIES * exactWireBytes.toLong()).retireAfter { reservation ->
                    val resources = PortalSnapshotResources(reservation, deadline)
                    executeWithSnapshotResources(resources, grants) {
                        admission.withReplyLease(raw = true, deadline = deadline) { replyLease ->
                            val payload = encode()
                            check(payload.size == exactWireBytes) {
                                "raw portal encoded request size ${payload.size} did not match reserved $exactWireBytes bytes"
                            }
                            callAdmitted(PortalInternalMethods.RAW_INVOKE, payload, resources.grants, { it }, deadline, replyLease)
                        }
                    }
                }
            }
        }

        private fun rejectDuplicateGrants(grants: List<Capability.ReadFd>) {
            if (grants.size <= 1) return
            val seen = Collections.newSetFromMap(java.util.IdentityHashMap<Capability.ReadFd, Boolean>())
            for (grant in grants) {
                if (!seen.add(grant)) {
                    throw PortalCallException("duplicate Capability.ReadFd in portal call", PortalInvocationEvidence.NOT_STARTED)
                }
            }
        }

        private fun executeWithSnapshotResources(
            resources: PortalSnapshotResources,
            grants: List<Capability.ReadFd>,
            action: () -> ByteArray,
        ): ByteArray =
            io.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
                action = {
                    duplicateGrantsOrFailClosed(resources, grants)
                    action()
                },
                cleanup = {
                    attempt {
                        val retirement = resources.retire()
                        retirement.failure?.let { throw it }
                        check(retirement.complete) { "failed to retire portal request grants" }
                    }
                },
            )

        private fun duplicateGrantsOrFailClosed(
            resources: PortalSnapshotResources,
            grants: List<Capability.ReadFd>,
        ) {
            try {
                resources.duplicate(grants) { runtimeState.lifecycle != ProcessBrokerLifecycle.Running }
            } catch (unavailable: IllegalStateException) {
                throwGrantNotStarted(unavailable, "portal capability is unavailable")
            } catch (unavailable: MazewallException) {
                throwGrantNotStarted(unavailable, "portal capability is unavailable")
            } catch (io: java.io.IOException) {
                throwGrantNotStarted(io, "portal capability admission failed")
            }
        }

        private fun throwGrantNotStarted(
            cause: Throwable,
            fallbackMessage: String,
        ): Nothing {
            throw PortalCallException(cause.message ?: fallbackMessage, PortalInvocationEvidence.NOT_STARTED, cause)
        }
    }

    @OptIn(MazewallExperimental::class)
    private fun <T> callAdmitted(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        decodeReply: (ByteArray) -> T,
        deadline: Deadline,
        replyLease: io.mazewall.portal.wire.PortalReplyBudget.ReplyLease? = null,
        auxiliary: List<PortalBlob> = emptyList(),
    ): T = callAdmittedFlow(callContext, method, payload, fds, decodeReply, deadline, replyLease, auxiliary)

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture any teardown Throwable without clearing interrupts so lifecycle and close waiters settle.
    @Suppress("TooGenericExceptionCaught")
    override fun close() {
        operations.assertExternalClose()
        val preparation = when (val outcome = prepareClose()) {
            ClosePreparation.AlreadyClosed -> return
            is ClosePreparation.Wait -> {
                awaitBrokerCloseOperation(outcome.operation).raiseIfFailed()
                return
            }
            is ClosePreparation.Execute -> outcome
        }
        val operation = preparation.operation
        val cleanup = ResourceRetirement()
        val failures = mutableListOf<BrokerCleanupFailure>()
        var allRetired = false
        var failure: Throwable? = null
        try {
            allRetired = retireOwnedResources(cleanup, failures, preparation.startupToJoin, operation.deadline)
            failure = cleanup.finishFailure()
            if (failure == null && !allRetired) {
                failure = IncompleteBrokerCleanupException(
                    "ProcessBroker close did not retire every owned resource",
                    failures,
                )
            }
        } catch (unexpected: Throwable) {
            failure = cleanup.finishFailure()?.let { CleanupFailures.merge(it, unexpected) } ?: unexpected
        } finally {
            synchronized(registries.lifecycleGate) {
                val current = runtimeState
                runtimeState = current.copy(
                    lifecycle = ProcessBrokerLifecycleMachine
                        .evaluate(
                            current.lifecycle,
                            if (allRetired && failure == null) ProcessBrokerLifecycleEvent.CleanupSucceeded else ProcessBrokerLifecycleEvent.CleanupFailed("broker cleanup failed"),
                        ).state,
                )
                operation.result.complete(failure?.let(BrokerCloseResult::Failed) ?: BrokerCloseResult.Succeeded)
            }
        }
        failure?.let(::raiseBrokerFailure)
    }

    /** Retires every ownership registry after admission has been closed. */
    private fun retireOwnedResources(
        cleanup: ResourceRetirement,
        failures: MutableList<BrokerCleanupFailure>,
        startupToJoin: CountDownLatch?,
        deadline: Deadline,
    ): Boolean {
        cleanup.attemptStep("operation dispatch shutdown", failures) { operations.stop() }
        cleanup.attemptStep("elastic scaler shutdown", failures) { elasticScaler.stop() }
        cleanup.attemptStep("maintenance shutdown", failures) { workerOwnership.maintenance.shutdownNow() }
        generationCaptures.cancel()
        val maintenanceStopped = awaitMaintenance(workerOwnership.maintenance, logger, deadline)
        multiplexedPool?.stopAll()
        workerOwnership.retireHandoffs(cleanup, failures)
        if (startupToJoin?.count == 1L) {
            registries.provisionalSlots.toList().forEach { slot -> cleanup.attemptStep("provisional worker", failures) { slotDestroyer.destroySlot(slot, deadline) } }
        }
        val startupStopped = awaitBrokerStartup(startupToJoin, deadline)
        recycleCoordinator.drainStandby()
        workerOwnership.retireAllSlots(cleanup, deadline, failures)
        registries.provisionalAttempts.toList().forEach { attempt ->
            cleanup.attemptStep("startup acquisition", failures) { startupRetirement.retireStartupAttempt(attempt, registries.provisionalAttempts, deadline) }
        }
        workerOwnership.retireHandoffs(cleanup, failures)
        val operationsStopped = operations.await(deadline)
        var capturesStopped = false
        cleanup.attemptStep("generation capture ownership", failures) { capturesStopped = generationCaptures.retire(deadline) }
        cleanup.attemptStep("death notification dispatcher shutdown", failures) { deathDispatcher.shutdown() }
        return capturesStopped && operationsStopped && maintenanceStopped && startupStopped && workerOwnership.allOwnedResourcesRetired(cleanup)
    }

    private fun prepareClose(): ClosePreparation =
        synchronized(registries.lifecycleGate) {
            val current = runtimeState
            if (current.lifecycle == ProcessBrokerLifecycle.Closed) return@synchronized ClosePreparation.AlreadyClosed
            if (current.lifecycle == ProcessBrokerLifecycle.Closing) {
                return@synchronized ClosePreparation.Wait((current.transition as BrokerTransition.Closing).operation)
            }
            val next = ProcessBrokerLifecycleMachine.evaluate(current.lifecycle, ProcessBrokerLifecycleEvent.CloseRequested)
            val nextLifecycle = when (next) {
                is ProcessBrokerLifecycleTransition.Advanced -> next.state
                is ProcessBrokerLifecycleTransition.ProtocolViolation -> error(next.reason)
            }
            val startupLatch = (current.transition as? BrokerTransition.Starting)?.completion
            val operation = CloseOperation(Deadline.afterMillis(limits.closeTimeoutMs), CompletableFuture())
            runtimeState = BrokerRuntimeState(nextLifecycle, BrokerTransition.Closing(operation, startupLatch))
            ClosePreparation.Execute(operation, startupLatch)
        }

    private fun spawnWorker(
        deadline: Deadline = Deadline.afterMillis(limits.startupTimeoutMs),
        scaleFromZero: Boolean = false,
        active: () -> Boolean = { runtimeState.lifecycle == ProcessBrokerLifecycle.Running },
    ): AcquiredWorker = spawnWorkerWithJfr(isolationGroup, scaleFromZero) { spawnWorkerFlow(spawnContext, spawnState, deadline, active) }

    private fun rejectFailedAdmission() {
        // The runtime's stateful gate owns the public state-loss outcome.
        if (policy.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) return
        val failed = runtimeState.lifecycle as? ProcessBrokerLifecycle.Failed ?: return
        throw PortalCallException(failed.reason, PortalInvocationEvidence.NOT_STARTED)
    }
}
