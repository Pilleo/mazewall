@file:OptIn(MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.internal.BrokerHandleCallHooks
import dev.mazewall.portal.internal.BrokerHandleRegistry
import dev.mazewall.portal.internal.BrokerObservation
import dev.mazewall.portal.internal.BrokerRegistries
import dev.mazewall.portal.internal.BrokerRuntimeState
import dev.mazewall.portal.internal.BrokerSpawnContext
import dev.mazewall.portal.internal.BrokerSpawnState
import dev.mazewall.portal.internal.LazyLinuxSocketManager
import dev.mazewall.portal.internal.MultiplexedPool
import dev.mazewall.portal.internal.OutboundBlobRequest
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalCallAdmission
import dev.mazewall.portal.internal.PortalCgroupController
import dev.mazewall.portal.internal.PortalDeathDispatcher
import dev.mazewall.portal.internal.PortalElasticScaler
import dev.mazewall.portal.internal.PortalLifecycleCounters
import dev.mazewall.portal.internal.PortalOperationOwner
import dev.mazewall.portal.internal.PortalRecycleCoordinator
import dev.mazewall.portal.internal.PortalWorkerLaunchHandle
import dev.mazewall.portal.internal.ProcessBrokerHandleDeps
import dev.mazewall.portal.internal.ProcessBrokerHandleSupport
import dev.mazewall.portal.internal.ProcessBrokerLifecycleCoordinator
import dev.mazewall.portal.internal.ProcessBrokerLifecycleDeps
import dev.mazewall.portal.internal.ProcessBrokerReplyCalls
import dev.mazewall.portal.internal.RealPortalCgroupController
import dev.mazewall.portal.internal.ResolvedCallbackBounds
import dev.mazewall.portal.internal.SlotDestroyer
import dev.mazewall.portal.internal.StartupHandshake
import dev.mazewall.portal.internal.StartupRetirement
import dev.mazewall.portal.internal.UnsupportedDevSocketManager
import dev.mazewall.portal.internal.WorkerLaunchPreparer
import dev.mazewall.portal.internal.WorkerOwnership
import dev.mazewall.portal.internal.WorkerSlot
import dev.mazewall.portal.internal.defaultPortalWorkerClasspath
import dev.mazewall.portal.internal.invokeOutboundBlobFlow
import dev.mazewall.portal.internal.markSlotProtocolViolation
import dev.mazewall.portal.internal.newBrokerCallContext
import dev.mazewall.portal.internal.resolveBrokerIsolationGroup
import dev.mazewall.portal.internal.validateBrokerConfiguration
import dev.mazewall.portal.spi.PortalGenerationCaptures
import dev.mazewall.portal.spi.PortalGrantProvenance
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.spi.openGrantedRead
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalHandleStubFactory
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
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
    internal val limits: PortalRuntimeLimits = PortalRuntimeLimits(),
    sockets: SocketManager = LazyLinuxSocketManager,
    launcher: ProcessLauncher = RealProcessLauncher,
    workerClasspath: String = defaultPortalWorkerClasspath(),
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
        sockets: SocketManager = LazyLinuxSocketManager,
        launcher: ProcessLauncher = RealProcessLauncher,
        workerClasspath: String = defaultPortalWorkerClasspath(),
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
        validateBrokerConfiguration(
            limits = limits,
            workerProfile = workerProfile,
            cgroupRoot = cgroupRoot,
            grantRoots = grantRoots,
            policy = policy,
            workerLaunch = workerLaunch,
            launchProfile = launchProfile,
            preparationMode = launchContract.preparationMode,
        )
    }

    @MazewallInternal
    public companion object {
        // The encoded value (zero-copy wrapped in PortalPayload) and the native write buffer.
        private const val OWNED_WIRE_COPIES = 2L
    }

    private val logger: Logger = Logger.getLogger(ProcessBroker::class.java.name)
    private val cgroupController: PortalCgroupController = RealPortalCgroupController

    private val nextId = AtomicInteger(1)
    internal val idle = ArrayBlockingQueue<WorkerSlot>(limits.workers)
    private val rejectFailedAdmission: () -> Unit = {
        // The runtime's stateful gate owns the public state-loss outcome.
        if (policy.instanceMode != PortalInstanceMode.STATEFUL_SINGLETON) {
            (runtimeState.lifecycle as? ProcessBrokerLifecycle.Failed)?.let { failed ->
                throw PortalCallException(failed.reason, PortalInvocationEvidence.NOT_STARTED)
            }
        }
    }
    private val admission = PortalCallAdmission(limits, policy.replyBytes) {
        rejectFailedAdmission()
        check(runtimeState.lifecycle == ProcessBrokerLifecycle.Running) { "broker not running: ${runtimeState.lifecycle}" }
    }
    internal val operations = PortalOperationOwner(this, limits, admission, rejectFailedAdmission, workerProfile.maxConcurrencyPerWorker)
    private val spawned = AtomicInteger(0)

    /** Every live slot (idle AND checked-out), so [close] can destroy mid-call workers too. */
    internal val registries = BrokerRegistries(
        idle = idle,
        trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
        provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
        provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
        acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
        lifecycleGate = Any(),
    )
    private val effectiveSockets: SocketManager =
        if (sockets === LazyLinuxSocketManager && policy.containmentPolicy == PortalContainmentPolicy.CrossPlatformDevOnly) {
            UnsupportedDevSocketManager
        } else {
            sockets
        }
    private val isolationGroup = resolveBrokerIsolationGroup(workerLaunch, policy)
    private val deathDispatcher = PortalDeathDispatcher(logger)
    private val lifecycleCounters = PortalLifecycleCounters()
    private val startupRetirement = StartupRetirement(effectiveSockets, cgroupController, logger)
    internal val handleRegistry =
        BrokerHandleRegistry(
            limits = limits,
            isolationGroup = isolationGroup,
            logger = logger,
            onEpochRetired = { multiplexedPool?.signalAvailable() },
        )
    private val slotDestroyer = SlotDestroyer(
        effectiveSockets,
        cgroupController,
        registries,
        logger,
        { lifecycle -> observationRef.updateAndGet { it.copy(workerLifecycle = lifecycle, retirementCount = it.retirementCount + 1L) } },
        { report -> observationRef.updateAndGet { it.copy(crashCount = it.crashCount + 1L, oomKillCount = if (report.oomKilled) it.oomKillCount + 1L else it.oomKillCount, lastCrash = report) } },
        isolationGroup,
        onDeathObserved = deathDispatcher::publish,
        onEpochRetired = handleRegistry::retireEpoch,
    )
    internal val workerOwnership: WorkerOwnership = WorkerOwnership(
        policy = policy,
        registries = registries,
        destroyer = slotDestroyer,
        spawnWorkerFn = { lifecycleCoordinator.spawnWorker() },
        getLifecycle = { runtimeState.lifecycle },
        setLifecycle = { next -> runtimeState = runtimeState.copy(lifecycle = next) },
        onStartedLifecycle = { started ->
            observationRef.updateAndGet { it.copy(workerLifecycle = started) }
            multiplexedPool?.signalAvailable()
        },
        logger = logger,
    ).also { it.attachHandleRegistry(handleRegistry) }
    private val startupHandshake = StartupHandshake(
        workerProfile = workerProfile,
        launchContract = launchContract,
        limits = limits,
        sockets = effectiveSockets,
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
        isolationGroup,
    )
    private val spawnContext = BrokerSpawnContext(
        limits = limits,
        sockets = effectiveSockets,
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
    private val recycleCoordinator: PortalRecycleCoordinator =
        PortalRecycleCoordinator(limits, registries, workerOwnership, rejectFailedAdmission, {
            lifecycleCoordinator.spawnWorker()
        }, { runtimeState.lifecycle }, logger, counters = lifecycleCounters).also {
            workerOwnership.attachRecycleCoordinator(it)
            it.attachHandleRegistry(handleRegistry)
        }
    private val elasticScaler: PortalElasticScaler =
        PortalElasticScaler(
            limits,
            registries,
            workerOwnership,
            recycleCoordinator,
            counters = lifecycleCounters,
            spawnFromZeroFn = { lifecycleCoordinator.spawnWorker(scaleFromZero = true) },
            hasActiveHandles = handleRegistry::hasActiveHandles,
        ).also(recycleCoordinator::attachElasticScaler)
    private val protocolViolationHandler: (WorkerSlot, String) -> Unit = { slot, reason ->
        markSlotProtocolViolation(slot, reason)
        val _ = observationRef.updateAndGet { it.copy(protocolViolationCount = it.protocolViolationCount + 1L) }
    }
    private val multiplexedPool: MultiplexedPool? =
        MultiplexedPool.createOrNull(
            workerProfile.maxConcurrencyPerWorker,
            registries,
            workerOwnership,
            slotDestroyer,
            rejectFailedAdmission,
            protocolViolationHandler,
        )
    private val callContext: dev.mazewall.portal.internal.BrokerCallContext =
        newBrokerCallContext(this, policy, nextId, recycleCoordinator::checkoutWorker, workerOwnership, slotDestroyer, multiplexedPool) { timing ->
            observationRef.updateAndGet { it.copy(invocation = timing) }
        }.withReleaseAfterCall(recycleCoordinator::releaseAfterCall)
            .withIsolationGroup(isolationGroup)
            .withProtocolViolationHandler(protocolViolationHandler)
            .withCallbackBounds(ResolvedCallbackBounds.from(limits))
            .withHandleHooks(
                BrokerHandleCallHooks(
                    checkoutPinnedSlot = { epoch, tenant, deadline -> handleSupport.checkoutPinnedSlot(epoch, tenant, deadline) },
                    releaseAfterHandleRelease = recycleCoordinator::releaseAfterHandleRelease,
                    lookupPinnedSlot = { epoch -> handleRegistry.entryForEpoch(epoch)?.slot },
                    isEpochLive = handleRegistry::isEpochLive,
                    tenantOfSlot = recycleCoordinator::tenantOf,
                    isTenantLeasePolicy = limits.recyclePolicy is PortalRecyclePolicy.TenantLease,
                    onMultiplexedPermitReleased = handleRegistry::onSlotReturnedToIdle,
                ),
            )
    private val handleSupport: ProcessBrokerHandleSupport =
        ProcessBrokerHandleSupport(
            ProcessBrokerHandleDeps(
                broker = this,
                limits = limits,
                policy = policy,
                registries = registries,
                admission = admission,
                callContext = callContext,
                workerOwnership = workerOwnership,
                recycleCoordinator = recycleCoordinator,
                handleRegistry = handleRegistry,
                rejectFailedAdmission = rejectFailedAdmission,
                ownedWireCopies = OWNED_WIRE_COPIES,
                newRequestWriter = ::newRequestWriter,
                isBrokerRunning = { runtimeState.lifecycle == ProcessBrokerLifecycle.Running },
                isolationGroup = isolationGroup,
                logger = logger,
            ),
        )
    internal val replies =
        ProcessBrokerReplyCalls(
            broker = this,
            limits = limits,
            policy = policy,
            admission = admission,
            operations = operations,
            callContext = callContext,
            ownedWireCopies = OWNED_WIRE_COPIES,
            newRequestWriter = ::newRequestWriter,
            isBrokerRunning = { runtimeState.lifecycle == ProcessBrokerLifecycle.Running },
        )

    private val observationRef = AtomicReference(BrokerObservation())

    @Volatile private var runtimeState = BrokerRuntimeState()

    private val lifecycleCoordinator: ProcessBrokerLifecycleCoordinator =
        ProcessBrokerLifecycleCoordinator(
            ProcessBrokerLifecycleDeps(
                limits = limits,
                policy = policy,
                registries = registries,
                operations = operations,
                workerOwnership = workerOwnership,
                slotDestroyer = slotDestroyer,
                startupRetirement = startupRetirement,
                recycleCoordinator = recycleCoordinator,
                elasticScaler = elasticScaler,
                handleRegistry = handleRegistry,
                multiplexedPool = multiplexedPool,
                generationCaptures = generationCaptures,
                deathDispatcher = deathDispatcher,
                lifecycleCounters = lifecycleCounters,
                observationRef = observationRef,
                spawned = spawned,
                spawnContext = spawnContext,
                spawnState = spawnState,
                isolationGroup = isolationGroup,
                logger = logger,
                getRuntimeState = { runtimeState },
                setRuntimeState = { next -> runtimeState = next },
            ),
        )

    public fun start() {
        lifecycleCoordinator.start()
    }

    @MazewallInternal
    public fun idleSize(): Int = idle.size

    @MazewallInternal
    public fun lifecycleState(): ProcessBrokerLifecycle = runtimeState.lifecycle

    public fun echo(text: String): String {
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        return replies.raw(PortalMethod.Echo, payload, emptyList(), profile = ReplyBudgetProfile.STRUCTURED, decodeReply = { reply ->
            try {
                dev.mazewall.platform.socket.StrictUtf8
                    .decode(reply)
            } catch (invalid: CharacterCodingException) {
                throw PortalMalformedPayloadException("portal echo reply is not valid UTF-8", cause = invalid)
            }
        }) { it }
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
    ): T = invokeValidated(method, payload, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, decodeReply = decodeReply)

    public override fun <T> invokeValidated(
        method: PortalMethod,
        payload: ByteArray,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        decodeReply: (ByteArray) -> T,
    ): T = replies.raw(method, payload, granted.toList(), profile = replyProfile, decodeReply = decodeReply) { it }

    /** Generated stub entry point. Admission precedes application getters and encoder allocation. */
    public override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = invokeEncoded(method, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, encode = encode, decodeReply = decodeReply)

    public override fun <T> invokeEncoded(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = replies.encoded(method, granted, encode, decodeReply, replyProfile) { it }

    /** Generated entry for DTO replies. Materialization runs inside reply validation before worker release. */
    @MazewallInternal
    public override fun <T> invokeReconstructed(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T =
        if (encode == null) {
            replies.raw(method, ByteArray(0), granted.toList(), profile = ReplyBudgetProfile.STRUCTURED, decodeReply = { decodeReply(it)() }) { it }
        } else {
            replies.encoded(method, granted, encode, { decodeReply(it)() }, ReplyBudgetProfile.STRUCTURED) { it }
        }

    /** Generated entry for outbound PortalBlob returns (memfd on Linux, inline fallback on CrossPlatformDevOnly). */
    @MazewallInternal
    @MazewallExperimental
    public override fun invokeOutboundBlob(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
    ): PortalBlob =
        invokeOutboundBlobFlow(
            callContext,
            policy,
            limits,
            admission,
            OWNED_WIRE_COPIES,
            ::newRequestWriter,
            { runtimeState.lifecycle == ProcessBrokerLifecycle.Running },
            OutboundBlobRequest(method, granted, encode, maxBulkOutputBytes),
        )

    /** Generated entry for RPCs declaring one or more `@PortalCallback` parameters. */
    @MazewallInternal
    public override fun <T> invokeWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: ((PortalRequestWriter) -> Unit)?,
        callbacks: PortalCallbackSpec,
        decodeReply: (ByteArray) -> T,
    ): T =
        if (encode == null) {
            replies.raw(method, ByteArray(0), granted.toList(), profile = replyProfile, decodeReply = decodeReply, callbackSpec = callbacks) { it }
        } else {
            replies.encoded(method, granted, encode, decodeReply, replyProfile, callbackSpec = callbacks) { it }
        }

    /** Generated entry for outbound PortalBlob returns combined with `@PortalCallback` parameters. */
    @MazewallInternal
    @MazewallExperimental
    public override fun invokeOutboundBlobWithCallbacks(
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
        callbacks: PortalCallbackSpec,
    ): PortalBlob =
        invokeOutboundBlobFlow(
            callContext,
            policy,
            limits,
            admission,
            OWNED_WIRE_COPIES,
            ::newRequestWriter,
            { runtimeState.lifecycle == ProcessBrokerLifecycle.Running },
            OutboundBlobRequest(method, granted, encode, maxBulkOutputBytes, callbacks),
        )

    /** Generated entry for opening a `@PortalHandle` bound to the serving worker's epoch. */
    @MazewallInternal
    public override fun <H : AutoCloseable> invokeHandleOpen(
        method: PortalMethod,
        handleTypeId: Int,
        handleContractName: String,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        factory: PortalHandleStubFactory<H>,
    ): H = handleSupport.invokeHandleOpen(method, handleContractName, granted, encode, factory)

    /** Generated entry for a 0-argument `@PortalHandle` RPC pinned to [pin]'s worker epoch. */
    @MazewallInternal
    public override fun <T> invokePinnedValidated(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        decodeReply: (ByteArray) -> T,
    ): T = handleSupport.invokePinnedValidated(pin, method, granted, replyProfile, decodeReply)

    /** Generated entry for an encoded `@PortalHandle` RPC pinned to [pin]'s worker epoch. */
    @MazewallInternal
    public override fun <T> invokePinnedEncoded(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        replyProfile: ReplyBudgetProfile,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T = handleSupport.invokePinnedEncoded(pin, method, granted, replyProfile, encode, decodeReply)

    /** Generated entry for a DTO-returning `@PortalHandle` RPC pinned to [pin]'s worker epoch. */
    @MazewallInternal
    public override fun <T> invokePinnedReconstructed(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T = handleSupport.invokePinnedReconstructed(pin, method, granted, encode, decodeReply)

    /** Generated entry for an outbound `PortalBlob`-returning `@PortalHandle` RPC pinned to [pin]'s worker epoch. */
    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @MazewallInternal
    @MazewallExperimental
    public override fun invokePinnedOutboundBlob(
        pin: PortalHandlePin,
        method: PortalMethod,
        vararg granted: Capability.ReadFd,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
    ): PortalBlob = handleSupport.invokePinnedOutboundBlob(pin, method, granted, encode, maxBulkOutputBytes)

    /** Creates a bounded request writer honoring this broker's configured request payload limit. */
    public fun newRequestWriter(): PortalRequestWriter = PortalRequestWriter(maxBytes = limits.maxRequestBytes)

    public fun checksum(fd: Capability.ReadFd): Int =
        replies.raw(PortalMethod.Checksum, ByteArray(0), listOf(fd), profile = ReplyBudgetProfile.FLAT_SCALAR, decodeReply = { payload ->
            if (payload.size != Int.SIZE_BYTES) {
                throw PortalMalformedPayloadException("checksum must be ${Int.SIZE_BYTES} bytes, got ${payload.size}")
            }
            ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN).int
        }) { it }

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

    @MazewallInternal
    public fun spawnedWorkers(): Int = spawned.get()

    /** Broker-owned diagnostics; these do not contact, alter, or revive a worker. */
    internal val workerPids: List<Long>
        get() = registries.trackedSlots.mapNotNull { slot -> slot.process.takeIf(PortalWorkerLaunchHandle::isAlive)?.brokerPid }.sorted()

    internal fun health(baseline: PortalServiceHealth): PortalServiceHealth = lifecycleCoordinator.buildHealth(baseline, { workerPids }, cgroupUsage)

    internal fun registerDeathListener(listener: java.util.function.Consumer<PortalDeathEvent>): AutoCloseable = deathDispatcher.register(listener)

    internal fun asHandle(): PortalBrokerHandle = PortalBrokerHandle(this)

    internal fun diagnostics(): ExecutionDiagnostics = lifecycleCoordinator.buildDiagnostics()

    internal val cgroupUsage: List<PortalCgroupUsage>
        get() = registries.trackedSlots.mapNotNull { slot -> slot.direct?.cgroup?.let(cgroupController::sample) }.sortedBy { it.directory }

    internal fun call(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
    ): ByteArray = replies.raw(method, payload, fds, profile = ReplyBudgetProfile.RAW, decodeReply = { it }) { it }

    override fun close() {
        lifecycleCoordinator.close()
    }
}
