package io.mazewall.portal

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.PreExecLandlockLaunchResult
import io.mazewall.enforcer.api.execution.ExecutionGeneration
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.JvmLaunchPreparation
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import java.util.logging.Level
import java.util.logging.Logger
import kotlin.concurrent.withLock

internal data class AcquiredWorker(
    val slot: WorkerSlot,
    val startedLifecycle: PortalWorkerLifecycle,
)

internal class WorkerSlot(
    val process: PortalWorkerLaunchHandle,
    val channel: PortalChannel,
    val endpoint: PrivateUnixEndpoint?,
    val server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
    val pump: PortalWorkerOutput,
    val cgroup: PortalCgroupHandle?,
    val audit: PortalAuditSession?,
) {
    val retirementLock = ReentrantLock()
    val retired = java.util.concurrent.CompletableFuture<Unit>()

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

internal class BrokerSpawnContext(
    val limits: PortalRuntimeLimits,
    val sockets: SocketManager,
    val policy: PortalBrokerPolicy,
    val launchProfile: PortalLaunchProfile,
    val workerProfile: PortalWorkerProfile,
    val cgroupRoot: Path?,
    val cgroupController: PortalCgroupController,
    val preparer: WorkerLaunchPreparer,
    val handshake: StartupHandshake,
    val retirement: StartupRetirement,
)

internal class BrokerSpawnState(
    val registries: BrokerRegistries,
    val spawned: AtomicInteger,
    val logger: Logger,
    val onGeneration: (ExecutionGeneration) -> Unit,
    val onFailedLifecycle: (PortalWorkerLifecycle) -> Unit,
)

@Suppress("TooGenericExceptionCaught") // Provisional ownership must roll back on every startup failure.
internal fun spawnWorkerFlow(
    context: BrokerSpawnContext,
    state: BrokerSpawnState,
    deadline: Deadline,
    active: () -> Boolean,
): AcquiredWorker {
    ContainmentChildLaunch.requireUnfiltered("Portal worker")
    val ep = if (context.launchProfile.isolatedEndpoint == null) {
        PrivateUnixEndpoint.create(context.preparer.launcher, "mazewall-portal-", "portal.sock")
    } else {
        null
    }
    val attempt = StartupAttempt(ep)
    state.registries.provisionalAttempts.add(attempt)
    return try {
        acquireWorkerResources(context, state, attempt, ep, deadline, active)
    } catch (failure: Throwable) {
        handleSpawnFailure(context, state, attempt, failure)
    }
}

private fun acquireWorkerResources(
    context: BrokerSpawnContext,
    state: BrokerSpawnState,
    attempt: StartupAttempt,
    ep: PrivateUnixEndpoint?,
    deadline: Deadline,
    active: () -> Boolean,
): AcquiredWorker {
    check(active()) { "portal worker acquisition cancelled" }
    val server = ep?.let { context.sockets.createUnixServer(it.path) }
    attempt.retirementLock.withLock { attempt.server = server }
    check(active()) { "portal worker acquisition cancelled" }
    val instanceId = UUID.randomUUID()
    val parentSession = instanceId.toString().replace("-", "")
    val auditCanary = attempt.createAuditCanary(context.policy.audit, instanceId)
    val landlockCanary = if (ep != null && context.preparer.usesPreExecLandlock) attempt.createLandlockCanary(instanceId) else null
    val canaries = WorkerCanaries(auditCanary, landlockCanary)
    val prepared = context.preparer.prepare(ep, instanceId, parentSession, canaries, deadline, active)
    val process = prepared.process
    attempt.retirementLock.withLock { attempt.process = process }
    val cgroup = if (prepared.isolated == null) {
        attempt.attachCgroup(context.cgroupController, context.cgroupRoot, process.brokerPid, context.workerProfile)
    } else {
        null
    }
    check(active()) { "portal worker acquisition cancelled" }
    val pump = PortalWorkerOutput(process.output)
    attempt.retirementLock.withLock { attempt.pump = pump }
    val peer = prepared.isolated?.workerSocket
        ?: context.handshake.acceptWithin(checkNotNull(server), process, checkNotNull(ep).path, deadline, active)
    attempt.retirementLock.withLock { attempt.peer = peer }
    check(process.isAlive) { "portal worker exited during handshake" }
    check(active()) { "portal worker acquisition cancelled" }
    if (prepared.preExec != null) {
        PortalPreExecLauncher.verifyDirectWorkerPeerCredentials(peer, process.brokerPid)
    }
    val channel = PortalChannel(peer, context.sockets, context.limits.maxRequestBytes, context.limits.maxResponseBytes, context.limits.maxCapabilities)
    attempt.retirementLock.withLock {
        attempt.channel = channel
        attempt.peer = null
    }
    val audit = if (prepared.canary != null) {
        checkNotNull(context.policy.audit)
            .watch(prepared.instanceId, process.brokerPid, requireNotNull(prepared.group), prepared.canary)
            .also { session ->
                attempt.retirementLock.withLock { attempt.audit = session }
                session.awaitWatch(deadline)
            }
    } else {
        null
    }
    context.handshake.authorizeAndAwaitReady(
        process,
        channel,
        prepared.parentSession,
        prepared.expectedGeneration,
        prepared.preExec,
        deadline,
        active,
    )
    audit?.awaitIdentification(deadline)
    prepared.canary?.let(Files::deleteIfExists)
    prepared.preExec?.landlockCanary?.let(::verifyAndDeleteLandlockCanary)
    val slot = WorkerSlot(process, channel, attempt.endpoint, server, pump, cgroup, audit)
    attempt.retirementLock.withLock {
        check(active() && !attempt.retirementRequested) { "portal worker acquisition cancelled before publication" }
        attempt.acquisitionFinished = true
        state.registries.provisionalSlots.add(slot)
        attempt.transferred = true
    }
    state.spawned.incrementAndGet()
    val gen = prepared.expectedGeneration
    state.onGeneration(ExecutionGeneration.PortalInputs(gen.inputs, gen.manifests, gen.runtime))
    state.registries.provisionalAttempts.remove(attempt)
    return AcquiredWorker(slot, PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, process.brokerPid))
}

private fun verifyAndDeleteLandlockCanary(canaryPath: Path) {
    check(Files.size(canaryPath) == 0L) { "portal pre-exec Landlock canary was unexpectedly modified" }
    Files.deleteIfExists(canaryPath)
}

private const val MAX_STARTUP_DIAGNOSTIC_CHARS = 1_024

private fun handleSpawnFailure(
    context: BrokerSpawnContext,
    state: BrokerSpawnState,
    attempt: StartupAttempt,
    failure: Throwable,
): Nothing {
    val failedLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTUP_FAILED, detail = failure.message?.take(MAX_STARTUP_DIAGNOSTIC_CHARS))
    synchronized(state.registries.lifecycleGate) { state.onFailedLifecycle(failedLifecycle) }
    attempt.retirementLock.withLock { attempt.acquisitionFinished = true }
    val retirement = io.mazewall.platform.fd
        .ResourceRetirement()
    retirement.record(failure)
    retirement.attempt { context.retirement.retireStartupAttempt(attempt, state.registries.provisionalAttempts) }
    attempt.pump?.snapshot()?.let { diagnostics ->
        retirement.record(IllegalStateException("portal worker startup diagnostics: $diagnostics"))
    }
    retirement.finish()
    throw failure
}

internal data class WorkerCanaries(
    val audit: Path?,
    val landlock: Path?,
)

internal data class PreExecLaunchMetadata(
    val landlockCanary: Path,
    val policyBaseline: String,
    val resolvedClasspath: String,
    val workerBundle: Path?,
)

internal data class PreparedWorkerLaunch(
    val instanceId: UUID,
    val parentSession: String,
    val group: String?,
    val canary: Path?,
    val isolated: PortalIsolatedLaunchClaim?,
    val process: PortalWorkerLaunchHandle,
    val expectedGeneration: PortalWorkerGeneration,
    val preExec: PreExecLaunchMetadata? = null,
)

internal class WorkerLaunchPreparer(
    private val workerClasspath: String,
    private val workerLaunch: PortalWorkerLaunch?,
    private val workerProfile: PortalWorkerProfile,
    private val launchProfile: PortalLaunchProfile,
    private val launchContract: PortalLaunchContract,
    private val limits: PortalRuntimeLimits,
    private val generationCaptures: PortalGenerationCaptures,
    val launcher: ProcessLauncher,
    private val rawLaunch: RawPortalLaunchSpec? = null,
) {
    val usesPreExecLandlock: Boolean
        get() = launcher === RealProcessLauncher && launchProfile.isolatedEndpoint == null

    fun prepare(
        endpoint: PrivateUnixEndpoint?,
        instanceId: UUID,
        parentSession: String,
        canaries: WorkerCanaries,
        deadline: Deadline,
        active: () -> Boolean,
    ): PreparedWorkerLaunch {
        val classpath = requireWorkerClasspath(workerClasspath)
        val generation = generationCaptures.measure(deadline, active) { budget ->
            if (rawLaunch != null) {
                PortalWorkerGeneration.captureRaw(classpath, rawLaunch.handlerClassName, rawLaunch.handlerClasspath, budget)
            } else {
                (workerLaunch?.measurement ?: PortalGenerationMeasurement.Actual).measure(classpath, workerLaunch, budget)
            }
        }
        val group = workerLaunch?.manifests?.firstOrNull()?.isolationGroup
        val isolated = launchProfile.isolatedEndpoint?.let {
            acquireIsolatedLaunch(it, generation, parentSession, deadline, active)
        }
        val (process, preExec) =
            if (isolated != null) {
                isolated.handle to null
            } else {
                startDirectWorker(
                    checkNotNull(endpoint),
                    classpath,
                    generation,
                    group,
                    canaries,
                    parentSession,
                    deadline,
                    active,
                )
            }
        return PreparedWorkerLaunch(
            instanceId,
            parentSession,
            group,
            canaries.audit,
            isolated,
            process,
            isolated?.handle?.receipt?.generation ?: generation,
            preExec,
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
        val request = PortalIsolatedLaunchRequest(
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
        canaries: WorkerCanaries,
        parentSession: String,
        deadline: Deadline,
        active: () -> Boolean,
    ): Pair<PortalWorkerLaunchHandle, PreExecLaunchMetadata?> {
        val preExecArgs = canaries.landlock?.let { listOf("--pre-exec-landlock", "--landlock-canary", it.toString()) }.orEmpty()
        val rawArgs =
            rawLaunch
                ?.let { raw ->
                listOf(
                    RawPortalProtocol.RAW_HANDLER_ARG,
                    raw.handlerClassName,
                    RawPortalProtocol.RAW_CLASSPATH_ARG,
                    raw.handlerClasspath.joinToString(java.io.File.pathSeparator) { it.toString() },
                )
            }.orEmpty()
        val generationArgs = listOf("--worker-generation", "${generation.inputs}:${generation.manifests}:${generation.runtime}") +
            group?.let { listOf("--worker-group", it) }.orEmpty() +
            workerLaunch
                ?.artifact
                ?.path
                ?.let { listOf("--worker-bundle", it.toString()) }
                .orEmpty()
        val spec = JvmChildSpec(
            mainClass = "io.mazewall.portal.worker.PortalWorkerMain",
            mainArgs = listOf(endpoint.path) +
                workerProfile.resourceArguments() +
                listOf("--parent-session", parentSession, "--parent-timeout-ms", limits.startupTimeoutMs.toString(), "--launch-contract", launchContract.argument()) +
                generationArgs +
                canaries.audit?.let { listOf("--audit-canary", it.toString()) }.orEmpty() +
                preExecArgs +
                rawArgs,
            maxHeap = workerProfile.maxHeapBytes?.toString() ?: "64m",
            javaAgents = JavaAgentSelection.None,
            classpath = classpath,
            extraJvmArgs = launchProfile.jvmArgs,
        )
        val landlockCanary = canaries.landlock ?: return launchLegacyWorker(spec, deadline, active) to null
        return launchPreExecWorker(spec, classpath, landlockCanary, hasAudit = canaries.audit != null, deadline, active)
    }

    private fun launchLegacyWorker(
        spec: JvmChildSpec,
        deadline: Deadline,
        active: () -> Boolean,
    ): PortalWorkerLaunchHandle =
        DirectPortalWorkerLaunch(
            ContainmentChildLaunch.startUnfiltered("Portal worker") {
                PortalMeasurementBudget(deadline, active).check()
                JvmChildProcess.start(launcher, spec, preparation = launchProfile.preparation ?: JvmLaunchPreparation {})
            },
        )

    private fun launchPreExecWorker(
        spec: JvmChildSpec,
        classpath: String,
        landlockCanary: Path,
        hasAudit: Boolean,
        deadline: Deadline,
        active: () -> Boolean,
    ): Pair<PortalWorkerLaunchHandle, PreExecLaunchMetadata> {
        val workerBundle = workerLaunch?.artifact?.path
        var launchResult: PreExecLandlockLaunchResult? = null
        val launchedProcess =
            ContainmentChildLaunch.startUnfiltered("Portal worker") {
                PortalMeasurementBudget(deadline, active).check()
                PortalPreExecLauncher
                    .startPreExecDirectWorker(
                        spec = spec,
                        preparation = launchProfile.preparation,
                        workerBundle = workerBundle,
                        logNewExec = hasAudit,
                        extraReadOnlyPaths = rawLaunch?.handlerClasspath.orEmpty(),
                    ).also { launchResult = it }
                    .process
            }
        val resolvedLaunch = checkNotNull(launchResult) { "pre-exec launch did not return Landlock metadata" }
        val metadata =
            PreExecLaunchMetadata(
                landlockCanary = landlockCanary,
                policyBaseline = PortalWorkerReady.preExecBaselineForAbi(resolvedLaunch.landlockAbi),
                resolvedClasspath = classpath,
                workerBundle = workerBundle,
            )
        return DirectPortalWorkerLaunch(launchedProcess) to metadata
    }
}

internal class StartupHandshake(
    private val workerProfile: PortalWorkerProfile,
    private val launchContract: PortalLaunchContract,
    private val sockets: SocketManager,
    private val acceptedHandoffs: MutableSet<AcceptedSocketHandoff>,
    private val retireHandoff: (AcceptedSocketHandoff) -> Unit,
) {
    fun authorizeAndAwaitReady(
        process: PortalWorkerLaunchHandle,
        channel: PortalChannel,
        parentSession: String,
        generation: PortalWorkerGeneration,
        preExec: PreExecLaunchMetadata?,
        deadline: Deadline,
        active: () -> Boolean,
    ) {
        check(active()) { "portal worker acquisition cancelled before parent authorization" }
        val resources = measureAuthorizationResources(process, preExec)
        PortalMeasurementBudget(deadline, active).check()
        channel.sendControl(PortalParentAuthorization(parentSession, process.workerPid, launchContract.identity, resources, process.isolatedIdentity).frame(), deadline)
        PortalParentAuthorization.acceptAcknowledgement(
            channel.receiveControl(deadline),
            parentSession,
            process.workerPid,
            launchContract.identity,
            resources,
            process.isolatedIdentity,
        )
        val policyBaseline = preExec?.policyBaseline ?: PortalWorkerReady.BASELINE
        PortalWorkerReady.accept(
            channel.receiveControl(deadline),
            PortalWorkerReady(parentSession, process.workerPid, generation, launchContract.identity, resources, process.isolatedIdentity, policyBaseline),
        )
        check(PortalReadyGate.evaluate(PortalReadyPhase.WAITING, true, active(), deadline.remainingMillis() > 0) == PortalReadyPhase.READY) {
            "portal worker ready after startup cancellation or deadline"
        }
        check(process.isAlive) { "portal worker exited during readiness handshake" }
        check(active()) { "portal worker acquisition cancelled" }
    }

    private fun measureAuthorizationResources(
        process: PortalWorkerLaunchHandle,
        preExec: PreExecLaunchMetadata?,
    ): String {
        if (process.isolatedIdentity == null) {
            launchContract.checkDescriptors(process.brokerPid)
            launchContract.checkStdio(process.brokerPid)
        }
        if (preExec != null) {
            if (launchContract.requiresStrictDescriptors) {
                PortalStartupDescriptors.checkBrokerObserved(process.brokerPid, preExec.resolvedClasspath, preExec.workerBundle)
            }
            return PortalParentResources.measureBrokerPreExec(
                process.brokerPid,
                workerProfile.requiresCgroup,
                workerProfile.resources.maxOpenFiles,
            )
        }
        return PortalParentResources.measure(
            process.brokerPid,
            workerProfile.requiresCgroup || process.isolatedIdentity != null,
            workerProfile.resources.maxOpenFiles,
        )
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
                    throw abandon(handoff, accepted, process, socketPath, failure)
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
        accepted: Future<*>,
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
        accepted: Future<*>,
        remaining: Int,
    ) {
        try {
            accepted.get(minOf(remaining, BROKER_POLL_SLICE_MS).toLong(), TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            return
        } catch (failed: ExecutionException) {
            throw (failed.cause ?: failed)
        }
    }

    private fun abandon(
        handoff: AcceptedSocketHandoff,
        accepted: Future<*>,
        process: PortalWorkerLaunchHandle,
        socketPath: String,
        failure: Throwable,
    ): Throwable {
        val retirement = io.mazewall.platform.fd
            .ResourceRetirement()
        retirement.record(failure)
        retirement.attempt { handoff.cancel() }
        process.terminate()
        try {
            java.nio.channels.SocketChannel
                .open(java.net.UnixDomainSocketAddress.of(socketPath))
                .use { }
        } catch (pokeFailure: java.io.IOException) {
            retirement.record(pokeFailure)
        }
        accepted.cancel(true)
        retireHandoff(handoff)
        return checkNotNull(retirement.finishFailure())
    }
}

internal class StartupRetirement(
    private val sockets: SocketManager,
    private val cgroups: PortalCgroupController,
    private val logger: Logger,
) {
    fun retireStartupAttempt(
        attempt: StartupAttempt,
        provisionalAttempts: MutableSet<StartupAttempt>,
        deadline: Deadline? = null,
    ): Boolean =
        attempt.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            if (attempt.transferred) return@withRetirementDeadlineOrInterrupted true
            attempt.retirementRequested = true
            val cleanup = CleanupCollector()
            retireChannel(attempt, cleanup, deadline)
            retireProcess(attempt, cleanup, deadline)
            retireCgroup(attempt, cleanup)
            retirePump(attempt, cleanup, deadline)
            retireServer(attempt, cleanup)
            retireEndpoint(attempt, cleanup)
            val outcome = cleanup.outcome()
            outcome.failures.forEach { logger.log(Level.WARNING, "failed to release ${it.resource}", it.cause) }
            if (attempt.fullyRetired) provisionalAttempts.remove(attempt)
            outcome.failureOrNull()?.let { throw it }
            attempt.fullyRetired
        } ?: false

    private fun retireChannel(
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
        WorkerResourceRetirement.retireChannel(cleanup, "provisional worker channel", action) { attempt.channelRetired = true }
    }

    private fun retireProcess(
        attempt: StartupAttempt,
        cleanup: CleanupCollector,
        deadline: Deadline?,
    ) {
        val process = attempt.process
        if (process == null) {
            if (!attempt.processDestroyed && attempt.acquisitionFinished) {
                attempt.processDestroyed = true
                attempt.processReaped = true
            }
            return
        }
        WorkerResourceRetirement.retireProcess(
            cleanup = cleanup,
            label = "provisional worker process",
            process = process,
            deadline = deadline,
            isDestroyed = { attempt.processDestroyed },
            markDestroyed = { attempt.processDestroyed = true },
            isReaped = { attempt.processReaped },
            markReaped = { attempt.processReaped = it },
            unreapedMessage = { "provisional portal worker did not exit" },
        )
    }

    private fun retireCgroup(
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
        WorkerResourceRetirement.retireCgroup(cleanup, "provisional worker cgroup", cgroups, cgroup) {
            attempt.cgroupRetired = true
        }
    }

    private fun retirePump(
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
        WorkerResourceRetirement.retirePump(
            cleanup = cleanup,
            label = "provisional worker output",
            output = attempt.process?.output,
            pump = pump,
            deadline = deadline,
            unstoppedMessage = { "provisional portal worker output pump did not exit" },
        ) { attempt.pumpRetired = it }
    }

    private fun retireServer(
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
        WorkerResourceRetirement.retireServer(cleanup, "provisional worker listener", sockets, server) {
            attempt.serverRetired = true
        }
    }

    private fun retireEndpoint(
        attempt: StartupAttempt,
        cleanup: CleanupCollector,
    ) {
        if (attempt.endpointRetired) return
        // Do not close the endpoint or mark it retired while acquisition may still publish audit/canary handles.
        if (!attempt.acquisitionFinished) {
            attempt.audit?.let { session -> cleanup.attempt("provisional worker audit session") { session.close() } }
            return
        }
        if (
            WorkerResourceRetirement.retireEndpointResources(
                cleanup = cleanup,
                label = "provisional worker",
                audit = attempt.audit,
                auditCanary = attempt.auditCanary,
                landlockCanary = attempt.landlockCanary,
                endpoint = attempt.endpoint,
            )
        ) {
            attempt.endpointRetired = true
        }
    }
}

internal class StartupAttempt(
    val endpoint: PrivateUnixEndpoint?,
) {
    val retirementLock = ReentrantLock()
    var audit: PortalAuditSession? = null
    var auditCanary: Path? = null
    var landlockCanary: Path? = null
    var server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
    var process: PortalWorkerLaunchHandle? = null

    fun createAuditCanary(
        monitor: PortalAuditMonitor?,
        instanceId: UUID,
    ): Path? =
        monitor?.let {
            val owner = checkNotNull(endpoint) { "audit canary requires a broker-owned endpoint" }
            Files.createFile(owner.dir.resolve("audit-$instanceId")).also { path ->
                retirementLock.withLock { auditCanary = path }
            }
        }

    fun createLandlockCanary(instanceId: UUID): Path {
        val owner = checkNotNull(endpoint) { "landlock canary requires a broker-owned endpoint" }
        return Files.createFile(owner.dir.resolve("landlock-$instanceId")).also { path ->
            retirementLock.withLock { landlockCanary = path }
        }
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
        get() = acquisitionFinished && channelRetired && serverRetired && processDestroyed && processReaped && cgroupRetired && pumpRetired && endpointRetired

    fun attachCgroup(
        controller: PortalCgroupController,
        root: Path?,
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

private fun requireWorkerClasspath(workerClasspath: String): String {
    require(workerClasspath.isNotBlank()) { "portal worker classpath is required from a verified runtime artifact" }
    return workerClasspath
}

@Suppress("InstanceOfCheckForException") // Cleanup aggregation deliberately promotes fatal failures.
internal fun throwWithCleanupFailure(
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
