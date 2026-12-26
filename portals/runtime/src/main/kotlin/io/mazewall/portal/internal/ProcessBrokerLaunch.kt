package io.mazewall.portal.internal
import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.PreExecLandlockLaunchResult
import io.mazewall.enforcer.api.execution.ExecutionGeneration
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.JvmLaunchPreparation
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import io.mazewall.portal.PortalLaunchProfile
import io.mazewall.portal.PortalRuntimeLimits
import io.mazewall.portal.PortalWorkerLifecycle
import io.mazewall.portal.PortalWorkerLifecycleState
import io.mazewall.portal.PortalWorkerProfile
import io.mazewall.portal.spi.CleanupCollector
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalGenerationCaptures
import io.mazewall.portal.spi.PortalLaunchContract
import io.mazewall.portal.spi.PortalMeasurementBudget
import io.mazewall.portal.spi.PortalParentAuthorization
import io.mazewall.portal.spi.PortalParentResources
import io.mazewall.portal.spi.PortalReadyGate
import io.mazewall.portal.spi.PortalReadyPhase
import io.mazewall.portal.spi.PortalStartupDescriptors
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.spi.PortalWorkerLaunch
import io.mazewall.portal.spi.PortalWorkerReady
import io.mazewall.portal.spi.RawPortalLaunchSpec
import io.mazewall.portal.spi.RawPortalProtocol
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import java.util.logging.Level
import java.util.logging.Logger
import kotlin.concurrent.withLock

internal data class AcquiredWorker(
    val slot: WorkerSlot,
    val startedLifecycle: PortalWorkerLifecycle,
)

internal data class DirectWorkerResources(
    val endpoint: PrivateUnixEndpoint,
    val cgroup: PortalCgroupHandle?,
    val audit: PortalAuditSession?,
)

internal class WorkerSlot(
    val process: PortalWorkerLaunchHandle,
    val channel: PortalChannel,
    server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
    val pump: PortalWorkerOutput,
    val direct: DirectWorkerResources?,
) {
    val retirementLock = ReentrantLock()
    val retired = java.util.concurrent.CompletableFuture<Unit>()

    // Guarded by retirementLock. A completed retry still owes the original failure to the call.
    var retirementFailure: Throwable? = null
    val crash = SlotCrashState()
    val retirement = WorkerRetirementTracker(
        channel = ResourceSlot.Live(ChannelTarget.Bound(channel)),
        server = server?.let { ResourceSlot.Live(it) } ?: ResourceSlot.Retired,
        process = ProcessLifecycle.Running(process),
        cgroup = direct?.cgroup?.let { ResourceSlot.Live(it) } ?: ResourceSlot.Retired,
        pump = ResourceSlot.Live(pump),
    )
    val fullyRetired: Boolean
        get() = retirement.allRetired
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
    return io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
        action = { acquireWorkerResources(context, state, attempt, ep, deadline, active) },
        rollback = { failure -> rollbackSpawnFailure(context, state, attempt, failure) },
    )
}

private fun attachPreparedProcess(
    attempt: StartupAttempt,
    mode: LaunchMode,
    process: PortalWorkerLaunchHandle,
) {
    if (mode is LaunchMode.Isolated) {
        attempt.attachPeer(mode.claim.workerSocket)
    }
    attempt.attachProcess(process)
}

private fun acquireWorkerPeer(
    context: BrokerSpawnContext,
    attempt: StartupAttempt,
    server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
    process: PortalWorkerLaunchHandle,
    ep: PrivateUnixEndpoint?,
    mode: LaunchMode,
    deadline: Deadline,
    active: () -> Boolean,
): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
    if (mode is LaunchMode.Isolated) return mode.claim.workerSocket
    val endpoint = checkNotNull(ep) { "portal worker endpoint missing for non-isolated launch" }
    val accepted = context.handshake.acceptWithin(checkNotNull(server), process, endpoint.path, deadline, active)
    attempt.attachPeer(accepted)
    return accepted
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
    attempt.attachServer(server)
    check(active()) { "portal worker acquisition cancelled" }
    val instanceId = UUID.randomUUID()
    val parentSession = instanceId.toString().replace("-", "")
    val auditCanary = attempt.createAuditCanary(context.policy.audit, instanceId)
    val landlockCanary = if (ep != null && context.preparer.usesPreExecLandlock) attempt.createLandlockCanary(instanceId) else null
    val canaries = WorkerCanaries(auditCanary, landlockCanary)
    val prepared = context.preparer.prepare(ep, instanceId, parentSession, canaries, deadline, active)
    val mode = prepared.mode
    val process = prepared.process
    attachPreparedProcess(attempt, mode, process)
    val cgroup = when (mode) {
        is LaunchMode.Isolated -> null
        is LaunchMode.DirectLegacy, is LaunchMode.DirectPreExec ->
            attempt.attachCgroup(context.cgroupController, context.cgroupRoot, process.brokerPid, context.workerProfile)
    }
    check(active()) { "portal worker acquisition cancelled" }
    val pump = PortalWorkerOutput(process.output)
    attempt.attachPump(pump)
    val peer = acquireWorkerPeer(context, attempt, server, process, ep, mode, deadline, active)
    check(process.isAlive) { "portal worker exited during handshake" }
    check(active()) { "portal worker acquisition cancelled" }
    val preExec = (mode as? LaunchMode.DirectPreExec)?.preExec
    if (preExec != null) {
        PortalPreExecLauncher.verifyDirectWorkerPeerCredentials(peer, process.brokerPid)
    }
    val channel = PortalChannel(peer, context.sockets, context.limits.maxRequestBytes, context.limits.maxResponseBytes, context.limits.maxCapabilities)
    attempt.upgradePeerToChannel(channel)
    val auditRegistration = when (mode) {
        is LaunchMode.Isolated -> null
        is LaunchMode.DirectLegacy -> mode.audit
        is LaunchMode.DirectPreExec -> mode.audit
    }
    val audit = if (auditRegistration != null) {
        checkNotNull(context.policy.audit)
            .watch(prepared.instanceId, process.brokerPid, auditRegistration.group, auditRegistration.canary)
            .also { session ->
                attempt.attachAudit(session)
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
        preExec,
        deadline,
        active,
    )
    audit?.awaitIdentification(deadline)
    auditRegistration?.canary?.let(Files::deleteIfExists)
    preExec?.landlockCanary?.let(::verifyAndDeleteLandlockCanary)
    val directResources = attempt.endpoint?.let { DirectWorkerResources(it, cgroup, audit) }
    val slot = WorkerSlot(process, channel, server, pump, directResources)
    attempt.tryTransfer(active) { state.registries.provisionalSlots.add(slot) }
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

private fun io.mazewall.platform.fd.ResourceRetirement.rollbackSpawnFailure(
    context: BrokerSpawnContext,
    state: BrokerSpawnState,
    attempt: StartupAttempt,
    failure: Throwable,
) {
    val failedLifecycle = PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTUP_FAILED, detail = failure.message?.take(MAX_STARTUP_DIAGNOSTIC_CHARS))
    synchronized(state.registries.lifecycleGate) { state.onFailedLifecycle(failedLifecycle) }
    attempt.finishAcquisition()
    attempt { context.retirement.retireStartupAttempt(attempt, state.registries.provisionalAttempts) }
    attempt.pumpSnapshot()?.let { diagnostics ->
        record(IllegalStateException("portal worker startup diagnostics: $diagnostics"))
    }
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

internal data class AuditRegistration(
    val group: String,
    val canary: Path,
)

internal sealed interface LaunchMode {
    data class Isolated(
        val claim: PortalIsolatedLaunchClaim,
    ) : LaunchMode

    data class DirectLegacy(
        val process: PortalWorkerLaunchHandle,
        val audit: AuditRegistration?,
    ) : LaunchMode

    data class DirectPreExec(
        val process: PortalWorkerLaunchHandle,
        val preExec: PreExecLaunchMetadata,
        val audit: AuditRegistration?,
    ) : LaunchMode
}

internal data class PreparedWorkerLaunch(
    val instanceId: UUID,
    val parentSession: String,
    val mode: LaunchMode,
    val expectedGeneration: PortalWorkerGeneration,
) {
    val process: PortalWorkerLaunchHandle
        get() = when (mode) {
            is LaunchMode.Isolated -> mode.claim.handle
            is LaunchMode.DirectLegacy -> mode.process
            is LaunchMode.DirectPreExec -> mode.process
        }
}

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
        val moduleSplit = if (canaries.landlock != null) PortalWorkerModulePath.requireModuleSplit(classpath) else null
        val guestClasspath = if (moduleSplit != null && rawLaunch == null) moduleSplit.guestClasspath else emptyList()
        val generation = generationCaptures.measure(deadline, active) { budget ->
            PortalWorkerModulePath.measureGeneration(classpath, moduleSplit, guestClasspath, rawLaunch, workerLaunch, budget)
        }
        val group = workerLaunch?.manifests?.firstOrNull()?.isolationGroup
        val mode: LaunchMode
        val expectedGeneration: PortalWorkerGeneration
        val isolatedEndpoint = launchProfile.isolatedEndpoint
        if (isolatedEndpoint != null) {
            val claim = acquireIsolatedLaunch(isolatedEndpoint, generation, parentSession, deadline, active)
            mode = LaunchMode.Isolated(claim)
            expectedGeneration = claim.handle.receipt.generation
        } else {
            val audit = canaries.audit?.let { canary -> AuditRegistration(requireNotNull(group) { "portal audit registration requires a worker group" }, canary) }
            val (process, preExec) = startDirectWorker(
                checkNotNull(endpoint),
                classpath,
                moduleSplit,
                guestClasspath,
                generation,
                group,
                canaries,
                parentSession,
                deadline,
                active,
            )
            mode = if (preExec == null) {
                LaunchMode.DirectLegacy(process, audit)
            } else {
                LaunchMode.DirectPreExec(process, preExec, audit)
            }
            expectedGeneration = generation
        }
        return PreparedWorkerLaunch(
            instanceId = instanceId,
            parentSession = parentSession,
            mode = mode,
            expectedGeneration = expectedGeneration,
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
        return PortalIsolatedLauncherClient.acquire(endpoint, request, deadline).retireAfter { it.claimLaunch() }
    }

    private fun startDirectWorker(
        endpoint: PrivateUnixEndpoint,
        classpath: String,
        moduleSplit: WorkerClasspathSplit?,
        guestClasspath: List<Path>,
        generation: PortalWorkerGeneration,
        group: String?,
        canaries: WorkerCanaries,
        parentSession: String,
        deadline: Deadline,
        active: () -> Boolean,
    ): Pair<PortalWorkerLaunchHandle, PreExecLaunchMetadata?> {
        val preExecArgs = canaries.landlock?.let { listOf("--pre-exec-landlock", "--landlock-canary", it.toString()) }.orEmpty()
        val guestArgs = PortalWorkerModulePath.guestClasspathArgs(guestClasspath)
        val rawArgs =
            rawLaunch
                ?.let { raw ->
                listOf(
                    RawPortalProtocol.RAW_HANDLER_ARG,
                    raw.handlerClassName,
                    RawPortalProtocol.RAW_CLASSPATH_ARG,
                    raw.handlerClasspath.joinToString(File.pathSeparator) { it.toString() },
                )
            }.orEmpty()
        val generationArgs = listOf("--worker-generation", "${generation.inputs}:${generation.manifests}:${generation.runtime}") +
            group?.let { listOf("--worker-group", it) }.orEmpty() +
            workerLaunch
                ?.artifact
                ?.path
                ?.let { listOf("--worker-bundle", it.toString()) }
                .orEmpty()
        val spec =
            PortalWorkerModulePath.childSpec(
                mainArgs = listOf(endpoint.path) +
                    workerProfile.resourceArguments() +
                    listOf("--parent-session", parentSession, "--parent-timeout-ms", limits.startupTimeoutMs.toString(), "--launch-contract", launchContract.argument()) +
                    generationArgs +
                    canaries.audit?.let { listOf("--audit-canary", it.toString()) }.orEmpty() +
                    preExecArgs +
                    guestArgs +
                    rawArgs,
                maxHeap = workerProfile.maxHeapBytes?.toString() ?: "64m",
                classpath = classpath,
                moduleSplit = moduleSplit,
                extraJvmArgs = launchProfile.jvmArgs,
            )
        val landlockCanary = canaries.landlock ?: return launchLegacyWorker(spec, deadline, active) to null
        return launchPreExecWorker(
            spec = spec,
            moduleSplit = checkNotNull(moduleSplit),
            guestClasspath = guestClasspath,
            landlockCanary = landlockCanary,
            hasAudit = canaries.audit != null,
            deadline = deadline,
            active = active,
        )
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
        moduleSplit: WorkerClasspathSplit,
        guestClasspath: List<Path>,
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
                        extraReadOnlyPaths = guestClasspath + rawLaunch?.handlerClasspath.orEmpty(),
                    ).also { launchResult = it }
                    .process
            }
        val resolvedLaunch = checkNotNull(launchResult) { "pre-exec launch did not return Landlock metadata" }
        val metadata =
            PreExecLaunchMetadata(
                landlockCanary = landlockCanary,
                policyBaseline = PortalWorkerReady.preExecBaselineForAbi(resolvedLaunch.landlockAbi),
                resolvedClasspath = moduleSplit.modulePath.joinToString(File.pathSeparator) { it.toString() },
                workerBundle = workerBundle,
            )
        return DirectPortalWorkerLaunch(launchedProcess) to metadata
    }
}

internal class StartupHandshake(
    private val workerProfile: PortalWorkerProfile,
    private val launchContract: PortalLaunchContract,
    private val limits: PortalRuntimeLimits,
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
        channel.sendControl(
            PortalParentAuthorization(
                session = parentSession,
                childPid = process.workerPid,
                launch = launchContract.identity,
                resources = resources,
                isolatedLaunch = process.isolatedIdentity,
                maxRequestBytes = limits.maxRequestBytes,
                maxResponseBytes = limits.maxResponseBytes,
                maxCapabilities = limits.maxCapabilities,
            ).frame(),
            deadline,
        )
        val _ = PortalParentAuthorization.acceptAcknowledgement(
            channel.receiveControl(deadline),
            parentSession,
            process.workerPid,
            launchContract.identity,
            resources,
            process.isolatedIdentity,
            limits.maxRequestBytes,
            limits.maxResponseBytes,
            limits.maxCapabilities,
        )
        val policyBaseline = preExec?.policyBaseline ?: PortalWorkerReady.BASELINE
        val _ = PortalWorkerReady.accept(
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

    fun acceptWithin(
        listener: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        process: PortalWorkerLaunchHandle,
        socketPath: String,
        deadline: Deadline,
        active: () -> Boolean,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        AcceptedSocketHandoff.acceptWithin(
            listener = listener,
            socketPath = socketPath,
            deadline = deadline,
            sockets = sockets,
            label = "portal worker",
            pollSliceMs = BROKER_POLL_SLICE_MS,
            isAlive = { process.isAlive },
            terminate = process::terminate,
            hooks = AcceptedSocketHandoff.AcceptHooks(
                active = active,
                onCreated = acceptedHandoffs::add,
                onClaimed = acceptedHandoffs::remove,
                onRollback = { retirement, handoff -> retirement.attempt { retireHandoff(handoff) } },
                onFinallyTerminated = { handoff -> if (handoff.fullyRetired) acceptedHandoffs.remove(handoff) },
            ),
        )
}

internal class StartupRetirement(
    private val sockets: SocketManager,
    private val cgroups: PortalCgroupController,
    private val logger: Logger,
) {
    @IgnorableReturnValue
    fun retireStartupAttempt(
        attempt: StartupAttempt,
        provisionalAttempts: MutableSet<StartupAttempt>,
        deadline: Deadline? = null,
    ): Boolean =
        attempt.retirementLock.withRetirementDeadlineOrInterrupted(deadline) {
            val finalizeAbsent = when (attempt.phase) {
                AttemptPhase.Transferred -> return@withRetirementDeadlineOrInterrupted true
                is AttemptPhase.Acquiring -> {
                    attempt.requestRetirement()
                    false
                }
                AttemptPhase.Retiring -> true
            }
            val cleanup = CleanupCollector()
            attempt.retirement.retireChannel(cleanup, "provisional worker channel", sockets, deadline, finalizeAbsent)
            attempt.retirement.retireProcess(
                cleanup = cleanup,
                label = "provisional worker process",
                deadline = deadline,
                unreapedMessage = { "provisional portal worker did not exit" },
                finalizeAbsent = finalizeAbsent,
            )
            attempt.retirement.retireCgroup(cleanup, "provisional worker cgroup", cgroups, finalizeAbsent)
            attempt.retirement.retirePump(
                cleanup = cleanup,
                label = "provisional worker output",
                output = attempt.processOutput,
                deadline = deadline,
                unstoppedMessage = { "provisional portal worker output pump did not exit" },
                finalizeAbsent = finalizeAbsent,
            )
            attempt.retirement.retireServer(cleanup, "provisional worker listener", sockets, finalizeAbsent)
            attempt.retirement.retireEndpoint(
                cleanup = cleanup,
                label = "provisional worker",
                audit = attempt.audit,
                auditCanary = attempt.auditCanary,
                landlockCanary = attempt.landlockCanary,
                endpoint = attempt.endpoint,
                finalizeAbsent = finalizeAbsent,
            )
            val outcome = cleanup.outcome()
            outcome.failures.forEach { logger.log(Level.WARNING, "failed to release ${it.resource}", it.cause) }
            if (attempt.fullyRetired) provisionalAttempts.remove(attempt)
            outcome.failureOrNull()?.let { throw it }
            attempt.fullyRetired
        } ?: false
}

internal sealed interface AttemptPhase {
    data class Acquiring(
        val retirementRequested: Boolean = false,
    ) : AttemptPhase

    data object Retiring : AttemptPhase

    data object Transferred : AttemptPhase
}

internal class StartupAttempt(
    val endpoint: PrivateUnixEndpoint?,
) {
    private data class AttemptResources(
        val audit: PortalAuditSession? = null,
        val auditCanary: Path? = null,
        val landlockCanary: Path? = null,
        val processOutput: java.io.InputStream? = null,
        val diagnosticsPump: PortalWorkerOutput? = null,
    )

    val retirementLock = ReentrantLock()
    val retirement = WorkerRetirementTracker()
    var phase: AttemptPhase = AttemptPhase.Acquiring()
        private set
    private var resources = AttemptResources()

    val audit: PortalAuditSession? get() = resources.audit
    val auditCanary: Path? get() = resources.auditCanary
    val landlockCanary: Path? get() = resources.landlockCanary
    val processOutput: java.io.InputStream? get() = resources.processOutput

    val endpointRetired: Boolean
        get() = retirement.endpointRetired
    val fullyRetired: Boolean
        get() = phase is AttemptPhase.Retiring && retirement.allRetired

    fun attachServer(server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?) {
        retirementLock.withLock {
            if (server != null) retirement.attachServer(ResourceSlot.Live(server))
        }
    }

    fun attachProcess(process: PortalWorkerLaunchHandle) {
        retirementLock.withLock {
            resources = resources.copy(processOutput = process.output)
            retirement.attachProcess(ProcessLifecycle.Running(process))
        }
    }

    fun attachPump(pump: PortalWorkerOutput) {
        retirementLock.withLock {
            resources = resources.copy(diagnosticsPump = pump)
            retirement.attachPump(ResourceSlot.Live(pump))
        }
    }

    fun attachPeer(peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        retirementLock.withLock { retirement.attachChannel(ResourceSlot.Live(ChannelTarget.Peer(peer))) }
    }

    fun upgradePeerToChannel(channel: PortalChannel) {
        retirementLock.withLock { retirement.attachChannel(ResourceSlot.Live(ChannelTarget.Bound(channel))) }
    }

    fun attachAudit(session: PortalAuditSession) {
        retirementLock.withLock { resources = resources.copy(audit = session) }
    }

    fun requestRetirement() {
        val current = phase
        if (current is AttemptPhase.Acquiring && !current.retirementRequested) {
            phase = AttemptPhase.Acquiring(retirementRequested = true)
        }
    }

    fun finishAcquisition() {
        retirementLock.withLock {
            if (phase is AttemptPhase.Acquiring) phase = AttemptPhase.Retiring
        }
    }

    fun tryTransfer(
        active: () -> Boolean,
        onTransfer: () -> Unit,
    ) {
        retirementLock.withLock {
            val current = phase
            check(active() && current is AttemptPhase.Acquiring && !current.retirementRequested) {
                "portal worker acquisition cancelled before publication"
            }
            phase = AttemptPhase.Retiring
            onTransfer()
            phase = AttemptPhase.Transferred
        }
    }

    fun pumpSnapshot(): PortalWorkerDiagnostics? = resources.diagnosticsPump?.snapshot()

    internal fun attachAuditCanaryForTest(path: Path) {
        retirementLock.withLock { resources = resources.copy(auditCanary = path) }
    }

    fun createAuditCanary(
        monitor: PortalAuditMonitor?,
        instanceId: UUID,
    ): Path? =
        monitor?.let {
            val owner = checkNotNull(endpoint) { "audit canary requires a broker-owned endpoint" }
            Files.createFile(owner.dir.resolve("audit-$instanceId")).also { path ->
                retirementLock.withLock { resources = resources.copy(auditCanary = path) }
            }
        }

    fun createLandlockCanary(instanceId: UUID): Path {
        val owner = checkNotNull(endpoint) { "landlock canary requires a broker-owned endpoint" }
        return Files.createFile(owner.dir.resolve("landlock-$instanceId")).also { path ->
            retirementLock.withLock { resources = resources.copy(landlockCanary = path) }
        }
    }

    fun attachCgroup(
        controller: PortalCgroupController,
        root: Path?,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle? {
        val attached = controller.attachRequired(root, pid, profile)
        // Retain ownership before verification so rejection can reap the worker and remove its group.
        retirementLock.withLock {
            if (attached != null) retirement.attachCgroup(ResourceSlot.Live(attached))
        }
        profile.maxTasks?.let { controller.verifyTaskCount(checkNotNull(attached), it) }
        return attached
    }
}

private fun requireWorkerClasspath(workerClasspath: String): String {
    require(workerClasspath.isNotBlank()) { "portal worker classpath is required from a verified runtime artifact" }
    return workerClasspath
}
