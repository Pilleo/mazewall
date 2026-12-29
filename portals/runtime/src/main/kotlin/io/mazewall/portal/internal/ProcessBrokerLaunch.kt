package io.mazewall.portal.internal
import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.PreExecLandlockLaunchResult
import io.mazewall.enforcer.api.execution.ExecutionGeneration
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.JvmLaunchPreparation
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import io.mazewall.portal.PortalDescriptorIdentity
import io.mazewall.portal.PortalLaunchProfile
import io.mazewall.portal.PortalNativeImageSpec
import io.mazewall.portal.PortalRuntimeLimits
import io.mazewall.portal.PortalScratchPolicy
import io.mazewall.portal.PortalSealedSpawner
import io.mazewall.portal.PortalSealedSpawnerLaunchClaim
import io.mazewall.portal.PortalWorkerLifecycle
import io.mazewall.portal.PortalWorkerLifecycleState
import io.mazewall.portal.PortalWorkerProfile
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalGenerationCaptures
import io.mazewall.portal.spi.PortalLaunchContract
import io.mazewall.portal.spi.PortalMeasurementBudget
import io.mazewall.portal.spi.PortalParentAuthorization
import io.mazewall.portal.spi.PortalParentResources
import io.mazewall.portal.spi.PortalReadyGate
import io.mazewall.portal.spi.PortalReadyPhase
import io.mazewall.portal.spi.PortalStartupDescriptors
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.spi.PortalWorkerLaunch
import io.mazewall.portal.spi.PortalWorkerLaunchSecurity
import io.mazewall.portal.spi.PortalWorkerReady
import io.mazewall.portal.spi.RawPortalLaunchSpec
import io.mazewall.portal.spi.RuntimePortalLaunchSpec
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import java.util.logging.Logger

@OptIn(MazewallExperimental::class)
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
) {
    val sealedSpawner: PortalSealedSpawner? get() = preparer.sealedSpawner
}

internal class BrokerSpawnState(
    val registries: BrokerRegistries,
    val spawned: AtomicInteger,
    val logger: Logger,
    val onGeneration: (ExecutionGeneration) -> Unit,
    val onFailedLifecycle: (PortalWorkerLifecycle) -> Unit,
)

@OptIn(MazewallExperimental::class)
internal fun spawnWorkerFlow(
    context: BrokerSpawnContext,
    state: BrokerSpawnState,
    deadline: Deadline,
    active: () -> Boolean,
): AcquiredWorker {
    if (context.launchProfile.isolatedEndpoint == null && context.sealedSpawner == null) {
        ContainmentChildLaunch.requireUnfiltered("Portal worker")
    }
    val ep =
        if (context.launchProfile.isolatedEndpoint == null && context.sealedSpawner == null) {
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
    when (mode) {
        is LaunchMode.Isolated -> attempt.attachPeer(mode.claim.workerSocket)
        is LaunchMode.SealedSpawnerFd3 -> attempt.attachPeer(mode.claim.workerSocket)
        is LaunchMode.NativeImageFd3 -> attempt.attachPeer(mode.brokerSocket)
        is LaunchMode.DirectLegacy, is LaunchMode.DirectPreExec -> Unit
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
): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
    when (mode) {
        is LaunchMode.Isolated -> mode.claim.workerSocket
        is LaunchMode.SealedSpawnerFd3 -> mode.claim.workerSocket
        is LaunchMode.NativeImageFd3 -> mode.brokerSocket
        is LaunchMode.DirectLegacy, is LaunchMode.DirectPreExec -> {
            val endpoint = checkNotNull(ep) { "portal worker endpoint missing for non-isolated launch" }
            val accepted = context.handshake.acceptWithin(checkNotNull(server), process, endpoint.path, deadline, active)
            attempt.attachPeer(accepted)
            accepted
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
    val server = if (context.policy.nativeImage != null) null else ep?.let { context.sockets.createUnixServer(it.path) }
    attempt.attachServer(server)
    check(active()) { "portal worker acquisition cancelled" }
    val instanceId = UUID.randomUUID()
    val parentSession = instanceId.toString().replace("-", "")
    val auditCanary = attempt.createAuditCanary(context.policy.audit, instanceId)
    val landlockCanary = if (ep != null && context.preparer.usesPreExecLandlock) attempt.createLandlockCanary(instanceId) else null
    val scratchDir = prepareWorkerScratchDir(context, attempt, ep)
    val nativeLibBundle = PortalNativeLibraryBundle.prepareForSpawn(context, attempt, ep)
    val canaries = WorkerCanaries(auditCanary, landlockCanary, scratchDir, nativeLibBundle)
    val prepared = context.preparer.prepare(ep, instanceId, parentSession, canaries, deadline, active)
    val mode = prepared.mode
    val process = prepared.process
    attachPreparedProcess(attempt, mode, process)
    val cgroup = when (mode) {
        is LaunchMode.Isolated, is LaunchMode.SealedSpawnerFd3 -> null
        is LaunchMode.DirectLegacy, is LaunchMode.DirectPreExec, is LaunchMode.NativeImageFd3 ->
            attempt.attachCgroup(context.cgroupController, context.cgroupRoot, process.brokerPid, context.workerProfile)
    }
    check(active()) { "portal worker acquisition cancelled" }
    val auditRegistration = when (mode) {
        is LaunchMode.Isolated, is LaunchMode.SealedSpawnerFd3 -> null
        is LaunchMode.DirectLegacy -> mode.audit
        is LaunchMode.DirectPreExec -> mode.audit
        is LaunchMode.NativeImageFd3 -> mode.audit
    }
    val genStamp = "${prepared.expectedGeneration.inputs}:${prepared.expectedGeneration.manifests}:${prepared.expectedGeneration.runtime}"
    val pump = PortalWorkerOutput(
        input = process.output,
        logSink = context.policy.logSink,
        group = auditRegistration?.group.orEmpty(),
        workerPid = process.brokerPid,
        generation = genStamp,
    )
    attempt.attachPump(pump)
    val peer = acquireWorkerPeer(context, attempt, server, process, ep, mode, deadline, active)
    check(process.isAlive) { "portal worker exited during handshake" }
    check(active()) { "portal worker acquisition cancelled" }
    val preExec = verifyPeerAndPreExecMetadata(mode, peer, process.brokerPid)
    val channel = PortalChannel(peer, context.sockets, context.limits.maxRequestBytes, context.limits.maxResponseBytes, context.limits.maxCapabilities)
    attempt.upgradePeerToChannel(channel)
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
    if (mode is LaunchMode.NativeImageFd3) {
        PortalNativeImageAttestation.awaitStdoutReady(pump, process, deadline, active)
    } else {
        context.handshake.authorizeAndAwaitReady(
            process,
            channel,
            prepared.parentSession,
            prepared.expectedGeneration,
            preExec,
            deadline,
            active,
            awaitInheritedFdBoot = mode is LaunchMode.SealedSpawnerFd3,
        )
    }
    audit?.awaitIdentification(deadline)
    auditRegistration?.canary?.let(Files::deleteIfExists)
    preExec?.landlockCanary?.let(::verifyAndDeleteLandlockCanary)
    val directResources = attempt.endpoint?.let { DirectWorkerResources(it, cgroup, audit, scratchDir, nativeLibBundle?.stagingDir) }
    val slot = WorkerSlot(process, channel, server, pump, directResources)
    attempt.tryTransfer(active) { state.registries.provisionalSlots.add(slot) }
    state.spawned.incrementAndGet()
    val gen = prepared.expectedGeneration
    state.onGeneration(ExecutionGeneration.PortalInputs(gen.inputs, gen.manifests, gen.runtime))
    state.registries.provisionalAttempts.remove(attempt)
    return AcquiredWorker(slot, PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, process.brokerPid))
}

private fun verifyPeerAndPreExecMetadata(
    mode: LaunchMode,
    peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    workerPid: Long,
): PreExecLaunchMetadata? =
    when (mode) {
        is LaunchMode.Isolated, is LaunchMode.DirectLegacy -> null
        is LaunchMode.DirectPreExec -> {
            PortalPreExecLauncher.verifyDirectWorkerPeerCredentials(peer, workerPid)
            mode.preExec
        }
        is LaunchMode.SealedSpawnerFd3 -> {
            verifySealedSpawnerPeerCredentials(peer, mode.claim.helperPid)
            PreExecLaunchMetadata(
                landlockCanary = null,
                policyBaseline = PortalWorkerReady.preExecBaselineForAbi(mode.claim.landlockAbi, allowScratchFsWrites = mode.claim.allowScratchFsWrites),
                resolvedClasspath = mode.claim.resolvedModulePath,
                workerBundle = mode.claim.workerBundle,
            )
        }
        is LaunchMode.NativeImageFd3 -> {
            verifySealedSpawnerPeerCredentials(peer, ProcessHandle.current().pid())
            mode.preExec
        }
    }

private fun verifySealedSpawnerPeerCredentials(
    peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    expectedHelperPid: Long,
) {
    // socketpair(AF_UNIX) reports creator PID (helper), not child PID, in SO_PEERCRED.
    io.mazewall.portal.spi
        .verifyPortalPeerCredentials(LinuxNative.snapshot(), peer, expectedHelperPid)
}

private fun prepareWorkerScratchDir(
    context: BrokerSpawnContext,
    attempt: StartupAttempt,
    ep: PrivateUnixEndpoint?,
): Path? =
    when (val scratchPolicy = context.policy.scratchPolicy) {
        PortalScratchPolicy.Disabled -> null
        is PortalScratchPolicy.EphemeralDir -> {
            check(ep != null && context.preparer.usesPreExecLandlock) {
                "portal ephemeral scratch directory requires a pre-exec Landlock direct worker"
            }
            attempt.createScratchDir(scratchPolicy, ep)
        }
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
    val scratchDir: Path? = null,
    val nativeLibBundle: StagedNativeLibraryBundle? = null,
)

internal data class PreExecLaunchMetadata(
    val landlockCanary: Path?,
    val policyBaseline: String,
    val resolvedClasspath: String,
    val workerBundle: Path?,
    val aotCache: VerifiedAotCache? = null,
)

internal data class AuditRegistration(
    val group: String,
    val canary: Path,
)

internal sealed interface LaunchMode {
    data class Isolated(
        val claim: PortalIsolatedLaunchClaim,
    ) : LaunchMode

    data class SealedSpawnerFd3(
        val claim: PortalSealedSpawnerLaunchClaim,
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

    data class NativeImageFd3(
        val process: PortalWorkerLaunchHandle,
        val brokerSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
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
            is LaunchMode.SealedSpawnerFd3 -> mode.claim.handle
            is LaunchMode.DirectLegacy -> mode.process
            is LaunchMode.DirectPreExec -> mode.process
            is LaunchMode.NativeImageFd3 -> mode.process
        }
}

@OptIn(MazewallExperimental::class)
internal class WorkerLaunchPreparer(
    private val workerClasspath: String,
    private val workerLaunch: PortalWorkerLaunch?,
    private val workerProfile: PortalWorkerProfile,
    private val launchProfile: PortalLaunchProfile,
    private val limits: PortalRuntimeLimits,
    private val generationCaptures: PortalGenerationCaptures,
    val launcher: ProcessLauncher,
    private val policy: PortalBrokerPolicy = PortalBrokerPolicy(),
    internal val sealedSpawner: PortalSealedSpawner? = null,
) {
    private val rawLaunch: RawPortalLaunchSpec? get() = policy.rawLaunch
    private val runtimeLaunch: RuntimePortalLaunchSpec? get() = policy.runtimeLaunch
    private val nativeImage: PortalNativeImageSpec? get() = policy.nativeImage
    private val launchContract: PortalLaunchContract = launchProfile.contract()
    val usesPreExecLandlock: Boolean
        get() = launcher === RealProcessLauncher && launchProfile.isolatedEndpoint == null && sealedSpawner == null

    fun prepare(
        endpoint: PrivateUnixEndpoint?,
        instanceId: UUID,
        parentSession: String,
        canaries: WorkerCanaries,
        deadline: Deadline,
        active: () -> Boolean,
    ): PreparedWorkerLaunch {
        val nativeLibBundle = canaries.nativeLibBundle
        val nativeSpec = nativeImage
        if (nativeSpec != null) {
            return PortalNativeImageAttestation.prepareLaunch(nativeSpec, limits, endpoint, instanceId, parentSession, canaries, deadline, active, workerProfile.resources.maxOpenFiles)
        }
        val classpath = requireWorkerClasspath(workerClasspath)
        val moduleSplit = if (canaries.landlock != null || sealedSpawner != null) PortalWorkerModulePath.requireModuleSplit(classpath) else null
        val guestClasspath =
            if (moduleSplit != null && rawLaunch == null) {
                runtimeLaunch?.guestClasspath ?: moduleSplit.guestClasspath
            } else {
                emptyList()
            }
        val generation = generationCaptures.measure(deadline, active) { budget ->
            PortalWorkerModulePath.measureGeneration(classpath, moduleSplit, guestClasspath, rawLaunch, workerLaunch, budget, runtimeLaunch, nativeLibBundle?.adapterModule)
        }
        val group = workerLaunch?.manifests?.firstOrNull()?.isolationGroup
        val mode: LaunchMode
        val expectedGeneration: PortalWorkerGeneration
        val isolatedEndpoint = launchProfile.isolatedEndpoint
        val spawner = sealedSpawner
        when {
            isolatedEndpoint != null -> {
                val claim = acquireIsolatedLaunch(isolatedEndpoint, generation, parentSession, deadline, active)
                mode = LaunchMode.Isolated(claim)
                expectedGeneration = claim.handle.receipt.generation
            }
            spawner != null -> {
                val groupId = requireNotNull(group ?: spawner.defaultGroupId) { "sealed spawner launch requires a registered groupId" }
                PortalMeasurementBudget(deadline, active).check()
                val claim =
                    spawner.spawnWorkerClaim(
                        groupId = groupId,
                        parentSession = parentSession,
                        startupTimeoutMs = deadline.remainingMillis().coerceAtLeast(1).toLong(),
                        launchContractArg = launchContract.argument(),
                        workerGeneration = "${generation.inputs}:${generation.manifests}:${generation.runtime}",
                    )
                mode = LaunchMode.SealedSpawnerFd3(claim)
                expectedGeneration = generation
            }
            else -> {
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
        val nativeLibBundle = canaries.nativeLibBundle
        val preExecArgs =
            canaries.landlock
                ?.let { canary ->
                    buildList {
                        add(PortalWorkerArgs.PRE_EXEC_LANDLOCK)
                        add(PortalWorkerArgs.LANDLOCK_CANARY)
                        add(canary.toString())
                        if (canaries.scratchDir != null) {
                            add(PortalWorkerArgs.ALLOW_SCRATCH_FS_WRITES)
                        }
                    }
                }.orEmpty()
        val guestArgs = PortalWorkerModulePath.guestClasspathArgs(guestClasspath)
        val modeArgs = PortalWorkerModulePath.launchModeArgs(rawLaunch, runtimeLaunch)
        val generationArgs = listOf("--worker-generation", "${generation.inputs}:${generation.manifests}:${generation.runtime}") +
            group?.let { listOf("--worker-group", it) }.orEmpty() +
            workerLaunch
                ?.artifact
                ?.path
                ?.let { listOf("--worker-bundle", it.toString()) }
                .orEmpty()
        val concurrencyArgs =
            if (workerProfile.maxConcurrencyPerWorker > 1) {
                listOf(PortalWorkerArgs.WORKER_MAX_CONCURRENCY, workerProfile.maxConcurrencyPerWorker.toString())
            } else {
                emptyList()
            }
        val spec =
            PortalWorkerModulePath.childSpec(
                mainArgs = listOf(endpoint.path) +
                    workerProfile.resourceArguments() +
                    concurrencyArgs +
                    listOf("--parent-session", parentSession, "--parent-timeout-ms", limits.startupTimeoutMs.toString(), "--launch-contract", launchContract.argument()) +
                    generationArgs +
                    canaries.audit?.let { listOf(PortalWorkerArgs.AUDIT_CANARY, it.toString(), PortalWorkerArgs.LOG_SECCOMP_DENIALS) }.orEmpty() +
                    preExecArgs +
                    guestArgs +
                    modeArgs,
                maxHeap = workerProfile.maxHeapBytes?.toString() ?: "64m",
                classpath = classpath,
                moduleSplit = moduleSplit,
                extraJvmArgs = launchProfile.jvmArgs,
                nativeAdapterModule = nativeLibBundle?.adapterModule,
            )
        val landlockCanary = canaries.landlock ?: return launchLegacyWorker(spec, deadline, active) to null
        return launchPreExecWorker(
            spec = spec,
            moduleSplit = checkNotNull(moduleSplit),
            guestClasspath = guestClasspath,
            landlockCanary = landlockCanary,
            hasAudit = canaries.audit != null,
            scratchDir = canaries.scratchDir,
            deadline = deadline,
            active = active,
            nativeLibBundle = nativeLibBundle,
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
                PortalWorkerLaunchSecurity.validateWorkerJvmArgs(launchProfile.jvmArgs, "legacy launch policy")
                val delegate = launchProfile.preparation
                val sanitizedPreparation =
                    JvmLaunchPreparation { builder ->
                        delegate?.prepare(builder)
                        val env = builder.environment()
                        PortalWorkerLaunchSecurity.ENV_JVM_INJECTION_VARS.forEach(env::remove)
                    }
                JvmChildProcess.start(launcher, spec, preparation = sanitizedPreparation)
            },
        )

    private fun launchPreExecWorker(
        spec: JvmChildSpec,
        moduleSplit: WorkerClasspathSplit,
        guestClasspath: List<Path>,
        landlockCanary: Path,
        hasAudit: Boolean,
        scratchDir: Path?,
        deadline: Deadline,
        active: () -> Boolean,
        verifiedAotCache: VerifiedAotCache? = null,
        nativeLibBundle: StagedNativeLibraryBundle? = null,
    ): Pair<PortalWorkerLaunchHandle, PreExecLaunchMetadata> {
        val workerBundle = workerLaunch?.artifact?.path
        val resolvedAotCache =
            verifiedAotCache
                ?: workerLaunch?.let { PortalAotCacheAttestation.resolveForBundle(it.artifact.path, it.artifact.sha256, guestClasspath) }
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
                        scratchDir = scratchDir,
                        verifiedAotCache = resolvedAotCache,
                        pinnedClasspathEntries = runtimeLaunch?.pinnedReadOnlyPaths.orEmpty(),
                        nativeLibraryBundle = nativeLibBundle,
                    ).also { launchResult = it }
                    .process
            }
        val resolvedLaunch = checkNotNull(launchResult) { "pre-exec launch did not return Landlock metadata" }
        val metadata =
            PreExecLaunchMetadata(
                landlockCanary = landlockCanary,
                policyBaseline = PortalWorkerReady.preExecBaselineForAbi(resolvedLaunch.landlockAbi, allowScratchFsWrites = scratchDir != null),
                resolvedClasspath =
                    (moduleSplit.modulePath + listOfNotNull(nativeLibBundle?.adapterModule?.jarPath))
                        .joinToString(File.pathSeparator) { it.toString() },
                workerBundle = workerBundle,
                aotCache = resolvedAotCache,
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
        awaitInheritedFdBoot: Boolean = false,
    ) {
        check(active()) { "portal worker acquisition cancelled before parent authorization" }
        if (awaitInheritedFdBoot) {
            PortalParentAuthorization.acceptInheritedFdBoot(
                channel.receiveControl(deadline),
                expectedSession = parentSession,
                expectedPid = process.workerPid,
            )
        }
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
                PortalStartupDescriptors.checkBrokerObserved(
                    process.brokerPid,
                    preExec.resolvedClasspath,
                    preExec.workerBundle,
                    preExec.aotCache?.let { PortalDescriptorIdentity(it.dev, it.ino) },
                )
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
            val cleanup = ResourceRetirement()
            val failures = mutableListOf<BrokerCleanupFailure>()
            WorkerResourceBundle.retireInto(
                tracker = attempt.retirement,
                cleanup = cleanup,
                sockets = sockets,
                cgroups = cgroups,
                deadline = deadline,
                spec =
                    WorkerRetirementSpec(
                        labelPrefix = "provisional worker",
                        auditCanary = attempt.auditCanary,
                        landlockCanary = attempt.landlockCanary,
                        scratchDir = attempt.scratchDir,
                        nativeLibDir = attempt.nativeLibDir,
                        finalizeAbsent = finalizeAbsent,
                        unreapedMessage = "provisional portal worker did not exit",
                        unstoppedMessage = "provisional portal worker output pump did not exit",
                    ),
                output = attempt.processOutput,
                audit = attempt.audit,
                endpoint = attempt.endpoint,
                failures = failures,
            )
            WorkerResourceBundle.logFailures(logger, failures)
            if (attempt.fullyRetired) provisionalAttempts.remove(attempt)
            cleanup.finish()
            attempt.fullyRetired
        } ?: false
}

private fun requireWorkerClasspath(workerClasspath: String): String {
    require(workerClasspath.isNotBlank()) { "portal worker classpath is required from a verified runtime artifact" }
    return workerClasspath
}
