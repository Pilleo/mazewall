package io.mazewall.portal.internal

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.PreExecLandlockLaunchResult
import io.mazewall.enforcer.api.execution.ExecutionGeneration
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
import io.mazewall.portal.PortalLaunchProfile
import io.mazewall.portal.PortalNativeImageSpec
import io.mazewall.portal.PortalRuntimeLimits
import io.mazewall.portal.PortalSealedSpawner
import io.mazewall.portal.PortalSealedSpawnerLaunchClaim
import io.mazewall.portal.PortalWorkerLifecycle
import io.mazewall.portal.PortalWorkerLifecycleState
import io.mazewall.portal.PortalWorkerProfile
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalGenerationCaptures
import io.mazewall.portal.spi.PortalLaunchContract
import io.mazewall.portal.spi.PortalMeasurementBudget
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.spi.PortalWorkerLaunch
import io.mazewall.portal.spi.PortalWorkerLaunchSecurity
import io.mazewall.portal.spi.PortalWorkerReady
import io.mazewall.portal.spi.RawPortalLaunchSpec
import io.mazewall.portal.spi.RawPortalProtocol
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
    val isolationGroup: String get() = preparer.isolationGroup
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
    return ResourceRetirement.runWithFailureRollback(
        action = { acquireWorkerResources(context, state, attempt, ep, deadline, active) },
        rollback = { failure -> rollbackSpawnFailure(context, state, attempt, failure) },
    )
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
    val cgroup = attachWorkerCgroupIfDirect(context, attempt, mode, process.brokerPid)
    check(active()) { "portal worker acquisition cancelled" }
    val auditRegistration = auditRegistrationFor(mode)
    val genStamp = "${prepared.expectedGeneration.inputs}:${prepared.expectedGeneration.manifests}:${prepared.expectedGeneration.runtime}"
    val pump = PortalWorkerOutput(
        input = process.output,
        logSink = context.policy.logSink,
        group = auditRegistration?.group ?: context.isolationGroup,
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
    val audit = startAuditWatchIfRegistered(context, attempt, prepared.instanceId, process.brokerPid, auditRegistration, deadline)
    awaitWorkerReady(context, mode, pump, process, channel, prepared, preExec, deadline, active)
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
    internal val isolationGroup: String = "default",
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
        val nativeSpec = nativeImage
        if (nativeSpec != null) {
            return PortalNativeImageAttestation.prepareLaunch(
                nativeSpec = nativeSpec,
                limits = limits,
                endpoint = endpoint,
                instanceId = instanceId,
                parentSession = parentSession,
                canaries = canaries,
                deadline = deadline,
                active = active,
                maxOpenFiles = workerProfile.resources.maxOpenFiles,
                auditGroup = isolationGroup.takeUnless { it == "default" } ?: "native-image",
            )
        }
        val classpath = requireWorkerClasspath(workerClasspath)
        val moduleSplit = if (canaries.landlock != null || sealedSpawner != null) PortalWorkerModulePath.requireModuleSplit(classpath) else null
        val guestClasspath = resolveGuestClasspath(moduleSplit)
        val generation = generationCaptures.measure(deadline, active) { budget ->
            PortalWorkerModulePath.measureGeneration(classpath, moduleSplit, guestClasspath, rawLaunch, workerLaunch, budget, runtimeLaunch, canaries.nativeLibBundle?.adapterModule)
        }
        val (mode, expectedGeneration) =
            prepareLaunchMode(endpoint, classpath, moduleSplit, guestClasspath, generation, canaries, parentSession, deadline, active)
        return PreparedWorkerLaunch(
            instanceId = instanceId,
            parentSession = parentSession,
            mode = mode,
            expectedGeneration = expectedGeneration,
        )
    }

    private fun resolveGuestClasspath(moduleSplit: WorkerClasspathSplit?): List<Path> =
        if (moduleSplit != null && rawLaunch == null) {
            runtimeLaunch?.guestClasspath ?: moduleSplit.guestClasspath
        } else {
            emptyList()
        }

    private fun prepareLaunchMode(
        endpoint: PrivateUnixEndpoint?,
        classpath: String,
        moduleSplit: WorkerClasspathSplit?,
        guestClasspath: List<Path>,
        generation: PortalWorkerGeneration,
        canaries: WorkerCanaries,
        parentSession: String,
        deadline: Deadline,
        active: () -> Boolean,
    ): Pair<LaunchMode, PortalWorkerGeneration> {
        val group = workerLaunch?.manifests?.firstOrNull()?.isolationGroup
        val isolatedEndpoint = launchProfile.isolatedEndpoint
        val spawner = sealedSpawner
        return when {
            isolatedEndpoint != null -> {
                val claim = acquireIsolatedLaunch(isolatedEndpoint, generation, parentSession, deadline, active)
                LaunchMode.Isolated(claim) to claim.handle.receipt.generation
            }
            spawner != null -> {
                val claim = acquireSealedSpawnerLaunch(spawner, group, generation, parentSession, deadline, active)
                LaunchMode.SealedSpawnerFd3(claim) to generation
            }
            else -> prepareDirectLaunchMode(endpoint, classpath, moduleSplit, guestClasspath, generation, group, canaries, parentSession, deadline, active)
        }
    }

    private fun acquireSealedSpawnerLaunch(
        spawner: PortalSealedSpawner,
        group: String?,
        generation: PortalWorkerGeneration,
        parentSession: String,
        deadline: Deadline,
        active: () -> Boolean,
    ): PortalSealedSpawnerLaunchClaim {
        val groupId = requireNotNull(group ?: spawner.defaultGroupId) { "sealed spawner launch requires a registered groupId" }
        PortalMeasurementBudget(deadline, active).check()
        return spawner.spawnWorkerClaim(
            groupId = groupId,
            parentSession = parentSession,
            startupTimeoutMs = deadline.remainingMillis().coerceAtLeast(1).toLong(),
            launchContractArg = launchContract.argument(),
            workerGeneration = "${generation.inputs}:${generation.manifests}:${generation.runtime}",
        )
    }

    private fun prepareDirectLaunchMode(
        endpoint: PrivateUnixEndpoint?,
        classpath: String,
        moduleSplit: WorkerClasspathSplit?,
        guestClasspath: List<Path>,
        generation: PortalWorkerGeneration,
        group: String?,
        canaries: WorkerCanaries,
        parentSession: String,
        deadline: Deadline,
        active: () -> Boolean,
    ): Pair<LaunchMode, PortalWorkerGeneration> {
        val auditGroup = group ?: runtimeLaunch?.contractClassName ?: rawLaunch?.let { RawPortalProtocol.RAW_SERVICE_ID.value }
        val audit = canaries.audit?.let { canary -> AuditRegistration(requireNotNull(auditGroup) { "portal audit registration requires a worker group" }, canary) }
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
        val mode = if (preExec == null) LaunchMode.DirectLegacy(process, audit) else LaunchMode.DirectPreExec(process, preExec, audit)
        return mode to generation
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
