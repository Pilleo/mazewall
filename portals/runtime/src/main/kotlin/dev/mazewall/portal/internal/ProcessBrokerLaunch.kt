package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.PreExecLandlockLaunchResult
import dev.mazewall.enforcer.api.execution.ExecutionGeneration
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalSealedSpawner
import dev.mazewall.portal.PortalSealedSpawnerLaunchClaim
import dev.mazewall.portal.PortalWorkerLifecycle
import dev.mazewall.portal.PortalWorkerLifecycleState
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.spi.JdkUnixDomainPortalChannel
import dev.mazewall.portal.spi.PortalGenerationCaptures
import dev.mazewall.portal.spi.PortalLaunchContract
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
import dev.mazewall.portal.spi.PortalWorkerReady
import dev.mazewall.portal.spi.RawPortalLaunchSpec
import dev.mazewall.portal.spi.RawPortalProtocol
import dev.mazewall.portal.spi.RuntimePortalLaunchSpec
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
    PortalContainmentPolicy.requireAllowed(context.policy.containmentPolicy)
    var ep: PrivateUnixEndpoint? = null
    var devEndpoint: CrossPlatformDevEndpoint? = null
    when (context.policy.containmentPolicy) {
        PortalContainmentPolicy.CrossPlatformDevOnly -> {
            devEndpoint = CrossPlatformDevEndpoint.create()
        }
        PortalContainmentPolicy.LinuxKernelStrict,
        PortalContainmentPolicy.LinuxContainerSeccompOnly,
        -> {
            if (context.launchProfile.isolatedEndpoint == null && context.sealedSpawner == null) {
                ContainmentChildLaunch.requireUnfiltered("Portal worker")
                ep = PrivateUnixEndpoint.create(context.preparer.launcher, "mazewall-portal-", "portal.sock")
            }
        }
    }
    val attempt = StartupAttempt(ep, devEndpoint)
    state.registries.provisionalAttempts.add(attempt)
    return try {
        ResourceRetirement.runWithFailureRollback(
            action = { acquireWorkerResources(context, state, attempt, ep, devEndpoint, deadline, active) },
            rollback = { failure -> rollbackSpawnFailure(context, state, attempt, failure) },
        )
    } catch (closed: PortalPeerClosedException) {
        throw wrapWorkerStartupFailure(closed, attempt, context.isolationGroup)
    } catch (stateFailure: IllegalStateException) {
        throw wrapWorkerStartupFailure(stateFailure, attempt, context.isolationGroup)
    }
}

// SUPPRESSION-RATIONALE: [ownership-transfer] Opened server socket ownership transfers immediately to StartupAttempt / WorkerSlot.
@Suppress("MissingUseCall")
private fun openBrokerServerTarget(
    context: BrokerSpawnContext,
    ep: PrivateUnixEndpoint?,
    devEndpoint: CrossPlatformDevEndpoint?,
): BrokerServerTarget? =
    when {
        devEndpoint != null -> BrokerServerTarget.JdkUnixDev(JdkUnixDomainPortalChannel.openServer(devEndpoint.socketPath))
        context.policy.nativeImage != null -> null
        ep != null -> BrokerServerTarget.LinuxFfm(context.sockets.createUnixServer(ep.path))
        else -> null
    }

private fun acquireWorkerResources(
    context: BrokerSpawnContext,
    state: BrokerSpawnState,
    attempt: StartupAttempt,
    ep: PrivateUnixEndpoint?,
    devEndpoint: CrossPlatformDevEndpoint?,
    deadline: Deadline,
    active: () -> Boolean,
): AcquiredWorker {
    check(active()) { "portal worker acquisition cancelled" }
    val server = openBrokerServerTarget(context, ep, devEndpoint)
    attempt.attachServer(server)
    check(active()) { "portal worker acquisition cancelled" }
    val instanceId = UUID.randomUUID()
    val parentSession = instanceId.toString().replace("-", "")
    val auditCanary = attempt.createAuditCanary(context.policy.audit, instanceId)
    val landlockCanary = if (ep != null && context.preparer.usesPreExecLandlock) attempt.createLandlockCanary(instanceId) else null
    val scratchDir = prepareWorkerScratchDir(context, attempt, ep)
    val nativeLibBundle = PortalNativeLibraryBundle.prepareForSpawn(context, attempt, ep)
    val canaries = WorkerCanaries(auditCanary, landlockCanary, scratchDir, nativeLibBundle)
    val prepared = context.preparer.prepare(ep, instanceId, parentSession, canaries, deadline, active, devEndpoint)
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
    val (transport, preExec) = acquireWorkerTransport(context, attempt, server, process, ep, mode, deadline, active)
    val audit = startAuditWatchIfRegistered(context, attempt, prepared.instanceId, process.brokerPid, auditRegistration, deadline)
    awaitWorkerReady(context, mode, pump, process, transport, prepared, preExec, deadline, active)
    audit?.awaitIdentification(deadline)
    auditRegistration?.canary?.let(Files::deleteIfExists)
    preExec?.landlockCanary?.let(::verifyAndDeleteLandlockCanary)
    val directResources =
        if (attempt.endpoint != null || attempt.devEndpoint != null) {
            DirectWorkerResources(attempt.endpoint, cgroup, audit, scratchDir, nativeLibBundle?.stagingDir, attempt.devEndpoint)
        } else {
            null
        }
    val slot = WorkerSlot(process, transport, server, pump, directResources)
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
        get() =
            launcher === RealProcessLauncher &&
                launchProfile.isolatedEndpoint == null &&
                sealedSpawner == null &&
                policy.containmentPolicy == PortalContainmentPolicy.LinuxKernelStrict

    fun prepare(
        endpoint: PrivateUnixEndpoint?,
        instanceId: UUID,
        parentSession: String,
        canaries: WorkerCanaries,
        deadline: Deadline,
        active: () -> Boolean,
        devEndpoint: CrossPlatformDevEndpoint? = null,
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
                options =
                    NativeImagePrepareOptions(
                        maxOpenFiles = workerProfile.resources.maxOpenFiles,
                        auditGroup = isolationGroup.takeUnless { it == "default" } ?: "native-image",
                        expectedSchemaFingerprint = policy.expectedNativeSchemaFingerprint,
                    ),
            )
        }
        val classpath = requireWorkerClasspath(workerClasspath)
        val moduleSplit = resolveModuleSplit(classpath, canaries)
        val guestClasspath = resolveGuestClasspath(moduleSplit)
        val generation = generationCaptures.measure(deadline, active) { budget ->
            PortalWorkerModulePath.measureGeneration(
                classpath = classpath,
                moduleSplit = moduleSplit,
                guestClasspath = guestClasspath,
                rawLaunch = rawLaunch,
                workerLaunch = workerLaunch,
                budget = budget,
                runtimeLaunch = runtimeLaunch,
                nativeAdapterModules = canaries.nativeLibBundle?.adapterModules.orEmpty(),
            )
        }
        val (mode, expectedGeneration) =
            prepareLaunchMode(endpoint, devEndpoint, classpath, moduleSplit, guestClasspath, generation, canaries, parentSession, deadline, active)
        return PreparedWorkerLaunch(
            instanceId = instanceId,
            parentSession = parentSession,
            mode = mode,
            expectedGeneration = expectedGeneration,
        )
    }

    private fun resolveModuleSplit(
        classpath: String,
        canaries: WorkerCanaries,
    ): WorkerClasspathSplit? =
        when (policy.containmentPolicy) {
            PortalContainmentPolicy.LinuxKernelStrict ->
                if (canaries.landlock != null || sealedSpawner != null) PortalWorkerModulePath.requireModuleSplit(classpath) else null
            PortalContainmentPolicy.LinuxContainerSeccompOnly ->
                if (launcher === RealProcessLauncher) {
                    PortalWorkerModulePath.requireModuleSplit(classpath)
                } else {
                    PortalWorkerModulePath.partitionOrNull(classpath.split(File.pathSeparatorChar).filter(String::isNotBlank).map(Path::of))
                }
            PortalContainmentPolicy.CrossPlatformDevOnly ->
                PortalWorkerModulePath.partitionOrNull(classpath.split(File.pathSeparatorChar).filter(String::isNotBlank).map(Path::of))
        }

    private fun resolveGuestClasspath(moduleSplit: WorkerClasspathSplit?): List<Path> =
        if (rawLaunch == null) {
            runtimeLaunch?.guestClasspath ?: moduleSplit?.guestClasspath.orEmpty()
        } else {
            emptyList()
        }

    private fun prepareLaunchMode(
        endpoint: PrivateUnixEndpoint?,
        devEndpoint: CrossPlatformDevEndpoint?,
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
            else ->
                prepareDirectLaunchMode(
                    endpoint = endpoint,
                    devEndpoint = devEndpoint,
                    inputs = DirectLaunchInputs(classpath, moduleSplit, guestClasspath, generation, group, canaries, parentSession),
                    deadline = deadline,
                    active = active,
                )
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

    private class DirectLaunchInputs(
        val classpath: String,
        val moduleSplit: WorkerClasspathSplit?,
        val guestClasspath: List<Path>,
        val generation: PortalWorkerGeneration,
        val group: String?,
        val canaries: WorkerCanaries,
        val parentSession: String,
    )

    private fun prepareDirectLaunchMode(
        endpoint: PrivateUnixEndpoint?,
        devEndpoint: CrossPlatformDevEndpoint?,
        inputs: DirectLaunchInputs,
        deadline: Deadline,
        active: () -> Boolean,
    ): Pair<LaunchMode, PortalWorkerGeneration> {
        val auditGroup = inputs.group ?: runtimeLaunch?.contractClassName ?: rawLaunch?.let { RawPortalProtocol.RAW_SERVICE_ID.value }
        val audit = inputs.canaries.audit?.let { canary -> AuditRegistration(requireNotNull(auditGroup) { "portal audit registration requires a worker group" }, canary) }
        return when (policy.containmentPolicy) {
            PortalContainmentPolicy.CrossPlatformDevOnly -> {
                val spec =
                    buildWorkerChildSpec(
                        socketArgs = listOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, checkNotNull(devEndpoint).socketPath.toString()),
                        includeResourceArgs = false,
                        extraModeArgs = emptyList(),
                        inputs = inputs,
                        grantNativeAccess = false,
                    )
                val process = CrossPlatformDevLaunch.startDevUncontainedWorker(spec, launcher, launchProfile, deadline, active)
                LaunchMode.DirectDevUncontained(process) to inputs.generation
            }
            PortalContainmentPolicy.LinuxContainerSeccompOnly -> {
                val spec =
                    buildWorkerChildSpec(
                        socketArgs = listOf(checkNotNull(endpoint).path),
                        includeResourceArgs = true,
                        extraModeArgs = listOf(PortalWorkerArgs.SECCOMP_ONLY),
                        inputs = inputs,
                        grantNativeAccess = true,
                    )
                val process = CrossPlatformDevLaunch.startSeccompOnlyWorker(spec, launcher, launchProfile, deadline, active)
                LaunchMode.DirectSeccompOnly(process, audit) to inputs.generation
            }
            PortalContainmentPolicy.LinuxKernelStrict -> {
                val (process, preExec) = startDirectWorker(
                    checkNotNull(endpoint),
                    inputs.classpath,
                    inputs.moduleSplit,
                    inputs.guestClasspath,
                    inputs.generation,
                    inputs.group,
                    inputs.canaries,
                    inputs.parentSession,
                    deadline,
                    active,
                )
                val mode = if (preExec == null) LaunchMode.DirectLegacy(process, audit) else LaunchMode.DirectPreExec(process, preExec, audit)
                mode to inputs.generation
            }
        }
    }

    private fun buildWorkerChildSpec(
        socketArgs: List<String>,
        includeResourceArgs: Boolean,
        extraModeArgs: List<String>,
        inputs: DirectLaunchInputs,
        grantNativeAccess: Boolean,
    ): JvmChildSpec {
        val guestArgs = PortalWorkerModulePath.guestClasspathArgs(inputs.guestClasspath)
        val modeArgs = PortalWorkerModulePath.launchModeArgs(rawLaunch, runtimeLaunch)
        val generationArgs =
            listOf("--worker-generation", "${inputs.generation.inputs}:${inputs.generation.manifests}:${inputs.generation.runtime}") +
                inputs.group?.let { listOf("--worker-group", it) }.orEmpty() +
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
        val maxHandlesArgs =
            if (limits.maxHandlesPerWorker != PortalWorkerArgs.DEFAULT_MAX_HANDLES_PER_WORKER) {
                listOf(PortalWorkerArgs.WORKER_MAX_HANDLES, limits.maxHandlesPerWorker.toString())
            } else {
                emptyList()
            }
        val resourceArgs = if (includeResourceArgs) workerProfile.resourceArguments() else emptyList()
        return PortalWorkerModulePath.childSpec(
            mainArgs = socketArgs +
                resourceArgs +
                concurrencyArgs +
                maxHandlesArgs +
                listOf("--parent-session", inputs.parentSession, "--parent-timeout-ms", limits.startupTimeoutMs.toString(), "--launch-contract", launchContract.argument()) +
                generationArgs +
                extraModeArgs +
                guestArgs +
                modeArgs,
            maxHeap = workerProfile.maxHeapBytes?.toString() ?: "64m",
            classpath = inputs.classpath,
            moduleSplit = inputs.moduleSplit,
            extraJvmArgs = launchProfile.jvmArgs,
            nativeAdapterModules = inputs.canaries.nativeLibBundle
                ?.adapterModules
                .orEmpty(),
            additionalJdkModules = policy.additionalJdkModules,
            grantNativeAccess = grantNativeAccess,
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
        val maxHandlesArgs =
            if (limits.maxHandlesPerWorker != PortalWorkerArgs.DEFAULT_MAX_HANDLES_PER_WORKER) {
                listOf(PortalWorkerArgs.WORKER_MAX_HANDLES, limits.maxHandlesPerWorker.toString())
            } else {
                emptyList()
            }
        val spec =
            PortalWorkerModulePath.childSpec(
                mainArgs = listOf(endpoint.path) +
                    workerProfile.resourceArguments() +
                    concurrencyArgs +
                    maxHandlesArgs +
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
                nativeAdapterModules = nativeLibBundle?.adapterModules.orEmpty(),
                additionalJdkModules = policy.additionalJdkModules,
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
                    (moduleSplit.modulePath + nativeLibBundle?.adapterModules.orEmpty().map { it.jarPath })
                        .joinToString(File.pathSeparator) { it.toString() },
                workerBundle = workerBundle,
                aotCache = resolvedAotCache,
            )
        return DirectPortalWorkerLaunch(launchedProcess) to metadata
    }
}
