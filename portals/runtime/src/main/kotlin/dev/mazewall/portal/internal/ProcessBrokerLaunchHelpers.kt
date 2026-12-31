package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.PortalDescriptorIdentity
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalScratchPolicy
import dev.mazewall.portal.PortalSealedSpawnerLaunchClaim
import dev.mazewall.portal.PortalWorkerLifecycle
import dev.mazewall.portal.PortalWorkerLifecycleState
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.PortalWorkerStartupException
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalLaunchContract
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalParentResources
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalReadyGate
import dev.mazewall.portal.spi.PortalReadyPhase
import dev.mazewall.portal.spi.PortalStartupDescriptors
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerReady
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.logging.Logger

private const val MAX_STARTUP_DIAGNOSTIC_CHARS = 1_024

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

    data class DirectSeccompOnly(
        val process: PortalWorkerLaunchHandle,
        val audit: AuditRegistration?,
    ) : LaunchMode

    data class DirectDevUncontained(
        val process: PortalWorkerLaunchHandle,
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
            is LaunchMode.DirectSeccompOnly -> mode.process
            is LaunchMode.DirectDevUncontained -> mode.process
        }
}

internal fun attachPreparedProcess(
    attempt: StartupAttempt,
    mode: LaunchMode,
    process: PortalWorkerLaunchHandle,
) {
    when (mode) {
        is LaunchMode.Isolated -> attempt.attachPeer(mode.claim.workerSocket)
        is LaunchMode.SealedSpawnerFd3 -> attempt.attachPeer(mode.claim.workerSocket)
        is LaunchMode.NativeImageFd3 -> attempt.attachPeer(mode.brokerSocket)
        is LaunchMode.DirectLegacy,
        is LaunchMode.DirectPreExec,
        is LaunchMode.DirectSeccompOnly,
        is LaunchMode.DirectDevUncontained,
        -> Unit
    }
    attempt.attachProcess(process)
}

// SUPPRESSION-RATIONALE: [ownership-transfer] Accepted dev socket ownership transfers into PortalBrokerTransport.JdkUnixDev and StartupAttempt.
@Suppress("MissingUseCall")
internal fun acquireWorkerTransport(
    context: BrokerSpawnContext,
    attempt: StartupAttempt,
    server: BrokerServerTarget?,
    process: PortalWorkerLaunchHandle,
    ep: PrivateUnixEndpoint?,
    mode: LaunchMode,
    deadline: Deadline,
    active: () -> Boolean,
): Pair<PortalBrokerTransport, PreExecLaunchMetadata?> =
    when (mode) {
        is LaunchMode.DirectDevUncontained -> {
            val devServer =
                (server as? BrokerServerTarget.JdkUnixDev)?.server
                    ?: error("CrossPlatformDevOnly launch requires a JdkUnixDomainPortalChannel server")
            val accepted =
                devServer.accept(
                    deadline = deadline,
                    isAlive = { process.isAlive },
                    active = active,
                    sendPayloadLimit = context.limits.maxRequestBytes,
                    receivePayloadLimit = context.limits.maxResponseBytes,
                )
            val transport = PortalBrokerTransport.JdkUnixDev(accepted)
            attempt.upgradePeerToChannel(transport)
            check(process.isAlive) { "portal worker exited during handshake" }
            check(active()) { "portal worker acquisition cancelled" }
            transport to null
        }
        is LaunchMode.Isolated,
        is LaunchMode.SealedSpawnerFd3,
        is LaunchMode.NativeImageFd3,
        is LaunchMode.DirectLegacy,
        is LaunchMode.DirectPreExec,
        is LaunchMode.DirectSeccompOnly,
        -> {
            val ffmServer = (server as? BrokerServerTarget.LinuxFfm)?.socket
            val peer = acquireWorkerPeer(context, attempt, ffmServer, process, ep, mode, deadline, active)
            check(process.isAlive) { "portal worker exited during handshake" }
            check(active()) { "portal worker acquisition cancelled" }
            val preExec = verifyPeerAndPreExecMetadata(mode, peer, process.brokerPid)
            val channel =
                PortalChannel(
                    peer,
                    context.sockets,
                    context.limits.maxRequestBytes,
                    context.limits.maxResponseBytes,
                    context.limits.maxCapabilities,
                )
            val transport = PortalBrokerTransport.LinuxFfm(channel)
            attempt.upgradePeerToChannel(transport)
            transport to preExec
        }
    }

internal fun acquireWorkerPeer(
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
        is LaunchMode.DirectLegacy, is LaunchMode.DirectPreExec, is LaunchMode.DirectSeccompOnly -> {
            val endpoint = checkNotNull(ep) { "portal worker endpoint missing for non-isolated launch" }
            val accepted = context.handshake.acceptWithin(checkNotNull(server), process, endpoint.path, deadline, active)
            attempt.attachPeer(accepted)
            accepted
        }
        is LaunchMode.DirectDevUncontained -> error("CrossPlatformDevOnly does not use Linux FFM peer sockets")
    }

internal fun verifyPeerAndPreExecMetadata(
    mode: LaunchMode,
    peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    workerPid: Long,
): PreExecLaunchMetadata? =
    when (mode) {
        is LaunchMode.Isolated, is LaunchMode.DirectLegacy -> null
        is LaunchMode.DirectSeccompOnly -> {
            PortalPreExecLauncher.verifyDirectWorkerPeerCredentials(peer, workerPid)
            null
        }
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
        is LaunchMode.DirectDevUncontained -> error("CrossPlatformDevOnly does not use SO_PEERCRED verification")
    }

internal fun verifySealedSpawnerPeerCredentials(
    peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    expectedHelperPid: Long,
) {
    // socketpair(AF_UNIX) reports creator PID (helper), not child PID, in SO_PEERCRED.
    dev.mazewall.portal.spi
        .verifyPortalPeerCredentials(LinuxNative.snapshot(), peer, expectedHelperPid)
}

@OptIn(MazewallExperimental::class)
internal fun prepareWorkerScratchDir(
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
            attempt.createScratchDir(
                policy = scratchPolicy,
                endpoint = ep,
                requireNoExecMount = context.policy.nativeLibrary != null,
            )
        }
    }

internal fun verifyAndDeleteLandlockCanary(canaryPath: Path) {
    check(Files.size(canaryPath) == 0L) { "portal pre-exec Landlock canary was unexpectedly modified" }
    Files.deleteIfExists(canaryPath)
}

internal fun ResourceRetirement.rollbackSpawnFailure(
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

internal fun wrapWorkerStartupFailure(
    failure: Exception,
    attempt: StartupAttempt,
    isolationGroup: String,
): Exception {
    val lines = attempt.pumpSnapshot()?.lines.orEmpty()
    val hasWorkerDiagnostic = PortalDiagnosticMessages.extractBestStartupLine(lines) != null
    val shouldWrap =
        failure is PortalPeerClosedException ||
            hasWorkerDiagnostic ||
            failure.message.orEmpty().contains("portal worker exited") ||
            failure.message.orEmpty().contains("native portal worker")
    if (!shouldWrap) return failure
    val message = PortalDiagnosticMessages.formatStartupFailureMessage(isolationGroup, failure, lines)
    return PortalWorkerStartupException(DirectStartupFailure(message, failure))
}

internal fun requireWorkerClasspath(workerClasspath: String): String {
    require(workerClasspath.isNotBlank()) { "portal worker classpath is required from a verified runtime artifact" }
    return workerClasspath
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
    ): Unit =
        authorizeAndAwaitReady(
            process = process,
            channel = PortalBrokerTransport.LinuxFfm(channel),
            parentSession = parentSession,
            generation = generation,
            preExec = preExec,
            deadline = deadline,
            active = active,
            awaitInheritedFdBoot = awaitInheritedFdBoot,
        )

    fun authorizeAndAwaitReady(
        process: PortalWorkerLaunchHandle,
        channel: PortalBrokerTransport,
        parentSession: String,
        generation: PortalWorkerGeneration,
        preExec: PreExecLaunchMetadata?,
        deadline: Deadline,
        active: () -> Boolean,
        awaitInheritedFdBoot: Boolean = false,
        policyBaselineOverride: String? = null,
        devUncontained: Boolean = false,
    ) {
        check(active()) { "portal worker acquisition cancelled before parent authorization" }
        if (awaitInheritedFdBoot) {
            PortalParentAuthorization.acceptInheritedFdBoot(
                channel.receiveControl(deadline),
                expectedSession = parentSession,
                expectedPid = process.workerPid,
            )
        }
        val resources = measureAuthorizationResources(process, preExec, devUncontained)
        PortalMeasurementBudget(deadline, active).check()
        val callbackLimits = limits.callbackLimits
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
                maxCallbacksPerCall = callbackLimits.maxCallbacksPerCall,
                maxCallbackRequestBytes = callbackLimits.maxCallbackRequestBytes,
                maxCallbackResponseBytes = callbackLimits.maxCallbackResponseBytes,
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
            callbackLimits,
        )
        val policyBaseline = policyBaselineOverride ?: preExec?.policyBaseline ?: PortalWorkerReady.BASELINE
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
        devUncontained: Boolean,
    ): String {
        if (devUncontained) {
            require(!workerProfile.requiresCgroup && workerProfile.resources.maxOpenFiles == null) {
                "CrossPlatformDevOnly does not support cgroups or RLIMIT_NOFILE"
            }
            return "none"
        }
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
                services = WorkerRetirementServices(sockets, cgroups),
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
                devEndpoint = attempt.devEndpoint,
                failures = failures,
            )
            WorkerResourceBundle.logFailures(logger, failures)
            if (attempt.fullyRetired) provisionalAttempts.remove(attempt)
            cleanup.finish()
            attempt.fullyRetired
        } ?: false
}

internal fun attachWorkerCgroupIfDirect(
    context: BrokerSpawnContext,
    attempt: StartupAttempt,
    mode: LaunchMode,
    brokerPid: Long,
): PortalCgroupHandle? =
    when (mode) {
        is LaunchMode.Isolated, is LaunchMode.SealedSpawnerFd3, is LaunchMode.DirectDevUncontained -> null
        is LaunchMode.DirectLegacy, is LaunchMode.DirectPreExec, is LaunchMode.NativeImageFd3, is LaunchMode.DirectSeccompOnly ->
            attempt.attachCgroup(context.cgroupController, context.cgroupRoot, brokerPid, context.workerProfile)
    }

internal fun auditRegistrationFor(mode: LaunchMode): AuditRegistration? =
    when (mode) {
        is LaunchMode.Isolated, is LaunchMode.SealedSpawnerFd3, is LaunchMode.DirectDevUncontained -> null
        is LaunchMode.DirectLegacy -> mode.audit
        is LaunchMode.DirectPreExec -> mode.audit
        is LaunchMode.NativeImageFd3 -> mode.audit
        is LaunchMode.DirectSeccompOnly -> mode.audit
    }

internal fun startAuditWatchIfRegistered(
    context: BrokerSpawnContext,
    attempt: StartupAttempt,
    instanceId: UUID,
    brokerPid: Long,
    auditRegistration: AuditRegistration?,
    deadline: Deadline,
): PortalAuditSession? =
    auditRegistration?.let { registration ->
        checkNotNull(context.policy.audit)
            .watch(instanceId, brokerPid, registration.group, registration.canary)
            .also { session ->
                attempt.attachAudit(session)
                session.awaitWatch(deadline)
            }
    }

@OptIn(MazewallExperimental::class)
internal fun awaitWorkerReady(
    context: BrokerSpawnContext,
    mode: LaunchMode,
    pump: PortalWorkerOutput,
    process: PortalWorkerLaunchHandle,
    channel: PortalBrokerTransport,
    prepared: PreparedWorkerLaunch,
    preExec: PreExecLaunchMetadata?,
    deadline: Deadline,
    active: () -> Boolean,
) {
    when (mode) {
        is LaunchMode.NativeImageFd3 ->
            PortalNativeImageAttestation.awaitStdoutReady(pump, process, deadline, active)
        is LaunchMode.DirectDevUncontained ->
            context.handshake.authorizeAndAwaitReady(
                process = process,
                channel = channel,
                parentSession = prepared.parentSession,
                generation = prepared.expectedGeneration,
                preExec = null,
                deadline = deadline,
                active = active,
                awaitInheritedFdBoot = false,
                policyBaselineOverride = PortalWorkerReady.BASELINE_DEV_UNCONTAINED,
                devUncontained = true,
            )
        is LaunchMode.DirectSeccompOnly ->
            context.handshake.authorizeAndAwaitReady(
                process = process,
                channel = channel,
                parentSession = prepared.parentSession,
                generation = prepared.expectedGeneration,
                preExec = null,
                deadline = deadline,
                active = active,
                awaitInheritedFdBoot = false,
                policyBaselineOverride = PortalWorkerReady.BASELINE_SECCOMP_ONLY,
                devUncontained = false,
            )
        is LaunchMode.Isolated,
        is LaunchMode.SealedSpawnerFd3,
        is LaunchMode.DirectLegacy,
        is LaunchMode.DirectPreExec,
        ->
            context.handshake.authorizeAndAwaitReady(
                process = process,
                channel = channel,
                parentSession = prepared.parentSession,
                generation = prepared.expectedGeneration,
                preExec = preExec,
                deadline = deadline,
                active = active,
                awaitInheritedFdBoot = mode is LaunchMode.SealedSpawnerFd3,
            )
    }
}
