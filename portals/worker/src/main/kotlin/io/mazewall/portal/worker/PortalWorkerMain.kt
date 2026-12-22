package io.mazewall.portal.worker

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.InstallationReceipt
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PortalWorkerContainment
import io.mazewall.enforcer.api.PreExecWorkerContainmentReceipt
import io.mazewall.enforcer.api.ProcessPolicies
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.installOnSignalIsolatedDedicatedProcess
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalChannel
import io.mazewall.portal.PortalFrame
import io.mazewall.portal.PortalMethod
import io.mazewall.portal.PortalPeerClosedException
import io.mazewall.portal.PortalReadTimeoutException
import io.mazewall.portal.PortalRequestWriter
import io.mazewall.portal.PortalWorkerArgs
import io.mazewall.portal.PortalWorkerReady
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess

/**
 * Placement worker: process-wide policy then RPC. Not USER_NOTIF.
 * The default is the fixed fail-closed worker baseline.
 * The opt-in diagnostic launcher owns profile-driven standalone launches.
 * Guest impl is never loaded in the broker process.
 */
public object PortalWorkerMain {
    public const val READY: String = "MAZEWALL_PORTAL_WORKER_READY"
    private const val MAX_REJECTION_MESSAGE_CHARS = 1024

    @JvmStatic
    public fun main(args: Array<String>) {
        if (args.isEmpty()) {
            System.err.println("Usage: PortalWorkerMain <socket_path>")
            exitProcess(1)
        }
        require(PortalWorkerArgs.COMPLETE_PROFILE !in args) {
            "Use :portals:worker:runPortalProfileDiagnostics for standalone --complete-profile launches"
        }
        when (val preExec = parsePreExecArgs(args)) {
            is PreExecMode.Enabled -> {
                var preExecReceipt: PreExecWorkerContainmentReceipt? = null
                start(
                    args = args,
                    preExecLandlock = true,
                    requiredPolicy = PortalWorkerContainment::expectedWorkerPolicy,
                    requireLandlockSignalScope = false,
                    policyBaselineProvider = {
                        PortalWorkerReady.preExecBaselineForAbi(requireNotNull(preExecReceipt).landlockAbi)
                    },
                    installContainment = {
                        PortalWorkerContainment
                            .installOnPreExecLandlockedDedicatedProcess(preExec.canary)
                            .also { receipt ->
                                preExecReceipt = receipt
                                if (receipt.signalScopedByLandlock) {
                                    val _ = receipt.installationReceipt.requireProcessWideSignalIsolation()
                                }
                            }.installationReceipt
                    },
                )
            }
            PreExecMode.Disabled -> {
                start(args, requiredPolicy = ::staticWorkerPolicy, installContainment = ::installWorkerContainment)
            }
        }
    }

    internal sealed interface PreExecMode {
        data object Disabled : PreExecMode

        data class Enabled(
            val canary: Path?,
        ) : PreExecMode
    }

    internal fun parsePreExecArgs(args: Array<String>): PreExecMode {
        val enabled = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.PRE_EXEC_LANDLOCK)
        val rawCanary =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.LANDLOCK_CANARY,
                missingMessage = "missing --landlock-canary path",
            )
        val canary =
            if (rawCanary != null) {
                require(enabled) { "--landlock-canary requires --pre-exec-landlock" }
                require(rawCanary.isNotEmpty() && !rawCanary.startsWith("--")) { "invalid --landlock-canary path" }
                Path.of(rawCanary)
            } else {
                null
            }
        if (enabled) {
            require(PortalWorkerArgs.ISOLATED_LAUNCH_ID !in args) { "--pre-exec-landlock cannot be combined with --isolated-launch-id" }
            return PreExecMode.Enabled(canary = canary)
        }
        return PreExecMode.Disabled
    }

    @Suppress("SpreadOperator") // SUPPRESSION-RATIONALE: [abi-freeze] ProfilingResult returns frozen Array; ContainedExecutors exposes vararg only.
    internal fun runStandaloneProfile(
        socketPath: String,
        policies: () -> Array<Policy<*, Uncompiled>>,
    ) = start(arrayOf(socketPath)) { ContainedExecutors.installOnDedicatedProcess(*policies()) }

    internal fun parseIdleTimeoutMs(raw: String?): Long {
        val timeout = raw?.toLongOrNull() ?: 30_000L
        require(timeout > 0) { "portal worker idle timeout must be positive" }
        return timeout
    }

    internal fun parseAuditCanary(args: Array<String>): Path? =
        PortalWorkerArgs
            .optionalValue(
                args = args,
                flag = PortalWorkerArgs.AUDIT_CANARY,
                missingMessage = "missing --audit-canary path",
            )?.let { raw ->
                require(raw.isNotEmpty() && !raw.startsWith("--")) { "invalid --audit-canary path" }
                Path.of(raw)
            }

    private fun start(
        args: Array<String>,
        preExecLandlock: Boolean = false,
        requiredPolicy: () -> PolicyDefinition<*>? = { null },
        requireLandlockSignalScope: Boolean = true,
        policyBaselineProvider: () -> String = { PortalWorkerReady.BASELINE },
        installContainment: () -> InstallationReceipt,
    ) {
        // Idle workers must not exit on quiet periods: timeouts are an idle tick (continue),
        // while clean peer EOF stops the loop and I/O failures terminate with their cause.
        // The deadline is injectable so tests can prove
        // idle-tick survival in milliseconds instead of minutes
        // (issue-20260824-011654).
        val idleTimeoutMs = parseIdleTimeoutMs(System.getProperty("io.mazewall.portal.worker.idleTimeoutMs"))
        val rawConfig = RawPortalWorkerBootstrap.parse(args, System.getProperty("io.mazewall.portal.worker.dispatchers"))
        val maxOpenFiles = PortalWorkerOpenFiles.apply(args)
        val receiptLifetime = PortalWorkerProcessReceiptLifetime()
        val sockets = RealSocketManager
        val connected = sockets.connect(args[0])
        val channel =
            io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = { PortalChannel(connected, sockets) },
                rollback = { sockets.close(connected) },
            )
        val transport = ChannelWorkerTransport(channel, idleTimeoutMs)
        var startup: RequiredStartup? = null
        val parentSession =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.PARENT_SESSION,
                duplicateMessage = "duplicate required parent startup session",
                missingMessage = "missing required parent session",
            )
        val group = args.indexOf(PortalWorkerArgs.WORKER_GROUP).takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
        val auditCanary = parseAuditCanary(args)
        var rawHandle: RawPortalDispatcherHandle? = null
        io.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
            action = {
                runWorker(
                    transport,
                    receiptLifetime = receiptLifetime,
                    authorizeParent = { startup = authorizeRequiredStartup(args, group, channel, maxOpenFiles, preExecLandlock, rawConfig) },
                    installContainment = installContainment,
                    requiredPolicy = requiredPolicy,
                    requireLandlockSignalScope = requireLandlockSignalScope,
                    createDispatcher = {
                        createWorkerDispatcher(
                            rawConfig = rawConfig,
                            group = group,
                            auditCanary = auditCanary,
                            maxResponseBytes = startup?.maxResponseBytes ?: PortalFrame.MAX_PAYLOAD,
                        ) { rawHandle = it }
                    },
                    publishReady = {
                        if (parentSession != null) {
                            val checked = requireNotNull(startup)
                            channel.sendControl(checked.toReady(policyBaselineProvider()).frame(), checked.deadline)
                        } else {
                            println(READY)
                            System.out.flush()
                            check(!System.out.checkError()) { "portal worker readiness publication failed" }
                        }
                    },
                )
            },
            cleanup = {
                attempt { rawHandle?.closeable?.close() }
            },
        )
    }

    internal fun createWorkerDispatcher(
        rawConfig: RawPortalWorkerConfig?,
        group: String?,
        auditCanary: Path?,
        maxResponseBytes: Int,
        onRawHandle: (RawPortalDispatcherHandle) -> Unit,
    ): PortalWorkerDispatcher {
        auditCanary?.let(::verifyAuditCanary)
        if (rawConfig != null) {
            return RawPortalWorkerBootstrap
                .createDispatcher(rawConfig, PortalWorkerMain::class.java.classLoader, maxResponseBytes)
                .also(onRawHandle)
                .dispatcher
        }
        val builder = PortalDispatcherTable.Builder()
        val _ = bootstrapWorkerDispatchers(
            builder,
            System.getProperty("io.mazewall.portal.worker.dispatchers"),
            PortalWorkerMain::class.java.classLoader,
            group,
        )
        val dispatcherTable = builder.build()
        return PortalWorkerDispatcher { method, payload, fds ->
            PortalRequestWriter.withReplyLimit(maxResponseBytes) {
                when (method) {
                    is PortalMethod.Generated -> dispatcherTable.dispatchOrNull(method, payload, fds) ?: throw UnknownPortalMethod(method)
                    PortalMethod.Echo,
                    PortalMethod.Checksum,
                    PortalMethod.Sleep,
                    -> PortalBuiltinDispatch.handle(method, payload, fds)
                }
            }
        }
    }

    internal fun verifyAuditCanary(path: Path) {
        try {
            Files.newInputStream(path).use { it.read() }
        } catch (_: AccessDeniedException) {
            return
        }
        error("Portal audit canary unexpectedly readable")
    }

    internal data class RequiredStartup(
        val session: String,
        val pid: Long,
        val generation: io.mazewall.portal.PortalWorkerGeneration,
        val launchIdentity: String,
        val resources: String,
        val isolatedLaunch: io.mazewall.portal.PortalIsolatedLaunchIdentity?,
        val deadline: io.mazewall.platform.lifecycle.Deadline,
        val maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
    ) {
        fun toReady(policyBaseline: String): PortalWorkerReady =
            PortalWorkerReady(
                session = session,
                childPid = pid,
                generation = generation,
                launch = launchIdentity,
                resources = resources,
                isolatedLaunch = isolatedLaunch,
                policyBaseline = policyBaseline,
            )
    }

    private fun authorizeRequiredStartup(
        args: Array<String>,
        group: String?,
        channel: PortalChannel,
        maxOpenFiles: Int?,
        preExecLandlock: Boolean,
        rawConfig: RawPortalWorkerConfig?,
    ): RequiredStartup? {
        val session =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.PARENT_SESSION,
                duplicateMessage = "duplicate required parent startup session",
                missingMessage = "missing required parent session",
            ) ?: return null
        val rawTimeout = PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.PARENT_TIMEOUT_MS, "missing or duplicate parent startup deadline")
        val timeout = requireNotNull(rawTimeout.toLongOrNull()) { "invalid parent startup deadline" }
        require(timeout > 0) { "parent startup deadline must be positive" }
        println("MAZEWALL_PORTAL_PARENT_AUTH_PENDING")
        System.out.flush()
        check(!System.out.checkError()) { "parent startup diagnostic publication failed" }
        val deadline = io.mazewall.platform.lifecycle.Deadline
            .afterMillis(timeout)
        val launchArg = PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.LAUNCH_CONTRACT, "missing or duplicate required launch contract")
        val launch = io.mazewall.portal.PortalLaunchContract
            .fromArgument(launchArg)
        launch.checkMarkers()
        val pid = ProcessHandle.current().pid()
        val isolatedLaunchId = isolatedLaunchId(args)
        if (!preExecLandlock) {
            launch.checkDescriptors(pid)
            launch.checkStdio(pid)
        }
        val requireCgroup = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.REQUIRE_CGROUP, "duplicate required cgroup selector")
        val authorization = channel.receiveControl(deadline)
        val resources =
            if (preExecLandlock) {
                io.mazewall.portal.PortalParentResources
                    .measureWorkerPreExec(requireCgroup, maxOpenFiles)
            } else {
                io.mazewall.portal.PortalParentResources
                    .measure(pid, requireCgroup, maxOpenFiles)
            }
        val permit =
            if (isolatedLaunchId == null) {
                io.mazewall.portal.PortalParentAuthorization
                    .accept(authorization, session, pid, launch.identity, resources)
            } else {
                io.mazewall.portal.PortalParentAuthorization
                    .acceptIsolated(authorization, session, pid, launch.identity, resources, isolatedLaunchId)
            }
        channel.configureTransportBounds(
            sendPayloadLimit = permit.maxResponseBytes,
            receivePayloadLimit = permit.maxRequestBytes,
            capabilityLimit = permit.maxCapabilities,
        )
        if (!preExecLandlock) {
            channel.checkStartupDescriptors(launch)
        }
        channel.sendControl(permit.acknowledgement(), deadline)
        val generation = captureRequiredGeneration(args, group, rawConfig)
        return RequiredStartup(
            session = session,
            pid = pid,
            generation = generation,
            launchIdentity = launch.identity,
            resources = resources,
            isolatedLaunch = permit.isolatedLaunch,
            deadline = deadline,
            maxResponseBytes = permit.maxResponseBytes,
        )
    }

    internal fun isolatedLaunchId(args: Array<String>): java.util.UUID? {
        val rawUuid =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.ISOLATED_LAUNCH_ID,
                duplicateMessage = "duplicate isolated launch identity",
                missingMessage = "invalid isolated launch UUID",
            ) ?: return null
        return try {
            java.util.UUID.fromString(rawUuid)
        } catch (invalid: IllegalArgumentException) {
            throw IllegalArgumentException("invalid isolated launch UUID", invalid)
        }
    }

    /** Owns startup until readiness; the driver acquires transport ownership only after publication. */
    internal fun runWorker(
        transport: PortalWorkerTransport,
        installContainment: () -> InstallationReceipt,
        createDispatcher: () -> PortalWorkerDispatcher,
        publishReady: (InstallationReceipt) -> Unit,
        authorizeParent: () -> Unit = {},
        requiredPolicy: () -> io.mazewall.enforcer.api.PolicyDefinition<*>? = { null },
        receiptLifetime: PortalWorkerReceiptLifetime = PortalWorkerReceiptLifetime.Execution,
        requireLandlockSignalScope: Boolean = true,
    ) {
        var receipt: InstallationReceipt? = null
        val (driver, installed) =
            io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    authorizeParent()
                    val current = installContainment()
                    receipt = current
                    receiptLifetime.retain(current)
                    val _ = current.requireInstalled()
                    current.failure?.let { throw it }
                    check(current.fallback == io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL) { "worker receipt forbids fallback" }
                    check(
                        current.processWide &&
                            current.landlockApplied &&
                            current.progress?.processWide == true &&
                            current.progress?.seccompApplied == true &&
                            current.progress?.landlockApplied == true,
                    ) {
                        "worker requires newly installed process-wide Seccomp and filesystem containment"
                    }
                    val expectedPolicy = requiredPolicy()
                    if (expectedPolicy != null) {
                        check(current.requestedPolicy == expectedPolicy) { "installed worker policy does not match static baseline" }
                        if (requireLandlockSignalScope) {
                            val _ = current.requireProcessWideSignalIsolation()
                        }
                    }
                    val initialized = PortalWorkerDriver(transport, createDispatcher())
                    publishReady(current)
                    initialized to current
                },
                rollback = { failure ->
                    // Closing RPC permits parent rollback before the JVM can print an uncaught failure.
                    attempt {
                        System.err.println("portal worker startup rejected: ${failure.message?.take(MAX_REJECTION_MESSAGE_CHARS) ?: failure.javaClass.simpleName}")
                        System.err.flush()
                    }
                    attempt { transport.close() }
                    attempt { receipt?.let(receiptLifetime::executionEnded) }
                },
            )
        // Main return need not end a JVM containing guest-created non-daemon threads.
        finishWorkerExecution(driver, installed, receiptLifetime)
    }

    private fun finishWorkerExecution(
        driver: PortalWorkerDriver,
        actualReceipt: InstallationReceipt,
        receiptLifetime: PortalWorkerReceiptLifetime,
    ) {
        io.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
            action = { driver.run() },
            cleanup = { attempt { receiptLifetime.executionEnded(actualReceipt) } },
        )
    }

    internal fun publishDispatcherTable(raw: String?): PortalDispatcherPublication = PortalDispatcherRegistry.publishStrict(raw)

    private class StaticWorkerPolicies(
        val filesystem: Policy<*, Uncompiled>,
        val denyProcessCreation: Policy<*, Uncompiled>,
        val denyNetwork: Policy<*, Uncompiled>,
        val denyCrossProcessInspection: Policy<*, Uncompiled>,
    )

    internal fun installWorkerContainment(): InstallationReceipt {
        val policies = staticWorkerPolicies()
        return installOnSignalIsolatedDedicatedProcess(
            policies.filesystem,
            policies.denyProcessCreation,
            policies.denyNetwork,
            policies.denyCrossProcessInspection,
        )
    }

    internal fun staticWorkerPolicy(): PolicyDefinition<*> {
        val policies = staticWorkerPolicies()
        return PolicyDefinition.combine(
            policies.filesystem.definition,
            policies.denyProcessCreation.definition,
            policies.denyNetwork.definition,
            policies.denyCrossProcessInspection.definition,
        )
    }

    private fun staticWorkerPolicies(): StaticWorkerPolicies =
        StaticWorkerPolicies(
            filesystem = ProcessPolicies.workerFilesystem(RuntimeProfile.HOTSPOT_JIT),
            denyProcessCreation = ProcessPolicies.denyProcessCreation(RuntimeProfile.HOTSPOT_JIT),
            denyNetwork = ProcessPolicies.denyNetwork(RuntimeProfile.HOTSPOT_JIT),
            denyCrossProcessInspection =
                ProcessPolicyBuilder
                    .denyList(RuntimeProfile.HOTSPOT_JIT)
                    .block(
                        io.mazewall.platform.syscall.Syscall.PTRACE,
                        io.mazewall.platform.syscall.Syscall.PROCESS_VM_READV,
                        io.mazewall.platform.syscall.Syscall.PROCESS_VM_WRITEV,
                        io.mazewall.platform.syscall.Syscall.PIDFD_GETFD,
                    ).build(),
        )

    private fun captureRequiredGeneration(
        args: Array<String>,
        group: String?,
        rawConfig: RawPortalWorkerConfig?,
    ): io.mazewall.portal.PortalWorkerGeneration {
        val actual =
            if (rawConfig != null) {
                RawPortalWorkerBootstrap.captureGeneration(
                    System.getProperty("java.class.path"),
                    rawConfig,
                    PortalWorkerMain::class.java.classLoader,
                )
            } else {
                require(
                    args.count { it == PortalWorkerArgs.WORKER_GROUP } <= 1 &&
                        args.count { it == PortalWorkerArgs.WORKER_BUNDLE } <= 1,
                ) { "duplicate worker generation selector" }
                require(PortalWorkerArgs.WORKER_GROUP !in args || !group.isNullOrBlank()) { "missing required worker group" }
                val manifests = io.mazewall.portal.PortalServiceManifestCatalog
                    .load(PortalWorkerMain::class.java.classLoader)
                    .filter { group == null || it.isolationGroup == group }
                require(group == null || manifests.isNotEmpty()) { "required worker group has no real manifest" }
                val bundle = args.indexOf(PortalWorkerArgs.WORKER_BUNDLE).takeIf { it >= 0 }?.let {
                    java.nio.file.Path
                        .of(requireNotNull(args.getOrNull(it + 1)))
                }
                io.mazewall.portal.PortalWorkerGeneration
                    .capture(System.getProperty("java.class.path"), bundle, manifests)
            }
        val expectedGeneration =
            PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.WORKER_GENERATION, "missing or duplicate required worker generation")
        require(expectedGeneration == "${actual.inputs}:${actual.manifests}:${actual.runtime}") { "actual worker inputs do not match required launch generation" }
        return actual
    }
}

private class ChannelWorkerTransport(
    private val channel: PortalChannel,
    private val idleTimeoutMs: Long,
) : PortalWorkerTransport {
    override fun receive(): PortalWorkerReceive = receiveWorkerFrame { channel.receive(idleTimeoutMs) }

    override fun send(frame: io.mazewall.portal.PortalFrame) {
        channel.send(frame)
    }

    override fun close() {
        channel.close()
    }
}

internal fun receiveWorkerFrame(read: () -> Pair<PortalFrame, List<Capability.ReadFd>>): PortalWorkerReceive =
    try {
        val (frame, fds) = read()
        PortalWorkerReceive.Frame(frame, fds)
    } catch (_: PortalReadTimeoutException) {
        PortalWorkerReceive.Idle
    } catch (closed: PortalPeerClosedException) {
        if (closed.suppressed.isEmpty()) PortalWorkerReceive.PeerClosed else PortalWorkerReceive.Failure(closed)
    } catch (failure: java.io.IOException) {
        PortalWorkerReceive.Failure(failure)
    }
