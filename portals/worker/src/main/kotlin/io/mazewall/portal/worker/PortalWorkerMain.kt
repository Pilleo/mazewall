package io.mazewall.portal.worker

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.InstallationReceipt
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PortalWorkerContainment
import io.mazewall.enforcer.api.PreExecWorkerContainmentReceipt
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.PortalWorkerReady
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import java.net.URLClassLoader
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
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
    private const val MAX_CAUSE_CHAIN_DEPTH = 4

    @JvmStatic
    public fun main(args: Array<String>) {
        val plan =
            when (val decision = parseWorkerLaunchPlan(args)) {
                WorkerLaunchDecision.MissingSocket -> {
                    System.err.println("Usage: PortalWorkerMain <socket_path>")
                    exitProcess(1)
                }
                is WorkerLaunchDecision.Ready -> decision.plan
            }
        when (val preExec = plan.preExec) {
            is PreExecMode.Enabled -> {
                var preExecReceipt: PreExecWorkerContainmentReceipt? = null
                start(
                    plan = plan,
                    preExecLandlock = true,
                    requiredPolicy = { PortalWorkerContainment.expectedWorkerPolicy(preExec.allowScratchFsWrites) },
                    requireLandlockSignalScope = false,
                    policyBaselineProvider = {
                        PortalWorkerReady.preExecBaselineForAbi(
                            requireNotNull(preExecReceipt).landlockAbi,
                            allowScratchFsWrites = preExec.allowScratchFsWrites,
                        )
                    },
                    installContainment = {
                        PortalWorkerContainment
                            .installOnPreExecLandlockedDedicatedProcess(
                                probeCanary = preExec.canary,
                                allowScratchFsWrites = preExec.allowScratchFsWrites,
                            ).also { receipt ->
                                preExecReceipt = receipt
                                if (receipt.signalScopedByLandlock) {
                                    val _ = receipt.installationReceipt.requireProcessWideSignalIsolation()
                                }
                            }.installationReceipt
                    },
                )
            }
            PreExecMode.Disabled -> {
                start(plan = plan, requiredPolicy = ::staticWorkerPolicy, installContainment = ::installWorkerContainment)
            }
        }
    }

    internal sealed interface WorkerLaunchDecision {
        data object MissingSocket : WorkerLaunchDecision

        data class Ready(
            val plan: WorkerLaunchPlan,
        ) : WorkerLaunchDecision
    }

    internal data class WorkerLaunchPlan(
        val socketPath: String,
        val preExec: PreExecMode,
        val idleTimeoutMs: Long,
        val rawConfig: RawPortalWorkerConfig?,
        val parentSession: String?,
        val parentTimeoutMs: Long?,
        val launchContractArg: String?,
        val requireCgroup: Boolean,
        val isolatedLaunchId: java.util.UUID?,
        val group: String?,
        val bundle: Path?,
        val expectedGeneration: String?,
        val auditCanary: Path?,
        val guestClasspath: List<Path> = emptyList(),
        val runtimeConfig: RuntimePortalWorkerConfig? = null,
        val maxConcurrency: Int = 1,
        val inheritedFd: Int? = null,
        val maxOpenFiles: Int? = null,
    )

    internal interface WorkerStartupChannel {
        fun receiveControl(deadline: io.mazewall.platform.lifecycle.Deadline): PortalFrame

        fun configureTransportBounds(
            sendPayloadLimit: Int,
            receivePayloadLimit: Int,
            capabilityLimit: Int,
        )

        fun checkStartupDescriptors(launch: io.mazewall.portal.spi.PortalLaunchContract)

        fun sendControl(
            frame: PortalFrame,
            deadline: io.mazewall.platform.lifecycle.Deadline,
        )
    }

    internal fun parseWorkerLaunchPlan(
        args: Array<String>,
        property: (String) -> String? = System::getProperty,
    ): WorkerLaunchDecision {
        if (args.isEmpty()) return WorkerLaunchDecision.MissingSocket
        require(PortalWorkerArgs.COMPLETE_PROFILE !in args) {
            "Use :portals:worker:runPortalProfileDiagnostics for standalone --complete-profile launches"
        }
        val maxOpenFiles = PortalWorkerOpenFiles.parse(args)
        val preExec = parsePreExecArgs(args)
        val idleTimeoutMs = parseIdleTimeoutMs(property("io.mazewall.portal.worker.idleTimeoutMs"))
        val rawConfig = RawPortalWorkerBootstrap.parse(args, property("io.mazewall.portal.worker.dispatchers"))
        val guestClasspath = PortalWorkerGuestClasspath.parse(args)
        val runtimeConfig = RuntimePortalWorkerBootstrap.parse(args, property("io.mazewall.portal.worker.dispatchers"), guestClasspath)
        require(guestClasspath.isEmpty() || rawConfig == null) { "raw portal worker cannot be combined with ${PortalWorkerArgs.GUEST_CLASSPATH}" }
        require(rawConfig == null || runtimeConfig == null) { "raw portal worker cannot be combined with runtime portal worker" }
        val parentSession =
            PortalWorkerArgs.optionalValue(args, PortalWorkerArgs.PARENT_SESSION, "duplicate required parent startup session", "missing required parent session")
        val parent = parseParentLaunchOptions(args, parentSession)
        val (group, bundle) = parseGenerationSelectors(args, rawConfig, enforceStrict = parentSession != null && runtimeConfig == null)
        val inheritedFd = PortalWorkerInheritedFd.parse(args)
        if (inheritedFd != null) {
            require(args[0] == "inherited-fd:3") { "Expected socket placeholder 'inherited-fd:3' when --inherited-fd 3 is set" }
        }
        return WorkerLaunchDecision.Ready(
            WorkerLaunchPlan(
                socketPath = args[0],
                preExec = preExec,
                idleTimeoutMs = idleTimeoutMs,
                rawConfig = rawConfig,
                parentSession = parentSession,
                parentTimeoutMs = parent.timeoutMs,
                launchContractArg = parent.launchContractArg,
                requireCgroup = parent.requireCgroup,
                isolatedLaunchId = parent.isolatedLaunchId,
                group = group,
                bundle = bundle,
                expectedGeneration = parent.expectedGeneration,
                auditCanary = parseAuditCanary(args),
                guestClasspath = guestClasspath,
                runtimeConfig = runtimeConfig,
                maxConcurrency = parseMaxConcurrency(args),
                inheritedFd = inheritedFd,
                maxOpenFiles = maxOpenFiles,
            ),
        )
    }

    private fun parseParentLaunchOptions(
        args: Array<String>,
        parentSession: String?,
    ): PortalWorkerStartupAuth.ParentLaunchOptions {
        if (parentSession == null) return PortalWorkerStartupAuth.ParentLaunchOptions(null, null, false, null, null)
        val rawTimeout = PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.PARENT_TIMEOUT_MS, "missing or duplicate parent startup deadline")
        val timeout = requireNotNull(rawTimeout.toLongOrNull()) { "invalid parent startup deadline" }
        require(timeout > 0) { "parent startup deadline must be positive" }
        val launchArg = PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.LAUNCH_CONTRACT, "missing or duplicate required launch contract")
        val isolatedId = isolatedLaunchId(args)
        val requireCgroup = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.REQUIRE_CGROUP, "duplicate required cgroup selector")
        val expectedGeneration =
            PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.WORKER_GENERATION, "missing or duplicate required worker generation")
        return PortalWorkerStartupAuth.ParentLaunchOptions(timeout, launchArg, requireCgroup, isolatedId, expectedGeneration)
    }

    private fun parseGenerationSelectors(
        args: Array<String>,
        rawConfig: RawPortalWorkerConfig?,
        enforceStrict: Boolean,
    ): Pair<String?, Path?> {
        if (!enforceStrict || rawConfig != null) {
            val group = args.indexOf(PortalWorkerArgs.WORKER_GROUP).takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
            return group to null
        }
        require(
            args.count { it == PortalWorkerArgs.WORKER_GROUP } <= 1 &&
                args.count { it == PortalWorkerArgs.WORKER_BUNDLE } <= 1,
        ) { "duplicate worker generation selector" }
        val group = args.indexOf(PortalWorkerArgs.WORKER_GROUP).takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
        require(PortalWorkerArgs.WORKER_GROUP !in args || !group.isNullOrBlank()) { "missing required worker group" }
        val bundle =
            args.indexOf(PortalWorkerArgs.WORKER_BUNDLE).takeIf { it >= 0 }?.let {
                Path.of(requireNotNull(args.getOrNull(it + 1)))
            }
        return group to bundle
    }

    internal fun verifyWorkerGeneration(
        expectedGeneration: String,
        actual: io.mazewall.portal.spi.PortalWorkerGeneration,
    ) {
        require(expectedGeneration == "${actual.inputs}:${actual.manifests}:${actual.runtime}") {
            "actual worker inputs do not match required launch generation"
        }
    }

    internal sealed interface PreExecMode {
        data object Disabled : PreExecMode

        data class Enabled(
            val canary: Path?,
            val allowScratchFsWrites: Boolean = false,
        ) : PreExecMode
    }

    internal fun parsePreExecArgs(args: Array<String>): PreExecMode {
        val enabled = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.PRE_EXEC_LANDLOCK)
        val allowScratchFsWrites = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.ALLOW_SCRATCH_FS_WRITES)
        require(!allowScratchFsWrites || enabled) {
            "${PortalWorkerArgs.ALLOW_SCRATCH_FS_WRITES} requires ${PortalWorkerArgs.PRE_EXEC_LANDLOCK}"
        }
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
            return PreExecMode.Enabled(canary = canary, allowScratchFsWrites = allowScratchFsWrites)
        }
        return PreExecMode.Disabled
    }

    @Suppress("SpreadOperator") // SUPPRESSION-RATIONALE: [abi-freeze] ProfilingResult returns frozen Array; ContainedExecutors exposes vararg only.
    internal fun runStandaloneProfile(
        socketPath: String,
        policies: () -> Array<Policy<*, Uncompiled>>,
    ) {
        val args = arrayOf(socketPath)
        val plan = when (val decision = parseWorkerLaunchPlan(args)) {
            is WorkerLaunchDecision.Ready -> decision.plan
            WorkerLaunchDecision.MissingSocket -> error("Missing socket path for standalone profile")
        }
        start(plan = plan) { ContainedExecutors.installOnDedicatedProcess(*policies()) }
    }

    internal fun parseIdleTimeoutMs(raw: String?): Long {
        val timeout = raw?.toLongOrNull() ?: 30_000L
        require(timeout > 0) { "portal worker idle timeout must be positive" }
        return timeout
    }

    internal fun parseMaxConcurrency(args: Array<String>): Int = PortalWorkerArgs.parseMaxConcurrency(args)

    internal fun parseAuditCanary(args: Array<String>): Path? =
        PortalWorkerArgs.optionalValue(args, PortalWorkerArgs.AUDIT_CANARY, missingMessage = "missing --audit-canary path")?.let { raw ->
            require(raw.isNotEmpty() && !raw.startsWith("--")) { "invalid --audit-canary path" }
            Path.of(raw)
        }

    // SUPPRESSION-RATIONALE: [process-exit-boundary] Any uncaught worker Throwable must map to halt(1) so non-daemon guest threads or hung shutdown hooks cannot keep the worker alive.
    @Suppress("TooGenericExceptionCaught")
    private fun start(
        plan: WorkerLaunchPlan,
        preExecLandlock: Boolean = false,
        requiredPolicy: () -> PolicyDefinition<*>? = { null },
        requireLandlockSignalScope: Boolean = true,
        policyBaselineProvider: () -> String = { PortalWorkerReady.BASELINE },
        installContainment: () -> InstallationReceipt,
    ) {
        var exitCode = 0
        var activeChannel: PortalChannel? = null
        try {
            // Idle workers survive quiet ticks; clean peer EOF stops the loop and I/O failures terminate.
            // Deadline is injectable for fast idle-tick tests (issue-20260824-011654).
            PortalWorkerOpenFiles.disableCoreDumps()
            val _ = PortalWorkerOpenFiles.applyLimit(plan.maxOpenFiles)
            val receiptLifetime = PortalWorkerProcessReceiptLifetime()
            val sockets = RealSocketManager
            val connected = PortalWorkerInheritedFd.openSocket(plan, sockets)
            val channel =
                io.mazewall.platform.fd.ResourceRetirement
                    .runWithRollback(
                        action = { PortalChannel(connected, sockets, useEpollWait = false) },
                        rollback = { sockets.close(connected) },
                    ).also { activeChannel = it }
            val startupChannel = PortalWorkerStartupChannel(channel)
            val transport = ChannelWorkerTransport(channel, plan.idleTimeoutMs)
            val watchdogActive = AtomicBoolean(true)
            var watchdog: Thread? = null
            var startup: RequiredStartup? = null
            var rawHandle: RawPortalDispatcherHandle? = null
            var guestLoader: URLClassLoader? = null
            io.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
                action = {
                    runWorker(
                        transport,
                        receiptLifetime = receiptLifetime,
                        authorizeParent = {
                            startup = authorizeRequiredStartup(
                                plan = plan,
                                channel = startupChannel,
                                preExecLandlock = preExecLandlock,
                            )
                        },
                        installContainment = installContainment,
                        requiredPolicy = requiredPolicy,
                        requireLandlockSignalScope = requireLandlockSignalScope,
                        createDispatcher = {
                            watchdog = PortalBrokerWatchdog.start(channel, watchdogActive)
                            createWorkerDispatcher(
                                rawConfig = plan.rawConfig,
                                group = plan.group,
                                auditCanary = plan.auditCanary,
                                maxResponseBytes = startup?.maxResponseBytes ?: PortalFrame.MAX_PAYLOAD,
                                guestClasspath = plan.guestClasspath,
                                onGuestLoader = { guestLoader = it },
                                runtimeConfig = plan.runtimeConfig,
                            ) { rawHandle = it }
                        },
                        maxConcurrency = plan.maxConcurrency,
                        publishReady = {
                            if (plan.parentSession != null) {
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
                    watchdogActive.set(false)
                    watchdog?.interrupt()
                    attempt { rawHandle?.closeable?.close() }
                    attempt { guestLoader?.close() }
                },
            )
        } catch (failure: Throwable) {
            exitCode = 1
            try {
                System.err.println("portal worker failed: ${formatFailureMessage(failure)}")
                System.err.flush()
            } catch (_: Throwable) {
                // Best-effort diagnostic only before halting the worker process.
            }
        } finally {
            try {
                activeChannel?.stopPollerForHalt()
            } catch (_: Throwable) {
                // Proceed directly to halt regardless of poller cleanup state.
            } finally {
                Runtime.getRuntime().halt(exitCode)
            }
        }
    }

    private fun formatFailureMessage(failure: Throwable): String {
        val parts = mutableListOf<String>()
        val visited = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<Throwable, Boolean>())
        var current: Throwable? = failure
        while (current != null && parts.size < MAX_CAUSE_CHAIN_DEPTH && visited.add(current)) {
            val detail = current.message?.takeIf(String::isNotBlank)
            parts += if (detail == null) current.javaClass.name else "${current.javaClass.name}: $detail"
            current = current.cause
        }
        return parts.joinToString(" -> ").take(MAX_REJECTION_MESSAGE_CHARS)
    }

    internal fun createWorkerDispatcher(
        rawConfig: RawPortalWorkerConfig?,
        group: String?,
        auditCanary: Path?,
        maxResponseBytes: Int,
        guestClasspath: List<Path> = emptyList(),
        onGuestLoader: (URLClassLoader) -> Unit = {},
        runtimeConfig: RuntimePortalWorkerConfig? = null,
        onRawHandle: (RawPortalDispatcherHandle) -> Unit,
    ): PortalWorkerDispatcher {
        auditCanary?.let(::verifyAuditCanary)
        if (rawConfig != null) {
            require(guestClasspath.isEmpty() && runtimeConfig == null) { "raw portal worker cannot be combined with guest or runtime flags" }
            return RawPortalWorkerBootstrap.createDispatcher(rawConfig, PortalWorkerMain::class.java.classLoader, maxResponseBytes).also(onRawHandle).dispatcher
        }
        if (runtimeConfig != null) {
            return RuntimePortalWorkerBootstrap.createDispatcher(runtimeConfig, PortalWorkerMain::class.java.classLoader, maxResponseBytes).also(onRawHandle).dispatcher
        }
        val parentLoader = PortalWorkerMain::class.java.classLoader
        val dispatcherTable =
            if (guestClasspath.isEmpty()) {
                buildDispatcherTable(parentLoader, group)
            } else {
                val urls = guestClasspath.map { it.toUri().toURL() }.toTypedArray()

                // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back on failure or transferred to caller via onGuestLoader for cleanup.
                @Suppress("MissingUseCall")
                val childLoader = URLClassLoader(urls, parentLoader)
                io.mazewall.platform.fd.ResourceRetirement
                    .runWithRollback(
                        action = {
                            buildDispatcherTable(childLoader, group)
                        },
                        rollback = { childLoader.close() },
                    ).also { onGuestLoader(childLoader) }
            }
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

    private fun buildDispatcherTable(
        loader: ClassLoader,
        group: String?,
    ): PortalDispatcherTable {
        val builder = PortalDispatcherTable.Builder()
        val _ = bootstrapWorkerDispatchers(
            builder,
            System.getProperty("io.mazewall.portal.worker.dispatchers"),
            loader,
            group,
        )
        return builder.build()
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
        val generation: io.mazewall.portal.spi.PortalWorkerGeneration,
        val launchIdentity: String,
        val resources: String,
        val isolatedLaunch: io.mazewall.portal.spi.PortalIsolatedLaunchIdentity?,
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

    internal class StartupHooks(
        val publishPending: () -> Unit = PortalWorkerStartupAuth::publishParentAuthPending,
        val currentPid: () -> Long = { ProcessHandle.current().pid() },
        val checkLaunch: (io.mazewall.portal.spi.PortalLaunchContract, Long, Boolean) -> Unit = PortalWorkerStartupAuth::verifyLaunchContract,
        val measureResources: (Long, Boolean, Int?, Boolean) -> String = PortalWorkerStartupAuth::measureStartupResources,
        val captureGeneration: (Array<String>, String?, RawPortalWorkerConfig?) -> io.mazewall.portal.spi.PortalWorkerGeneration = { a, g, r ->
            captureRequiredGeneration(a, g, r, guestClasspath = PortalWorkerGuestClasspath.parse(a))
        },
        val capturePlanGeneration: ((WorkerLaunchPlan) -> io.mazewall.portal.spi.PortalWorkerGeneration)? = null,
    )

    internal fun authorizeRequiredStartup(
        plan: WorkerLaunchPlan,
        channel: WorkerStartupChannel,
        preExecLandlock: Boolean,
        hooks: StartupHooks = StartupHooks(),
    ): RequiredStartup? {
        require(plan.guestClasspath.isEmpty() || plan.rawConfig == null) {
            "raw portal worker cannot be combined with ${PortalWorkerArgs.GUEST_CLASSPATH}"
        }
        require(plan.rawConfig == null || plan.runtimeConfig == null) {
            "raw portal worker cannot be combined with runtime portal worker"
        }
        val session = plan.parentSession ?: return null
        val parent =
            PortalWorkerStartupAuth.ParentLaunchOptions(
                timeoutMs = plan.parentTimeoutMs,
                launchContractArg = plan.launchContractArg,
                requireCgroup = plan.requireCgroup,
                isolatedLaunchId = plan.isolatedLaunchId,
                expectedGeneration = plan.expectedGeneration,
            )
        return PortalWorkerStartupAuth.authorizeWithOptions(
            session = session,
            parent = parent,
            channel = channel,
            maxOpenFiles = plan.maxOpenFiles,
            preExecLandlock = preExecLandlock,
            inheritedFd = plan.inheritedFd,
            hooks = hooks,
            resolveGeneration = {
                hooks.capturePlanGeneration?.invoke(plan)
                    ?: if (plan.runtimeConfig != null) {
                        PortalWorkerStartupAuth.captureRuntimeGeneration(plan.runtimeConfig, requireNotNull(plan.expectedGeneration))
                    } else {
                        captureRequiredGenerationForPlan(plan)
                    }
            },
        )
    }

    internal fun authorizeRequiredStartup(
        args: Array<String>,
        group: String?,
        channel: WorkerStartupChannel,
        maxOpenFiles: Int?,
        preExecLandlock: Boolean,
        rawConfig: RawPortalWorkerConfig?,
        hooks: StartupHooks = StartupHooks(),
        guestClasspath: List<Path> = emptyList(),
        runtimeConfig: RuntimePortalWorkerConfig? = null,
        inheritedFd: Int? = null,
    ): RequiredStartup? {
        require(guestClasspath.isEmpty() || rawConfig == null) {
            "raw portal worker cannot be combined with ${PortalWorkerArgs.GUEST_CLASSPATH}"
        }
        require(rawConfig == null || runtimeConfig == null) {
            "raw portal worker cannot be combined with runtime portal worker"
        }
        val session =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.PARENT_SESSION,
                duplicateMessage = "duplicate required parent startup session",
                missingMessage = "missing required parent session",
            ) ?: return null
        val parent = parseParentLaunchOptions(args, session)
        return PortalWorkerStartupAuth.authorizeWithOptions(
            session = session,
            parent = parent,
            channel = channel,
            maxOpenFiles = maxOpenFiles,
            preExecLandlock = preExecLandlock,
            inheritedFd = inheritedFd,
            hooks = hooks,
            resolveGeneration = {
                if (runtimeConfig != null) {
                    val expected =
                        PortalWorkerArgs.requiredValue(
                            args,
                            PortalWorkerArgs.WORKER_GENERATION,
                            "missing or duplicate required worker generation",
                        )
                    PortalWorkerStartupAuth.captureRuntimeGeneration(runtimeConfig, expected)
                } else {
                    hooks.captureGeneration(args, group, rawConfig)
                }
            },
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
        maxConcurrency: Int = 1,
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
                    val initialized = PortalWorkerDriver(transport, createDispatcher(), maxConcurrency = maxConcurrency)
                    publishReady(current)
                    initialized to current
                },
                rollback = { failure ->
                    // Closing RPC permits parent rollback before the JVM can print an uncaught failure.
                    attempt {
                        System.err.println("portal worker startup rejected: ${formatFailureMessage(failure)}")
                        System.err.flush()
                    }
                    attempt { transport.retire() }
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

    internal fun installWorkerContainment(): InstallationReceipt = PortalWorkerContainment.installOnPostExecSignalIsolatedDedicatedProcess()

    internal fun staticWorkerPolicy(): PolicyDefinition<*> = PortalWorkerContainment.expectedWorkerPolicy()

    internal fun captureRequiredGenerationForPlan(
        plan: WorkerLaunchPlan,
        classpath: String = PortalWorkerGuestClasspath.combineWithBootPath(emptyList()),
        classLoader: ClassLoader = PortalWorkerMain::class.java.classLoader,
        loadManifests: (ClassLoader) -> List<io.mazewall.portal.PortalServiceManifest> =
            io.mazewall.portal.spi.PortalServiceManifestCatalog::load,
        captureRaw: (String, RawPortalWorkerConfig, ClassLoader) -> io.mazewall.portal.spi.PortalWorkerGeneration =
            RawPortalWorkerBootstrap::captureGeneration,
        captureStandard: (String, Path?, List<io.mazewall.portal.PortalServiceManifest>) -> io.mazewall.portal.spi.PortalWorkerGeneration =
            io.mazewall.portal.spi.PortalWorkerGeneration::capture,
        readGuestManifests: (String) -> List<io.mazewall.portal.PortalServiceManifest> =
            io.mazewall.portal.spi.PortalWorkerGeneration::readManifests,
    ): io.mazewall.portal.spi.PortalWorkerGeneration =
        PortalWorkerStartupAuth.captureGenerationCore(
            request =
                PortalWorkerStartupAuth.GenerationRequest(
                    group = plan.group,
                    bundle = plan.bundle,
                    rawConfig = plan.rawConfig,
                    expectedGeneration = requireNotNull(plan.expectedGeneration) { "missing required worker generation" },
                    guestClasspath = plan.guestClasspath,
                ),
            classpath = classpath,
            classLoader = classLoader,
            loadManifests = loadManifests,
            captureRaw = captureRaw,
            captureStandard = captureStandard,
            readGuestManifests = readGuestManifests,
        )

    internal fun captureRequiredGeneration(
        args: Array<String>,
        group: String?,
        rawConfig: RawPortalWorkerConfig?,
        classpath: String = PortalWorkerGuestClasspath.combineWithBootPath(emptyList()),
        classLoader: ClassLoader = PortalWorkerMain::class.java.classLoader,
        loadManifests: (ClassLoader) -> List<io.mazewall.portal.PortalServiceManifest> =
            io.mazewall.portal.spi.PortalServiceManifestCatalog::load,
        captureRaw: (String, RawPortalWorkerConfig, ClassLoader) -> io.mazewall.portal.spi.PortalWorkerGeneration =
            RawPortalWorkerBootstrap::captureGeneration,
        captureStandard: (String, Path?, List<io.mazewall.portal.PortalServiceManifest>) -> io.mazewall.portal.spi.PortalWorkerGeneration =
            io.mazewall.portal.spi.PortalWorkerGeneration::capture,
        guestClasspath: List<Path> = emptyList(),
        readGuestManifests: (String) -> List<io.mazewall.portal.PortalServiceManifest> =
            io.mazewall.portal.spi.PortalWorkerGeneration::readManifests,
    ): io.mazewall.portal.spi.PortalWorkerGeneration {
        val bundle =
            if (rawConfig != null) {
                null
            } else {
                parseGenerationSelectors(args, rawConfig = null, enforceStrict = true).second
            }
        val expectedGeneration =
            PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.WORKER_GENERATION, "missing or duplicate required worker generation")
        return PortalWorkerStartupAuth.captureGenerationCore(
            request = PortalWorkerStartupAuth.GenerationRequest(group, bundle, rawConfig, expectedGeneration, guestClasspath),
            classpath = classpath,
            classLoader = classLoader,
            loadManifests = loadManifests,
            captureRaw = captureRaw,
            captureStandard = captureStandard,
            readGuestManifests = readGuestManifests,
        )
    }
}
