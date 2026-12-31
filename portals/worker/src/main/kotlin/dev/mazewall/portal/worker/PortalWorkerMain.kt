package dev.mazewall.portal.worker

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.InstallationReceipt
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PortalWorkerContainment
import dev.mazewall.enforcer.api.PreExecWorkerContainmentReceipt
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.spi.JdkUnixDomainPortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerReady
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalHandleTableScope
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import dev.mazewall.portal.wire.WorkerHandleTable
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
        val devUncontainedSocket = plan.devUncontainedSocket
        if (devUncontainedSocket != null) {
            startDevUncontained(plan, devUncontainedSocket)
            return
        }
        if (plan.seccompOnly) {
            start(
                plan = plan,
                preExecLandlock = false,
                requiredPolicy = ::staticWorkerPolicy,
                requireLandlock = false,
                requireLandlockSignalScope = false,
                policyBaselineProvider = { PortalWorkerReady.BASELINE_SECCOMP_ONLY },
                installContainment = {
                    PortalWorkerContainment.installSeccompOnlyOnDedicatedProcess(
                        logSeccompDenials = plan.logSeccompDenials,
                    )
                },
            )
            return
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
                                allowMmapExec = true,
                                logSeccompDenials = plan.logSeccompDenials,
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
                start(
                    plan = plan,
                    requiredPolicy = ::staticWorkerPolicy,
                    installContainment = {
                        PortalWorkerContainment.installOnPostExecSignalIsolatedDedicatedProcess(
                            logSeccompDenials = plan.logSeccompDenials,
                        )
                    },
                )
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
        val maxHandles: Int = PortalWorkerArgs.DEFAULT_MAX_HANDLES_PER_WORKER,
        val inheritedFd: Int? = null,
        val maxOpenFiles: Int? = null,
        val logSeccompDenials: Boolean = false,
        val seccompOnly: Boolean = false,
        val devUncontainedSocket: Path? = null,
    )

    internal interface WorkerStartupChannel {
        fun receiveControl(deadline: dev.mazewall.platform.lifecycle.Deadline): PortalFrame

        fun configureTransportBounds(
            sendPayloadLimit: Int,
            receivePayloadLimit: Int,
            capabilityLimit: Int,
        )

        fun checkStartupDescriptors(launch: dev.mazewall.portal.spi.PortalLaunchContract)

        fun sendControl(
            frame: PortalFrame,
            deadline: dev.mazewall.platform.lifecycle.Deadline,
        )
    }

    internal fun parseWorkerLaunchPlan(
        args: Array<String>,
        property: (String) -> String? = System::getProperty,
    ): WorkerLaunchDecision = PortalWorkerLaunchArgs.parseWorkerLaunchPlan(args, property)

    internal fun verifyWorkerGeneration(
        expectedGeneration: String,
        actual: dev.mazewall.portal.spi.PortalWorkerGeneration,
    ) = PortalWorkerLaunchArgs.verifyWorkerGeneration(expectedGeneration, actual)

    internal sealed interface PreExecMode {
        data object Disabled : PreExecMode

        data class Enabled(
            val canary: Path?,
            val allowScratchFsWrites: Boolean = false,
        ) : PreExecMode
    }

    internal fun parsePreExecArgs(args: Array<String>): PreExecMode = PortalWorkerLaunchArgs.parsePreExecArgs(args)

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

    internal fun parseIdleTimeoutMs(raw: String?): Long = PortalWorkerLaunchArgs.parseIdleTimeoutMs(raw)

    internal fun parseMaxConcurrency(args: Array<String>): Int = PortalWorkerArgs.parseMaxConcurrency(args)

    internal fun parseAuditCanary(args: Array<String>): Path? = PortalWorkerLaunchArgs.parseAuditCanary(args)

    private fun startDevUncontained(
        plan: WorkerLaunchPlan,
        socketPath: Path,
    ) {
        PortalWorkerBootstrapShell.runWithHalt("portal worker failed") { _ ->
            PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly)
            val devDir = socketPath.toAbsolutePath().parent?.toRealPath()
            devDir?.let(PortalAuxiliaryDescriptors::enableDevBlobDirectory)
            try {
                JdkUnixDomainPortalChannel.connect(socketPath).use { channel ->
                    val startupChannel = JdkUnixStartupChannel(channel)
                    val transport = JdkUnixWorkerTransport(channel, plan.idleTimeoutMs)
                    var rawHandle: RawPortalDispatcherHandle? = null
                    var guestLoader: URLClassLoader? = null
                    dev.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
                        action = {
                            val driver =
                                dev.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                                    action = {
                                        val startup =
                                            authorizeRequiredStartup(
                                                plan = plan,
                                                channel = startupChannel,
                                                preExecLandlock = false,
                                                devUncontained = true,
                                            )
                                        val dispatcher =
                                            createWorkerDispatcher(
                                                rawConfig = plan.rawConfig,
                                                group = plan.group,
                                                auditCanary = null,
                                                maxResponseBytes = startup?.maxResponseBytes ?: PortalFrame.MAX_PAYLOAD,
                                                guestClasspath = plan.guestClasspath,
                                                onGuestLoader = { guestLoader = it },
                                                runtimeConfig = plan.runtimeConfig,
                                            ) { rawHandle = it }
                                        val initialized =
                                            PortalWorkerDriver(
                                                transport = transport,
                                                dispatcher = dispatcher,
                                                maxConcurrency = plan.maxConcurrency,
                                                callbackLimits = startup?.callbackLimits ?: PortalCallbackLimits.defaults(),
                                                maxHandles = plan.maxHandles,
                                            )
                                        if (plan.parentSession != null) {
                                            val checked = requireNotNull(startup)
                                            channel.sendControl(
                                                checked.toReady(PortalWorkerReady.BASELINE_DEV_UNCONTAINED).frame(),
                                                checked.deadline,
                                            )
                                        } else {
                                            PortalWorkerBootstrapShell.publishStdoutReady(READY, "portal worker")
                                        }
                                        initialized
                                    },
                                    rollback = { failure ->
                                        attempt {
                                            PortalWorkerBootstrapShell.writeBestEffortError("portal worker startup rejected", failure)
                                        }
                                        attempt { transport.retire() }
                                    },
                                )
                            driver.run()
                        },
                        cleanup = {
                            attempt { rawHandle?.closeable?.close() }
                            attempt { guestLoader?.close() }
                        },
                    )
                }
            } finally {
                PortalAuxiliaryDescriptors.clearDevBlobDirectory()
            }
        }
    }

    private fun start(
        plan: WorkerLaunchPlan,
        preExecLandlock: Boolean = false,
        requiredPolicy: () -> PolicyDefinition<*>? = { null },
        requireLandlock: Boolean = true,
        requireLandlockSignalScope: Boolean = true,
        policyBaselineProvider: () -> String = { PortalWorkerReady.BASELINE },
        installContainment: () -> InstallationReceipt,
    ) {
        PortalWorkerBootstrapShell.runWithHalt("portal worker failed") { onChannel ->
            // Idle workers survive quiet ticks; clean peer EOF stops the loop and I/O failures terminate.
            // Deadline is injectable for fast idle-tick tests (issue-20260824-011654).
            PortalWorkerOpenFiles.disableCoreDumps()
            val _ = PortalWorkerOpenFiles.applyLimit(plan.maxOpenFiles)
            val receiptLifetime = PortalWorkerProcessReceiptLifetime()
            val sockets = RealSocketManager
            val connected = PortalWorkerInheritedFd.openSocket(plan, sockets)
            val channel = PortalWorkerBootstrapShell.openChannel(connected, sockets, onChannel)
            val startupChannel = PortalWorkerStartupChannel(channel)
            val transport = ChannelWorkerTransport(channel, plan.idleTimeoutMs)
            val watchdogActive = AtomicBoolean(true)
            var watchdog: Thread? = null
            var startup: RequiredStartup? = null
            var rawHandle: RawPortalDispatcherHandle? = null
            var guestLoader: URLClassLoader? = null
            dev.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
                action = {
                    runWorkerWithConfig(
                        WorkerRunConfig(
                            transport = transport,
                            installContainment = installContainment,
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
                            publishReady = {
                                if (plan.parentSession != null) {
                                    val checked = requireNotNull(startup)
                                    channel.sendControl(checked.toReady(policyBaselineProvider()).frame(), checked.deadline)
                                } else {
                                    PortalWorkerBootstrapShell.publishStdoutReady(READY, "portal worker")
                                }
                            },
                            authorizeParent = {
                                startup = authorizeRequiredStartup(
                                    plan = plan,
                                    channel = startupChannel,
                                    preExecLandlock = preExecLandlock,
                                )
                            },
                            requiredPolicy = requiredPolicy,
                            receiptLifetime = receiptLifetime,
                            requireLandlock = requireLandlock,
                            requireLandlockSignalScope = requireLandlockSignalScope,
                            maxConcurrency = plan.maxConcurrency,
                            maxHandles = plan.maxHandles,
                            callbackLimitsProvider = { startup?.callbackLimits ?: PortalCallbackLimits.defaults() },
                        ),
                    )
                },
                cleanup = {
                    watchdogActive.set(false)
                    watchdog?.interrupt()
                    attempt { rawHandle?.closeable?.close() }
                    attempt { guestLoader?.close() }
                },
            )
        }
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
        var activeGuestLoader: URLClassLoader? = null
        val dispatcherTable =
            if (guestClasspath.isEmpty()) {
                buildDispatcherTable(parentLoader, group)
            } else {
                val urls = guestClasspath.map { it.toUri().toURL() }.toTypedArray()

                // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back on failure or transferred to caller via onGuestLoader for cleanup.
                @Suppress("MissingUseCall")
                val childLoader = URLClassLoader(urls, parentLoader)
                dev.mazewall.platform.fd.ResourceRetirement
                    .runWithRollback(
                        action = {
                            buildDispatcherTable(childLoader, group)
                        },
                        rollback = { childLoader.close() },
                    ).also {
                        activeGuestLoader = childLoader
                        onGuestLoader(childLoader)
                    }
            }
        return createGeneratedWorkerDispatcher(dispatcherTable, maxResponseBytes, activeGuestLoader)
    }

    private fun buildDispatcherTable(
        loader: ClassLoader,
        group: String?,
    ): PortalDispatcherTable {
        val builder = PortalDispatcherTable.Builder()
        val _ = bootstrapWorkerDispatchers(
            builder,
            System.getProperty("dev.mazewall.portal.worker.dispatchers"),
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
        val generation: dev.mazewall.portal.spi.PortalWorkerGeneration,
        val launchIdentity: String,
        val resources: String,
        val isolatedLaunch: dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity?,
        val deadline: dev.mazewall.platform.lifecycle.Deadline,
        val maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
        val callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults(),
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
        val checkLaunch: (dev.mazewall.portal.spi.PortalLaunchContract, Long, Boolean) -> Unit = PortalWorkerStartupAuth::verifyLaunchContract,
        val measureResources: (Long, Boolean, Int?, Boolean) -> String = PortalWorkerStartupAuth::measureStartupResources,
        val captureGeneration: (Array<String>, String?, RawPortalWorkerConfig?) -> dev.mazewall.portal.spi.PortalWorkerGeneration = { a, g, r ->
            captureRequiredGeneration(a, g, r, guestClasspath = PortalWorkerGuestClasspath.parse(a))
        },
        val capturePlanGeneration: ((WorkerLaunchPlan) -> dev.mazewall.portal.spi.PortalWorkerGeneration)? = null,
    )

    internal fun authorizeRequiredStartup(
        plan: WorkerLaunchPlan,
        channel: WorkerStartupChannel,
        preExecLandlock: Boolean,
        hooks: StartupHooks = StartupHooks(),
        devUncontained: Boolean = false,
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
            devUncontained = devUncontained,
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
        val parent = PortalWorkerLaunchArgs.parseParentLaunchOptions(args, session)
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

    internal fun isolatedLaunchId(args: Array<String>): java.util.UUID? = PortalWorkerLaunchArgs.isolatedLaunchId(args)

    private data class WorkerRunConfig(
        val transport: PortalWorkerTransport,
        val installContainment: () -> InstallationReceipt,
        val createDispatcher: () -> PortalWorkerDispatcher,
        val publishReady: (InstallationReceipt) -> Unit,
        val authorizeParent: () -> Unit = {},
        val requiredPolicy: () -> dev.mazewall.enforcer.api.PolicyDefinition<*>? = { null },
        val receiptLifetime: PortalWorkerReceiptLifetime = PortalWorkerReceiptLifetime.Execution,
        val requireLandlock: Boolean = true,
        val requireLandlockSignalScope: Boolean = true,
        val maxConcurrency: Int = 1,
        val maxHandles: Int = PortalWorkerArgs.DEFAULT_MAX_HANDLES_PER_WORKER,
        val callbackLimitsProvider: () -> PortalCallbackLimits = { PortalCallbackLimits.defaults() },
    )

    /** Owns startup until readiness; the driver acquires transport ownership only after publication. */
    internal fun runWorker(
        transport: PortalWorkerTransport,
        installContainment: () -> InstallationReceipt,
        createDispatcher: () -> PortalWorkerDispatcher,
        publishReady: (InstallationReceipt) -> Unit,
        authorizeParent: () -> Unit = {},
        requiredPolicy: () -> dev.mazewall.enforcer.api.PolicyDefinition<*>? = { null },
        receiptLifetime: PortalWorkerReceiptLifetime = PortalWorkerReceiptLifetime.Execution,
        requireLandlock: Boolean = true,
        requireLandlockSignalScope: Boolean = true,
        maxConcurrency: Int = 1,
    ) {
        runWorkerWithConfig(
            WorkerRunConfig(
                transport = transport,
                installContainment = installContainment,
                createDispatcher = createDispatcher,
                publishReady = publishReady,
                authorizeParent = authorizeParent,
                requiredPolicy = requiredPolicy,
                receiptLifetime = receiptLifetime,
                requireLandlock = requireLandlock,
                requireLandlockSignalScope = requireLandlockSignalScope,
                maxConcurrency = maxConcurrency,
            ),
        )
    }

    private fun runWorkerWithConfig(config: WorkerRunConfig) {
        var receipt: InstallationReceipt? = null
        val (driver, installed) =
            dev.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    config.authorizeParent()
                    val current = config.installContainment()
                    receipt = current
                    config.receiptLifetime.retain(current)
                    PortalWorkerBootstrapShell.verifyInstallationReceipt(
                        receipt = current,
                        roleLabel = "worker",
                        expectedPolicy = config.requiredPolicy(),
                        requireLandlockSignalScope = config.requireLandlockSignalScope,
                        requireLandlock = config.requireLandlock,
                    )
                    val initialized =
                        PortalWorkerDriver(
                            transport = config.transport,
                            dispatcher = config.createDispatcher(),
                            maxConcurrency = config.maxConcurrency,
                            callbackLimits = config.callbackLimitsProvider(),
                            maxHandles = config.maxHandles,
                        )
                    config.publishReady(current)
                    initialized to current
                },
                rollback = { failure ->
                    // Closing RPC permits parent rollback before the JVM can print an uncaught failure.
                    attempt {
                        PortalWorkerBootstrapShell.writeBestEffortError("portal worker startup rejected", failure)
                    }
                    attempt { config.transport.retire() }
                    attempt { receipt?.let(config.receiptLifetime::executionEnded) }
                },
            )
        // Main return need not end a JVM containing guest-created non-daemon threads.
        finishWorkerExecution(driver, installed, config.receiptLifetime)
    }

    private fun finishWorkerExecution(
        driver: PortalWorkerDriver,
        actualReceipt: InstallationReceipt,
        receiptLifetime: PortalWorkerReceiptLifetime,
    ) {
        dev.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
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
        loadManifests: (ClassLoader) -> List<dev.mazewall.portal.PortalServiceManifest> =
            dev.mazewall.portal.spi.PortalServiceManifestCatalog::load,
        captureRaw: (String, RawPortalWorkerConfig, ClassLoader) -> dev.mazewall.portal.spi.PortalWorkerGeneration =
            RawPortalWorkerBootstrap::captureGeneration,
        captureStandard: (String, Path?, List<dev.mazewall.portal.PortalServiceManifest>) -> dev.mazewall.portal.spi.PortalWorkerGeneration =
            dev.mazewall.portal.spi.PortalWorkerGeneration::capture,
        readGuestManifests: (String) -> List<dev.mazewall.portal.PortalServiceManifest> =
            dev.mazewall.portal.spi.PortalWorkerGeneration::readManifests,
    ): dev.mazewall.portal.spi.PortalWorkerGeneration =
        PortalWorkerLaunchArgs.captureRequiredGenerationForPlan(plan, classpath, classLoader, loadManifests, captureRaw, captureStandard, readGuestManifests)

    internal fun captureRequiredGeneration(
        args: Array<String>,
        group: String?,
        rawConfig: RawPortalWorkerConfig?,
        classpath: String = PortalWorkerGuestClasspath.combineWithBootPath(emptyList()),
        classLoader: ClassLoader = PortalWorkerMain::class.java.classLoader,
        loadManifests: (ClassLoader) -> List<dev.mazewall.portal.PortalServiceManifest> =
            dev.mazewall.portal.spi.PortalServiceManifestCatalog::load,
        captureRaw: (String, RawPortalWorkerConfig, ClassLoader) -> dev.mazewall.portal.spi.PortalWorkerGeneration =
            RawPortalWorkerBootstrap::captureGeneration,
        captureStandard: (String, Path?, List<dev.mazewall.portal.PortalServiceManifest>) -> dev.mazewall.portal.spi.PortalWorkerGeneration =
            dev.mazewall.portal.spi.PortalWorkerGeneration::capture,
        guestClasspath: List<Path> = emptyList(),
        readGuestManifests: (String) -> List<dev.mazewall.portal.PortalServiceManifest> =
            dev.mazewall.portal.spi.PortalWorkerGeneration::readManifests,
    ): dev.mazewall.portal.spi.PortalWorkerGeneration =
        PortalWorkerLaunchArgs.captureRequiredGeneration(args, group, rawConfig, classpath, classLoader, loadManifests, captureRaw, captureStandard, guestClasspath, readGuestManifests)
}

@OptIn(MazewallInternal::class)
private fun createGeneratedWorkerDispatcher(
    dispatcherTable: PortalDispatcherTable,
    maxResponseBytes: Int,
    guestLoader: URLClassLoader?,
): PortalWorkerDispatcher {
    return object : PortalWorkerDispatcher {
        override fun supportsCallbacks(method: PortalMethod): Boolean = method is PortalMethod.Generated && dispatcherTable.supportsCallbacks(method)

        override fun dispatch(
            method: PortalMethod,
            payload: ByteArray,
            capabilities: List<Capability.ReadFd>,
        ): ByteArray = dispatchWithCallbacks(method, payload, capabilities, callbackSink = null)

        override fun dispatchWithCallbacks(
            method: PortalMethod,
            payload: ByteArray,
            capabilities: List<Capability.ReadFd>,
            callbackSink: PortalWorkerCallbackSink?,
        ): ByteArray =
            withOptionalContextClassLoader(guestLoader) {
                PortalRequestWriter.withReplyLimit(maxResponseBytes) {
                    when (method) {
                        is PortalMethod.Generated ->
                            dispatcherTable.dispatchOrNull(method, payload, capabilities, callbackSink)
                                ?: throw UnknownPortalMethod(method)
                        PortalMethod.Echo,
                        PortalMethod.Checksum,
                        PortalMethod.Sleep,
                        -> PortalBuiltinDispatch.handle(method, payload, capabilities)
                    }
                }
            }

        override fun releaseHandles(
            table: WorkerHandleTable,
            payload: ByteArray,
        ): ByteArray =
            withOptionalContextClassLoader(guestLoader) {
                PortalHandleTableScope.handleReleasePayload(table, payload)
            }
    }
}

private inline fun <T> withOptionalContextClassLoader(
    classLoader: URLClassLoader?,
    block: () -> T,
): T {
    if (classLoader == null) return block()
    val thread = Thread.currentThread()
    val previous = thread.contextClassLoader
    thread.contextClassLoader = classLoader
    return try {
        block()
    } finally {
        thread.contextClassLoader = previous
    }
}
