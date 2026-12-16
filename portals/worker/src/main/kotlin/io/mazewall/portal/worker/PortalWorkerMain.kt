package io.mazewall.portal.worker

import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.InstallationReceipt
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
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

    @JvmStatic
    public fun main(args: Array<String>) {
        if (args.isEmpty()) {
            System.err.println("Usage: PortalWorkerMain <socket_path>")
            exitProcess(1)
        }
        require("--complete-profile" !in args) {
            "Use :portals:worker:runPortalProfileDiagnostics for standalone --complete-profile launches"
        }
        start(args, requiredPolicy = ::staticWorkerPolicy, installContainment = ::installWorkerContainment)
    }

    @Suppress("SpreadOperator") // The diagnostic converter produces the installer input array.
    internal fun runStandaloneProfile(
        socketPath: String,
        policies: () -> Array<Policy<*, Uncompiled>>,
    ) = start(arrayOf(socketPath)) { ContainedExecutors.installOnDedicatedProcess(*policies()) }

    @Suppress("TooGenericExceptionCaught") // Socket acquisition owns cleanup if channel construction fails, including fatal errors.
    private fun start(
        args: Array<String>,
        requiredPolicy: () -> PolicyDefinition<*>? = { null },
        installContainment: () -> InstallationReceipt,
    ) {
        // Idle workers must not exit on quiet periods: timeouts are an idle tick (continue),
        // while clean peer EOF stops the loop and I/O failures terminate with their cause.
        // The deadline is injectable so tests can prove
        // idle-tick survival in milliseconds instead of minutes
        // (issue-20260824-011654).
        val idleTimeoutMs = System
            .getProperty("io.mazewall.portal.worker.idleTimeoutMs")
            ?.toLongOrNull() ?: 30_000L
        require(idleTimeoutMs > 0) { "portal worker idle timeout must be positive" }
        val maxOpenFiles = PortalWorkerOpenFiles.apply(args)
        val receiptLifetime = PortalWorkerProcessReceiptLifetime()
        val sockets = RealSocketManager
        val connected = sockets.connect(args[0])
        val channel = try {
            PortalChannel(connected, sockets)
        } catch (failure: Throwable) {
            runCatching { sockets.close(connected) }.exceptionOrNull()?.takeIf { it !== failure }?.let(failure::addSuppressed)
            throw failure
        }
        val transport = ChannelWorkerTransport(channel, idleTimeoutMs)
        var startup: RequiredStartup? = null
        val parentSession = args.indexOf("--parent-session").takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
        val group = args.indexOf("--worker-group").takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
        val auditCanary = args.indexOf("--audit-canary").takeIf { it >= 0 }?.let { Path.of(args[it + 1]) }
        runWorker(
            transport,
            receiptLifetime = receiptLifetime,
            authorizeParent = { startup = authorizeRequiredStartup(args, group, channel, maxOpenFiles) },
            installContainment = installContainment,
            requiredPolicy = requiredPolicy,
            createDispatcher = {
                auditCanary?.let(::verifyAuditCanary)
                val builder = PortalDispatcherTable.Builder()
                bootstrapWorkerDispatchers(
                    builder,
                    System.getProperty("io.mazewall.portal.worker.dispatchers"),
                    PortalWorkerMain::class.java.classLoader,
                    group,
                )
                val dispatcherTable = builder.build()
                PortalWorkerDispatcher { method, payload, fds ->
            when (method) {
                is PortalMethod.Generated -> dispatcherTable.dispatchOrNull(method, payload, fds) ?: throw UnknownPortalMethod(method)
                PortalMethod.Echo,
                PortalMethod.Checksum,
                PortalMethod.Sleep,
                -> PortalBuiltinDispatch.handle(method, payload, fds)
            }
                }
            },
            publishReady = {
                if (parentSession != null) {
                    val checked = requireNotNull(startup)
                    channel.sendControl(checked.ready.frame(), checked.deadline)
                } else {
                    println(READY)
                    System.out.flush()
                    check(!System.out.checkError()) { "portal worker readiness publication failed" }
                }
            },
        )
    }

    private fun verifyAuditCanary(path: Path) {
        try {
            Files.newInputStream(path).use { it.read() }
        } catch (_: AccessDeniedException) {
            return
        }
        error("Portal audit canary unexpectedly readable")
    }

    private data class RequiredStartup(
        val ready: io.mazewall.portal.PortalWorkerReady,
        val deadline: io.mazewall.platform.lifecycle.Deadline,
    )

    private fun authorizeRequiredStartup(
        args: Array<String>,
        group: String?,
        channel: PortalChannel,
        maxOpenFiles: Int?,
    ): RequiredStartup? {
        val sessionIndex = args.indexOf("--parent-session")
        if (sessionIndex < 0) return null
        require(args.count { it == "--parent-session" } == 1) { "duplicate required parent startup session" }
        val session = requireNotNull(args.getOrNull(sessionIndex + 1)) { "missing required parent session" }
        val timeoutIndex = args.indexOf("--parent-timeout-ms")
        require(timeoutIndex >= 0 && args.count { it == "--parent-timeout-ms" } == 1) { "missing or duplicate parent startup deadline" }
        val timeout = requireNotNull(args.getOrNull(timeoutIndex + 1)?.toLongOrNull()) { "invalid parent startup deadline" }
        require(timeout > 0) { "parent startup deadline must be positive" }
        println("MAZEWALL_PORTAL_PARENT_AUTH_PENDING")
        System.out.flush()
        check(!System.out.checkError()) { "parent startup diagnostic publication failed" }
        val deadline = io.mazewall.platform.lifecycle.Deadline
            .afterMillis(timeout)
        val launchIndex = args.indexOf("--launch-contract")
        require(launchIndex >= 0 && args.count { it == "--launch-contract" } == 1) { "missing or duplicate required launch contract" }
        val launch = io.mazewall.portal.PortalLaunchContract
            .fromArgument(requireNotNull(args.getOrNull(launchIndex + 1)))
        launch.checkMarkers()
        val pid = ProcessHandle.current().pid()
        val isolatedLaunchId = isolatedLaunchId(args)
        launch.checkDescriptors(pid)
        launch.checkStdio(pid)
        require(args.count { it == "--require-cgroup" } <= 1) { "duplicate required cgroup selector" }
        val authorization = channel.receiveControl(deadline)
        val resources = io.mazewall.portal.PortalParentResources
            .measure(pid, "--require-cgroup" in args, maxOpenFiles)
        val permit =
            if (isolatedLaunchId == null) {
                io.mazewall.portal.PortalParentAuthorization
                    .accept(authorization, session, pid, launch.identity, resources)
            } else {
                io.mazewall.portal.PortalParentAuthorization
                    .acceptIsolated(authorization, session, pid, launch.identity, resources, isolatedLaunchId)
            }
        channel.checkStartupDescriptors(launch)
        channel.sendControl(permit.acknowledgement(), deadline)
        val generation = captureRequiredGeneration(args, group)
        return RequiredStartup(
            io.mazewall.portal.PortalWorkerReady(
                session,
                pid,
                generation,
                launch.identity,
                resources,
                permit.isolatedLaunch,
            ),
            deadline,
        )
    }

    private fun isolatedLaunchId(args: Array<String>): java.util.UUID? {
        val launchIndex = args.indexOf("--isolated-launch-id")
        if (launchIndex < 0) return null
        require(args.count { it == "--isolated-launch-id" } == 1) { "duplicate isolated launch identity" }
        return requireNotNull(
            runCatching { java.util.UUID.fromString(requireNotNull(args.getOrNull(launchIndex + 1))) }.getOrNull(),
        ) { "invalid isolated launch UUID" }
    }

    /** Owns startup until readiness; the driver acquires transport ownership only after publication. */
    @Suppress("TooGenericExceptionCaught") // Startup failure must retire its transport even for fatal guest construction errors.
    internal fun runWorker(
        transport: PortalWorkerTransport,
        installContainment: () -> InstallationReceipt,
        createDispatcher: () -> PortalWorkerDispatcher,
        publishReady: (InstallationReceipt) -> Unit,
        authorizeParent: () -> Unit = {},
        requiredPolicy: () -> io.mazewall.enforcer.api.PolicyDefinition<*>? = { null },
        receiptLifetime: PortalWorkerReceiptLifetime = PortalWorkerReceiptLifetime.Execution,
    ) {
        var receipt: InstallationReceipt? = null
        val installed: InstallationReceipt
        val driver = try {
            authorizeParent()
            installed = installContainment()
            receipt = installed
            receiptLifetime.retain(installed)
            installed.requireInstalled()
            installed.failure?.let { throw it }
            check(installed.fallback == io.mazewall.enforcer.api.Platform.FallbackBehavior.FAIL) { "worker receipt forbids fallback" }
            check(
                installed.processWide &&
                    installed.landlockApplied &&
                    installed.progress?.processWide == true &&
                    installed.progress?.seccompApplied == true &&
                    installed.progress?.landlockApplied == true,
            ) {
                "worker requires newly installed process-wide Seccomp and filesystem containment"
            }
            val expectedPolicy = requiredPolicy()
            if (expectedPolicy != null) {
                check(installed.requestedPolicy == expectedPolicy) { "installed worker policy does not match static baseline" }
                installed.requireProcessWideSignalIsolation()
            }
            val initialized = PortalWorkerDriver(transport, createDispatcher())
            publishReady(installed)
            initialized
        } catch (failure: Throwable) {
            var terminal = failure
            // Closing RPC permits parent rollback before the JVM can print an uncaught failure.
            runCatching {
                System.err.println("portal worker startup rejected: ${failure.message?.take(1024) ?: failure.javaClass.simpleName}")
                System.err.flush()
            }.exceptionOrNull()?.let {
                terminal = io.mazewall.platform.fd.CleanupFailures
                    .merge(terminal, it)
            }
            runCatching(transport::close).exceptionOrNull()?.let {
                terminal = io.mazewall.platform.fd.CleanupFailures
                .merge(terminal, it)
            }
            runCatching { receipt?.let(receiptLifetime::executionEnded) }.exceptionOrNull()?.let {
                terminal = io.mazewall.platform.fd.CleanupFailures
                .merge(terminal, it)
            }
            throw terminal
        }
        // Main return need not end a JVM containing guest-created non-daemon threads.
        finishWorkerExecution(driver, installed, receiptLifetime)
    }

    private fun finishWorkerExecution(
        driver: PortalWorkerDriver,
        actualReceipt: InstallationReceipt,
        receiptLifetime: PortalWorkerReceiptLifetime,
    ) {
        val failure = runCatching { driver.run() }.exceptionOrNull()
        val retirementFailure = runCatching { receiptLifetime.executionEnded(actualReceipt) }.exceptionOrNull()
        val terminal = retirementFailure?.let {
            io.mazewall.platform.fd.CleanupFailures
            .merge(failure, it)
        } ?: failure
        terminal?.let { throw it }
    }

    internal fun publishDispatcherTable(raw: String?): PortalDispatcherPublication = PortalDispatcherRegistry.publishStrict(raw)

    @Suppress("SpreadOperator") // The fixed baseline produces the installer input array.
    internal fun installWorkerContainment(): InstallationReceipt =
        installOnSignalIsolatedDedicatedProcess(*staticWorkerPolicies())

    @Suppress("SpreadOperator") // Derive the readiness expectation from the same immutable policy inputs used for installation.
    internal fun staticWorkerPolicy(): PolicyDefinition<*> =
        PolicyDefinition.combine(*staticWorkerPolicies().map { it.definition }.toTypedArray())

    private fun staticWorkerPolicies(): Array<Policy<*, Uncompiled>> =
        arrayOf(
            ProcessPolicies.workerFilesystem(RuntimeProfile.HOTSPOT_JIT),
            ProcessPolicies.denyProcessCreation(RuntimeProfile.HOTSPOT_JIT),
            ProcessPolicies.denyNetwork(RuntimeProfile.HOTSPOT_JIT),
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
    ): io.mazewall.portal.PortalWorkerGeneration {
        require(args.count { it == "--worker-group" } <= 1 && args.count { it == "--worker-bundle" } <= 1) { "duplicate worker generation selector" }
        require("--worker-group" !in args || !group.isNullOrBlank()) { "missing required worker group" }
        val manifests = io.mazewall.portal.PortalServiceManifestCatalog
            .load(PortalWorkerMain::class.java.classLoader)
            .filter { group == null || it.isolationGroup == group }
        require(group == null || manifests.isNotEmpty()) { "required worker group has no real manifest" }
        val bundle = args.indexOf("--worker-bundle").takeIf { it >= 0 }?.let {
            java.nio.file.Path
            .of(requireNotNull(args.getOrNull(it + 1)))
        }
        val actual = io.mazewall.portal.PortalWorkerGeneration
            .capture(System.getProperty("java.class.path"), bundle, manifests)
        val generationIndex = args.indexOf("--worker-generation")
        require(generationIndex >= 0 && args.count { it == "--worker-generation" } == 1) { "missing or duplicate required worker generation" }
        require(args.getOrNull(generationIndex + 1) == "${actual.inputs}:${actual.manifests}:${actual.runtime}") { "actual worker inputs do not match required launch generation" }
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
