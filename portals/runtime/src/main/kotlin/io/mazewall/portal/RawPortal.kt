// @ref: docs/architecture/portals.md
package io.mazewall.portal

import io.mazewall.enforcer.api.execution.ExecutionDiagnostics
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.ProcessLauncher
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.portal.internal.PortalBrokerPolicy
import io.mazewall.portal.internal.PortalCallDeadline
import io.mazewall.portal.spi.PortalGrantIssuer
import io.mazewall.portal.spi.PortalGrantProvenance
import io.mazewall.portal.spi.PortalGrantTransfer
import io.mazewall.portal.spi.PortalInternalMethods
import io.mazewall.portal.spi.PortalLaunchPreparationMode
import io.mazewall.portal.spi.RawPortalClasspathValidation
import io.mazewall.portal.spi.RawPortalLaunchSpec
import io.mazewall.portal.spi.RawPortalProtocol
import java.io.File
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Codegen-free portal running user-supplied [RawPortalHandler] bytecode inside a pre-exec
 * Landlock + `TSYNC` Seccomp worker JVM with post-containment `URLClassLoader` isolation.
 */
public class RawPortal private constructor(
    private val broker: ProcessBroker,
    private val grantIssuer: PortalGrantIssuer,
    private val transfer: PortalGrantTransfer,
    private val limits: PortalRuntimeLimits,
    private val workerProfile: PortalWorkerProfile,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)

    /** Verifies configured workers are ready and returns local health diagnostics. */
    public fun warmUp(): PortalServiceHealth {
        if (closed.get()) throw PortalRuntimeClosedException()
        val health = health()
        if (health.workerPids.size < limits.minWorkers) {
            throw PortalIsolationException("raw portal does not have its configured ready workers")
        }
        return health
    }

    /** Returns local worker health diagnostics without contacting or controlling a worker. */
    public fun health(): PortalServiceHealth =
        broker.health(
            PortalServiceHealth(
                isolationGroup = RawPortalProtocol.RAW_SERVICE_ID.value,
                instanceMode = PortalInstanceMode.STATELESS,
                state = PortalServiceHealthState.AVAILABLE,
                policyProfile = "raw",
                workerProfile = workerProfile,
            ),
        )

    /** Returns broker execution diagnostics for this raw portal. */
    public fun diagnostics(): ExecutionDiagnostics = broker.diagnostics()

    public fun invoke(
        toolId: String,
        payload: ByteArray,
        vararg capabilities: Capability.ReadFd,
    ): ByteArray = invoke(toolId, payload, capabilities.asList())

    public fun invoke(
        toolId: String,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray {
        if (closed.get()) throw PortalRuntimeClosedException()
        val exactWireBytes = RawPortalProtocol.exactRequestWireBytes(toolId, payload, limits.maxRequestBytes)
        return transfer.run {
            broker.replies.rawInvoke(exactWireBytes, capabilities) {
                RawPortalProtocol.encodeRequest(toolId, payload, limits.maxRequestBytes)
            }
        }
    }

    public fun invoke(
        toolId: String,
        payload: ByteArray,
        timeout: Duration,
        vararg capabilities: Capability.ReadFd,
    ): ByteArray = invoke(toolId, payload, timeout, capabilities.asList())

    public fun invoke(
        toolId: String,
        payload: ByteArray,
        timeout: Duration,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray {
        require(!timeout.isZero && !timeout.isNegative) { "raw portal invocation timeout must be positive" }
        if (closed.get()) throw PortalRuntimeClosedException()
        val bounded = minOf(timeout, Duration.ofMillis(limits.callTimeoutMs))
        val deadline = Deadline.afterMillis(bounded.toMillis().coerceAtLeast(1L))
        val exactWireBytes = RawPortalProtocol.exactRequestWireBytes(toolId, payload, limits.maxRequestBytes)
        return PortalCallDeadline.withDeadline(deadline) {
            transfer.run {
                broker.replies.rawInvoke(exactWireBytes, capabilities) {
                    RawPortalProtocol.encodeRequest(toolId, payload, limits.maxRequestBytes)
                }
            }
        }
    }

    @OptIn(ExperimentalStdlibApi::class)
    @JvmExposeBoxed
    public fun openReadOnly(
        rootId: PortalGrantRootId,
        relative: String,
    ): Capability.ReadFd {
        if (closed.get()) throw PortalRuntimeClosedException()
        return broker.openReadOnly(
            rootId,
            relative,
            PortalGrantProvenance(grantIssuer, rootId, RawPortalProtocol.RAW_SERVICE_ID),
        )
    }

    public override fun close() {
        closed.set(true)
        broker.close()
    }

    public companion object {
        /**
         * Creates a builder that auto-discovers and validates the 5 trusted Mazewall worker
         * runtime module JARs from the current module path, `ProtectionDomain`, or classpath.
         */
        @JvmStatic
        public fun builder(
            handlerClassName: String,
            handlerClasspath: List<Path>,
        ): Builder = Builder(handlerClassName, null, handlerClasspath)

        @JvmStatic
        public fun builder(
            handlerClassName: String,
            workerRuntimeClasspath: List<Path>,
            handlerClasspath: List<Path>,
        ): Builder = Builder(handlerClassName, java.util.List.copyOf(workerRuntimeClasspath), handlerClasspath)
    }

    public class Builder internal constructor(
        private val handlerClassName: String,
        workerRuntimeClasspath: List<Path>?,
        handlerClasspath: List<Path>,
    ) {
        private val runtimePaths: List<Path>? = workerRuntimeClasspath
        private val handlerPaths: List<Path> = java.util.List.copyOf(handlerClasspath)
        private var limits: PortalRuntimeLimits = PortalRuntimeLimits()
        private var workerProfile: PortalWorkerProfile = PortalWorkerProfile()
        private var launchProfile: PortalLaunchProfile = PortalLaunchProfile.strict()
        private var grantRoots: PortalGrantRoots = PortalGrantRoots.empty()
        private var cgroupRoot: Path? = null
        private var restartBudget: PortalRestartBudget? = null
        private var containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict
        private var launcher: ProcessLauncher = RealProcessLauncher

        init {
            RawPortalProtocol.validateHandlerClassName(handlerClassName)
            if (runtimePaths != null) {
                val _ = RawPortalClasspathValidation.validateWorkerRuntimeClasspath(runtimePaths, containmentPolicy)
            }
            val _ = RawPortalClasspathValidation.validateHandlerClasspath(handlerPaths, containmentPolicy)
        }

        public fun limits(limits: PortalRuntimeLimits): Builder = apply { this.limits = limits }

        public fun workerProfile(profile: PortalWorkerProfile): Builder = apply { this.workerProfile = profile }

        public fun launchProfile(profile: PortalLaunchProfile): Builder =
            apply {
                require(profile.contract().preparationMode == PortalLaunchPreparationMode.STRICT) {
                    "RawPortal requires PortalLaunchProfile.strict()"
                }
                this.launchProfile = profile
            }

        public fun grantRoots(roots: PortalGrantRoots): Builder =
            apply {
                require(!roots.isScoped) { "RawPortal does not support scoped PortalGrantRoots" }
                this.grantRoots = roots
            }

        public fun cgroupRoot(cgroupRoot: Path?): Builder = apply { this.cgroupRoot = cgroupRoot }

        public fun restartBudget(budget: PortalRestartBudget?): Builder = apply { this.restartBudget = budget }

        public fun containmentPolicy(policy: PortalContainmentPolicy): Builder = apply { this.containmentPolicy = policy }

        internal fun launcher(launcher: ProcessLauncher): Builder = apply { this.launcher = launcher }

        public fun open(): RawPortal {
            PortalContainmentPolicy.requireAllowed(containmentPolicy)
            val validatedRuntime =
                runtimePaths?.let { RawPortalClasspathValidation.validateWorkerRuntimeClasspath(it, containmentPolicy) }
                    ?: Portals.discoverValidatedRuntimeModules(containmentPolicy)
            val validatedHandlers = RawPortalClasspathValidation.validateHandlerClasspath(handlerPaths, containmentPolicy)
            val effectiveLimits = if (grantRoots.isEmpty) limits.copy(maxCapabilities = 0) else limits
            val issuer = PortalGrantIssuer()
            val policy =
                PortalBrokerPolicy(
                    instanceMode = PortalInstanceMode.STATELESS,
                    restartBudget = restartBudget,
                    grantIssuer = issuer,
                    rawLaunch = RawPortalLaunchSpec(handlerClassName, validatedHandlers),
                )

            @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Broker is rolled back on startup failure and otherwise owned by the returned RawPortal.
            val broker =
                ProcessBroker(
                    limits = effectiveLimits,
                    launcher = launcher,
                    workerClasspath = validatedRuntime.joinToString(File.pathSeparator) { it.toString() },
                    workerProfile = workerProfile,
                    cgroupRoot = cgroupRoot,
                    grantRoots = grantRoots,
                    policy = policy,
                    launchProfile = launchProfile,
                )
            io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = { broker.start() },
                rollback = { broker.close() },
            )
            val transfer = PortalGrantTransfer.forRawPortal(issuer, RawPortalProtocol.RAW_SERVICE_ID, PortalInternalMethods.RAW_INVOKE)
            return RawPortal(broker, issuer, transfer, effectiveLimits, workerProfile)
        }
    }
}
