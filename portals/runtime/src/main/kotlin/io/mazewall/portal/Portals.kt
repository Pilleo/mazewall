// @ref: docs/architecture/portals.md
package io.mazewall.portal

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.portal.internal.PortalBrokerPolicy
import io.mazewall.portal.internal.PortalRequestByteBudget
import io.mazewall.portal.spi.PortalGrantIssuer
import io.mazewall.portal.spi.RuntimePortalLaunchSpec
import io.mazewall.portal.spi.RuntimePortalProtocol
import io.mazewall.portal.spi.schema.RuntimeCodecClassGenerator
import io.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Owns a single isolated service instance synthesized at runtime via JDK 25 `java.lang.classfile`
 * and backed by a pre-exec Landlock + `TSYNC` Seccomp worker JVM.
 */
public class IsolatedPortal<S : Any> internal constructor(
    public val service: S,
    private val broker: ProcessBroker,
    private val limits: PortalRuntimeLimits,
    private val workerProfile: PortalWorkerProfile,
    private val contractName: String,
    private val closed: AtomicBoolean,
) : AutoCloseable {
    /** Verifies configured workers are ready and returns local health diagnostics. */
    public fun warmUp(): PortalServiceHealth {
        if (closed.get()) throw PortalRuntimeClosedException()
        val health = health()
        if (health.workerPids.size < limits.minWorkers) {
            throw PortalIsolationException("isolated portal $contractName does not have its configured ready workers")
        }
        return health
    }

    /** Returns local worker health diagnostics without contacting or controlling a worker. */
    public fun health(): PortalServiceHealth =
        broker.health(
            PortalServiceHealth(
                isolationGroup = contractName,
                instanceMode = PortalInstanceMode.STATELESS,
                state = PortalServiceHealthState.AVAILABLE,
                policyProfile = "runtime",
                workerProfile = workerProfile,
            ),
        )

    /**
     * Registers a push listener notified asynchronously whenever a worker process dies or is
     * retired. Closing the returned handle unregisters it.
     */
    @io.mazewall.enforcer.api.MazewallExperimental
    public fun registerDeathListener(listener: java.util.function.Consumer<PortalDeathEvent>): AutoCloseable = broker.registerDeathListener(listener)

    /** Retires the worker process pool and closes the underlying IPC broker. */
    public override fun close() {
        closed.set(true)
        broker.close()
    }
}

/**
 * Zero-plugin runtime isolation entrypoint using JDK 25 `java.lang.classfile` and
 * `MethodHandles.Lookup.defineHiddenClass` to synthesize typed host stubs and worker dispatchers.
 *
 * The implementation class named by [implementationClassName] is never loaded in the host JVM.
 */
public object Portals {
    @JvmStatic
    @JvmOverloads
    public fun <S : Any> isolate(
        contract: Class<S>,
        implementationClassName: String,
        config: PortalIsolateConfig = PortalIsolateConfig(),
    ): IsolatedPortal<S> {
        PortalContainmentPolicy.requireAllowed(config.containmentPolicy)
        val schema = RuntimeSchemaCompiler.compile(contract, config.typeAdapters)
        RuntimePortalProtocol.validateImplementationClassName(implementationClassName)
        require(implementationClassName != contract.name) {
            "Portals.isolate implementationClassName must differ from contract ${contract.name}"
        }
        val nativeImageSpec = config.nativeImage
        val resolved =
            if (nativeImageSpec == null) {
                PortalClasspath.resolve(
                    contract = contract,
                    configured = config.workerClasspath,
                    containmentPolicy = config.containmentPolicy,
                    cacheDirectory = config.cacheDirectory,
                    guestJarAllowlist = config.guestJarAllowlist,
                )
            } else {
                null
            }
        val modulePath = resolved?.modulePath.orEmpty()
        val guestClasspath = resolved?.guestClasspath.orEmpty()
        val stubConstructor = RuntimeCodecClassGenerator.synthesizeStubConstructor(schema)
        val runtimeLaunch =
            if (nativeImageSpec == null) {
                RuntimePortalLaunchSpec(
                    contractClassName = contract.name,
                    implementationClassName = implementationClassName,
                    schemaFingerprint = schema.fingerprint,
                    guestClasspath = guestClasspath,
                    pinnedReadOnlyPaths = resolved?.pinnedReadOnlyPaths.orEmpty(),
                )
            } else {
                null
            }
        val hasAuxiliaryParams =
            schema.methods.any { method ->
                method.parameters.any {
                    it.kind is io.mazewall.portal.spi.schema.BoundaryTypes.Kind.Blob ||
                        it.kind is io.mazewall.portal.spi.schema.BoundaryTypes.Kind.InputSnapshot
                }
            }
        val effectiveLimits =
            if (config.grantRoots.isEmpty && !hasAuxiliaryParams) {
                config.limits.copy(maxCapabilities = 0)
            } else {
                config.limits
            }
        val issuer = PortalGrantIssuer()
        val policy =
            PortalBrokerPolicy(
                instanceMode = PortalInstanceMode.STATELESS,
                restartBudget = config.options.restartBudget,
                requestBytes = PortalRequestByteBudget(config.options.submissionLimits).group(),
                grantIssuer = issuer,
                replyBytes = PortalReplyBudget(config.options.replyGroupBytes, config.options.replyRuntimeBytes).group(),
                runtimeLaunch = runtimeLaunch,
                scratchPolicy = config.scratch,
                nativeImage = nativeImageSpec,
                nativeLibrary = config.nativeLibrary,
            )

        @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Broker is rolled back on startup failure and otherwise owned by IsolatedPortal.
        val broker =
            ProcessBroker(
                limits = effectiveLimits,
                workerClasspath = modulePath.joinToString(File.pathSeparator) { it.toString() },
                workerProfile = config.workerProfile,
                cgroupRoot = config.cgroupRoot,
                grantRoots = config.grantRoots,
                policy = policy,
                launchProfile = config.launchProfile,
            )
        val closed = AtomicBoolean(false)
        val wireBroker = ClosedGuardingWireBroker(broker, closed)
        val stub = RuntimeCodecClassGenerator.instantiateStub(contract, stubConstructor, wireBroker)
        ResourceRetirement.runWithRollback(
            action = { broker.start() },
            rollback = { broker.close() },
        )
        return IsolatedPortal(stub, broker, effectiveLimits, config.workerProfile, contract.name, closed)
    }

    @OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)
    private class ClosedGuardingWireBroker(
        private val delegate: PortalWireBroker,
        private val closed: AtomicBoolean,
    ) : PortalWireBroker {
        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T {
            if (closed.get()) throw PortalRuntimeClosedException()
            return delegate.invokeValidated(method, payload, *granted, decodeReply = decodeReply)
        }

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T {
            if (closed.get()) throw PortalRuntimeClosedException()
            return delegate.invokeEncoded(method, *granted, encode = encode, decodeReply = decodeReply)
        }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T {
            if (closed.get()) throw PortalRuntimeClosedException()
            return delegate.invokeReconstructed(method, *granted, encode = encode, decodeReply = decodeReply)
        }
    }

    internal fun discoverValidatedRuntimeModules(policy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict): List<java.nio.file.Path> = PortalClasspath.discoverRuntimeModules(policy)
}
