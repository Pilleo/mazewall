// @ref: docs/architecture/portals.md
@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.portal

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.portal.internal.PortalAuditMonitor
import io.mazewall.portal.internal.PortalBrokerOwnership
import io.mazewall.portal.internal.PortalBrokerPolicy
import io.mazewall.portal.internal.PortalCallDeadline
import io.mazewall.portal.internal.PortalRequestByteBudget
import io.mazewall.portal.internal.PortalStatefulInvocationGate
import io.mazewall.portal.spi.PortalGrantIssuer
import io.mazewall.portal.spi.PortalGrantProvenance
import io.mazewall.portal.spi.PortalGrantTransfer
import io.mazewall.portal.spi.RuntimePortalLaunchSpec
import io.mazewall.portal.spi.RuntimePortalProtocol
import io.mazewall.portal.spi.schema.BoundaryTypes
import io.mazewall.portal.spi.schema.PortalGenericTypeResolver
import io.mazewall.portal.spi.schema.RuntimeCodecClassGenerator
import io.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import io.mazewall.portal.wire.PortalCallbackSpec
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker
import io.mazewall.portal.wire.ReplyBudgetProfile
import java.io.File
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.function.Consumer

/**
 * Owns a single isolated service instance synthesized at runtime via JDK 25 `java.lang.classfile`
 * and backed by a pre-exec Landlock + `TSYNC` Seccomp worker JVM.
 */
public class IsolatedPortal<S : Any> internal constructor(
    public val service: S,
    private val owner: IsolatedBrokerOwner,
    private val limits: PortalRuntimeLimits,
    private val workerProfile: PortalWorkerProfile,
    private val instanceMode: PortalInstanceMode,
    private val contractName: String,
    private val grantRoots: PortalGrantRoots,
    private val grantIssuer: PortalGrantIssuer,
    public val denials: PortalDenialReader,
) : AutoCloseable {
    /** Verifies configured workers are ready and returns local health diagnostics. */
    public fun warmUp(): PortalServiceHealth {
        owner.assertOpen()
        val health = owner.withBroker(::currentHealth)
        if (health.state == PortalServiceHealthState.STATE_LOST) {
            throw PortalStateLostException(contractName)
        }
        if (health.workerPids.size < limits.minWorkers) {
            throw PortalIsolationException("isolated portal $contractName does not have its configured ready workers")
        }
        return health
    }

    /** Returns local worker health diagnostics without contacting or controlling a worker. */
    public fun health(): PortalServiceHealth = owner.withReadyBroker(::currentHealth)

    /**
     * Opens a read-only regular file beneath one of this portal's configured `grantRoots`,
     * failing closed if `grantRoots` is empty or [path] lies outside the configured roots.
     */
    public fun openReadOnly(path: Path): Capability.ReadFd {
        owner.assertOpen()
        val (rootId, relative) = grantRoots.resolveUnderRoot(path)
        return owner.withBroker { broker ->
            broker.openReadOnly(rootId, relative, PortalGrantProvenance(grantIssuer, rootId, recipient = null))
        }
    }

    /**
     * Retires the worker broker for a [PortalInstanceMode.STATEFUL_SINGLETON] isolated portal and
     * resets its stateful gate so the next call or [warmUp] starts a fresh worker process.
     */
    public fun resetStatefulGroup() {
        owner.assertOpen()
        require(instanceMode == PortalInstanceMode.STATEFUL_SINGLETON) {
            "isolated portal is not stateful: $contractName"
        }
        owner.resetStatefulGroup()
    }

    /**
     * Registers a push listener notified asynchronously whenever a worker process dies or is
     * retired. Closing the returned handle unregisters it.
     */
    @io.mazewall.enforcer.api.MazewallExperimental
    public fun registerDeathListener(listener: Consumer<PortalDeathEvent>): AutoCloseable = owner.registerDeathListener(listener)

    /** Retires the worker process pool, stops denial observation, and closes the underlying IPC broker. */
    public override fun close() {
        owner.close()
    }

    private fun currentHealth(broker: ProcessBroker?): PortalServiceHealth {
        val configured =
            owner
                .statefulHealth(contractName, instanceMode)
                .copy(policyProfile = "runtime", workerProfile = workerProfile)
        return broker?.health(configured) ?: configured
    }
}

internal class IsolatedBrokerOwner(
    private val groupKey: String,
    closeTimeoutMs: Long,
    private val audit: PortalAuditMonitor?,
    private val brokerFactory: () -> ProcessBroker,
) : AutoCloseable {
    private val brokers = PortalBrokerOwnership<ProcessBroker>(closeTimeoutMs)
    internal val statefulGate = PortalStatefulInvocationGate()
    private val deathListeners = CopyOnWriteArrayList<Consumer<PortalDeathEvent>>()
    private val brokerDeathRegistrations = ConcurrentHashMap<ProcessBroker, MutableList<AutoCloseable>>()

    fun assertOpen() {
        brokers.assertOpen()
    }

    fun start() {
        val started = withBroker { broker -> broker.health(statefulGate.health(groupKey, PortalInstanceMode.STATELESS)) }
        check(started.workerPids.size >= 0)
    }

    fun <T> withReadyBroker(action: (ProcessBroker?) -> T): T {
        @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Borrowed ProcessBroker is owned by PortalBrokerOwnership and closed on IsolatedPortal.close().
        val broker = brokers.ready(groupKey)
        return action(broker)
    }

    fun <T> withBroker(action: (ProcessBroker) -> T): T {
        @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Borrowed ProcessBroker is owned by PortalBrokerOwnership and closed on IsolatedPortal.close().
        val broker = acquireBroker()
        return action(broker)
    }

    fun statefulHealth(
        isolationGroup: String,
        instanceMode: PortalInstanceMode,
    ): PortalServiceHealth = statefulGate.health(isolationGroup, instanceMode)

    private fun acquireBroker(): ProcessBroker =
        brokers.acquire(groupKey, brokerFactory) { broker ->
            deathListeners.forEach { listener ->
                val reg = broker.registerDeathListener(listener)
                brokerDeathRegistrations
                    .computeIfAbsent(broker) { Collections.synchronizedList(ArrayList()) }
                    .add(reg)
            }
            broker.start()
        }

    fun resetStatefulGroup() {
        statefulGate.reset(groupKey) {
            val previous = brokers.ready(groupKey)
            brokers.retireGroup(groupKey)
            previous?.let { broker ->
                brokerDeathRegistrations.remove(broker)?.forEach(AutoCloseable::close)
            }
        }
    }

    fun registerDeathListener(listener: Consumer<PortalDeathEvent>): AutoCloseable {
        deathListeners.add(listener)
        val reg =
            brokers.ready(groupKey)?.let { broker ->
                broker.registerDeathListener(listener).also { registration ->
                    brokerDeathRegistrations
                        .computeIfAbsent(broker) { Collections.synchronizedList(ArrayList()) }
                        .add(registration)
                }
            }
        return AutoCloseable {
            deathListeners.remove(listener)
            reg?.close()
        }
    }

    override fun close() {
        val retirement = ResourceRetirement()
        retirement.attempt { audit?.closed() }
        retirement.attempt {
            deathListeners.clear()
            brokerDeathRegistrations.values.forEach { regs -> regs.forEach(AutoCloseable::close) }
            brokerDeathRegistrations.clear()
        }
        retirement.attempt { brokers.retire() }
        retirement.finish()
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
    ): IsolatedPortal<S> = isolateInternal(contract, implementationClassName, config)

    /**
     * Launches a Path A static GraalVM Native Image worker configured via [PortalIsolateConfig.nativeImage]
     * without requiring a dummy guest implementation class name.
     */
    @JvmStatic
    public fun <S : Any> isolate(
        contract: Class<S>,
        config: PortalIsolateConfig,
    ): IsolatedPortal<S> {
        val _ =
            requireNotNull(config.nativeImage) {
                "Portals.isolate(contract, config) without implementationClassName requires PortalIsolateConfig.nativeImage " +
                    "(Path A PortalNativeImageSpec); for JVM workers, call Portals.isolate(contract, implementationClassName, config)"
            }
        return isolateInternal(contract, implementationClassName = null, config = config)
    }

    private fun <S : Any> isolateInternal(
        contract: Class<S>,
        implementationClassName: String?,
        config: PortalIsolateConfig,
    ): IsolatedPortal<S> {
        PortalContainmentPolicy.requireAllowed(config.containmentPolicy)
        config.validateRuntimeRequirements()
        if (implementationClassName != null) {
            RuntimePortalProtocol.validateImplementationClassName(implementationClassName)
            require(implementationClassName != contract.name) {
                "Portals.isolate implementationClassName must differ from contract ${contract.name}"
            }
        }
        val typeAdapterClassNames = PortalTypeAdapterRegistry.validateLaunchableAdapterClasses(config.typeAdapters)
        config.options.capacityBudget?.check(
            PortalCapacityPlan.singleGroup(
                isolationGroup = contract.name,
                instanceMode = config.instanceMode,
                policyProfile = "runtime",
                workerProcesses = config.limits.workers,
                memoryMaxBytesPerWorker = config.workerProfile.memoryMaxBytes,
            ),
        )
        if (config.nativeImage != null) {
            requireNativeImageCompatibleContract(contract)
        }
        val schema = RuntimeSchemaCompiler.compile(contract, config.typeAdapters)
        require(config.nativeImage == null || !schema.hasCallbacks) {
            "@PortalCallback contracts are not supported with GraalVM Native Image workers (PortalIsolateConfig.nativeImage) yet: ${contract.name}"
        }
        val resolved = resolveWorkerClasspath(contract, implementationClassName, config)
        val stubConstructor = RuntimeCodecClassGenerator.synthesizeStubConstructor(schema)
        val runtimeLaunch =
            if (config.nativeImage == null) {
                RuntimePortalLaunchSpec(
                    contractClassName = contract.name,
                    implementationClassName = requireNotNull(implementationClassName),
                    schemaFingerprint = schema.fingerprint,
                    guestClasspath = resolved?.guestClasspath.orEmpty(),
                    pinnedReadOnlyPaths = resolved?.pinnedReadOnlyPaths.orEmpty(),
                    typeAdapterClassNames = typeAdapterClassNames,
                )
            } else {
                null
            }
        val expectedNativeSchemaFingerprint = if (config.nativeImage != null) schema.fingerprint else null
        val effectiveLimits = resolveEffectiveLimits(schema, config)
        val issuer = PortalGrantIssuer()
        val denials = PortalDenialReader(config.options.observation != null)
        val owner =
            buildIsolatedOwner(
                contract = contract,
                config = config,
                resolved = resolved,
                runtimeLaunch = runtimeLaunch,
                expectedNativeSchemaFingerprint = expectedNativeSchemaFingerprint,
                effectiveLimits = effectiveLimits,
                issuer = issuer,
                denials = denials,
            )
        val wireBroker =
            IsolatedPortalWireBroker(
                owner = owner,
                limits = effectiveLimits,
                instanceMode = config.instanceMode,
                contractName = contract.name,
                grantIssuer = issuer,
                scopedSlotsByMethodId = scopedSlotsByMethodId(schema),
            )
        val stub = RuntimeCodecClassGenerator.instantiateStub(contract, stubConstructor, wireBroker)
        ResourceRetirement.runWithRollback(
            action = { owner.start() },
            rollback = { owner.close() },
        )
        return IsolatedPortal(
            service = stub,
            owner = owner,
            limits = effectiveLimits,
            workerProfile = config.workerProfile,
            instanceMode = config.instanceMode,
            contractName = contract.name,
            grantRoots = config.grantRoots,
            grantIssuer = issuer,
            denials = denials,
        )
    }

    private fun resolveWorkerClasspath(
        contract: Class<*>,
        implementationClassName: String?,
        config: PortalIsolateConfig,
    ): ResolvedPortalClasspath? =
        if (config.nativeImage == null) {
            PortalClasspath.resolve(
                contract = contract,
                configured = config.workerClasspath,
                containmentPolicy = config.containmentPolicy,
                cacheDirectory = config.cacheDirectory,
                guestJarAllowlist = config.guestJarAllowlist,
                implementationClassName = implementationClassName,
            )
        } else {
            null
        }

    private fun resolveEffectiveLimits(
        schema: io.mazewall.portal.spi.schema.RuntimeServiceSchema,
        config: PortalIsolateConfig,
    ): PortalRuntimeLimits =
        when (config.containmentPolicy) {
            PortalContainmentPolicy.CrossPlatformDevOnly -> {
                require(config.grantRoots.isEmpty) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support non-empty PortalGrantRoots"
                }
                require(schema.methods.none { method -> method.parameters.any { it.kind is BoundaryTypes.Kind.ReadFd } }) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support Capability.ReadFd contract parameters"
                }
                config.limits.copy(maxCapabilities = 0)
            }
            PortalContainmentPolicy.LinuxKernelStrict,
            PortalContainmentPolicy.LinuxContainerSeccompOnly,
            -> {
                val hasAuxiliaryParams =
                    schema.methods.any { method ->
                        method.replyKind is BoundaryTypes.Kind.Blob ||
                            method.parameters.any {
                                it.kind is BoundaryTypes.Kind.Blob ||
                                    it.kind is BoundaryTypes.Kind.InputSnapshot
                            }
                    }
                if (config.grantRoots.isEmpty && !hasAuxiliaryParams) {
                    config.limits.copy(maxCapabilities = 0)
                } else {
                    config.limits
                }
            }
        }

    private fun scopedSlotsByMethodId(schema: io.mazewall.portal.spi.schema.RuntimeServiceSchema): Map<Int, List<PortalGrantRootId?>> =
        schema.methods.associate { method ->
            val roots =
                method.parameters
                    .filter { it.kind is BoundaryTypes.Kind.ReadFd }
                    .map { it.grantRoot?.let(::PortalGrantRootId) }
            method.id to if (roots.all { it == null }) emptyList() else roots
        }

    private const val PORTAL_HANDLE_ANNOTATION: String = "io.mazewall.portal.PortalHandle"
    private const val PORTAL_CALLBACK_ANNOTATION: String = "io.mazewall.portal.PortalCallback"

    private fun requireNativeImageCompatibleContract(contract: Class<*>) {
        require(!hasAnnotationNamed(contract, PORTAL_HANDLE_ANNOTATION)) {
            "Portals.isolate with PortalNativeImageSpec (Path A) does not support @PortalHandle contracts: ${contract.name}"
        }
        require(!hasAnnotationNamed(contract, PORTAL_CALLBACK_ANNOTATION)) {
            "Portals.isolate with PortalNativeImageSpec (Path A) does not support @PortalCallback contracts: ${contract.name}"
        }
        for (resolved in PortalGenericTypeResolver.resolveContractMethodRawClasses(contract)) {
            for (returnClass in resolved.returnClasses) {
                require(!hasAnnotationNamed(returnClass, PORTAL_HANDLE_ANNOTATION)) {
                    "Portals.isolate with PortalNativeImageSpec (Path A) does not support @PortalHandle return types: " +
                        "${contract.name}.${resolved.methodName} -> ${returnClass.name}"
                }
                require(!hasAnnotationNamed(returnClass, PORTAL_CALLBACK_ANNOTATION)) {
                    "Portals.isolate with PortalNativeImageSpec (Path A) does not support @PortalCallback return types: " +
                        "${contract.name}.${resolved.methodName} -> ${returnClass.name}"
                }
            }
            for (paramClass in resolved.parameterClasses) {
                require(!hasAnnotationNamed(paramClass, PORTAL_HANDLE_ANNOTATION)) {
                    "Portals.isolate with PortalNativeImageSpec (Path A) does not support @PortalHandle parameters: " +
                        "${contract.name}.${resolved.methodName}(${paramClass.name})"
                }
                require(!hasAnnotationNamed(paramClass, PORTAL_CALLBACK_ANNOTATION)) {
                    "Portals.isolate with PortalNativeImageSpec (Path A) does not support @PortalCallback parameters: " +
                        "${contract.name}.${resolved.methodName}(${paramClass.name})"
                }
            }
        }
    }

    private fun hasAnnotationNamed(
        type: Class<*>,
        annotationBinaryName: String,
    ): Boolean = type.annotations.any { it.annotationClass.java.name == annotationBinaryName }

    @OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)
    private fun buildIsolatedOwner(
        contract: Class<*>,
        config: PortalIsolateConfig,
        resolved: ResolvedPortalClasspath?,
        runtimeLaunch: RuntimePortalLaunchSpec?,
        expectedNativeSchemaFingerprint: String?,
        effectiveLimits: PortalRuntimeLimits,
        issuer: PortalGrantIssuer,
        denials: PortalDenialReader,
    ): IsolatedBrokerOwner {
        val audit = config.options.observation?.let { PortalAuditMonitor(it, denials) }
        val policy =
            PortalBrokerPolicy(
                instanceMode = config.instanceMode,
                restartBudget = config.options.restartBudget,
                requestBytes = PortalRequestByteBudget(config.options.submissionLimits).group(),
                audit = audit,
                grantIssuer = issuer,
                replyBytes = PortalReplyBudget(config.options.replyGroupBytes, config.options.replyRuntimeBytes).group(),
                runtimeLaunch = runtimeLaunch,
                scratchPolicy = config.scratch,
                logSink = config.options.logSink,
                nativeImage = config.nativeImage,
                nativeLibrary = config.nativeLibrary,
                containmentPolicy = config.containmentPolicy,
                additionalJdkModules = config.additionalJdkModules,
                expectedNativeSchemaFingerprint = expectedNativeSchemaFingerprint,
            )
        val modulePathString = resolved?.modulePath.orEmpty().joinToString(File.pathSeparator) { it.toString() }
        return IsolatedBrokerOwner(
            groupKey = contract.name,
            closeTimeoutMs = effectiveLimits.closeTimeoutMs,
            audit = audit,
            brokerFactory = {
                @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Broker ownership transfers to PortalBrokerOwnership and closes on IsolatedPortal.close().
                ProcessBroker(
                    limits = effectiveLimits,
                    workerClasspath = modulePathString,
                    workerProfile = config.workerProfile,
                    cgroupRoot = config.cgroupRoot,
                    grantRoots = config.grantRoots,
                    policy = policy,
                    launchProfile = config.launchProfile,
                )
            },
        )
    }

    @OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)
    private class IsolatedPortalWireBroker(
        private val owner: IsolatedBrokerOwner,
        private val limits: PortalRuntimeLimits,
        private val instanceMode: PortalInstanceMode,
        private val contractName: String,
        private val grantIssuer: PortalGrantIssuer,
        private val scopedSlotsByMethodId: Map<Int, List<PortalGrantRootId?>>,
    ) : PortalWireBroker {
        private val transfers = ConcurrentHashMap<Int, PortalGrantTransfer>()

        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T = invokeValidated(method, payload, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, decodeReply = decodeReply)

        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            replyProfile: ReplyBudgetProfile,
            decodeReply: (ByteArray) -> T,
        ): T =
            withCallScope(method) { broker ->
                broker.invokeValidated(method, payload, *granted, replyProfile = replyProfile, decodeReply = decodeReply)
            }

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T = invokeEncoded(method, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, encode = encode, decodeReply = decodeReply)

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            replyProfile: ReplyBudgetProfile,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T =
            withCallScope(method) { broker ->
                broker.invokeEncoded(method, *granted, replyProfile = replyProfile, encode = encode, decodeReply = decodeReply)
            }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T =
            withCallScope(method) { broker ->
                broker.invokeReconstructed(method, *granted, encode = encode, decodeReply = decodeReply)
            }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
        @Suppress("MissingUseCall")
        @io.mazewall.enforcer.api.MazewallExperimental
        override fun invokeOutboundBlob(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            maxBulkOutputBytes: Long,
        ): PortalBlob =
            withCallScope(method) { broker ->
                broker.invokeOutboundBlob(method, *granted, encode = encode, maxBulkOutputBytes = maxBulkOutputBytes)
            }

        override fun <T> invokeWithCallbacks(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            replyProfile: ReplyBudgetProfile,
            encode: ((PortalRequestWriter) -> Unit)?,
            callbacks: PortalCallbackSpec,
            decodeReply: (ByteArray) -> T,
        ): T =
            withCallScope(method) { broker ->
                broker.invokeWithCallbacks(
                    method = method,
                    granted = granted,
                    replyProfile = replyProfile,
                    encode = encode,
                    callbacks = callbacks,
                    decodeReply = decodeReply,
                )
            }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
        @Suppress("MissingUseCall")
        @io.mazewall.enforcer.api.MazewallExperimental
        override fun invokeOutboundBlobWithCallbacks(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            maxBulkOutputBytes: Long,
            callbacks: PortalCallbackSpec,
        ): PortalBlob =
            withCallScope(method) { broker ->
                broker.invokeOutboundBlobWithCallbacks(
                    method = method,
                    granted = granted,
                    encode = encode,
                    maxBulkOutputBytes = maxBulkOutputBytes,
                    callbacks = callbacks,
                )
            }

        private inline fun <T> withCallScope(
            method: PortalMethod,
            crossinline action: (ProcessBroker) -> T,
        ): T {
            owner.assertOpen()
            val deadline = PortalCallDeadline.effectiveDeadline(limits.callTimeoutMs)
            val transfer =
                (method as? PortalMethod.Generated)?.let { generated ->
                    transfers.computeIfAbsent(generated.wire) {
                        PortalGrantTransfer.forIsolatedMethod(
                            issuer = grantIssuer,
                            method = generated,
                            scopedSlots = scopedSlotsByMethodId[generated.wire].orEmpty(),
                        )
                    }
                }
            return PortalCallDeadline.withDeadline(deadline) {
                owner.statefulGate.invoke(contractName, instanceMode, deadline) {
                    owner.assertOpen()
                    owner.withBroker { broker ->
                        if (transfer != null) {
                            transfer.run { action(broker) }
                        } else {
                            action(broker)
                        }
                    }
                }
            }
        }
    }

    internal fun discoverValidatedRuntimeModules(policy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict): List<Path> = PortalClasspath.discoverRuntimeModules(policy)
}
