// @ref: docs/architecture/portals.md
package io.mazewall.portal

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.portal.internal.PortalBrokerPolicy
import io.mazewall.portal.internal.PortalRequestByteBudget
import io.mazewall.portal.internal.PortalWorkerModulePath
import io.mazewall.portal.spi.PortalGrantIssuer
import io.mazewall.portal.spi.RawPortalClasspathValidation
import io.mazewall.portal.spi.RuntimePortalLaunchSpec
import io.mazewall.portal.spi.RuntimePortalProtocol
import io.mazewall.portal.spi.schema.RuntimeCodecClassGenerator
import io.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker
import java.io.File
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.net.URISyntaxException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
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
    private const val WORKER_MAIN_CLASS = "io.mazewall.portal.worker.PortalWorkerMain"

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
        val (modulePath, guestClasspath) = resolveClasspaths(contract, config.workerClasspath, config.containmentPolicy)
        val stubConstructor = RuntimeCodecClassGenerator.synthesizeStubConstructor(schema)
        val runtimeLaunch =
            RuntimePortalLaunchSpec(
                contractClassName = contract.name,
                implementationClassName = implementationClassName,
                schemaFingerprint = schema.fingerprint,
                guestClasspath = guestClasspath,
            )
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

    private fun resolveClasspaths(
        contract: Class<*>,
        configured: List<Path>,
        policy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    ): Pair<List<Path>, List<Path>> {
        val (trustedByModule, guestEntries) = partitionRuntimeModules(configured)
        contractJarOrNull(contract)?.let { contractJar ->
            val realContractJar = contractJar.toRealPath()
            if (trustedByModule.values.none { it.toRealPath() == realContractJar } &&
                guestEntries.none { Files.exists(it) && it.toRealPath() == realContractJar }
            ) {
                guestEntries.add(contractJar)
            }
        }
        val validatedModules = RawPortalClasspathValidation.validateWorkerRuntimeClasspath(trustedByModule.values.toList(), policy)
        val validatedGuests = RawPortalClasspathValidation.validateHandlerClasspath(guestEntries, policy)
        return validatedModules to validatedGuests
    }

    internal fun discoverValidatedRuntimeModules(policy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict): List<Path> {
        val (trustedByModule, _) = partitionRuntimeModules(emptyList())
        return RawPortalClasspathValidation.validateWorkerRuntimeClasspath(trustedByModule.values.toList(), policy)
    }

    private fun partitionRuntimeModules(configured: List<Path>): Pair<LinkedHashMap<String, Path>, ArrayList<Path>> {
        val trustedByModule = LinkedHashMap<String, Path>()
        val guestEntries = ArrayList<Path>()
        for (entry in configured) {
            val moduleName = readTrustedModuleName(entry)
            if (moduleName != null) {
                require(trustedByModule.put(moduleName, entry) == null) {
                    "duplicate trusted Mazewall runtime module '$moduleName': $entry"
                }
            } else {
                guestEntries.add(entry)
            }
        }
        if (trustedByModule.keys != PortalWorkerModulePath.REQUIRED_MODULES) {
            for (candidate in autoDiscoveredRuntimeCandidates()) {
                val moduleName = readTrustedModuleName(candidate) ?: continue
                trustedByModule.putIfAbsent(moduleName, candidate)
            }
        }
        val missing = PortalWorkerModulePath.REQUIRED_MODULES - trustedByModule.keys
        require(missing.isEmpty()) {
            "Portals.isolate could not locate required worker runtime module JARs (${missing.sorted().joinToString()}); " +
                "include them in PortalIsolateConfig.workerClasspath"
        }
        return trustedByModule to guestEntries
    }

    private fun autoDiscoveredRuntimeCandidates(): List<Path> {
        val candidates = ArrayList<Path>()
        anchorClasses().forEach { type ->
            codeSourcePathOrNull(type)?.let(candidates::add)
        }
        splitPathProperty("jdk.module.path", candidates)
        splitPathProperty("java.class.path", candidates)
        if (System.getProperty("io.mazewall.test") == "true") {
            splitPathProperty("io.mazewall.portal.worker.classpath", candidates)
        }
        return candidates
    }

    private fun anchorClasses(): List<Class<*>> {
        val anchors =
            mutableListOf<Class<*>>(
                Portals::class.java,
                io.mazewall.platform.engine.NativeEngine::class.java,
                io.mazewall.enforcer.api.ProcessLockdown::class.java,
                Unit::class.java,
            )
        try {
            anchors.add(Class.forName(WORKER_MAIN_CLASS, false, Portals::class.java.classLoader))
        } catch (_: ClassNotFoundException) {
            // Optional when :portals:worker is supplied externally via module/class path.
        }
        return anchors
    }

    private fun splitPathProperty(
        name: String,
        out: MutableList<Path>,
    ) {
        val raw = System.getProperty(name) ?: return
        for (entry in raw.split(File.pathSeparatorChar)) {
            if (entry.isNotBlank()) {
                out.add(Path.of(entry))
            }
        }
    }

    private fun contractJarOrNull(contract: Class<*>): Path? =
        codeSourcePathOrNull(contract)?.takeIf { path ->
            Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) &&
                path.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true
        }

    private fun codeSourcePathOrNull(type: Class<*>): Path? {
        val location = type.protectionDomain?.codeSource?.location ?: return null
        return try {
            Path.of(location.toURI())
        } catch (_: URISyntaxException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun readTrustedModuleName(entry: Path): String? {
        val isJar =
            Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS) &&
                entry.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true
        if (!isJar) return null
        return try {
            val descriptor =
                ModuleFinder
                    .of(entry)
                    .findAll()
                    .singleOrNull()
                    ?.descriptor()
            descriptor
                ?.takeUnless { it.isAutomatic }
                ?.name()
                ?.takeIf { it in PortalWorkerModulePath.REQUIRED_MODULES }
        } catch (_: FindException) {
            null
        }
    }
}
