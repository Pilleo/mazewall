@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [reflection-boundary] Host service stubs require java.lang.reflect.Proxy/Method/InvocationTargetException.
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.portal.internal.Portal
import dev.mazewall.portal.internal.PortalAuditMonitor
import dev.mazewall.portal.internal.PortalBrokerOwnership
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalCallDeadline
import dev.mazewall.portal.internal.PortalRequestByteBudget
import dev.mazewall.portal.internal.PortalServiceRegistry
import dev.mazewall.portal.internal.PortalStatefulInvocationGate
import dev.mazewall.portal.internal.RuntimeServiceWireBroker
import dev.mazewall.portal.spi.PortalGrantIssuer
import dev.mazewall.portal.spi.PortalGrantTransfer
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.wire.PortalReplyBudget
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.util.concurrent.ConcurrentHashMap

/**
 * Owns generated service bindings and their portal workers.
 *
 * It never loads an implementation class in the host. The worker artifact is
 * resolved and materialized before broker startup, so the child receives only
 * the verified bundle classpath.
 */
public class PortalRuntime private constructor(
    private val config: PortalRuntimeConfig,
    options: PortalRuntimeOptions = PortalRuntimeOptions(),
) : AutoCloseable {
    init {
        PortalContainmentPolicy.requireAllowed(config.containmentPolicy)
        config.validateProfiles()
        config.grantRoots.validateRecipients(config.manifests)
    }

    private val restartBudget: PortalRestartBudget? = options.restartBudget
    private val registry = PortalServiceRegistry(config.manifests)
    private val brokers = PortalBrokerOwnership<ProcessBroker>(config.limits.closeTimeoutMs)
    private val proxies = ConcurrentHashMap<PortalServiceId, Any>()
    private val statefulGate = PortalStatefulInvocationGate()
    private val requestBytes = PortalRequestByteBudget(options.submissionLimits)
    private val replyBytes = PortalReplyBudget(options.replyGroupBytes, options.replyRuntimeBytes)
    private val grantIssuer = PortalGrantIssuer()
    public val denials: PortalDenialReader = PortalDenialReader(options.observation != null)
    private val audit = options.observation?.let { PortalAuditMonitor(it, denials) }
    private val logSink: PortalWorkerLogSink? = options.logSink
    private val deathListeners = java.util.concurrent.CopyOnWriteArrayList<java.util.function.Consumer<PortalDeathEvent>>()
    private val brokerDeathRegistrations = ConcurrentHashMap<ProcessBroker, MutableList<AutoCloseable>>()

    /** Binds a host mapping to one generated service and its owned process group. */
    @OptIn(ExperimentalStdlibApi::class)
    @JvmExposeBoxed
    public fun <S : Any, A, R> prepare(
        type: Class<S>,
        id: PortalServiceId,
        call: PortalOperationCall<S, A, R>,
    ): PreparedPortalOperation<A, R> {
        val service = get(type, id)
        val broker = brokerFor(registry.resolve(type, id))
        return PreparedPortalOperation({ arguments, timeout ->
            broker.operations.submit(
                java.util.concurrent.Callable {
                ensureOpen()
                call.invoke(service, arguments)
            },
                timeout,
            )
        }, broker::diagnostics)
    }

    /** Binds a generated operation to the only registered implementation of its contract. */
    public fun <S : Any, A, R> bind(operation: PortalOperation<S, A, R>): PreparedPortalOperation<A, R> {
        ensureOpen()
        return bind(operation, registry.resolve(operation.contract).serviceId)
    }

    /** Binds a generated operation to a specific registered implementation. */
    @OptIn(ExperimentalStdlibApi::class)
    @JvmExposeBoxed
    public fun <S : Any, A, R> bind(
        operation: PortalOperation<S, A, R>,
        id: PortalServiceId,
    ): PreparedPortalOperation<A, R> {
        ensureOpen()
        val manifest = registry.resolve(operation.contract, id)
        val method = operation.validate(manifest)
        val transfer =
            PortalGrantTransfer.forMethod(
                issuer = grantIssuer,
                recipient = id,
                contract = operation.contract,
                method = method,
                requireProvenance = true,
                requireScopedRecipient = config.grantRoots.isScoped,
            )
        val broker = brokerFor(manifest)
        return PreparedPortalOperation({ arguments, timeout ->
            broker.replies.submit(operation, arguments, timeout) { call ->
                ensureOpen()
                statefulGate.invoke(manifest, broker.currentDeadline()) { transfer.run(call) }
            }
        }, broker::diagnostics)
    }

    public fun <T : Any> get(type: Class<T>): T {
        ensureOpen()
        return get(type, registry.resolve(type).serviceId)
    }

    /** Opens a read-only regular file from a configured root for the selected service group. */
    @OptIn(ExperimentalStdlibApi::class)
    @JvmExposeBoxed
    public fun openReadOnly(
        serviceId: PortalServiceId,
        rootId: PortalGrantRootId,
        relative: String,
    ): Capability.ReadFd = openGrant(serviceId, rootId, relative, scoped = false)

    private fun openGrant(
        serviceId: PortalServiceId,
        rootId: PortalGrantRootId,
        relative: String,
        scoped: Boolean,
    ): Capability.ReadFd {
        ensureOpen()
        val service = registry.resolve(serviceId)
        val _ = config.grantRoots.directory(rootId)
        val provenance = config.grantRoots.provenance(grantIssuer, rootId, serviceId)
        require(!scoped || config.grantRoots.isScoped) { "Portal typed grants require scoped root configuration" }
        return brokerFor(service).openReadOnly(rootId, relative, provenance)
    }

    @OptIn(ExperimentalStdlibApi::class)
    @JvmExposeBoxed
    public fun <T : Any> get(
        type: Class<T>,
        id: PortalServiceId,
    ): T {
        ensureOpen()
        val manifest = registry.resolve(type, id)
        return proxies
            .computeIfAbsent(manifest.serviceId) {
                val grantPlan = PortalGrantTransfer.inspectContractGrants(type)
                if (grantPlan.hasHandles) {
                    require(config.limits.recyclePolicy !is PortalRecyclePolicy.OneShot) {
                        "PortalRecyclePolicy.OneShot is incompatible with @PortalHandle contracts because handles require worker affinity across calls: ${type.name}"
                    }
                }
                val wireBroker =
                    RuntimeServiceWireBroker(
                        manifest = manifest,
                        limits = config.limits,
                        statefulGate = statefulGate,
                        grantIssuer = grantIssuer,
                        requireScopedRecipient = config.grantRoots.isScoped,
                        scopedSlotsByMethodId = grantPlan.scopedSlotsByMethodId,
                        ensureOpen = ::ensureOpen,
                        acquireBroker = {
                            @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [borrowed-reference] Broker is owned by PortalBrokerOwnership and closed on PortalRuntime.close().
                            acquireBroker(manifest)
                        },
                    )
                Portal.create(type, manifest.schemaId) {
                    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Broker is owned by PortalBrokerOwnership and closed on PortalRuntime.close().
                    val _ = acquireBroker(manifest)
                    wireBroker
                }
            }.let { value ->
                ensureOpen()
                type.cast(value)
            }
    }

    internal fun <T : Any> createServiceProxy(
        type: Class<T>,
        manifest: PortalServiceManifest,
        delegate: T,
    ): T {
        val transfers = ConcurrentHashMap<Method, PortalGrantTransfer>()
        return type.cast(
            Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { proxy, method, arguments ->
                when {
                    method.name == "equals" &&
                        method.parameterCount == 1 &&
                        method.parameterTypes[0] == Any::class.java -> proxy === arguments?.singleOrNull()
                    method.name == "hashCode" && method.parameterCount == 0 -> System.identityHashCode(proxy)
                    method.name == "toString" && method.parameterCount == 0 -> "PortalProxy(${manifest.serviceId.value})"
                    else -> {
                        val deadline = PortalCallDeadline.effectiveDeadline(config.limits.callTimeoutMs)
                        PortalCallDeadline.withDeadline(deadline) {
                            statefulGate.invoke(manifest, deadline) {
                                ensureOpen()
                                val transfer =
                                    transfers.computeIfAbsent(method) {
                                        PortalGrantTransfer.forMethod(
                                            issuer = grantIssuer,
                                            recipient = manifest.serviceId,
                                            contract = type,
                                            method = it,
                                            requireProvenance = true,
                                            requireScopedRecipient = config.grantRoots.isScoped,
                                        )
                                    }
                                transfer.run {
                                    try {
                                        // SUPPRESSION-RATIONALE: [reflection-boundary] java.lang.reflect.Method.invoke exposes only a varargs API.
                                        @Suppress("SpreadOperator")
                                        method.invoke(delegate, *(arguments ?: emptyArray()))
                                    } catch (wrapped: InvocationTargetException) {
                                        throw (wrapped.targetException ?: wrapped)
                                    }
                                }
                            }
                        }
                    }
                }
            },
        )
    }

    /** Retires the broker for a stateful isolation group and resets its gate without closing sibling groups. */
    public fun resetStatefulGroup(groupId: String) {
        ensureOpen()
        val groupManifests = config.manifests.filter { it.isolationGroup == groupId }
        require(groupManifests.isNotEmpty()) { "unknown portal isolation group: $groupId" }
        require(groupManifests.all { it.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON }) {
            "portal isolation group is not stateful: $groupId"
        }
        statefulGate.reset(groupId) { brokers.retireGroup(groupId) }
    }

    /** Starts every configured isolation group and returns local health after readiness. */
    public fun warmUp(): List<PortalServiceHealth> = warmUpGroups(config.manifests)

    /** Validates every selector before starting the selected groups. Repeated groups share a broker. */
    public fun warmUp(services: Collection<String>): List<PortalServiceHealth> {
        ensureOpen()
        return warmUpGroups(services.toList().map { registry.resolve(PortalServiceId(it)) })
    }

    private fun warmUpGroups(services: List<PortalServiceManifest>): List<PortalServiceHealth> {
        ensureOpen()
        val selected = services.distinctBy { it.isolationGroup }.sortedBy { it.isolationGroup }
        return selected
            .map { manifest ->
                val broker = brokerFor(manifest)
                val health = groupHealth(manifest, broker)
                if (health.state == PortalServiceHealthState.STATE_LOST) throw PortalStateLostException(manifest.isolationGroup)
                if (health.workerPids.size < config.minWorkerProcesses(manifest)) {
                    throw PortalIsolationException("portal isolation group ${manifest.isolationGroup} does not have its configured ready workers")
                }
                health
            }.also { ensureOpen() }
    }

    /**
     * Registers a push listener notified asynchronously whenever a worker process dies or is
     * retired across any isolation group in this runtime. Closing the returned handle unregisters it.
     */
    @dev.mazewall.enforcer.api.MazewallExperimental
    public fun registerDeathListener(listener: java.util.function.Consumer<PortalDeathEvent>): AutoCloseable {
        deathListeners.add(listener)
        val regs = ArrayList<AutoCloseable>()
        for (manifest in config.manifests.distinctBy { it.isolationGroup }) {
            brokers.ready(manifest.isolationGroup)?.let { broker ->
                val reg = broker.registerDeathListener(listener)
                regs.add(reg)
                brokerDeathRegistrations.computeIfAbsent(broker) { java.util.Collections.synchronizedList(ArrayList()) }.add(reg)
            }
        }
        return AutoCloseable {
            deathListeners.remove(listener)
            regs.forEach(AutoCloseable::close)
        }
    }

    /** Returns local group health without contacting or controlling a worker. */
    public fun health(): List<PortalServiceHealth> =
        config.manifests
            .distinctBy { it.isolationGroup }
            .sortedBy { it.isolationGroup }
            .map { groupHealth(it, brokers.ready(it.isolationGroup)?.asHandle()) }

    private fun groupHealth(
        manifest: PortalServiceManifest,
        broker: PortalBrokerHandle?,
    ): PortalServiceHealth {
        val configured = statefulGate.health(manifest).copy(
            policyProfile = manifest.policyProfile,
            workerProfile = config.profile(manifest),
        )
        return broker?.health(configured) ?: configured
    }

    private fun ensureOpen() {
        brokers.assertOpen()
    }

    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Borrowed handle does not own the broker; PortalBrokerOwnership closes it on runtime shutdown.
    private fun brokerFor(manifest: PortalServiceManifest): PortalBrokerHandle = acquireBroker(manifest).asHandle()

    private fun acquireBroker(manifest: PortalServiceManifest): ProcessBroker =
        FailureBoundary.runCatchingNonFatal(
            action = {
                brokers.acquire(manifest.isolationGroup, {
                    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Newly constructed ProcessBroker is transferred into PortalBrokerOwnership.
                    ProcessBroker(
                        workerClasspath = config.workerClasspath(manifest),
                        workerProfile = config.profile(manifest),
                        launchProfile = config.launchProfile(manifest),
                        cgroupRoot = config.cgroupRoot,
                        grantRoots = config.grantRoots,
                        policy = PortalBrokerPolicy(
                            instanceMode = manifest.instanceMode,
                            restartBudget = restartBudget,
                            requestBytes = requestBytes.group(),
                            audit = audit,
                            grantIssuer = grantIssuer,
                            replyBytes = replyBytes.group(),
                            logSink = logSink,
                            nativeLibrary = config.nativeLibrary(manifest),
                            containmentPolicy = config.containmentPolicy,
                        ),
                        workerLaunch = PortalWorkerLaunch(config.manifests.filter { it.isolationGroup == manifest.isolationGroup }, config.workerArtifacts.getValue(manifest.workerArtifact)),
                        limits = config.limits.withWorkerBounds(
                            workers = config.workerProcesses(manifest),
                            minWorkers = config.minWorkerProcesses(manifest),
                        ),
                    )
                }) { broker ->
                    deathListeners.forEach { listener ->
                        val reg = broker.registerDeathListener(listener)
                        brokerDeathRegistrations.computeIfAbsent(broker) { java.util.Collections.synchronizedList(ArrayList()) }.add(reg)
                    }
                    broker.start()
                }
            },
            onFailure = { failure ->
                if (failure is PortalRuntimeClosedException) throw failure
                throw PortalWorkerStartupException(manifest.serviceId, failure)
            },
        )

    override fun close() {
        val retirement = dev.mazewall.platform.fd
            .ResourceRetirement()
        retirement.attempt { audit?.closed() }
        retirement.attempt {
            deathListeners.clear()
            brokerDeathRegistrations.values.forEach { regs -> regs.forEach(AutoCloseable::close) }
            brokerDeathRegistrations.clear()
        }
        retirement.attempt { brokers.retire() }
        retirement.attempt { proxies.clear() }
        retirement.finish()
    }

    public companion object {
        /** Opens a runtime with default options. */
        @JvmStatic
        public fun open(config: PortalRuntimeConfig = PortalRuntimeConfig.load()): PortalRuntime = open(config, PortalRuntimeOptions.defaults())

        /** Opens a runtime with composable restart, request, capacity, denial-observation, log-sink, and reply-byte options. */
        @JvmStatic
        public fun open(
            config: PortalRuntimeConfig,
            options: PortalRuntimeOptions,
        ): PortalRuntime {
            options.capacityBudget?.check(config.capacityPlan())
            return PortalRuntime(config, options)
        }
    }
}
