@file:Suppress("ForbiddenImport", "SpreadOperator") // Dynamic proxy is the host-side interface boundary.

package io.mazewall.portal

import java.lang.reflect.InvocationTargetException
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
    private val restartBudget: PortalRestartBudget? = null,
) : AutoCloseable {
    init {
        config.validateProfiles()
    }

    private val registry = PortalServiceRegistry(config.manifests)
    private val brokers = PortalBrokerOwnership<ProcessBroker>(config.limits.closeTimeoutMs)
    private val proxies = ConcurrentHashMap<PortalServiceId, Any>()
    private val statefulGate = PortalStatefulInvocationGate()

    /** Binds a host mapping to one generated service and its owned process group. */
    public fun <S : Any, A, R> prepare(
        type: Class<S>,
        id: PortalServiceId,
        call: PortalOperationCall<S, A, R>,
    ): PreparedPortalOperation<A, R> {
        val service = get(type, id)
        val broker = brokerFor(registry.resolve(type, id))
        return PreparedPortalOperation({ arguments ->
            broker.operations.submit(
                java.util.concurrent.Callable {
                ensureOpen()
                call.invoke(service, arguments)
            },
            )
        }, broker::diagnostics)
    }

    public fun <T : Any> get(type: Class<T>): T {
        ensureOpen()
        return get(type, registry.resolve(type).serviceId)
    }

    public fun <T : Any> get(
        type: Class<T>,
        id: PortalServiceId,
    ): T {
        ensureOpen()
        val manifest = registry.resolve(type, id)
        return proxies
            .computeIfAbsent(manifest.serviceId) {
                val broker = brokerFor(manifest)
                val delegate = Portal.create(type, broker)
                createServiceProxy(type, manifest, delegate)
            }.let { value ->
                ensureOpen()
                type.cast(value)
            }
    }

    internal fun <T : Any> createServiceProxy(
        type: Class<T>,
        manifest: PortalServiceManifest,
        delegate: T,
    ): T =
        type.cast(
            Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { proxy, method, arguments ->
                when {
                    method.name == "equals" &&
                        method.parameterCount == 1 &&
                        method.parameterTypes[0] == Any::class.java -> proxy === arguments?.singleOrNull()
                    method.name == "hashCode" && method.parameterCount == 0 -> System.identityHashCode(proxy)
                    method.name == "toString" && method.parameterCount == 0 -> "PortalProxy(${manifest.serviceId.value})"
                    else ->
                        statefulGate.invoke(manifest) {
                            ensureOpen()
                            try {
                                method.invoke(delegate, *(arguments ?: emptyArray()))
                            } catch (wrapped: InvocationTargetException) {
                                throw (wrapped.targetException ?: wrapped)
                            }
                        }
                }
            },
        )

    /** Returns local group health without contacting or controlling a worker. */
    public fun health(): List<PortalServiceHealth> =
        config.manifests
            .groupBy { it.isolationGroup }
            .toSortedMap()
            .map { (group, members) ->
                val baseline = statefulGate.health(members.first())
                val manifest = members.first()
                val broker = brokers.ready(group)
                val configured = baseline.copy(
                    policyProfile = manifest.policyProfile,
                    workerProfile = config.profile(manifest),
                )
                broker?.health(configured) ?: configured
            }

    private fun ensureOpen() {
        brokers.assertOpen()
    }

    @Suppress("TooGenericExceptionCaught") // Startup rollback must close a partially started broker for every failure.
    private fun brokerFor(manifest: PortalServiceManifest): ProcessBroker = try {
        brokers.acquire(manifest.isolationGroup, {
                ProcessBroker(
                     workerClasspath = config.workerClasspath(manifest),
                     workerProfile = config.profile(manifest),
                     launchProfile = config.launchProfile(manifest),
                    cgroupRoot = config.cgroupRoot,
                    grantRoots = config.grantRoots,
                    supervision = PortalWorkerSupervision(manifest.instanceMode, restartBudget),
                    workerLaunch = PortalWorkerLaunch(config.manifests.filter { it.isolationGroup == manifest.isolationGroup }, config.workerArtifacts.getValue(manifest.workerArtifact)),
                    limits = config.limits.copy(workers = config.workerProcesses(manifest)),
                )
            }) { it.start() }
    } catch (closed: PortalRuntimeClosedException) {
        throw closed
    } catch (fatal: Error) {
        throw fatal
    } catch (failure: Exception) {
        throw PortalWorkerStartupException(manifest.serviceId, failure)
    }

    override fun close() {
        brokers.close()
        proxies.clear()
    }

    public companion object {
        @JvmStatic
        public fun open(config: PortalRuntimeConfig = PortalRuntimeConfig.load()): PortalRuntime = PortalRuntime(config)

        /** Validates the configured capacity of every group before acquiring any broker. */
        @JvmStatic
        public fun open(
            config: PortalRuntimeConfig,
            budget: PortalCapacityBudget,
        ): PortalRuntime {
            budget.check(config.capacityPlan())
            return PortalRuntime(config)
        }

        /** Gives each stateless isolation group an independent replacement budget. */
        @JvmStatic
        public fun open(
            config: PortalRuntimeConfig,
            restartBudget: PortalRestartBudget,
        ): PortalRuntime = PortalRuntime(config, restartBudget)
    }
}
