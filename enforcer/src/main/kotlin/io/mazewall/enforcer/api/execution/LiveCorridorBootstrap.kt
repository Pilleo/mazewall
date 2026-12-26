@file:OptIn(MazewallExperimental::class)

package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyState
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.ffi.enforcer.internal.LiveCorridorPlanResolver
import io.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import io.mazewall.ffi.enforcer.internal.newCheckedRuntimeOwner
import io.mazewall.ffi.enforcer.internal.prepareOwnedStackScoping
import io.mazewall.ffi.internal.LiveDeploymentHandle
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveSetup
import org.jetbrains.annotations.ApiStatus
import java.io.File
import java.lang.management.ManagementFactory
import java.net.StandardProtocolFamily
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat

/**
 * Narrow experimental bridge allowing modular (`--module-path`) callers and confined integration tests
 * to bootstrap protected Live Corridor enforcement without accessing unexported internal packages.
 */
@MazewallExperimental
@ApiStatus.Experimental
public class ProtectedLiveOwner internal constructor(
    public val agentArtifact: Path,
    private val handle: LiveDeploymentHandle,
    private val owner: ManagedRuntimeAcquisitionOwner,
) {
    public fun start(
        preparationTimeout: Duration,
        closeTimeout: Duration,
    ): ManagedRuntime = owner.start(preparationTimeout, closeTimeout)

    public fun retire(timeout: Duration): ManagedRuntimeAcquisitionStatus = owner.retire(timeout)

    public fun prepareDomain(
        runtime: ManagedRuntime,
        policy: Policy<*, PolicyState.Uncompiled>,
        reviewed: ReviewedOperationArtifact,
        limits: DomainLimits,
        resources: PreparedOperationResources,
        plan: ReviewedLiveCorridorPlan,
    ): InProcessDomain {
        val resolved = LiveCorridorPlanResolver.resolve(plan, resources.implementationClass)
        return prepareDomain(runtime, policy, reviewed, limits, resources, resolved.owners, resolved.methods, resolved.corridors)
    }

    private fun prepareDomain(
        runtime: ManagedRuntime,
        policy: Policy<*, PolicyState.Uncompiled>,
        reviewed: ReviewedOperationArtifact,
        limits: DomainLimits,
        resources: PreparedOperationResources,
        owners: List<Class<*>>,
        methods: List<java.lang.reflect.Executable>,
        corridors: List<List<java.lang.reflect.Executable>>,
    ): InProcessDomain {
        val prepared =
            when (val res = prepareOwnedStackScoping(runtime, reviewed, limits, resources, agentArtifact, handle, owners, methods, corridors)) {
                is LiveSetup.Ready -> res.value
                is LiveSetup.Refused -> error("Live Corridor prepareOwnedStackScoping refused: ${res.failure}")
            }
        return runtime.prepare(policy, limits, prepared)
    }
}

@MazewallExperimental
@ApiStatus.Experimental
public object LiveCorridorBootstrap {
    private const val MAX_SUPPORT_FILES = 64

    @JvmStatic
    public fun collectRuntimeSupportPaths(agent: Path): List<Path> {
        val canonicalAgent = agent.toRealPath()
        // Warm native libraries mapped by SocketHelperMain so /proc/self/maps captures the full runtime closure.
        val _ = LinuxNative.snapshot()
        ProcessHandle.current().pid()
        ManagementFactory.getRuntimeMXBean().inputArguments
        SocketChannel.open(StandardProtocolFamily.UNIX).close()
        val _ = InstallationEnvironment.capture()

        val codePaths =
            buildList {
                for (prop in listOf("java.class.path", "jdk.module.path")) {
                    val value = System.getProperty(prop) ?: continue
                    value
                        .split(File.pathSeparator)
                        .filter { it.isNotBlank() }
                        .forEach { add(Path.of(it).toRealPath()) }
                }
            }
        val mapped =
            Files.readAllLines(Path.of("/proc/self/maps")).mapNotNull { row ->
                val fields = row.split(Regex(" +"), limit = 6)
                fields
                    .getOrNull(5)
                    ?.takeIf { it.startsWith('/') && !it.endsWith(" (deleted)") && (fields[1].endsWith('p') || (fields[1][1] != 'w' && fields[1].endsWith('s'))) }
                    ?.let(Path::of)
                    ?.takeIf(Files::isRegularFile)
                    ?.toRealPath()
            }
        val cdsArchives =
            listOf("lib/server/classes.jsa", "lib/server/classes_nocoops.jsa").mapNotNull { rel ->
                Path
                    .of(System.getProperty("java.home"), rel)
                    .takeIf(Files::isRegularFile)
                    ?.toRealPath()
            }
        return (codePaths + mapped + cdsArchives + listOf(Path.of(System.getProperty("java.home"), "lib/modules").toRealPath()))
            .filter { it != canonicalAgent }
            .distinct()
            .also { check(it.size in 1..MAX_SUPPORT_FILES) { "unexpected helper support count: ${it.size}" } }
    }

    @JvmStatic
    public fun createProtectedOwner(supportPaths: List<Path>): ProtectedLiveOwner {
        val handle = LiveDeploymentHandle.fromProtectedStartup()
        val agent = handle.agentArtifact
        val reviewedSupport = supportPaths.map { ReviewedHelperSupport(it, sha256(it)) }
        val owner = newCheckedRuntimeOwner(agent, handle, TrustedHelperSupport.reviewed(reviewedSupport, HelperSupportLifetime.NoWriters))
        return ProtectedLiveOwner(agent, handle, owner)
    }

    private fun sha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path).use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }
}
