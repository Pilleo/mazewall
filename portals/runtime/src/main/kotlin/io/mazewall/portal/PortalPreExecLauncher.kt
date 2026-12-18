package io.mazewall.portal

import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import io.mazewall.enforcer.api.PreExecLandlockLaunchResult
import io.mazewall.enforcer.api.PreExecLandlockLauncher
import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.JvmLaunchPreparation
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

/**
 * Coordinates pre-exec Landlock worker spawning, JVM hardening arguments, and
 * kernel `SO_PEERCRED` verification for direct `:portals:runtime` workers.
 */
internal object PortalPreExecLauncher {
    private const val UNSIGNED_INT_MASK = 0xffff_ffffL
    private const val USE_PERF_DATA_FLAG = "-XX:+UsePerfData"
    private const val NO_PERF_DATA_FLAG = "-XX:-UsePerfData"
    private const val USE_CONTAINER_SUPPORT_FLAG = "-XX:+UseContainerSupport"
    private const val NO_CONTAINER_SUPPORT_FLAG = "-XX:-UseContainerSupport"
    private const val ACTIVE_PROCESSOR_COUNT_PREFIX = "-XX:ActiveProcessorCount="

    private val FORBIDDEN_JVM_ARG_PREFIXES: List<String> =
        listOf(
            USE_PERF_DATA_FLAG,
            USE_CONTAINER_SUPPORT_FLAG,
            "-javaagent:",
            "-agentlib:",
            "-agentpath:",
            "-Xbootclasspath",
            "-XX:OnError=",
            "-XX:OnOutOfMemoryError=",
            "--patch-module",
        )

    fun resolvePreExecReadOnlyPaths(
        workerClasspath: String,
        workerBundle: Path? = null,
    ): Set<Path> {
        val paths = LinkedHashSet<Path>()
        val javaHome = Path.of(System.getProperty("java.home")).toRealPath()
        paths.add(javaHome)
        for (entry in workerClasspath.split(File.pathSeparatorChar)) {
            if (entry.isEmpty()) continue
            val candidate = Path.of(entry)
            if (Files.exists(candidate)) {
                paths.add(candidate.toRealPath())
            }
        }
        if (workerBundle != null && Files.exists(workerBundle)) {
            paths.add(workerBundle.toRealPath())
        }
        return paths
    }

    fun validateWorkerJvmArgs(jvmArgs: List<String>) {
        for (arg in jvmArgs) {
            for (forbidden in FORBIDDEN_JVM_ARG_PREFIXES) {
                require(!arg.startsWith(forbidden)) {
                    "Portal worker JVM argument is forbidden under hardened launch policy: $arg"
                }
            }
        }
    }

    fun buildPreExecJvmArgs(
        extraJvmArgs: List<String>,
        defaultActiveProcessors: Int = Runtime.getRuntime().availableProcessors().coerceAtLeast(1),
    ): List<String> {
        validateWorkerJvmArgs(extraJvmArgs)
        val result = ArrayList<String>(extraJvmArgs.size + 3)
        result.addAll(extraJvmArgs)
        result.add(NO_PERF_DATA_FLAG)
        result.add(NO_CONTAINER_SUPPORT_FLAG)
        if (extraJvmArgs.none { it.startsWith(ACTIVE_PROCESSOR_COUNT_PREFIX) }) {
            result.add("$ACTIVE_PROCESSOR_COUNT_PREFIX$defaultActiveProcessors")
        }
        return result
    }

    internal data class MaterializedLaunchContext(
        val command: List<String>,
        val environment: Map<String, String>,
        val workingDir: Path,
    )

    fun materializeLaunchContext(
        command: List<String>,
        preparation: JvmLaunchPreparation?,
    ): MaterializedLaunchContext {
        val builder = ProcessBuilder(command)
        preparation?.prepare(builder)
        val preparedCommand = java.util.List.copyOf(builder.command())
        val env = java.util.Map.copyOf(builder.environment())
        val workingDir = builder.directory()?.toPath() ?: Path.of(System.getProperty("user.dir"))
        return MaterializedLaunchContext(preparedCommand, env, workingDir)
    }

    fun startPreExecDirectWorker(
        spec: JvmChildSpec,
        preparation: JvmLaunchPreparation?,
        workerBundle: Path?,
        logNewExec: Boolean,
    ): PreExecLandlockLaunchResult {
        val classpath = requireNotNull(spec.classpath) { "pre-exec worker requires curated classpath" }
        val hardenedSpec = spec.copy(extraJvmArgs = buildPreExecJvmArgs(spec.extraJvmArgs))
        val initialCommand = JvmChildProcess.commandLine(hardenedSpec)
        val readOnlyPaths = resolvePreExecReadOnlyPaths(classpath, workerBundle)
        val context = materializeLaunchContext(initialCommand, preparation)
        return PreExecLandlockLauncher.start(
            PreExecLandlockLaunchRequest(
                command = context.command,
                workingDir = context.workingDir,
                readOnlyPaths = readOnlyPaths,
                environment = context.environment,
                redirectErrorStream = true,
                logNewExec = logNewExec,
            ),
        )
    }

    fun verifyDirectWorkerPeerCredentials(
        peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        expectedPid: Long,
    ) {
        val peerCred = UnixPeerCredentials.observe(LinuxNative.snapshot(), peer)
        val selfAttrs = Files.readAttributes(Path.of("/proc/self"), "unix:uid,gid")
        val brokerUid = (selfAttrs.getValue("uid") as Number).toLong() and UNSIGNED_INT_MASK
        val brokerGid = (selfAttrs.getValue("gid") as Number).toLong() and UNSIGNED_INT_MASK
        require(peerCred.pid == expectedPid && peerCred.uid == brokerUid && peerCred.gid == brokerGid) {
            "portal worker peer credentials (${peerCred.pid}:${peerCred.uid}:${peerCred.gid}) " +
                "do not match spawned worker ($expectedPid:$brokerUid:$brokerGid)"
        }
    }
}
